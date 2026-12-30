using System;
using System.Globalization;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;

namespace KernAid.Portable
{
    // A disabled adapter can disappear from NetworkInterface enumeration.
    // This second observation only counts candidates. It cannot choose a
    // target, override a policy, grant consent or change a setting.
    internal static class ConnectionProbe
    {
        internal sealed class Inventory
        {
            int candidates;
            bool incomplete;
            string disabled="nd";
            internal string Found {get{return incomplete || candidates>1?"nd":candidates==1?"1":"0";}}
            internal string Disabled {get{return Found=="1"?disabled:"nd";}}
            internal void Invalidate(){incomplete=true;}

            internal void Add(string id,string service,object present,object error)
            {
                if(String.IsNullOrWhiteSpace(id) || id.Length>2048){Invalidate();return;}
                bool pci=id.StartsWith(@"PCI\",StringComparison.OrdinalIgnoreCase);
                bool synthetic=id.StartsWith(@"VMBUS\",StringComparison.OrdinalIgnoreCase);
                if(!pci && !synthetic)return; // Excludes ROOT debug, virtual transport and software interfaces.
                if(!(present is bool)){Invalidate();return;}
                if(!(bool)present)return;
                if(String.IsNullOrWhiteSpace(service) || id.EndsWith(@"\",StringComparison.Ordinal)) {
                    Invalidate();return;
                }
                if(synthetic && !String.Equals(service,"netvsc",StringComparison.OrdinalIgnoreCase))return;
                candidates++;
                if(error is uint)disabled=(uint)error==22u?"1":(uint)error==0u?"0":"nd";
            }
        }

        static Inventory Devices()
        {
            var result=new Inventory();
            try {
                var options=new EnumerationOptions {
                    Rewindable=false,ReturnImmediately=true,BlockSize=16,Timeout=TimeSpan.FromSeconds(5)};
                using(var query=new ManagementObjectSearcher(@"root\cimv2",
                    "SELECT PNPDeviceID, Service, Present, ConfigManagerErrorCode FROM Win32_PnPEntity WHERE PNPClass='Net'",options))
                using(var items=query.Get()) {
                    int rows=0;
                    foreach(ManagementBaseObject item in items)using(item) {
                        if(++rows>256){result.Invalidate();break;}
                        result.Add(item["PNPDeviceID"] as string,item["Service"] as string,
                            item["Present"],item["ConfigManagerErrorCode"]);
                    }
                }
            } catch(Exception){result.Invalidate();}
            return result;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct Info
        {
            public uint Type;
            public IntPtr Proxy,Bypass;
        }
        [DllImport("winhttp.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern bool WinHttpGetDefaultProxyConfiguration(out Info info);
        [DllImport("kernel32.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern IntPtr GlobalFree(IntPtr pointer);

        // -1 is unsupported, 0 is DIRECT. No proxy names, ports, addresses
        // or bypass lists leave this worker.
        internal static int LocalEndpoint(uint type,string proxy,string bypass)
        {
            if(!String.IsNullOrEmpty(bypass))return -1;
            if(type==1 && String.IsNullOrEmpty(proxy))return 0;
            int port;
            return type==3 && proxy!=null && proxy.Length<=15 &&
                Regex.IsMatch(proxy,@"\A127\.0\.0\.1:[1-9][0-9]{3,4}\z") &&
                Int32.TryParse(proxy.Substring("127.0.0.1:".Length),NumberStyles.None,CultureInfo.InvariantCulture,out port) &&
                port>=1024 && port<=65535 ? port : -1;
        }

        static int ReadEndpoint()
        {
            Info raw;
            if(!WinHttpGetDefaultProxyConfiguration(out raw))return -1;
            try {
                return LocalEndpoint(raw.Type,Marshal.PtrToStringUni(raw.Proxy),Marshal.PtrToStringUni(raw.Bypass));
            } finally {
                if(raw.Proxy!=IntPtr.Zero)GlobalFree(raw.Proxy);
                if(raw.Bypass!=IntPtr.Zero && raw.Bypass!=raw.Proxy)GlobalFree(raw.Bypass);
            }
        }

        internal static string ProxyObservation(int first,int last,IPEndPoint[] before,IPEndPoint[] after)
        {
            if(first!=last || first<0)return "nd";
            if(first==0)return "0";
            if(first<1024 || first>65535 || before==null || after==null)return "nd";
            bool? initial=Listening(first,before),current=Listening(first,after);
            return !initial.HasValue || initial!=current?"nd":initial.Value?"0":"1";
        }

        static bool? Listening(int port,IPEndPoint[] listeners)
        {
            bool heard=false;
            foreach(var endpoint in listeners) {
                if(endpoint==null)return null;
                if(endpoint.Port==port)heard=true;
            }
            return heard;
        }

        static string ReadProxy()
        {
            try {
                int first=ReadEndpoint();
                if(first<=0)return ProxyObservation(first,ReadEndpoint(),null,null);
                var ip=IPGlobalProperties.GetIPGlobalProperties();
                var before=ip.GetActiveTcpListeners();
                Thread.Sleep(150);
                var after=ip.GetActiveTcpListeners();
                return ProxyObservation(first,ReadEndpoint(),before,after);
            } catch(Exception){return "nd";}
        }

        internal static Evidence Describe(Inventory devices,string proxy)
        {
            if(proxy!="0" && proxy!="1")proxy="nd";
            string state=devices.Disabled;
            string nic=state=="1"?"Una scheda di rete è disabilitata in Windows.":
                state=="0"?"La scheda rilevata è abilitata.":devices.Found=="0"?
                "Nessuna scheda idonea rilevata.":"Stato della scheda non univoco o incompleto.";
            string route=proxy=="1"?"Il proxy WinHTTP locale non ha una porta in ascolto.":
                proxy=="0"?"Nessun proxy WinHTTP locale inattivo rilevato.":"Proxy WinHTTP non valutabile.";
            string status=state=="1" || proxy=="1"?"warning":devices.Found=="nd" && proxy=="nd"?"unknown":"info";
            return new Evidence("connectivity",status,nic+" "+route,
                "Rilevamento PnP e proxy di sistema. Conferma la connettività e la ricerca Windows Update con prove separate.",
                "nic_disabled="+state+" nic_found="+devices.Found+" proxy_stale="+proxy);
        }

        public static Evidence Run()
        {
            return Describe(Devices(),ReadProxy());
        }
    }
}
