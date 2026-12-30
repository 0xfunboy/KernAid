using System;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace KernAid.Maintenance
{
    // Narrow, machine-wide WinHTTP static default profile. This is not a
    // claim that WUA can reach its server. Session overrides, WPAD and the
    // user's proxy can all change the outcome of an actual software search.
    // The calling operation owns the reviewed plan, lock and durable journal.
    internal static class UpdateProxy
    {
        const uint Direct=1, Named=3;
        const string Unavailable="Impossibile verificare il proxy predefinito WinHTTP. Intervento sospeso.";
        const string Unsupported="Ammesso solo un proxy WinHTTP locale IPv4 senza eccezioni né altri indirizzi.";
        const string Managed="Gestione aziendale o criteri di rete non esclusi. Contatta l’amministratore.";
        const string Changed="Configurazione WinHTTP o identità del PC cambiata. Ripeti la diagnosi.";
        const string Busy="La porta del proxy è in uso o il controllo è incompleto. Verifica prima il programma che la gestisce.";
        const string Invalid="Ripristino WinHTTP non riconosciuto.";
        const string Prefix="WU1|";
        const string NoProxy="DIRECT";
        const string Local="127.0.0.1:";

        [StructLayout(LayoutKind.Sequential)]
        struct Info
        {
            public uint Type;
            public IntPtr Proxy,Bypass;
        }

        [DllImport("winhttp.dll",ExactSpelling=true,SetLastError=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern bool WinHttpGetDefaultProxyConfiguration(out Info info);
        [DllImport("winhttp.dll",ExactSpelling=true,SetLastError=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern bool WinHttpSetDefaultProxyConfiguration(ref Info info);
        [DllImport("kernel32.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern IntPtr GlobalFree(IntPtr pointer);
        [DllImport("netapi32.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern uint NetGetJoinInformation(IntPtr server,out IntPtr group,out int status);
        [DllImport("netapi32.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern uint NetApiBufferFree(IntPtr pointer);
        [DllImport("netapi32.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int NetGetAadJoinInformation(IntPtr tenant,out IntPtr info);
        [DllImport("netapi32.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern void NetFreeAadJoinInformation(IntPtr info);
        [DllImport("mdmregistration.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int IsDeviceRegisteredWithManagement(out int registered,uint size,IntPtr upn);

        internal static bool Port(string proxy,out int value)
        {
            value=0;
            return proxy!=null && proxy.Length<=Local.Length+5 &&
                Regex.IsMatch(proxy,@"\A127\.0\.0\.1:[1-9][0-9]{3,4}\z") &&
                Int32.TryParse(proxy.Substring(Local.Length),NumberStyles.None,CultureInfo.InvariantCulture,out value) &&
                value>=1024 && value<=65535;
        }

        static bool Host(string value)
        {
            return value!=null && value.Length==64 && Regex.IsMatch(value,@"\A[a-f0-9]{64}\z") && value!=new String('0',64);
        }

        // The entire supported configuration fits here. No names obtained
        // from a proxy URI or arbitrary bypass list enter a plan or log.
        internal static string Describe(string host,uint mode,string proxy,string bypass)
        {
            int port;
            Check.Require(Host(host),Changed);
            Check.Require(String.IsNullOrEmpty(bypass) && ((mode==Direct && String.IsNullOrEmpty(proxy)) ||
                (mode==Named && Port(proxy,out port))),Unsupported);
            return Prefix+host+"|"+(mode==Direct?NoProxy:proxy);
        }

        static bool Parse(string state,out string host,out string value)
        {
            host=value="";
            if(state==null || state.Length>90 || !state.StartsWith(Prefix,StringComparison.Ordinal))return false;
            string[] parts=state.Split('|');
            int port;
            if(parts.Length!=3 || !Host(parts[1]) || (parts[2]!=NoProxy && !Port(parts[2],out port)))return false;
            host=parts[1];value=parts[2];
            return true;
        }

        internal static bool Broken(string state)
        {
            string host,value;
            return Parse(state,out host,out value) && value!=NoProxy;
        }

        internal static string Fixed(string before)
        {
            string host,value;
            Check.Require(Parse(before,out host,out value) && value!=NoProxy,Invalid);
            return Describe(host,Direct,null,null);
        }

        internal static bool Allowed(string from,string to)
        {
            // A reverse edge is for restoration of an exact sealed backup.
            // A caller cannot translate between two proxy configurations.
            return (Broken(from) && Fixed(from)==to) || (Broken(to) && Fixed(to)==from);
        }

#if KERNAID_LINK_LAB
        internal static bool CanInject(string state)
        {
            string host,value;
            return Parse(state,out host,out value) && value==NoProxy;
        }
        internal static string Fault(string before)
        {
            string host,value;
            Check.Require(Parse(before,out host,out value) && value==NoProxy,Invalid);
            return Describe(host,Named,Local+"49149",null);
        }
#endif

        internal static bool Quiet(int port,IPEndPoint[] listeners)
        {
            if(port<1024 || port>65535 || listeners==null)return false;
            // Include wildcard binds and dual-stack listeners. Avoid making
            // even a diagnostic connection to a possibly sensitive endpoint.
            foreach(var endpoint in listeners)
                if(endpoint==null || endpoint.Port==port)return false;
            return true;
        }
        static void RequireQuiet(string address)
        {
            int port;
            Check.Require(Port(address,out port),Invalid);
            Check.Require(Quiet(port,IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()),Busy);
        }

        internal static bool Standalone(int domainStatus,bool cloudAccount,int mdm)
        {
            // NetSetupWorkgroupName only. Unknown and unjoined are ambiguous.
            return domainStatus==2 && !cloudAccount && mdm==0;
        }

#if KERNAID_LINK_PREFLIGHT
        internal static string LabProfile()
        {
            int status,registered;
            IntPtr group=IntPtr.Zero,cloud=IntPtr.Zero;
            try {
                string text="Join "+NetGetJoinInformation(IntPtr.Zero,out group,out status)+" / "+status+
                    "   AAD "+NetGetAadJoinInformation(IntPtr.Zero,out cloud)+" / "+(cloud!=IntPtr.Zero)+
                    "   MDM "+IsDeviceRegisteredWithManagement(out registered,0,IntPtr.Zero)+" / "+registered+"\r\n";
                foreach(var hive in new[]{RegistryHive.LocalMachine,RegistryHive.CurrentUser})
                using(var root=RegistryKey.OpenBaseKey(hive,RegistryView.Registry64))
                using(var wu=root.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",false)){
                    if(wu==null)continue;
                    text+=hive+"   WU "+wu.ValueCount+" / "+wu.SubKeyCount;
                    using(var au=wu.OpenSubKey("AU",false))
                        if(au!=null)text+="    AU "+au.ValueCount+" / "+au.SubKeyCount;
                    text+="\r\n";
                }
                try {RequireStandalone();text+="Criteri ammessi.";} catch(Refusal){text+="Criteri non ammessi.";}
                return text;
            }finally{
                if(cloud!=IntPtr.Zero)NetFreeAadJoinInformation(cloud);
                if(group!=IntPtr.Zero)NetApiBufferFree(group);
            }
        }
#endif
        // NetGetAadJoinInformation returns an HRESULT. On a standalone
        // Windows 11 system we observed S_FALSE with a null join pointer.
        // Accept only the two recognized success codes AND no join info.
        internal static bool NoCloudJoin(int result,IntPtr cloud)
        {
            return (result==0 || result==1) && cloud==IntPtr.Zero;
        }
        static void RequireStandalone()
        {
            int domainStatus,registered;
            IntPtr group=IntPtr.Zero,cloud=IntPtr.Zero;
            try {
                Check.Require(NetGetJoinInformation(IntPtr.Zero,out group,out domainStatus)==0 && group!=IntPtr.Zero,Managed);
                int cloudStatus=NetGetAadJoinInformation(IntPtr.Zero,out cloud);
                Check.Require(NoCloudJoin(cloudStatus,cloud),Managed);
                Check.Require(IsDeviceRegisteredWithManagement(out registered,0,IntPtr.Zero)==0 &&
                    Standalone(domainStatus,cloud!=IntPtr.Zero,registered),Managed);
            } finally {
                if(cloud!=IntPtr.Zero)NetFreeAadJoinInformation(cloud);
                if(group!=IntPtr.Zero)NetApiBufferFree(group);
            }
            const string policy=@"SOFTWARE\Policies\Microsoft\Windows\";
            foreach(var hive in new[]{RegistryHive.LocalMachine,RegistryHive.CurrentUser})
            using(var root=RegistryKey.OpenBaseKey(hive,RegistryView.Registry64)) {
                using(var updates=root.OpenSubKey(policy+"WindowsUpdate",false))
                    Check.Require(updates==null || (updates.ValueCount==0 && updates.SubKeyCount==0),Managed);
                foreach(string path in new[]{policy+@"CurrentVersion\Internet Settings",policy+@"NetworkIsolation",
                    @"SOFTWARE\Policies\Microsoft\Internet Explorer\Control Panel"})
                using(var key=root.OpenSubKey(path,false)) {
                    if(key==null)continue;
                    foreach(var name in key.GetValueNames())
                        Check.Require(name.IndexOf("proxy",StringComparison.OrdinalIgnoreCase)<0 &&
                            name.IndexOf("autoconfig",StringComparison.OrdinalIgnoreCase)<0,Managed);
                }
            }
        }

        static string ReadProfile(string host)
        {
            Info raw;
            Check.Require(WinHttpGetDefaultProxyConfiguration(out raw),Unavailable);
            try {
                // Never export untrusted proxy or bypass text to the provider.
                string state=Describe(host,raw.Type,Marshal.PtrToStringUni(raw.Proxy),Marshal.PtrToStringUni(raw.Bypass));
                return state;
            } finally {
                if(raw.Proxy!=IntPtr.Zero)GlobalFree(raw.Proxy);
                if(raw.Bypass!=IntPtr.Zero && raw.Bypass!=raw.Proxy)GlobalFree(raw.Bypass);
            }
        }

        internal static string Read()
        {
            try {
                RequireStandalone();
                string host=Store.Host();
                string state=ReadProfile(host);
                if(Broken(state)) {
                    string identity,address;
                    Check.Require(Parse(state,out identity,out address),Invalid);
                    RequireQuiet(address);
                    Thread.Sleep(150);
                    RequireQuiet(address);
                }
                Check.Require(host==Store.Host() && ReadProfile(host)==state,Changed);
                return state;
            } catch(Refusal){throw;}
              catch(Exception){throw new Refusal(Unavailable);}
        }

        internal static void Set(string expected,string desired,Action recheck)
        {
            Check.Require(recheck!=null && Allowed(expected,desired),Invalid);
            string host,target,originalHost,source;
            Check.Require(Parse(desired,out host,out target),Invalid);
            Check.Require(Parse(expected,out originalHost,out source) && originalHost==host,Invalid);
            try {
                Check.Require(Read()==expected,Changed);
                var info=new Info {Type=target==NoProxy?Direct:Named};
                try {
                    if(target!=NoProxy) {
                        RequireQuiet(target);
                        info.Proxy=Marshal.StringToHGlobalUni(target);
                    }
                    Check.Require(host==Store.Host() && ReadProfile(host)==expected,Changed);
                    // The loopback endpoint can reappear while policy or boot
                    // identity is checked. Recheck it in both directions. The
                    // final callback reads only the local generation stamp.
                    RequireQuiet(target==NoProxy?source:target);
                    Check.Require(ReadProfile(host)==expected,Changed);
                    recheck();
                    Check.Require(WinHttpSetDefaultProxyConfiguration(ref info),
                        "Windows non ha confermato la modifica del proxy WinHTTP. Controlla il registro di ripristino.");
                } finally {
                    if(info.Proxy!=IntPtr.Zero)Marshal.FreeHGlobal(info.Proxy);
                }
                Check.Require(Read()==desired,"Rilettura del proxy WinHTTP non confermata. Controlla il registro di ripristino.");
            } catch(Refusal){throw;}
              catch(Exception){throw new Refusal(Unavailable);}
        }
    }
}
