using System;
using System.Globalization;
using System.Linq;
using System.Management;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace KernAid.Maintenance
{
    // Both handlers accept exactly one transition, and its journal-bound
    // inverse. Neither a provider nor an argument selects a device or proxy.
    internal sealed class LinkOperation : IOperation
    {
        readonly Journal journal;
        Plan Item {get{return journal.Item;}}
        const string Stale="Identità o configurazione cambiata. Intervento sospeso.";
        const string NoAdapter="Occorre una sola scheda Ethernet locale riconosciuta e presente.";
        const string ProxyKey=@"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";
        const string Prefix=@"SYSTEM\CurrentControlSet\Enum\";
        const string ClassGuid="{4D36E972-E325-11CE-BFC1-08002BE10318}";
        public LinkOperation(Journal j){journal=j;}
        internal static bool IsDown(string state)
        {
            return Regex.IsMatch(state??"",@"\ANIC1\|[a-f0-9]{64}\|[a-f0-9]{64}\|22\z");
        }
        internal static bool IsEnabled(string state)
        {
            return Regex.IsMatch(state??"",@"\ANIC1\|[a-f0-9]{64}\|[a-f0-9]{64}\|0\z");
        }
        internal static string Other(string state)
        {
            Check.Require(IsDown(state) || IsEnabled(state),Stale);
            return state.Substring(0,state.LastIndexOf('|')+1)+(IsDown(state)?"0":"22");
        }
        static string Desired(string kind,string original)
        {
            if(kind==Plan.Proxy)return UpdateProxy.Fixed(original);
            Check.Require(kind==Plan.Link && IsDown(original),Stale);
            return Other(original);
        }
        internal static void Validate(Plan p)
        {
            Check.Require(p.IsConnection && p.Target==(p.Kind==Plan.Link?"Ethernet":"WinHTTP") &&
                !String.IsNullOrEmpty(p.Before) && p.Before.Length<220 && p.Desired==Desired(p.Kind,p.Before) &&
                p.Before.Split('|')[1]==p.Host && p.Config==Check.Join(p.Kind,p.Host,p.Before,p.Desired) &&
                Regex.IsMatch(p.BackupTree??"",@"\A[a-f0-9]{64}\z"),Stale);
        }
        // A successful API result alone cannot authorize an undo. A different
        // boot, registry generation or device must invalidate the old token.
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
        static extern int RegQueryInfoKey(Microsoft.Win32.SafeHandles.SafeRegistryHandle key,IntPtr name,IntPtr length,IntPtr reserved,
            IntPtr count,IntPtr max,IntPtr cls,IntPtr values,IntPtr valueName,IntPtr valueData,IntPtr sd,out long stamp);
        static string ReadBoot()
        {
            string boot=null;
            var options=new EnumerationOptions {
                Rewindable=false,ReturnImmediately=true,BlockSize=2,Timeout=TimeSpan.FromSeconds(5)};
            using(var q=new ManagementObjectSearcher(@"root\cimv2","SELECT LastBootUpTime FROM Win32_OperatingSystem",options))
            using(var rows=q.Get())foreach(ManagementObject row in rows)using(row) {
                Check.Require(boot==null,Stale);
                boot=row["LastBootUpTime"] as string;
                Check.Require(!String.IsNullOrEmpty(boot),Stale);
            }
            Check.Require(boot!=null,Stale);
            return boot;
        }
        static string Boot()
        {
            // EnumerationOptions alone does not bound WMI initialization.
            // Only the read can outlive the timeout. No write is scheduled.
            var read=Task.Run(()=>ReadBoot());
            try {
                Check.Require(read.Wait(TimeSpan.FromSeconds(8)),"Avvio di Windows non confermato in tempo.");
                return read.Result;
            } catch(AggregateException){throw new Refusal("Avvio di Windows non verificabile.");}
        }
        // Keep the original token encoding. Never query WMI between the
        // last profile/device observations and the final registry stamp.
        static string Generation(string state,string path,string boot)
        {
            Check.Require(!String.IsNullOrEmpty(boot),Stale);
            long stamp=0;
            using(var h=Registry.LocalMachine.OpenSubKey(path,false)){
                var z=IntPtr.Zero;
                Check.Require(h!=null && RegQueryInfoKey(h.Handle,z,z,z,z,z,z,z,z,z,z,out stamp)==0 && stamp>0,Stale);
            }
            return Check.Join(state,stamp.ToString(CultureInfo.InvariantCulture),boot);
        }
        static bool Ethernet(string device,string service)
        {
            if(device.StartsWith(@"VMBUS\",StringComparison.OrdinalIgnoreCase))
                return String.Equals(service,"netvsc",StringComparison.OrdinalIgnoreCase);
            if(!device.StartsWith(@"PCI\",StringComparison.OrdinalIgnoreCase))return false;
            using(var key=Registry.LocalMachine.OpenSubKey(Prefix+device,false)){
                string driver=key==null?"":key.GetValue("Driver") as string;
                if(!Regex.IsMatch(driver??"",@"\A"+Regex.Escape(ClassGuid)+@"\\[0-9]{4}\z",RegexOptions.IgnoreCase))return false;
                using(var nic=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\"+driver,false))
                    return nic!=null && Convert.ToString(nic.GetValue("*IfType"),CultureInfo.InvariantCulture)=="6" &&
                        Convert.ToString(nic.GetValue("*MediaType"),CultureInfo.InvariantCulture)=="0";
            }
        }
        static string Adapter(string expected,string desired,out string key,string proof=null,string boot=null)
        {
            key=null;string state=null,instance=null;
            using(var query=new ManagementObjectSearcher("SELECT * FROM Win32_PnPEntity WHERE PNPClass='Net'")) {
                query.Options.Timeout=TimeSpan.FromSeconds(8);
                using(var rows=query.Get())foreach(ManagementObject row in rows)using(row){
                    string id=(row["DeviceID"] as string??"").ToUpperInvariant();
                    if(!(id.StartsWith(@"VMBUS\") || id.StartsWith(@"PCI\")))continue;
                    string service=row["Service"] as string;
                    Check.Require(state==null && row["Present"] is bool && (bool)row["Present"] &&
                        String.Equals(row["ClassGuid"] as string,ClassGuid,StringComparison.OrdinalIgnoreCase) &&
                        !String.IsNullOrWhiteSpace(service) && Ethernet(id,service),NoAdapter);
                    var cm=row["ConfigManagerErrorCode"];
                    Check.Require(cm is uint && ((uint)cm==0 || (uint)cm==22),NoAdapter);
                    state="NIC1|"+Store.Host()+"|"+Check.Join(id,service.ToLowerInvariant())+"|"+cm;
                    instance=row.Path.Path;key=Prefix+id;
                }
            }
            Check.Require(state!=null && instance!=null,NoAdapter);
            if(expected==null)return state;
            Check.Require(state==expected && desired==Other(state),Stale);
            using(var device=new ManagementObject(instance)) {
                bool disable=IsDown(desired);
                var options=new InvokeMethodOptions{Timeout=TimeSpan.FromSeconds(20)};
                device.Options.Timeout=TimeSpan.FromSeconds(8);
                device.Get();
                string id=(device["DeviceID"] as string??"").ToUpperInvariant();
                string service=device["Service"] as string;
                var cm=device["ConfigManagerErrorCode"];
                Check.Require(Prefix+id==key && device["Present"] is bool && (bool)device["Present"] &&
                    String.Equals(device["ClassGuid"] as string,ClassGuid,StringComparison.OrdinalIgnoreCase) &&
                    !String.IsNullOrWhiteSpace(service) && Ethernet(id,service) &&
                    cm is uint && (uint)cm==(disable?0u:22u) &&
                    "NIC1|"+Store.Host()+"|"+Check.Join(id,service.ToLowerInvariant())+"|"+cm==expected,Stale);
                // Check active interfaces after refreshing the device, including
                // on rollback. A slow Get must not leave a stale permission.
                if(disable)Check.Require(!NetworkInterface.GetAllNetworkInterfaces().Any(n=>
                    n.NetworkInterfaceType!=NetworkInterfaceType.Loopback && n.OperationalStatus==OperationalStatus.Up),
                    "Connessione in uso. Scollega il cavo prima di annullare la riattivazione.");
                Check.Require(Generation(state,key,boot)==proof,Stale);
                using(var response=device.InvokeMethod(disable?"Disable":"Enable",null,options)){
                    Check.Require(response!=null && response["ReturnValue"] is uint && (uint)response["ReturnValue"]==0 &&
                        response["rebootNeeded"] is bool && !(bool)response["rebootNeeded"],
                        "Windows non ha confermato il cambio di stato senza riavvio. Rileggi il registro.");
                }
            }
            return state;
        }
        internal static string Read(string kind)
        {
            if(kind==Plan.Proxy)return UpdateProxy.Read();
            Check.Require(kind==Plan.Link,Stale);
            string key;return Adapter(null,null,out key);
        }
        internal static string Token(string kind,string expected)
        {
            return BoundToken(kind,expected,Boot());
        }
        static string BoundToken(string kind,string expected,string boot)
        {
            string path=ProxyKey;
            string current=kind==Plan.Link?Adapter(null,null,out path):Read(kind);
            Check.Require(current==expected,Stale);
            return Generation(current,path,boot);
        }
        internal static string Set(string kind,string expected,string desired,string proof)
        {
            string boot=Boot();
            Check.Require(BoundToken(kind,expected,boot)==proof,Stale);
            if(kind==Plan.Proxy)UpdateProxy.Set(expected,desired,()=>Check.Require(Generation(expected,ProxyKey,boot)==proof,Stale));
            else {
                string key;Adapter(expected,desired,out key,proof,boot);
            }
            for(int i=0;i<20;i++) {
                Thread.Sleep(350);
                string state;
                try {state=Read(kind);}catch(Refusal){if(i==19)throw;continue;}
                if(state==desired) {
                    string acquired=Token(kind,desired);
                    Thread.Sleep(400);
                    Check.Require(Token(kind,desired)==acquired,Stale);
                    return acquired;
                }
                Check.Require(state==expected,Stale);
            }
            throw new Refusal("Nuovo stato non confermato. Rileggi il registro prima di proseguire.");
        }
        internal static Plan Prepare(string kind)
        {
            Operations.CheckOutstanding();
            string original=Read(kind);
            bool nic=kind==Plan.Link;
            Check.Require(nic?IsDown(original):UpdateProxy.Broken(original),nic ?
                "La scheda non ha codice 22. Non modifico il dispositivo." :
                "Nessun proxy locale inattivo idoneo. Mantengo le impostazioni.");
            var target=Desired(kind,original);
            var host=Store.Host();
            var p=new Plan {Id=Guid.NewGuid().ToString("N"),Host=host,Created=DateTime.UtcNow.Ticks,
                Kind=kind, Target=nic?"Ethernet":"WinHTTP",Before=original,Desired=target,
                Config=Check.Join(kind,host,original,target),BackupTree=Token(kind,original),
                Origin=nic?"Windows Plug and Play":"Windows HTTP Services",
                Title=nic?"Riattiva la scheda Ethernet":"Ripristina l’accesso diretto WinHTTP",
                Evidence=nic?"Scheda presente ma disabilitata da Windows, codice 22. Identità "+original.Split('|')[2].Substring(0,12)+".":
                    "Windows Update può usare il proxy locale "+original.Split('|')[2]+". Nessun processo in ascolto. Non è una prova della causa del guasto.",
                Risk=nic?"Con il cavo collegato Windows può connettersi alla rete. Verifica che la scheda non sia disattivata intenzionalmente.":
                    "Il proxy di sistema cambierà anche per altri servizi. Annulla se il proxy locale è necessario o se il PC è gestito.",
                Preconditions=nic?"Unica scheda riconosciuta, dispositivo e sessione invariati. Nessun riavvio automatico.":
                    "Solo PC autonomo, proxy locale irraggiungibile senza esclusioni. Non cambia proxy utente o criteri.",
                Backup="Stato e identità protetti nel registro locale, riletti prima della modifica.",
                Validation=nic?"Controlla lo stesso dispositivo e il codice 0. Indirizzo, DNS e Internet richiedono una prova separata.":
                    "Rileggi WinHTTP. Ripeti la ricerca Windows Update con la rete disponibile.",
                Rollback=nic?"Disabilita solo la scheda appena riattivata. Scollega prima il cavo.":"Ripristina il proxy locale originale solo se lo stato corrisponde e la porta è ancora libera."};
            p.Validate();return p;
        }
        public void CheckBackup(){journal.Fresh();Validate(Item);}
        public Observation Observe()
        {
            string value=Read(Item.Kind);
            if(value==Item.Before)return new Observation(Position.Original,value,true);
            if(value!=Item.Desired)return new Observation(Position.Other,"",false);
            return new Observation(Position.Candidate,Token(Item.Kind,value),true);
        }
        public string Apply(Action beforeChange,out bool reboot)
        {
            reboot=false;
            CheckBackup();
            Check.Require(journal.Last==Stage.Ready && Token(Item.Kind,Item.Before)==Item.BackupTree,Stale);
            beforeChange();
            Check.Require(journal.Last==Stage.Pending,Stale);
            return Set(Item.Kind,Item.Before,Item.Desired,Item.BackupTree);
        }
        public bool Restore(string token)
        {
            CheckBackup();
            Check.Require(journal.Last==Stage.Restoring && journal.Token==token,Stale);
            Set(Item.Kind,Item.Desired,Item.Before,token);
            return false;
        }
    }
}
