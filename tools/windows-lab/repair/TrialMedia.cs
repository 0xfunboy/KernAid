using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace KernAid.Maintenance
{
    internal sealed class TrialException:Exception
    {
        internal readonly int Code;
        internal TrialException(int code,Exception cause=null):base("Trial "+code,cause){Code=code;}
    }

    internal static class TrialMedia
    {
        internal static readonly string Image=typeof(TrialMedia).Assembly.Location;
        static readonly string Root=Path.GetPathRoot(Image);
        internal static readonly string Binary=Path.Combine(Root,TrialBuild.Exe);
        internal static string ServiceName {get{return TrialBuild.Name;}}
        const string GuestId="06946421-77db-4b33-9942-639e7ffd9aeb";

        internal static void Verify()
        {
            var drive=new DriveInfo(Root);
            Check.Require(drive.DriveType==DriveType.CDRom && drive.VolumeLabel=="KERNAID_FIX" &&
                String.Equals(Image,Path.Combine(Root,"AvviaProva.exe"),StringComparison.OrdinalIgnoreCase) &&
#if KERNAID_CHAT_TRIAL
                Directory.GetFileSystemEntries(Root).Length==3 && !File.Exists(Image+".config"),
#else
                Directory.GetFileSystemEntries(Root).Length==2 && !File.Exists(Image+".config"),
#endif
                "Supporto di prova inatteso.");
#if KERNAID_CHAT_TRIAL
            using(var file=File.OpenRead(Path.Combine(Root,"KernAid.exe")))
            using(var sha=SHA256.Create())
                Check.Require(Check.Hex(sha.ComputeHash(file))==ChatPin.Hash,"Impronta della chat cambiata.");
#endif
            using(var file=File.OpenRead(Binary))
            using(var sha=SHA256.Create())
                Check.Require(Check.Hex(sha.ComputeHash(file))==TrialPin.Service,"Impronta del servizio cambiata.");
        }

        internal static void VerifyGuest()
        {
            using(var p=Process.GetCurrentProcess())
            using(var user=WindowsIdentity.GetCurrent())
                Check.Require(Environment.Is64BitProcess && Environment.UserInteractive && p.SessionId>0 &&
                    String.Equals(p.MainModule.FileName,Image,StringComparison.OrdinalIgnoreCase) &&
                    new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator),
                    "Eseguire nella VM con consenso amministratore.");
            Verify();
            using(var query=new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct")) {
                query.Options.Timeout=TimeSpan.FromSeconds(6);
                using(var rows=query.Get()) {
                    int n=0;
                    foreach(ManagementObject row in rows)using(row) {
                        Check.Require(String.Equals(row["UUID"] as string,GuestId,StringComparison.OrdinalIgnoreCase),
                            "La macchina non è KernAid-LAB.");
                        ++n;
                    }
                    Check.Require(n==1,"Identità non univoca.");
                }
            }
            using(var key=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Virtual Machine\External",false))
                Check.Require(key!=null && key.GetValue("KernAid.Lab.v1.Job")==null,"Canale di prova occupato.");
        }
    }

    // One result slot, never a request. No arbitrary text or input is relayed.
    internal sealed class TrialReport : IDisposable
    {
        const string Slot="KernAid.Lab.v1.Repair";
        const string InterruptSlot="KernAid.Lab.v1.Interrupt";
        readonly bool interruption;
        readonly RegistryKey key;
        string owned;
        bool closed;
        internal int Flags {get;private set;}
        internal bool Resume {get;private set;}
        internal TrialReport(bool interruption=false)
        {
            this.interruption=interruption;
            key=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Virtual Machine\Guest",
                RegistryKeyPermissionCheck.ReadWriteSubTree,RegistryRights.QueryValues|RegistryRights.SetValue);
            Check.Require(key!=null,"Pubblicazione Hyper-V non disponibile.");
            try {
                var previous=ReadSlot(!interruption);
                Check.Require(CanOpen(previous,TrialBuild.Session,!interruption),"Un altro collaudo è in sospeso.");
                if(previous!=null)CheckPrevious(previous,!interruption);
                owned=ReadSlot();
#if KERNAID_POWER_TRIAL
                if(interruption && owned=="v1|"+TrialBuild.Session+"|INTERRUPTED|70|16383") {
                    Check.Require(ServiceRepair.TrialService.PriorAbsent(TrialBuild.Session),"Servizio ancora presente.");
                    Flags=16383;Resume=true;
                    return;
                }
#endif
                Check.Require(CanOpen(owned,TrialBuild.Session,interruption),"Esito inatteso o sessione già usata. Conservato per verifica.");
                if(owned!=null)CheckPrevious(owned,interruption);
            } catch {key.Dispose();throw;}
        }
        static void CheckPrevious(string value,bool isInterrupt)
        {
            var parts=value.Split('|');
            uint bits=UInt32.Parse(parts[4],CultureInfo.InvariantCulture);
            Check.Require((bits&(isInterrupt?4u:8u))==0 || (bits&8192)!=0,"Rimozione del servizio precedente non confermata.");
            Check.Require(ServiceRepair.TrialService.PriorAbsent(parts[1]),"Servizio di una prova precedente ancora presente.");
        }
        internal static string CheckedValue(string name,RegistryValueKind kind,object data,bool isInterrupt=false)
        {
            Check.Require(name==(isInterrupt?InterruptSlot:Slot) && kind==RegistryValueKind.String && data is string,
                "Tipo o nome del valore di laboratorio inatteso.");
            return (string)data;
        }
        string ReadSlot()
        {
            return ReadSlot(interruption);
        }
        string ReadSlot(bool isInterrupt)
        {
            var name=isInterrupt?InterruptSlot:Slot;
            // GetValue alone can return null for an unsupported value type.
            var names=key.GetValueNames().Where(n=>String.Equals(n,name,StringComparison.OrdinalIgnoreCase)).ToArray();
            if(names.Length==0)return null;
            Check.Require(names.Length==1,"Valore di laboratorio ambiguo.");
            Check.Require(names[0]==name,"Nome del valore di laboratorio inatteso.");
            return CheckedValue(names[0],key.GetValueKind(name),
                key.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames),isInterrupt);
        }
        internal static bool Terminal(string stage,int code,int flags)
        {
            if(flags<0 || flags>65535)return false;
            if(stage=="FINISHED")return code==0 && flags==65535;
            // The bits of code identify which stop requests returned 1061.
            // Preserve a verified final state separately from a confirmed stop.
            if(stage=="RECONCILED")return code>=1 && code<=3 && flags==65535;
            if(stage=="CANCELLED")return code==2;
            return stage=="FAILED" && code>0 && code<=99999;
        }
        internal static bool CanOpen(object previous,string session,bool isInterrupt=false)
        {
            if(session==null || !Regex.IsMatch(session,@"\A[a-f0-9]{32}\z"))return false;
            if(previous==null)return true;
            var text=previous as string;
            if(text==null || text.Length>64)return false;
            var m=Regex.Match(text,@"\Av1\|([a-f0-9]{32})\|(FINISHED|RECONCILED|FAILED|CANCELLED)\|(0|[1-9][0-9]{0,4})\|(0|[1-9][0-9]{0,4})\z");
            return m.Success && m.Groups[1].Value!=session && (!isInterrupt || m.Groups[2].Value!="RECONCILED") && Terminal(m.Groups[2].Value,
                Int32.Parse(m.Groups[3].Value,CultureInfo.InvariantCulture),
                Int32.Parse(m.Groups[4].Value,CultureInfo.InvariantCulture));
        }
        public void Mark(int flag)
        {
            Check.Require(!closed && flag>0 && flag<=65535,"Indicatore di prova non valido.");
            Flags|=flag;
        }
        internal static void WriteVerified(string previous,string value,Func<string> read,Action<string> write)
        {
            Check.Require(read()==previous,"Esito di laboratorio cambiato.");
            write(value);
            Check.Require(read()==value,"Pubblicazione del risultato non confermata.");
        }
        public void Write(string stage,int code=0)
        {
            bool done=Terminal(stage,code,Flags);
            bool progress=stage=="PLAN" || (interruption ? stage=="ACTIVE" || stage=="INTERRUPTED" || stage=="RECOVERED" :
                stage=="PREPARED" || stage=="APPROVED" || stage=="APPLYING" || stage=="VERIFIED" || stage=="RESTORING" || stage=="RESTORED");
            Check.Require(!closed && code>=0 && code<=99999 && (done || progress) && (!interruption || stage!="RECONCILED"),
                "Esito di prova non valido.");
            string value=String.Format(CultureInfo.InvariantCulture,"v1|{0}|{1}|{2}|{3}",TrialBuild.Session,stage,code,Flags);
            WriteVerified(owned,value,ReadSlot,v=>key.SetValue(interruption?InterruptSlot:Slot,v,RegistryValueKind.String));
            owned=value;
            closed=done;
#if KERNAID_POWER_TRIAL
            if(interruption && stage=="INTERRUPTED" && code==70)key.Flush();
#endif
        }
        public void Dispose(){key.Dispose();}
    }

    internal sealed class TrialHistory
    {
        readonly string dir;
        static string ReadDetail(string folder,string label)
        {
            string path=Path.Combine(folder,label+".bin");
            Store.Private(path);
            var data=ProtectedData.Unprotect(Store.Read(path),null,DataProtectionScope.LocalMachine);
            string[] parts=new UTF8Encoding(false,true).GetString(data).Split(new[]{'\n'},3);
            Check.Require(parts.Length==3 && parts[1]==TrialBuild.Session,"Registro estraneo alla prova.");
            return parts[2];
        }

        // Runs in a fresh process. Open only existing files, including the
        // exclusive lock. No recovery, replay, SCM write or KVP publication.
        internal static int InspectBoth()
        {
            TrialMedia.VerifyGuest();
            string file=Path.Combine(Store.Home,"operation.lock");
            string folder=Path.Combine(Store.Home,"Prova-"+TrialBuild.Session);
            foreach(var path in new[]{Store.Home,Store.Root,Store.Checkpoints,folder,file})Store.Private(path);
            using(var lease=File.Open(file,FileMode.Open,FileAccess.Read,FileShare.None)) {
                Store.SingleLink(lease);
                Check.Require(ServiceRepair.TrialService.PriorAbsent(TrialBuild.Session),"Servizio ancora presente.");
                var entries=Journal.History();
                Check.Require(entries.Count==2 && entries[0].Item.Id!=entries[1].Item.Id,"Servono due registri distinti.");
                Check.Require(ReadDetail(folder,"registrato")==TrialMedia.ServiceName &&
                    ReadDetail(folder,"rimosso")==TrialMedia.ServiceName,"Registro del servizio incompleto.");
                int mask=0;
                foreach(string label in new[]{"prima","seconda"}) {
                    string end=ReadDetail(folder,label+"-ripristinata");
                    var j=entries.Single(row=>end==row.Item.Digest()+"\n"+row.LastHash+"\n"+row.Last);
                    entries.Remove(j);
#if KERNAID_CHAT_TRIAL
                    Check.Require(ReadDetail(folder,label+"-chat")==TrialBuild.Session+" / "+ChatPin.Hash &&
                        ReadDetail(folder,label+"-misura-chat")==j.Item.Digest()+
                            (label=="prima"?" / Applied / Running":" / Restored / Stopped"),
                        "Manca la seconda misurazione della chat per questo piano.");
#endif
                    Check.Require((j.Last==Stage.Restored || j.Last==Stage.StopObserved) &&
                        j.Item.Kind==Plan.Service && j.Item.Target==TrialMedia.ServiceName &&
                        ReadDetail(folder,label+"-approvata").EndsWith(j.Item.Review(),StringComparison.Ordinal) &&
                        ReadDetail(folder,label+"-guasto")==TrialMedia.ServiceName+" / LabFault / 1066 / 7101",
                        "Evidenze del ripristino incomplete.");
                    new ServiceOperation(j).CheckBackup();
                    if(j.Last==Stage.StopObserved)mask|=label=="prima"?1:2;
                }
                return mask;
            }
        }

        public string Read(string label){Store.Private(dir);return ReadDetail(dir,label);}
        internal bool Exists(string label){Store.Private(dir);return File.Exists(Path.Combine(dir,label+".bin"));}
        internal TrialHistory(bool reopen=false)
        {
            dir=Path.Combine(Store.Home,"Prova-"+TrialBuild.Session);
            if(reopen){Store.Private(dir);return;}
            Check.Require(!Directory.Exists(dir),"Prova già registrata.");
            Store.Create(dir);
        }
        public void Record(string name,string detail,int site=0)
        {
            int phase=0;
            try {
                Store.Private(dir);
                var file=Path.Combine(dir,name+".bin");
                byte[] data=Encoding.UTF8.GetBytes(DateTime.UtcNow.ToString("o")+"\n"+TrialBuild.Session+"\n"+detail);
                phase=1;
                var blob=ProtectedData.Protect(data,null,DataProtectionScope.LocalMachine);
                string tmp=file+".tmp";
                phase=2;
                using(var output=Store.CreateRecord(tmp,true)){
                    phase=3;
                    output.Write(blob,0,blob.Length);
                    output.Flush(true);
                }
                phase=4;
                Store.Private(tmp);
                phase=5;
                Store.Publish(tmp,file);
                phase=6;
                Store.Private(file);
                phase=7;
                var disk=Store.Read(file);
                phase=8;
                Check.Require(ProtectedData.Unprotect(disk,null,DataProtectionScope.LocalMachine).SequenceEqual(data),
                    "Contenuto del registro di laboratorio non confermato.");
            } catch(Exception ex) {
                if(site==0)throw;
                throw new TrialException(site+phase,ex);
            }
        }
    }
}
