using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Maintenance
{
    // The caller owns approval, the exclusive transaction and its durable journal.
    // Never change startup policy, start a dependency explicitly or stop a process.
    internal sealed class ServiceRepair
    {
        public string Name, Title, Fingerprint, Summary, ConfigId;
        public bool CanStart, Running, Stopped, CleanStop;
        private bool canStop;
        private long created;

        private const uint OwnProcess=16, Automatic=2, StateStopped=1, Starting=2, Stopping=3, StateRunning=4;
        private const uint QueryRights=1|4|8, StartRight=16, StopRight=32;

        // Exclude the spooler (starting it can resume queued work) and shared
        // hosts (PID + birth time cannot identify a service restart in that host).
        private sealed class Profile
        {
            public readonly string Name, Title, Exe, Args, Dll, Account;
            public readonly string[] Dependencies;
            public Profile(string name,string title,string exe,string args,string dll,string account,params string[] deps)
            {
                Name=name; Title=title; Exe=exe; Args=args; Dll=dll; Account=account; Dependencies=deps;
            }
        }

        private static readonly Profile[] Profiles={
            new Profile("Audiosrv","Audio di Windows","svchost.exe"," -k LocalServiceNetworkRestricted -p",
                "Audiosrv.dll",@"NT AUTHORITY\LocalService","AudioEndpointBuilder","RpcSs"),
            new Profile("StiSvc","Acquisizione immagini Windows","svchost.exe"," -k imgsvc",
                "wiaservc.dll",@"NT AUTHORITY\LocalService","RpcSs"),
            new Profile("WSearch","Windows Search","SearchIndexer.exe"," /Embedding",
                "","LocalSystem","RpcSs","BrokerInfrastructure")
        };

        private static bool Same(string a,string b) { return String.Equals(a,b,StringComparison.OrdinalIgnoreCase); }
        private static Profile Find(string name)
        {
            foreach(var p in Profiles) if(Same(p.Name,name)) return p;
            throw new Refusal("Servizio non autorizzato.");
        }

        public static List<ServiceRepair> Inspect()
        {
            var result=new List<ServiceRepair>();
            foreach(var p in Profiles) {
                try {
                    using(var scm=Connect())
                    using(var service=Open(scm,p.Name,QueryRights))
                        result.Add(Capture(scm,service,p,true));
                }
                catch(Exception ex) {
                    result.Add(new ServiceRepair {Name=p.Name,Title=p.Title,ConfigId="",Fingerprint="",
                        Summary=ex is Refusal ? ex.Message : "Impossibile verificare il servizio. Nessun intervento."});
                }
            }
            return result;
        }

        public static ServiceRepair Read(string name)
        {
            var p=Find(name);
            using(var scm=Connect())
            using(var service=Open(scm,p.Name,QueryRights))
                return Capture(scm,service,p);
        }

        internal struct Snapshot
        {
            internal string Name, Config;
            internal uint Type, Start, State, Exit, Detail, Pid, Controls;
            internal long Birth;
            internal bool DependenciesReady, ActiveDependents, Delayed;
        }

        private static string Number(long value) {return value.ToString(CultureInfo.InvariantCulture);}

        internal static ServiceRepair Evaluate(Snapshot s)
        {
            var p=Find(s.Name);
            Check.Require(!String.IsNullOrEmpty(s.Config),"Configurazione del servizio incompleta.");
            var row=new ServiceRepair {Name=p.Name,Title=p.Title,Stopped=s.State==StateStopped,
                Running=s.State==StateRunning,created=s.Birth};
            row.ConfigId=Check.Join("SCM.1",p.Name,s.Config,Number(s.Type),Number(s.Start),s.Delayed?"1":"0");
            row.Fingerprint=Check.Join(row.ConfigId,Number(s.State),Number(s.Exit),Number(s.Detail),
                Number(s.Pid),Number(s.Birth),Number(s.Controls),s.DependenciesReady?"1":"0",s.ActiveDependents?"1":"0");
            // Only explicit failed starts/crashes. A deliberate stop, an unused
            // delayed service (1077) or a logon failure is never a diagnosis.
            bool failure=s.Exit==1067 || s.Exit==1053 || s.Exit==1068 || (s.Exit==1066 && s.Detail!=0);
            if(s.Type!=OwnProcess) row.Summary="Processo condiviso o tipo non supportato.";
            else if(s.Start!=Automatic) row.Summary="Avvio non automatico. Configurazione rispettata.";
            else if(!row.Running && !row.Stopped) row.Summary="Servizio in transizione o in pausa.";
            else if(row.Running) {
                Check.Require(s.Pid!=0 && s.Birth>0,"Identità dell’istanza in esecuzione non verificabile.");
                row.canStop=(s.Controls&1)!=0 && !s.ActiveDependents && s.DependenciesReady;
                row.Summary="In esecuzione. Nessun avvio necessario.";
            }
            else if(s.Pid!=0 || s.Birth!=0 || s.Controls!=0) row.Summary="Arresto non confermato.";
            else if(!s.DependenciesReady || s.ActiveDependents) row.Summary="Dipendenze non pronte o servizi dipendenti attivi.";
            else if(!failure) {
                row.CleanStop=s.Exit==0 && s.Detail==0;
                row.Summary="Fermo, senza errore di avvio idoneo. Codice Windows "+Number(s.Exit)+".";
            }
            else {
                row.CanStart=true;
                row.Summary="Servizio automatico"+(s.Delayed?" (avvio ritardato)":"")+" arrestato. Errore Windows "+
                    Number(s.Exit)+(s.Exit==1066?" ("+Number(s.Detail)+")":"")+". Processo dedicato "+p.Exe+
                    (p.Dll==""?"":" con "+p.Dll)+", account "+p.Account+". Dipendenze attive "+
                    String.Join(", ",p.Dependencies)+". Nessun servizio dipendente attivo.";
            }
            return row;
        }

        internal static void Authorize(ServiceRepair expected,ServiceRepair fresh,bool restore)
        {
            Check.Require(expected!=null && fresh!=null && expected.Name==fresh.Name &&
                expected.ConfigId==fresh.ConfigId && expected.Fingerprint==fresh.Fingerprint &&
                (restore ? fresh.Running && fresh.canStop : fresh.Stopped && fresh.CanStart),
                "Stato, istanza, dipendenze o configurazione cambiati. Operazione sospesa.");
        }

        internal static void ValidateStart(ServiceRepair before,ServiceRepair after,long earliest,long latest)
        {
            Check.Require(before.CanStart && after.Running && before.Name==after.Name && before.ConfigId==after.ConfigId &&
                earliest>0 && after.created>=earliest && after.created<=latest,
                "Il nuovo processo non è attribuibile con certezza all’avvio. Verifica richiesta.");
        }

        public static ServiceRepair Start(ServiceRepair expected)
        {
            var p=Find(expected==null ? null : expected.Name);
            using(var scm=Connect())
            using(var service=Open(scm,p.Name,QueryRights|StartRight|StopRight)) {
                var before=Capture(scm,service,p);
                Authorize(expected,before,false);
                long earliest,latest;
                GetSystemTimeAsFileTime(out earliest);
                Native(StartServiceW(service,0,IntPtr.Zero),"Avvio rifiutato");
                GetSystemTimePreciseAsFileTime(out latest);
                WaitFor(service,Starting,StateRunning);
                var after=Capture(scm,service,p);
                ValidateStart(before,after,earliest,latest);
                return after;
            }
        }

        public static void Restore(ServiceRepair expectedRunning)
        {
            var p=Find(expectedRunning==null ? null : expectedRunning.Name);
            using(var scm=Connect())
            using(var service=Open(scm,p.Name,QueryRights|StopRight)) {
                Authorize(expectedRunning,Capture(scm,service,p),true);
                Status ignored;
                Native(ControlService(service,1,out ignored),"Arresto ordinario rifiutato");
                WaitFor(service,Stopping,StateStopped);
                var after=Capture(scm,service,p);
                // A normal stop replaces the historical exit code. The backup
                // keeps that evidence. No attempt to recreate a previous fault.
                Check.Require(after.CleanStop && after.ConfigId==expectedRunning.ConfigId,"Arresto regolare non verificato.");
            }
        }

        private static void WaitFor(ScHandle service,uint pending,uint goal)
        {
            var watch=Stopwatch.StartNew();
            do {
                uint state=StatusOf(service).Basic.State;
                if(state==goal) return;
                if(state!=pending) break;
                Thread.Sleep(125);
            } while(watch.ElapsedMilliseconds<10000);
            throw new Refusal("Stato finale del servizio non confermato. Nessun arresto forzato.");
        }

        private static ServiceRepair Capture(ScHandle scm,ScHandle service,Profile p,bool inspectOnly=false)
        {
            var s=new Snapshot {Name=p.Name};
            s.Config=Configuration(service,p,out s.Type,out s.Start,out s.Delayed);
            s.DependenciesReady=true;
            foreach(string dep in p.Dependencies)
                using(var d=Open(scm,dep,4))
                    if(StatusOf(d).Basic.State!=StateRunning) s.DependenciesReady=false;

            var st=StatusOf(service);
            Check.Require(st.Basic.Type==s.Type,"Tipo del servizio incoerente.");
            s.State=st.Basic.State; s.Exit=st.Basic.Exit; s.Detail=st.Basic.Detail;
            s.Pid=st.Pid; s.Controls=st.Basic.Controls;
            if(s.State==StateRunning && s.Type==OwnProcess) s.Birth=ProcessBirth(p,s.Pid,inspectOnly);
            int needed,count;
            if(!EnumDependentServicesW(service,1,IntPtr.Zero,0,out needed,out count)) {
                Native(Marshal.GetLastWin32Error()==234,"Lettura dei servizi dipendenti non riuscita");
                s.ActiveDependents=true;
            }
            else s.ActiveDependents=count!=0;
            Check.Require(st.Equals(StatusOf(service)),"Stato del servizio cambiato durante la verifica.");
            // Unelevated inventory may see SCM status but lack access to a
            // system process. Never give that partial view a transaction token.
            if(inspectOnly && s.State==StateRunning && s.Birth==0 && s.Type==OwnProcess)
                return new ServiceRepair {Name=p.Name, Title=p.Title, Running=true, Fingerprint="", ConfigId="",
                    Summary="In esecuzione. Identità del processo non accessibile, nessun intervento."};
            return Evaluate(s);
        }

        private static long ProcessBirth(Profile p,uint pid,bool inspectOnly)
        {
            using(var process=OpenProcess(0x1000,false,pid)) {
                if(inspectOnly && process.IsInvalid && Marshal.GetLastWin32Error()==5) return 0;
                Native(!process.IsInvalid,"Processo non accessibile");
                long birth,exit,kernel,user;
                int size=1024;
                var image=new StringBuilder(size);
                Native(QueryFullProcessImageNameW(process,0,image,ref size),"Processo non identificato");
                Native(GetProcessTimes(process,out birth,out exit,out kernel,out user),"Ora di avvio non disponibile");
                Check.Require(exit==0 && Same(image.ToString(),Path.Combine(Environment.SystemDirectory,p.Exe)),
                    "Processo del servizio diverso da quello previsto.");
                return birth;
            }
        }

        private static string FileId(string name)
        {
            // Only literal profile filenames ever reach the filesystem.
            string path=Path.Combine(Environment.SystemDirectory,name);
            Check.Require((File.GetAttributes(path)&FileAttributes.ReparsePoint)==0,"File del servizio reindirizzato.");
            using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
            using(var h=SHA256.Create()) {
                Check.Require(f.Length>0 && f.Length<=32*1024*1024,"Dimensione del file di sistema inattesa.");
                return Check.Hex(h.ComputeHash(f));
            }
        }

        private static bool SystemPath(string value,string tail)
        {
            return Same(value,Path.Combine(Environment.SystemDirectory,tail)) || Same(value,@"%SystemRoot%\System32\"+tail);
        }

        private static string Configuration(ScHandle h,Profile p,out uint type,out uint start,out bool delayedStart)
        {
            Check.Require(Environment.Is64BitProcess || !Environment.Is64BitOperatingSystem,"Richiesta la versione a 64 bit.");
            int bytes,delayed;
            Native(QueryServiceConfig2W(h,3,out delayed,4,out bytes),"Modalità di avvio non leggibile");
            delayedStart=delayed!=0;
            const int size=8192;
            IntPtr buffer=Marshal.AllocHGlobal(size);
            try {
                Native(QueryServiceConfigW(h,buffer,size,out bytes),"Configurazione non leggibile");
                var c=(Config)Marshal.PtrToStructure(buffer,typeof(Config));
                type=c.Type; start=c.Start;
                string path=Marshal.PtrToStringUni(c.Path), account=Marshal.PtrToStringUni(c.Account);
                Check.Require(SystemPath(path,p.Exe+p.Args) && Same(account,p.Account) && c.Error==1,
                    "Percorso, account o gestione degli errori fuori dal profilo Windows previsto.");
                long end=buffer.ToInt64()+size;
                IntPtr position=c.Dependencies;
                var deps=new List<string>();
                foreach(string dep in p.Dependencies) {
                    Check.Require(position.ToInt64()>=buffer.ToInt64() && position.ToInt64()+(dep.Length+1)*2<=end &&
                        Same(Marshal.PtrToStringUni(position,dep.Length),dep) && Marshal.ReadInt16(position,dep.Length*2)==0,
                        "Dipendenze del servizio diverse dal profilo previsto.");
                    deps.Add(Marshal.PtrToStringUni(position,dep.Length));
                    position=IntPtr.Add(position,(dep.Length+1)*2);
                }
                Check.Require(position.ToInt64()+2<=end && Marshal.ReadInt16(position)==0,"Dipendenze aggiuntive non consentite.");
                string dll="";
                using(var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+p.Name+@"\Parameters",false)) {
                    if(key!=null) {
                        dll=key.GetValue("ServiceDll","",RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                        Check.Require(key.GetValue("ServiceMain",null,RegistryValueOptions.DoNotExpandEnvironmentNames)==null,
                            "Punto di ingresso personalizzato.");
                    }
                }
                Check.Require(p.Dll=="" ? dll=="" : SystemPath(dll,p.Dll),"Libreria del servizio inattesa.");
                return Check.Join(path,account,Number(c.Error),Number(c.Tag),
                    Marshal.PtrToStringUni(c.Group)??"",String.Join("\0",deps),dll,FileId(p.Exe),p.Dll==""?"":FileId(p.Dll));
            }
            finally {Marshal.FreeHGlobal(buffer);}
        }

        private static void Native(bool ok,string message)
        {
            if(!ok) throw new Refusal(message+" (Windows "+Number(Marshal.GetLastWin32Error())+").");
        }
        private static ScHandle Connect()
        {
            var h=OpenSCManagerW(IntPtr.Zero,IntPtr.Zero,1);
            Native(!h.IsInvalid,"Gestore dei servizi non disponibile");
            return h;
        }
        private static ScHandle Open(ScHandle scm,string name,uint rights)
        {
            var h=OpenServiceW(scm,name,rights);
            Native(!h.IsInvalid,"Servizio assente o accesso insufficiente");
            return h;
        }
        private static ProcessStatus StatusOf(ScHandle service)
        {
            ProcessStatus result;
            int bytes;
            Native(QueryServiceStatusEx(service,0,out result,Marshal.SizeOf(typeof(ProcessStatus)),out bytes),
                "Stato del servizio non disponibile");
            return result;
        }

        private sealed class ScHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            public ScHandle() : base(true) {}
            protected override bool ReleaseHandle() {return CloseServiceHandle(handle);}
        }

        [StructLayout(LayoutKind.Sequential)] private struct Config
        {
            public uint Type,Start,Error;
            public IntPtr Path,Group;
            public uint Tag;
            public IntPtr Dependencies,Account,Display;
        }
        [StructLayout(LayoutKind.Sequential)] private struct Status
        {
            public uint Type,State,Controls,Exit,Detail,Checkpoint,WaitHint;
        }
        [StructLayout(LayoutKind.Sequential)] private struct ProcessStatus
        {
            public Status Basic;
            public uint Pid,Flags;
        }

        private const string Adv="advapi32.dll",Kernel="kernel32.dll";
        [DllImport(Adv,ExactSpelling=true,SetLastError=true)] private static extern ScHandle OpenSCManagerW(IntPtr machine,IntPtr database,uint rights);
        [DllImport(Adv,ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)] private static extern ScHandle OpenServiceW(ScHandle scm,string name,uint rights);
        [DllImport(Adv,ExactSpelling=true)] private static extern bool CloseServiceHandle(IntPtr h);
        [DllImport(Adv,ExactSpelling=true,SetLastError=true)] private static extern bool QueryServiceStatusEx(ScHandle h,int level,out ProcessStatus result,int size,out int bytes);
        [DllImport(Adv,ExactSpelling=true,SetLastError=true)] private static extern bool QueryServiceConfigW(ScHandle h,IntPtr data,int size,out int needed);
        [DllImport(Adv,ExactSpelling=true,SetLastError=true)] private static extern bool QueryServiceConfig2W(ScHandle h,int level,out int value,int size,out int needed);
        [DllImport(Adv,ExactSpelling=true,SetLastError=true)] private static extern bool EnumDependentServicesW(ScHandle h,int state,IntPtr data,int size,out int needed,out int count);
        [DllImport(Adv,ExactSpelling=true,SetLastError=true)] private static extern bool StartServiceW(ScHandle h,int argc,IntPtr args);
        [DllImport(Adv,ExactSpelling=true,SetLastError=true)] private static extern bool ControlService(ScHandle h,int code,out Status result);
        [DllImport(Kernel,ExactSpelling=true,SetLastError=true)] private static extern SafeProcessHandle OpenProcess(uint rights,bool inherit,uint pid);
        [DllImport(Kernel,ExactSpelling=true,SetLastError=true)] private static extern bool GetProcessTimes(SafeProcessHandle process,out long creation,out long exit,out long kernel,out long user);
        [DllImport(Kernel,ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)] private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process,int flags,StringBuilder name,ref int length);
        [DllImport(Kernel,ExactSpelling=true)] private static extern void GetSystemTimeAsFileTime(out long time);
        [DllImport(Kernel,ExactSpelling=true)] private static extern void GetSystemTimePreciseAsFileTime(out long time);
    }
}
