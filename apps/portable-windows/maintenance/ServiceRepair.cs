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
    internal sealed partial class ServiceRepair
    {
        public string Name, Title, Fingerprint, Summary, ConfigId;
        public bool CanStart, Running, Stopped, CleanStop;
        internal bool RequestedResume {get; private set;}
        internal bool RequestedSearch {get{return RequestedResume && Name=="WSearch";}}
        internal bool RequestedAudio {get{return RequestedResume && Name=="Audiosrv";}}
        internal bool RequestedSpooler {get{return RequestedResume && Name=="Spooler";}}
        private bool canStop;
        internal bool CanRestore { get {return Running && canStop;} }
        private uint processId;
        private long created;

        private const uint OwnProcess=16, Automatic=2, StateStopped=1, Starting=2, Stopping=3, StateRunning=4;
        private const uint QueryRights=1|4|8, StartRight=16, StopRight=32;

        // PID + birth time cannot identify a service restart in a shared host.
        // Only the spooler may also have Windows' interactive-service flag.
        static bool Dedicated(string name,uint type)
        {
            return type==OwnProcess || (name=="Spooler" && type==(OwnProcess|0x100));
        }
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
#if KERNAID_SCM_TRIAL
            // Dedicated test compilation. No production service is addressable.
            new Profile(TrialMedia.ServiceName,"Servizio temporaneo KernAid-LAB",TrialMedia.Binary,
                "","",@"NT AUTHORITY\LocalService","RpcSs")
#else
            new Profile("Audiosrv","Audio di Windows","svchost.exe"," -k LocalServiceNetworkRestricted -p",
                "Audiosrv.dll",@"NT AUTHORITY\LocalService","AudioEndpointBuilder","RpcSs"),
            new Profile("StiSvc","Acquisizione immagini Windows","svchost.exe"," -k imgsvc",
                "wiaservc.dll",@"NT AUTHORITY\LocalService","RpcSs"),
            new Profile("WSearch","Windows Search","SearchIndexer.exe"," /Embedding",
                "","LocalSystem","RpcSs","BrokerInfrastructure"),
            new Profile("Spooler","Spooler di stampa","spoolsv.exe","","","LocalSystem","RPCSS","http")
#endif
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
                if(p.Name=="Spooler")continue; // Explicit review only. Never wake print providers in inventory.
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

        // A planned stop is not a crash. Only a separate, explicitly requested
        // review may offer a clean start. Evaluate sets CleanStop only
        // after checking the automatic, isolated process and all dependencies.
        internal static ServiceRepair ReadRequestedSearch()
        {
            return RequestedSearchRow(Read("WSearch"));
        }
        internal static ServiceRepair RequestedSearchRow(ServiceRepair row)
        {
            Check.Require(row!=null && row.Name=="WSearch","Richiesta diversa da Windows Search.");
            return RequestedRow(row);
        }
        internal static ServiceRepair ReadRequestedAudio()
        {
            return RequestedAudioRow(Read("Audiosrv"));
        }
        internal static ServiceRepair RequestedAudioRow(ServiceRepair row)
        {
            Check.Require(row!=null && row.Name=="Audiosrv","Richiesta diversa da Audio di Windows.");
            return RequestedRow(row);
        }
        internal static ServiceRepair ReadRequestedSpooler()
        {
            return RequestedSpoolerRow(Read("Spooler"));
        }
        internal static ServiceRepair RequestedSpoolerRow(ServiceRepair row)
        {
            Check.Require(row!=null && row.Name=="Spooler","Richiesta diversa dallo spooler di stampa.");
            return RequestedRow(row);
        }
        static ServiceRepair RequestedRow(ServiceRepair row)
        {
            if(!row.CleanStop || !row.Stopped || row.Running || row.CanStart ||
                String.IsNullOrEmpty(row.ConfigId) || String.IsNullOrEmpty(row.Fingerprint)) {
                row.CanStart=false;
                row.Summary="Stato diverso dall'arresto regolare richiesto. "+row.Summary;
                return row;
            }
            row.RequestedResume=true;
            row.CanStart=true;
            row.Summary=row.RequestedSpooler ?
                "Spooler automatico, arresto regolare con codice 0. Processo dedicato spoolsv.exe, RPCSS e HTTP attivi. "+
                "Nessun servizio dipendente attivo. Solo Microsoft Print to PDF locale. Cartella di stampa vuota. "+
                "Non verranno eliminati documenti. La stampa effettiva richiede una prova separata." :
                row.RequestedAudio ?
                "Audio di Windows (Audiosrv) automatico, arrestato regolarmente, codice 0. "+
                "Processo dedicato. AudioEndpointBuilder e RpcSs attivi. Nessun servizio dipendente in esecuzione. "+
                "Conferma solo se vuoi riprendere il servizio audio. Il funzionamento di altoparlanti e microfono richiede una prova separata." :
                "Windows Search (WSearch) automatico, arrestato regolarmente, codice 0. "+
                "SearchIndexer.exe ha un processo dedicato. Dipendenze attive e nessun servizio dipendente in esecuzione. "+
                "L'arresto potrebbe essere intenzionale. Conferma solo se vuoi riprendere l'indicizzazione.";
            return row;
        }

        internal struct Snapshot
        {
            internal string Name, Config, QueueProfile;
            internal uint Type, Start, State, Exit, Detail, Pid, Controls;
            internal long Birth;
            internal bool DependenciesReady, ActiveDependents, Delayed;
        }

        private static string Number(long value) {return value.ToString(CultureInfo.InvariantCulture);}

        internal static ServiceRepair Evaluate(Snapshot s)
        {
            var p=Find(s.Name);
            Check.Require(!String.IsNullOrEmpty(s.Config),"Configurazione del servizio incompleta.");
            if(p.Name=="Spooler") {
                Check.Require(System.Text.RegularExpressions.Regex.IsMatch(s.QueueProfile??"",@"\A[0-9a-f]{64}\z"),
                    "Profilo della coda di stampa non confermato.");
                s.Config=Check.Join(s.Config,s.QueueProfile);
            }
            var row=new ServiceRepair {Name=p.Name,Title=p.Title,Stopped=s.State==StateStopped,
                Running=s.State==StateRunning,processId=s.Pid,created=s.Birth};
            row.ConfigId=Check.Join("SCM.1",p.Name,s.Config,Number(s.Type),Number(s.Start),s.Delayed?"1":"0");
            row.Fingerprint=Check.Join(row.ConfigId,Number(s.State),Number(s.Exit),Number(s.Detail),
                Number(s.Pid),Number(s.Birth),Number(s.Controls),s.DependenciesReady?"1":"0",s.ActiveDependents?"1":"0");
            // Only explicit failed starts/crashes. A deliberate stop, an unused
            // delayed service (1077) or a logon failure is never a diagnosis.
            bool failure=s.Exit==1067 || s.Exit==1053 || s.Exit==1068 || (s.Exit==1066 && s.Detail!=0);
            if(!Dedicated(p.Name,s.Type)) row.Summary="Processo condiviso o tipo non supportato.";
#if KERNAID_SCM_TRIAL
            else if(s.Start!=3 || s.Delayed) row.Summary="Avvio diverso dal servizio di collaudo.";
#else
            else if(s.Start!=Automatic) row.Summary="Avvio non automatico. Configurazione rispettata.";
            else if(p.Name=="Spooler" && s.Delayed) row.Summary="Avvio ritardato dello spooler non previsto.";
#endif
            else if(!row.Running && !row.Stopped) row.Summary="Servizio in transizione o in pausa.";
            else if(row.Running) {
                Check.Require(s.Pid!=0 && s.Birth>0,"Identità dell’istanza in esecuzione non verificabile.");
                row.canStop=(s.Controls&1)!=0 && !s.ActiveDependents && s.DependenciesReady;
                row.Summary="In esecuzione. Nessun avvio necessario.";
            }
            else if(s.Pid!=0 || s.Birth!=0 || s.Controls!=0) row.Summary="Arresto non confermato.";
            else if(!s.DependenciesReady || s.ActiveDependents) row.Summary="Dipendenze non pronte o servizi dipendenti attivi.";
            else if(!failure || p.Name=="Spooler") {
                row.CleanStop=s.Exit==0 && s.Detail==0;
                row.Summary="Fermo, senza errore di avvio idoneo. Codice Windows "+Number(s.Exit)+".";
            }
            else {
                row.CanStart=true;
#if KERNAID_SCM_TRIAL
                row.Summary="Servizio di prova a richiesta arrestato. Errore Windows "+
#else
                row.Summary="Servizio automatico"+(s.Delayed?" (avvio ritardato)":"")+" arrestato. Errore Windows "+
#endif
                    Number(s.Exit)+(s.Exit==1066?" ("+Number(s.Detail)+")":"")+". Processo dedicato "+p.Exe+
                    (p.Dll==""?"":" con "+p.Dll)+", account "+p.Account+". Dipendenze attive "+
                    String.Join(", ",p.Dependencies)+". Nessun servizio dipendente attivo.";
            }
            return row;
        }

        internal static void Authorize(ServiceRepair expected,ServiceRepair fresh,bool restore)
        {
            if(expected!=null && fresh!=null && expected.Name==fresh.Name &&
                expected.ConfigId==fresh.ConfigId && expected.Fingerprint==fresh.Fingerprint &&
                expected.RequestedResume==fresh.RequestedResume &&
                (restore ? fresh.CanRestore : fresh.Stopped && fresh.CanStart))return;
            // The rollback journal must remember an observed loss of ownership
            // even if a later read matches the old snapshot again.
            if(restore)throw new ServiceStateChanged();
            throw new Refusal("Stato, istanza, dipendenze o configurazione cambiati. Operazione sospesa.");
        }

        internal static void ValidateStart(ServiceRepair before,ServiceRepair after,long earliest,long latest)
        {
            Check.Require(before.CanStart && after.CanRestore && before.Name==after.Name && before.ConfigId==after.ConfigId &&
                earliest>0 && after.created>=earliest && after.created<=latest,
                "Identità o possibilità di arresto del nuovo processo non confermata. Verifica richiesta.");
        }

        public static ServiceRepair Start(ServiceRepair expected)
        {
            var p=Find(expected==null ? null : expected.Name);
            using(var scm=Connect())
            using(var service=Open(scm,p.Name,QueryRights|StartRight|StopRight)) {
                var before=Capture(scm,service,p);
                if(expected.RequestedSearch)before=RequestedSearchRow(before);
                else if(expected.RequestedAudio)before=RequestedAudioRow(before);
                else if(expected.RequestedSpooler)before=RequestedSpoolerRow(before);
                Authorize(expected,before,false);
                long earliest,latest;
                GetSystemTimeAsFileTime(out earliest);
                Native(StartServiceW(service,0,IntPtr.Zero),"Avvio rifiutato");
                GetSystemTimePreciseAsFileTime(out latest);
                uint started=WaitForRunning(service,p);
                var after=Capture(scm,service,p,false,started);
                ValidateStart(before,after,earliest,latest);
                return after;
            }
        }

        public static void Restore(ServiceRepair expectedRunning)
        {
            var p=Find(expectedRunning==null ? null : expectedRunning.Name);
            bool queryOnly;
            using(var scm=Connect())
            using(var service=Open(scm,p.Name,QueryRights|StopRight))
            using(var process=OpenInstance(p,expectedRunning.processId,out queryOnly)) {
                long birth,exit,kernel,user;
                Native(!process.IsInvalid,"Processo di ripristino non accessibile");
                Check.Require(GetProcessTimes(process,out birth,out exit,out kernel,out user),"Processo di ripristino non confermato.");
                if(birth!=expectedRunning.created)throw new ServiceStateChanged();
                Authorize(expectedRunning,Capture(scm,service,p),true);
                RequireLiveProcess(process,queryOnly);
                // One ordinary SCM stop, tagged as planned application
                // maintenance. Retain the process identity in the SCM reply.
                const uint Planned=0x40000000,Application=0x50000,Maintenance=2;
                var reply=new StopReason {Reason=Planned|Application|Maintenance};
                if(!ControlServiceExW(service,1,1,ref reply)) {
                    int error=Marshal.GetLastWin32Error();
                    string detail="";
                    if(error==1061 || error==1062) {
                        var observed=StatusOf(service);
                        // Never resend STOP. A transition error says nothing
                        // about who stopped this instance. Verify the retained
                        // process, its exit and two subsequent SCM snapshots.
                        if(error==1061 && (observed.Basic.State==StateStopped || observed.Basic.State==Stopping) &&
                            ExitedCleanly(process,queryOnly)) {
                            var first=Capture(scm,service,p);
                            if(first.CleanStop) {
                                Thread.Sleep(125);
                                var second=Capture(scm,service,p);
                                if(ObservedStop(expectedRunning,first,second))throw new ObservedServiceStop();
                            }
                        }
                        detail="Stato SCM "+Number(reply.Status.Basic.State)+" → "+Number(observed.Basic.State)+
                            ", uscita "+Number(observed.Basic.Exit)+"/"+Number(observed.Basic.Detail)+". ";
                    }
                    throw new Refusal("Arresto ordinario rifiutato (Windows "+Number(error)+"). "+
                        detail+"Nessun secondo comando inviato. Verifica lo stato in Ripristino.");
                }
                if(reply.Status.Basic.State==StateRunning && reply.Status.Pid!=expectedRunning.processId)
                    throw new ServiceStateChanged();
                // STOP may be acknowledged before STOP_PENDING is reported.
                // Poll once per interval, without repeating the control.
                AwaitStop(delegate {
                    var current=StatusOf(service);
                    if(current.Basic.State==StateRunning) {
                        if(current.Pid!=expectedRunning.processId ||
                            ProcessBirth(p,current.Pid,false)!=expectedRunning.created)throw new ServiceStateChanged();
                    }
                    return current.Basic.State;
                },()=>Thread.Sleep(125));
                var after=Capture(scm,service,p);
                // A normal stop replaces the historical exit code. The backup
                // keeps that evidence. No attempt to recreate a previous fault.
                Check.Require(after.CleanStop && after.ConfigId==expectedRunning.ConfigId,"Arresto regolare non verificato.");
            }
        }

        internal static bool ObservedStop(ServiceRepair expected,ServiceRepair first,ServiceRepair second)
        {
            return expected.Running && expected.canStop && first.CleanStop && second.CleanStop &&
                first.Name==expected.Name && second.Name==expected.Name &&
                first.ConfigId==expected.ConfigId && second.ConfigId==expected.ConfigId &&
                first.Fingerprint==second.Fingerprint;
        }

        internal static void AwaitStop(Func<uint> observe,Action pause)
        {
            var watch=Stopwatch.StartNew();
            bool pending=false;
            for(int i=0;i<80 && watch.ElapsedMilliseconds<10000;i++){
                uint state=observe();
                if(state==StateStopped)return;
                if(state==Stopping)pending=true;
                else if(pending || state!=StateRunning)break;
                pause();
            }
            throw new Refusal("Arresto regolare non confermato. Nessun arresto forzato.");
        }

        private static uint WaitForRunning(ScHandle service,Profile p)
        {
            var watch=Stopwatch.StartNew();
            do {
                var st=StatusOf(service);
                if(st.Basic.State==StateRunning && Dedicated(p.Name,st.Basic.Type) && st.Pid!=0)return st.Pid;
                if(st.Basic.State!=Starting) break;
                Thread.Sleep(125);
            } while(watch.ElapsedMilliseconds<10000);
            throw new Refusal("Stato finale del servizio non confermato. Nessun arresto forzato.");
        }

        private static ServiceRepair Capture(ScHandle scm,ScHandle service,Profile p,bool inspectOnly=false,uint started=0)
        {
            var s=new Snapshot {Name=p.Name};
            s.Config=Configuration(service,p,out s.Type,out s.Start,out s.Delayed);
            s.DependenciesReady=true;
            foreach(string dep in p.Dependencies)
                using(var d=Open(scm,dep,4))
                    if(StatusOf(d).Basic.State!=StateRunning) s.DependenciesReady=false;

            var st=StatusOf(service);
            Check.Require(st.Basic.Type==s.Type || (p.Name=="Spooler" && s.Type==0x110 && st.Basic.Type==OwnProcess),
                "Tipo del servizio incoerente.");
            s.State=st.Basic.State; s.Exit=st.Basic.Exit; s.Detail=st.Basic.Detail;
            s.Pid=st.Pid; s.Controls=st.Basic.Controls;
            if(started!=0)
                Check.Require(!inspectOnly && s.State==StateRunning && Dedicated(p.Name,s.Type) && s.Pid==started,
                    "Istanza cambiata durante l’avvio del servizio.");
            if(s.State==StateRunning && Dedicated(p.Name,s.Type)) s.Birth=ProcessBirth(p,s.Pid,inspectOnly);
            if(p.Name=="Spooler") {
                Check.Require(Dedicated(p.Name,s.Type) && (s.State==StateStopped || s.State==StateRunning),
                    "Spooler in transizione o processo non dedicato.");
                s.QueueProfile=SpoolGuard.Inspect(s.State==StateRunning);
            }
            int needed,count;
            if(!EnumDependentServicesW(service,1,IntPtr.Zero,0,out needed,out count)) {
                Native(Marshal.GetLastWin32Error()==234,"Lettura dei servizi dipendenti non riuscita");
                s.ActiveDependents=true;
            }
            else s.ActiveDependents=count!=0;
            Check.Require(st.Equals(StatusOf(service)),"Stato del servizio cambiato durante la verifica.");
            // Unelevated inventory may see SCM status but lack access to a
            // system process. Never give that partial view a transaction token.
            if(inspectOnly && s.State==StateRunning && s.Birth==0 && Dedicated(p.Name,s.Type))
                return new ServiceRepair {Name=p.Name, Title=p.Title, Running=true, Fingerprint="", ConfigId="",
                    Summary="In esecuzione. Identità del processo non accessibile, nessun intervento."};
            return Evaluate(s);
        }

        private static SafeProcessHandle OpenInstance(Profile profile,uint pid,out bool queryOnly)
        {
            const uint QueryLimitedInformation=0x1000,Synchronize=0x00100000;
            var handle=OpenProcess(QueryLimitedInformation|Synchronize,false,pid);
            queryOnly=handle.IsInvalid && Marshal.GetLastWin32Error()==5 &&
                (profile.Name=="WSearch" || profile.Name=="Audiosrv" || profile.Name=="Spooler");
            if(!queryOnly)return handle;
            handle.Dispose();
            return OpenProcess(QueryLimitedInformation,false,pid);
        }

        private static long ProcessBirth(Profile p,uint pid,bool inspectOnly)
        {
            bool queryOnly;
            using(var process=OpenInstance(p,pid,out queryOnly)) {
                if(inspectOnly && process.IsInvalid && Marshal.GetLastWin32Error()==5) return 0;
                Native(!process.IsInvalid,"Processo non accessibile");
                long birth,exit,kernel,user;
                int size=1024;
                var image=new StringBuilder(size);
                Native(QueryFullProcessImageNameW(process,0,image,ref size),"Processo non identificato");
                Native(GetProcessTimes(process,out birth,out exit,out kernel,out user),"Ora di avvio non disponibile");
                Check.Require(birth>0,"Ora di avvio del processo non valida.");
                RequireLiveProcess(process,queryOnly);
                Check.Require(Same(image.ToString(),Path.Combine(Environment.SystemDirectory,p.Exe)),
                    "Processo del servizio diverso da quello previsto.");
                return birth;
            }
        }

        // A service process may permit limited queries but deny SYNCHRONIZE.
        // Retain the same process object throughout. 259 alone could also be
        // an exit code. Require a live thread owner in a fresh system snapshot
        // between two reads, in addition to the SCM, image and birth checks.
        private static bool HasThread(uint pid)
        {
            const uint Threads=4;
            using(var snapshot=CreateToolhelp32Snapshot(Threads,0)) {
                Native(!snapshot.IsInvalid,"Stato dei thread non disponibile");
                var entry=new ThreadEntry();
                uint size=(uint)Marshal.SizeOf(typeof(ThreadEntry));
                entry.Size=size;
                Native(Thread32First(snapshot,ref entry),"Lettura dei thread non riuscita");
                do {
                    Check.Require(entry.Size>=16,"Voce thread incompleta.");
                    if(entry.Owner==pid && entry.Id!=0)return true;
                    entry.Size=size;
                } while(Thread32Next(snapshot,ref entry));
                Native(Marshal.GetLastWin32Error()==18,"Verifica dei thread interrotta");
                return false;
            }
        }
        internal static void RequireLiveProcess(SafeProcessHandle process,bool queryOnly=false)
        {
            const uint WaitTimeout=0x102,StillActive=259;
            uint code,pid;
            Check.Require(process!=null && !process.IsInvalid && !process.IsClosed &&
                (queryOnly ? (pid=GetProcessId(process))!=0 && GetExitCodeProcess(process,out code) && code==StillActive &&
                    HasThread(pid) && GetExitCodeProcess(process,out code) && code==StillActive :
                    WaitForSingleObject(process,0)==WaitTimeout),"Processo del servizio terminato o non verificabile.");
        }
        private static bool ExitedCleanly(SafeProcessHandle process,bool queryOnly)
        {
            uint code;
            if(!queryOnly)return WaitForSingleObject(process,5000)==0 && GetExitCodeProcess(process,out code) && code==0;
            // A zero exit code on the retained process cannot mean STILL_ACTIVE.
            var watch=Stopwatch.StartNew();
            while(watch.ElapsedMilliseconds<5000 && GetExitCodeProcess(process,out code)) {
                if(code!=259)return code==0;
                Thread.Sleep(125);
            }
            return false;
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
        [StructLayout(LayoutKind.Sequential)] private struct ThreadEntry
        {
            public uint Size,Usage,Id,Owner,BasePriority,DeltaPriority,Flags;
        }
        [StructLayout(LayoutKind.Sequential)] private struct StopReason
        {
            public uint Reason;
            public IntPtr Comment;
            public ProcessStatus Status;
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
        [DllImport(Adv,ExactSpelling=true,SetLastError=true)] private static extern bool ControlServiceExW(ScHandle h,uint control,uint level,ref StopReason reason);
        [DllImport(Kernel,ExactSpelling=true,SetLastError=true)] private static extern SafeProcessHandle OpenProcess(uint rights,bool inherit,uint pid);
        [DllImport(Kernel,ExactSpelling=true,SetLastError=true)] private static extern uint GetProcessId(SafeProcessHandle process);
        [DllImport(Kernel,ExactSpelling=true,SetLastError=true)] private static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags,uint pid);
        [DllImport(Kernel,ExactSpelling=true,SetLastError=true)] private static extern bool Thread32First(SafeFileHandle snapshot,ref ThreadEntry entry);
        [DllImport(Kernel,ExactSpelling=true,SetLastError=true)] private static extern bool Thread32Next(SafeFileHandle snapshot,ref ThreadEntry entry);
        [DllImport(Kernel,ExactSpelling=true,SetLastError=true)] private static extern uint WaitForSingleObject(SafeProcessHandle process,uint milliseconds);
        [DllImport(Kernel,ExactSpelling=true,SetLastError=true)] private static extern bool GetExitCodeProcess(SafeProcessHandle process,out uint result);
        [DllImport(Kernel,ExactSpelling=true,SetLastError=true)] private static extern bool GetProcessTimes(SafeProcessHandle process,out long creation,out long exit,out long kernel,out long user);
        [DllImport(Kernel,ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)] private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process,int flags,StringBuilder name,ref int length);
        [DllImport(Kernel,ExactSpelling=true)] private static extern void GetSystemTimeAsFileTime(out long time);
        [DllImport(Kernel,ExactSpelling=true)] private static extern void GetSystemTimePreciseAsFileTime(out long time);
    }
}
