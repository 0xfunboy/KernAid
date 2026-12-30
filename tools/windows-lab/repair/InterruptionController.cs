#if KERNAID_INTERRUPT && KERNAID_SCM_TRIAL
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace KernAid.Maintenance
{
    // Compiled exclusively into one pinned disposable DVD. The supervisor
    // owns the SCM registration, not a second copy of the repair engine.
    internal static partial class InterruptionController
    {
        static readonly string[] Cuts={"",
            "Dopo l'intenzione di avvio, prima della chiamata a Windows",
            "Tra la pubblicazione dell'evento di avvio e quella del sigillo",
            "Dopo l'avvio registrato, prima della verifica",
            "All'inizio del ripristino automatico, prima dell'arresto",
            "Dopo l'arresto reale, prima della conferma su disco",
            "Servizio avviato, identità del processo non ancora registrata"};
        static readonly string[] Ends={"",Stage.Unchanged,Stage.Restored,Stage.Restored,Stage.Restored,Stage.Restored,Stage.Conflict};
        static TrialReport report;
        static TrialHistory history;
        static int step=1;
        static Journal split;
        [DllImport("kernel32.dll")]static extern bool SetDefaultDllDirectories(uint paths);

        static void Require(bool ok){Check.Require(ok,"Riscontro della prova non riuscito.");}
        static void Refuses(Action attempt)
        {
            try{attempt();}catch(Refusal){return;}
            throw new TrialException(980);
        }

        // Exit from the writer without unwinding its using/finally blocks.
        // Neither the supervisor nor any service process is terminated here.
        static void Interrupt(int n){Environment.Exit(100+n);}
        internal static void BeforeSeal(Journal j,string stage)
        {
            if(Object.ReferenceEquals(j,split) && stage==Stage.Applied)Interrupt(2);
#if KERNAID_POWER_TRIAL
            if(Object.ReferenceEquals(j,power) && stage==Stage.Cancelled)Park(j);
#endif
        }

        sealed class StopAtBoundary : IOperation
        {
            readonly int n;
            readonly Journal j;
            readonly IOperation inner;
            public StopAtBoundary(int cut,Journal log,IOperation op){n=cut;j=log;inner=op;}
            public void CheckBackup(){inner.CheckBackup();}
            public Observation Observe()
            {
                if(n==3 && j.Last==Stage.Applied)Interrupt(n);
                return inner.Observe();
            }
            public string Apply(Action before,out bool reboot)
            {
                string token=inner.Apply(delegate {
                    before();
                    if(n==1 && j.Last==Stage.Pending)Interrupt(n);
                },out reboot);
                if(n==6 && j.Last==Stage.Pending && !String.IsNullOrEmpty(token))Interrupt(n);
                return token;
            }
            public bool Restore(string expected)
            {
                Require(j.Last==Stage.Restoring && j.Token==expected);
                if(n==4)Interrupt(n);
                bool reboot=inner.Restore(expected);
                if(n==5 && !reboot)Interrupt(n);
                return reboot;
            }
        }

        static string Grant(int n,Journal j,string nonce)
        {
            return Check.Join("KernAid.Lab.Interruption.1",TrialBuild.Session,n.ToString(),
                j.Item.Digest(),j.LastHash,j.Item.Host,nonce);
        }
        static Journal Open(string id)
        {
            Guid g;
            Require(Guid.TryParseExact(id,"N",out g) && id==g.ToString("N"));
            var j=Journal.History().Single(x=>x.Item.Id==id);
            Require(j.Item.Kind==Plan.Service && j.Item.Target==TrialMedia.ServiceName);
            new ServiceOperation(j).CheckBackup();
            return j;
        }

        // Only a sealed, unused grant created by this trial can start a writer.
        // The channel carries two fixed-length hexadecimal values. No paths,
        // service names, commands or plans are supplied by the caller.
        static int Writer(int n)
        {
            TrialMedia.VerifyGuest();
            if(n<1 || n>6 || !Console.IsInputRedirected)return 70;
            char[] data=new char[64];
            if(Console.In.ReadBlock(data,0,data.Length)!=data.Length || Console.In.Read()!=-1)return 71;
            string id=new string(data,0,32),nonce=new string(data,32,32);
            using(var lease=Store.Lock()) {
                var log=new TrialHistory(true);
                if(log.Exists("used"+n)) {
                    Require(log.Read("used"+n)==log.Read("grant"+n));
                    return 73;
                }
                var j=Open(id);
                Require(j.Last==Stage.Ready && log.Read("grant"+n)==Grant(n,j,nonce));
                Operations.CheckOutstanding(j.Item.Id);
                log.Record("used"+n,Grant(n,j,nonce));
                IOperation operation=new ServiceOperation(j);
                if(n==2)split=j;
                if(n==4 || n==5)operation=new TrialController.HealthFault(j,operation);
                Engine.Apply(j,new StopAtBoundary(n,j,operation),new Approval(j,false));
                return 72;
            }
        }

        static int Child(int n,string ticket)
        {
            TrialMedia.VerifyGuest();
            var start=new ProcessStartInfo(TrialMedia.Image,n==0?"--inspect-interruption":"--writer-"+n) {
                UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Environment.SystemDirectory,
                RedirectStandardInput=n!=0
            };
            using(var child=Process.Start(start)) {
                Require(child!=null);
                if(n!=0)using(var input=child.StandardInput)input.Write(ticket);
                if(!child.WaitForExit(45000))throw new TrialException(990+n);
                return child.ExitCode;
            }
        }

        static int Audit()
        {
            TrialMedia.VerifyGuest();
            string file=Path.Combine(Store.Home,"operation.lock");
            foreach(string path in new[]{Store.Home,Store.Root,Store.Checkpoints,file})Store.Private(path);
            using(var lease=File.Open(file,FileMode.Open,FileAccess.Read,FileShare.None)) {
                Store.SingleLink(lease);
                var log=new TrialHistory(true);
                Require(ServiceRepair.TrialService.PriorAbsent(TrialBuild.Session) &&
                    log.Read("removed")==TrialMedia.ServiceName);
                Require(log.Read("registered")==TrialMedia.ServiceName);
                var remaining=Journal.History();
#if KERNAID_POWER_TRIAL
                AuditPower(log,remaining);
#endif
                Require(remaining.Count==6);
                for(int n=1;n<=6;n++) {
                    Require(log.Read("grant"+n)==log.Read("used"+n));
                    string end=log.Read("end"+n);
                    var j=remaining.Single(row=>end==Receipt(row,n));
                    Require(j.Item.Target==TrialMedia.ServiceName && j.Last==Ends[n] && j.Token.Length==0);
                    new ServiceOperation(j).CheckBackup();
                    remaining.Remove(j);
                }
                Require(remaining.Count==0);
                return 88;
            }
        }

        static string Receipt(Journal j,int n)
        {
            return Check.Join(TrialBuild.Session,Cuts[n],j.Item.Id,j.Item.Digest(),j.LastHash,j.Last);
        }

        static void WaitForExpiry(ServiceRepair.TrialService service,string config)
        {
            // This process cannot be attributed from the journal. Only observe.
            var wait=Stopwatch.StartNew();
            while(wait.ElapsedMilliseconds<72000) {
                if(!service.WaitingForExpiry()) {
                    var current=ServiceRepair.Read(TrialMedia.ServiceName);
                    Require(current.ConfigId==config && current.Stopped);
                    service.Confirm(false,1066);
                    service.ConfirmExpiry();
                    return;
                }
                Thread.Sleep(650);
            }
            throw new TrialException(967);
        }

        static void ReviewUndo(int n,Journal j,ServiceOperation op)
        {
            string digest=j.Item.Digest(),head=j.LastHash;
            report.Write("INTERRUPTED",n+10);
            if(!TrialController.Review("Ripristino dopo interruzione   ·   "+n+" di 6",
                "Riavvio del lettore completato. Verificare l'istanza prima di fermarla.\r\n"+
                "Servizio "+TrialMedia.ServiceName+"   ·   "+Stage.Label(j.Last)+"\r\n\r\n"+j.Item.Review(),
                "Ripristina questa istanza"))throw new TrialException(970+n);
            TrialMedia.VerifyGuest();
            j.Fresh();
            Require(j.LastHash==head && j.Item.Digest()==digest);
            history.Record("undo"+n,Check.Join(digest,head));
            Engine.Undo(j,op,new Approval(j,true));
            Require(j.Last==Stage.Restored);
        }

        static void RunCut(ServiceRepair.TrialService service,int n)
        {
            int basis=n*100;
            step=basis+1;
            report.Write("ACTIVE",n);
            string id,nonce,hash,before;
            using(var lease=Store.Lock()) {
                history.Record("fault"+n,TrialMedia.ServiceName+"\n"+Cuts[n]);
                var fault=n==2?ServiceRepair.Read(TrialMedia.ServiceName):service.FailOnce();
                Require(fault.CanStart);
                service.Confirm(false,1066);
                step=basis+2;
#if KERNAID_POWER_TRIAL
                // This separate plan never receives an Apply grant.
                if(n==1)power=ServiceOperation.Prepare(fault);
#endif
                var ready=ServiceOperation.Prepare(fault);
                new ServiceOperation(ready).CheckBackup();
                Require(ready.Last==Stage.Ready && ready.Item.Before==fault.Fingerprint && ready.Item.Config==fault.ConfigId);
                hash=ready.Item.Digest();before=ready.LastHash;id=ready.Item.Id;
                step=basis+3;
                string detail=Cuts[n]+".\r\n"+
                    (n==6?"Senza identità certa è vietato inviare un arresto. Attendere l'uscita autonoma del servizio. ":
                    "Lettura del registro, verifica del servizio e ripristino controllato. ")+
                    "Il processo di manutenzione verrà interrotto.\r\n\r\n"+ready.Item.Review();
                if(!TrialController.Review("Interruzione   ·   "+n+" di 6",detail,"Approvo il piano di prova")) {
                    ready.Append(Stage.Cancelled,"");throw new OperationCanceledException();
                }
                TrialMedia.VerifyGuest();
                ready.Fresh();
                Require(ready.Item.Digest()==hash && ready.LastHash==before);
                nonce=Guid.NewGuid().ToString("N");
                history.Record("grant"+n,Grant(n,ready,nonce));
            }
            step=basis+4;
            int exit=Child(n,id+nonce);
            if(exit!=100+n)throw new TrialException(10000+100*n+Math.Max(0,Math.Min(99,exit)));
            if(n==1)Require(Child(n,id+nonce)==73);
            report.Write("INTERRUPTED",n);
            step=basis+5;
            using(var lease=Store.Lock()) {
                Require(history.Read("grant"+n)==history.Read("used"+n));
                string seal=null;
                if(n==2) {
                    List<Journal> complete;
                    var staged=Journal.Interrupted(out complete);
                    Require(staged.Count==1 && staged[0].Id==id && staged[0].Stage==Stage.Applied &&
                        staged[0].PlanHash==hash);
#if KERNAID_POWER_TRIAL
                    Require(complete.Count==2 && complete.Any(x=>x.Item.Id==power.Item.Id && x.Last==Stage.Ready));
#else
                    Require(complete.Count==1);
#endif
                    Refuses(()=>Journal.History());
                    seal=staged[0].Digest;
                    report.Write("INTERRUPTED",22);
                    if(!TrialController.Review("Pubblicazione interrotta   ·   2 di 6",
                        "È presente il sigillo originale del registro. Verificare e pubblicare soltanto la copia temporanea già scritta. "+
                        "Nessun altro avvio.\r\n\r\nPiano  "+hash+"\r\nEvento  "+seal+"\r\nServizio  "+TrialMedia.ServiceName,
                        "Conferma il sigillo originale"))throw new TrialException(922);
                    TrialMedia.VerifyGuest();
                    Journal.CompleteInterrupted(staged[0]);
                    Refuses(()=>Journal.CompleteInterrupted(staged[0]));
                }
                step=basis+6;
                var j=Open(id);
                var op=new ServiceOperation(j);
                string expected=n==1||n==6 ? Stage.Pending : n==2||n==3 ? Stage.Applied : Stage.Restoring;
                Require(j.Last==expected && j.Item.Digest()==hash &&
                    (expected==Stage.Pending ? j.Token.Length==0 : j.Token.Length>0) && (seal==null || seal==j.LastHash));
                var state=ServiceRepair.Read(TrialMedia.ServiceName);
                Require(state.ConfigId==j.Item.Config);
                if(n==1) {Require(state.Fingerprint==j.Item.Before);service.Confirm(false,1066);}
                else if(n==5){Require(state.CleanStop);service.Confirm(false,0);}
                else {Require(state.Running && (n==6 || j.Token==state.Fingerprint));service.Confirm(true,0);}
                step=basis+7;
                Engine.Reconcile(j,op);
                string next=n==1 ? Stage.Unchanged : n==5 ? Stage.Restored :
                    n==4||n==6 ? Stage.Conflict : Stage.Verified;
                Require(j.Last==next && ServiceRepair.Read(TrialMedia.ServiceName).Fingerprint==state.Fingerprint);
                string same=j.LastHash;
                if(n!=1 && n!=5)Engine.Reconcile(j,op);
                Require(j.LastHash==same);
                step=basis+8;
                if(n==2 || n==3 || n==4) {
                    Require(j.Token==state.Fingerprint);
                    ReviewUndo(n,j,op);
                    service.Confirm(false,0);
                }
                if(n==6) {
                    Require(j.Token.Length==0);
                    Refuses(()=>Engine.RequireRestoreOwner(j,op.Observe()));
                    Require(j.LastHash==same && j.Token.Length==0);
                    service.Confirm(true,0);
                    report.Write("RECOVERED",60);
                    WaitForExpiry(service,j.Item.Config);
                    Engine.Reconcile(j,op);
                    Require(j.LastHash==same && j.Token.Length==0);
                }
                step=basis+9;
                var disk=Open(id);
                Require(disk.Last==Ends[n] && disk.Item.Digest()==hash && disk.LastHash==j.LastHash);
                history.Record("end"+n,Receipt(disk,n));
                report.Mark(1<<(n+2));
                report.Write("RECOVERED",n);
            }
        }

        static bool Run()
        {
#if KERNAID_POWER_TRIAL
            if(report.Resume) {
                ResumePower();
                return VerifyAll();
            }
#endif
            using(var service=new ServiceRepair.TrialService()) {
                step=10;
                Require(service.Absent());
                string plan="KernAid-LAB   ·   "+TrialMedia.ServiceName+"\r\n\r\n"+
                    "Servizio temporaneo assente. Solo su questa VM, creazione con avvio manuale e account LocalService. "+
                    "Ogni prova usa un guasto controllato, un piano singolo e l'interruzione del processo di manutenzione.\r\n\r\n"+
                    String.Join("\r\n",Cuts.Skip(1).Select((s,i)=>(i+1)+"   "+s))+"\r\n\r\n"+
                    "Rischio   ·   In caso di errore potrebbe restare la registrazione. Lasciare inserito il DVD.\r\n"+
                    "Backup   ·   Assenza iniziale e piani nel registro protetto, checkpoint della VM conservato.\r\n"+
                    "Verifica   ·   Confronto tra registro, SCM e WMI. Nessun arresto di istanze di origine incerta.\r\n"+
                    "Ripristino   ·   Rimozione del solo servizio creato e rilettura indipendente di tutti gli esiti.\r\n\r\n"+
                    TrialMedia.Binary+"   ·   "+TrialPin.Service;
                if(!TrialController.Review("Sei interruzioni controllate",plan,"Prepara le interruzioni"))return false;
                TrialMedia.VerifyGuest();
                step=11;
                using(var guard=Store.Lock()) {
                    Operations.CheckOutstanding();
                    history=new TrialHistory();
                    history.Record("pending",Check.Join(TrialBuild.Session,plan));
                    report.Mark(2);
                }
                try {
                    step=12;
                    using(var guard=Store.Lock()) {
                        Require(service.Absent());
                        service.Install();
                        report.Mark(4);
                        history.Record("registered",TrialMedia.ServiceName);
                    }
                    for(int n=1;n<=6;n++)RunCut(service,n);
                    report.Mark(512|1024|2048|4096);
                } finally {
                    if(service.Created) {
                        report.Mark(4);
                        int prior=step;
                        step=800;
                        using(var guard=Store.Lock()) {
                            var wait=Stopwatch.StartNew();
                            while(ServiceRepair.Read(TrialMedia.ServiceName).Running && wait.ElapsedMilliseconds<72000)
                                Thread.Sleep(500);
                            service.Remove();
                            report.Mark(8192);
                            history.Record("removed",TrialMedia.ServiceName);
                        }
                        step=prior;
                    }
                }
            }
#if KERNAID_POWER_TRIAL
            BeginPower();
            throw new TrialException(879);
#else
            return VerifyAll();
#endif
        }

        static bool VerifyAll()
        {
            step=850;
            Require(Child(0,null)==88);
            report.Mark(16384|32768);
            Require(report.Flags==65535);
            return true;
        }

        [STAThread]
        public static int Main(string[] args)
        {
            if(!SetDefaultDllDirectories(0x800))return 1;
            if(args.Length!=0) {
                try {
                    if(args.Length==1) {
                        if(args[0]=="--inspect-interruption")return Audit();
                        for(int n=1;n<=6;n++)if(args[0]=="--writer-"+n)return Writer(n);
                    }
                    return 76;
                } catch(Refusal){return 77;}
                catch(Exception){return 78;}
            }
            int result=1;
            bool cancelled=false;
            string message="Prova annullata.";
            Mutex session=null;
            try {
                TrialMedia.VerifyGuest();
                step=2;
                bool created;
                session=new Mutex(false,@"Global\KernAid-Lab-Temporary-Service-Trial",out created);
                Require(created);
                report=new TrialReport(true);
                if(!report.Resume) {
                    report.Mark(1);
                    report.Write("PLAN");
                }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                using(var hold=File.OpenRead(TrialMedia.Binary)) {
                    if(!Run())throw new OperationCanceledException();
                    message="Sei interruzioni verificate. Quattro ripristini, una prova senza modifica e un conflitto "+
                        "conservato senza arresto. Servizio rimosso e registri riletti da un altro processo.";
#if KERNAID_POWER_TRIAL
                    message+="\r\nAvvio Windows cambiato. Settimo piano annullato e sigillo originale verificato dopo il riavvio.";
#endif
                    result=0;
                }
            } catch(OperationCanceledException) {
                result=2;
                cancelled=true;
            } catch(Exception ex) {
                result=ex is TrialException ? ((TrialException)ex).Code : step;
                var reason=ex.InnerException??ex;
                message="Prova interrotta. Codice "+result+". "+reason.GetType().Name+
                    " ("+reason.HResult.ToString("X8")+").\r\n"+
                    (reason is Refusal ? reason.Message : "Conserva i dati di laboratorio per la verifica.");
            }
            try {
                if(report!=null)report.Write(result==0?"FINISHED":cancelled?"CANCELLED":"FAILED",result);
            } catch {message+="\r\nPubblicazione Hyper-V non confermata.";result=79;}
            finally {
                if(report!=null)report.Dispose();
                if(session!=null)session.Dispose();
            }
            MessageBox.Show(message,"KernAid-LAB",MessageBoxButtons.OK,result==0?MessageBoxIcon.Information:MessageBoxIcon.Warning);
            return result;
        }
    }
}
#endif
