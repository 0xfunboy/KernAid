using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace KernAid.Maintenance
{
    // One ordinary single-device plan can never be submitted to this launcher.
    // These capabilities cover only the two foreground trial plans shown here.
    internal static class TrialController
    {
        static int step=1;
        static TrialReport report;
        static TrialHistory history;
        static int originalFailure;
        static int observedOnly;
        [DllImport("kernel32.dll")]static extern bool SetDefaultDllDirectories(uint paths);

        internal static bool Review(string title,string details,string button)
        {
            using(var form=new Form{Text="KernAid-LAB   ·   "+title,StartPosition=FormStartPosition.CenterScreen,
                ClientSize=new Size(737,555),MinimumSize=new Size(530,340),BackColor=Color.White,
                Font=new Font("Segoe UI",10),MinimizeBox=false}) {
                var footer=new FlowLayoutPanel {Dock=DockStyle.Bottom,Height=66,Padding=new Padding(8),
                    FlowDirection=FlowDirection.RightToLeft};
                var cancel=new Button{Text="Annulla",DialogResult=DialogResult.Cancel,Width=110,Height=40};
                var confirm=new Button{Text=button,DialogResult=DialogResult.OK,Height=40,Width=300,FlatStyle=FlatStyle.Flat,
                    BackColor=Color.FromArgb(0,104,97),ForeColor=Color.White};
                footer.Controls.Add(cancel);
                footer.Controls.Add(confirm);
                var body=new TextBox{ReadOnly=true,Multiline=true,TabStop=false,Dock=DockStyle.Fill,ScrollBars=ScrollBars.Vertical,
                    BackColor=Color.White,ForeColor=Color.FromArgb(18,43,67),BorderStyle=BorderStyle.None,Text=details};
                var panel=new Panel{Dock=DockStyle.Fill,Padding=new Padding(20,15,20,0)};
                panel.Controls.Add(body);
                form.Controls.Add(panel);
                form.Controls.Add(footer);
                form.Controls.Add(new Label{Dock=DockStyle.Top,Text=title,Height=56,TextAlign=ContentAlignment.MiddleLeft,
                    Padding=new Padding(18,0,0,0),Font=new Font("Segoe UI",13,FontStyle.Bold),
                    BackColor=Color.FromArgb(18,43,67),ForeColor=Color.White});
                form.CancelButton=cancel;
#if KERNAID_CHAT_TRIAL
                form.TopMost=true;
#endif
                form.Shown+=delegate {body.Select(0,0);body.ScrollToCaret();cancel.Focus();};
                return form.ShowDialog()==DialogResult.OK;
            }
        }

        static string Setup()
        {
            return "KernAid-LAB   ·   "+TrialMedia.ServiceName+"\r\n\r\n"+
                "La VM e il DVD di prova sono stati riconosciuti. Il servizio non esiste. "+
#if KERNAID_CHAT_TRIAL
                "Per ogni guasto chiedi la riparazione dalla chat di KernAid.exe su questo DVD, in modalità Automatica. "+
                "Il piano si aprirà soltanto dopo la diagnosi. Tempo per ogni richiesta 4 minuti.\r\n\r\n"+
#endif
                "La prova usa soltanto un servizio Windows temporaneo con avvio manuale e account LocalService.\r\n\r\n"+
                "Autorizzi la registrazione e due avvii volutamente falliti sullo stesso servizio. "+
                "Dopo ogni errore vedrai il piano di riparazione da approvare separatamente. "+
                "Ogni prova termina con il controllo del ripristino dello stato Arrestato.\r\n\r\n"+
                "Rischio  ·  Un'interruzione può lasciare il servizio di prova registrato. "+
                "Non espellere il DVD. Non vengono modificati altri servizi, driver o impostazioni di accesso.\r\n\r\n"+
                "Backup  ·  Stato iniziale di assenza e identità del collaudo nel registro protetto della VM. "+
                "È conservato il checkpoint del laboratorio.\r\n\r\n"+
                "Ripristino  ·  Rimozione del solo servizio creato e verifica della sua assenza. "+
                "Gli esiti restano nella VM. Nessun riavvio.\r\n\r\n"+
                "Eseguibile  ·  "+TrialMedia.Binary+"\r\nSHA-256  ·  "+TrialPin.Service;
        }

        // A copy of the exact approved plan and a new confirmed token are both
        // required before exercising Undo. No external request can mint this.
        internal sealed class Cycle
        {
            readonly string hash,id,token;
            readonly Stopwatch clock;
            readonly long grantedAt;
            int phase;
            internal Cycle(Journal journal) : this(journal,Stopwatch.StartNew(),DateTime.UtcNow.Ticks) {}
            internal Cycle(Journal journal,Stopwatch elapsed,long approvedAt)
            {
                clock=elapsed;grantedAt=approvedAt;
                hash=journal.Item.Digest();id=journal.Item.Id;token=journal.LastHash;
            }
            internal Approval Begin(Journal j)
            {
                Check.Require(phase==0 && j.Last==Stage.Ready && j.LastHash==token && j.Item.Digest()==hash &&
                    j.Item.Id==id && clock.Elapsed.TotalSeconds<90,"L'approvazione della prova è scaduta.");
                phase=1;
                return new Approval(j,false,grantedAt);
            }
            internal Approval End(Journal j)
            {
                Check.Require(phase==1 && j.Last==Stage.Verified && j.Item.Digest()==hash && j.Item.Id==id &&
                    !String.IsNullOrEmpty(j.Token) && clock.Elapsed.TotalSeconds<90,
                    "Impossibile ricollegare il ripristino alla prova approvata.");
                phase=2;
                return new Approval(j,true);
            }
        }

        // The second pass changes only the result of the post-start health
        // check. Apply, stop, backup, ownership and recovery use the real SCM.
        internal sealed class HealthFault : IOperation
        {
            readonly IOperation inner;
            readonly Journal journal;
            internal bool Injected;
            internal HealthFault(Journal j,IOperation operation){inner=operation;journal=j;}
            public void CheckBackup(){inner.CheckBackup();}
            public Observation Observe()
            {
                var v=inner.Observe();
                if(!Injected && journal.Last==Stage.Applied && v.Position==Position.Candidate &&
                    v.Healthy && v.Token==journal.Token && !String.IsNullOrEmpty(v.Token)){
                    Injected=true;
                    return new Observation(v.Position,v.Token,false);
                }
                return v;
            }
            public string Apply(Action before,out bool reboot){return inner.Apply(before,out reboot);}
            public bool Restore(string expected){return inner.Restore(expected);}
        }

        static bool Exercise(ServiceRepair.TrialService service,bool inject)
        {
            int offset=inject ? 200 : 100;
            string label=inject?"seconda":"prima";
            step=offset+1;
            history.Record(label+"-guasto",TrialMedia.ServiceName+" / LabFault / 1066 / 7101");
            var stopped=service.FailOnce();
            report.Mark(inject ? 512 : 16);
#if KERNAID_CHAT_TRIAL
            step=offset+10;
            report.Write("PLAN",step);
            using(var chat=TrialChatPipe.Accept(inject)) {
            step=offset+11;
            TrialMedia.VerifyGuest();
            service.Confirm(false,1066);
            var live=ServiceRepair.Read(TrialMedia.ServiceName);
            Check.Require(live.CanStart && live.Fingerprint==stopped.Fingerprint && live.ConfigId==stopped.ConfigId,
                "Il servizio è cambiato durante la diagnosi.");
            history.Record(label+"-chat",TrialBuild.Session+" / "+ChatPin.Hash);
#endif
            step=offset+2;
            var preview=new ServiceOperation.Preview(stopped,TrialMedia.ServiceName);
            string approved=preview.Digest;
            string request=(inject ?
                (observedOnly==0 ? "Il primo ripristino è riuscito. " : "Servizio fermo, Windows non ha confermato il comando (1061). ")+
                "In questa seconda prova un errore simulato di verifica dopo l'avvio deve attivare il ripristino automatico." :
                "Autorizzi su questa sola istanza sia la riattivazione sia l'immediato ripristino dopo la verifica. "+
                "Verrà controllato anche il registro riletto dal disco.")+"\r\n\r\n"+preview.Item.Review();
            if(!Review(inject?"3 di 3   ·   Ripristino automatico":"2 di 3   ·   Riparazione e ripristino",
                request,inject?"Avvia prova di errore e ripristino":"Approvo riparazione e ripristino"))return false;
            var elapsed=Stopwatch.StartNew();
            long approvedAt=DateTime.UtcNow.Ticks;
            TrialMedia.VerifyGuest();
            var j=preview.Seal(TrialMedia.ServiceName,approvedAt);
            var operation=new ServiceOperation(j);
            operation.CheckBackup();
            Check.Require(j.Item.Target==TrialMedia.ServiceName && j.Item.Before==stopped.Fingerprint &&
                j.Item.Config==stopped.ConfigId && j.Last==Stage.Ready,"Stato del piano inatteso.");
            report.Mark(inject ? 1024 : 32);
            report.Write("PREPARED",offset);
            step=offset+3;
            j.Fresh();
            Check.Require(approved==j.Item.Digest(),"Piano modificato.");
            var cycle=new Cycle(j,elapsed,approvedAt);
            history.Record(label+"-approvata",request);
            report.Write("APPROVED",offset);
            var fault=new HealthFault(j,operation);
            report.Write("APPLYING",offset);
            step=offset+4;
            Engine.Apply(j,inject?(IOperation)fault:operation,cycle.Begin(j));
            step=offset+5;
            if(inject) {
                Check.Require(fault.Injected && (j.Last==Stage.Restored || j.Last==Stage.StopObserved),"Ripristino automatico non dimostrato.");
                report.Mark(2048);
            } else {
                Check.Require(j.Last==Stage.Verified && !String.IsNullOrEmpty(j.Token),"Verifica non completata.");
                report.Mark(64);
                step=offset+6;
                j=Journal.Load(j.Folder);
                operation=new ServiceOperation(j);
                operation.CheckBackup();
                Engine.Reconcile(j,operation);
                Check.Require(j.Last==Stage.Verified && j.Item.Digest()==approved,"Registro non riconciliato.");
                report.Mark(128);
                step=offset+7;
                // The approved reversal is still required if the independent
                // WMI check fails. Engine.Undo always rechecks ownership.
                try {
                    service.Confirm(true,0);
                    report.Mark(32768);
                    report.Write("VERIFIED",offset);
#if KERNAID_CHAT_TRIAL
                    step=offset+12;
                    chat.Publish(false);
                    history.Record(label+"-misura-chat",approved+" / Applied / Running");
#endif
                } finally {
                    int prior=step;
                    step=offset+8;
                    Engine.Undo(j,operation,cycle.End(j));
                    step=prior;
                }
            }
            step=offset+9;
            var complete=Journal.Load(j.Folder);
            new ServiceOperation(complete).CheckBackup();
            var finalState=ServiceRepair.Read(j.Item.Target);
            Check.Require((complete.Last==Stage.Restored || complete.Last==Stage.StopObserved) && complete.Last==j.Last &&
                complete.Item.Digest()==approved &&
                finalState.CleanStop && finalState.ConfigId==j.Item.Config,"Ripristino non confermato.");
            service.Confirm(false,0);
#if KERNAID_CHAT_TRIAL
            if(inject) {
                step=offset+13;
                chat.Publish(true);
                history.Record(label+"-misura-chat",approved+" / Restored / Stopped");
            }
#endif
            if(complete.Last==Stage.StopObserved)observedOnly|=inject?2:1;
            history.Record(label+"-ripristinata",complete.Item.Digest()+"\n"+complete.LastHash+"\n"+complete.Last);
            report.Mark(inject ? 4096 : 256);
            report.Write("RESTORED",offset);
            return true;
#if KERNAID_CHAT_TRIAL
            }
#endif
        }

        static bool Run()
        {
            using(var service=new ServiceRepair.TrialService()) {
                step=10;
                Check.Require(service.Absent(),"Il servizio di prova non è assente.");
                string plan=Setup();
                if(!Review("1 di 3   ·   Guasto controllato su KernAid-LAB",plan,"Prepara il guasto"))return false;
                step=11;
                TrialMedia.VerifyGuest();
                {
                    step=12;
                    Operations.CheckOutstanding();
                    step=110;
                    Check.Require(service.Absent(),"Servizio già presente.");
                    step=111;
                    history=new TrialHistory();
                    step=112;
                    history.Record("assenza",Store.Host()+"\n"+plan,120);
                    step=113;
                    history.Record("pending",Check.Join(TrialBuild.Session,plan),140);
                    report.Mark(4);
                    step=114;
                    report.Write("APPROVED");
                    step=13;
                    try {
                        service.Install();
                        report.Mark(8);
                        step=14;
                        history.Record("registrato",TrialMedia.ServiceName);
                        return Exercise(service,false) && Exercise(service,true);
                    } catch(Exception error) {
                        originalFailure=error is TrialException ? ((TrialException)error).Code : step;
                        if(service.Created)report.Mark(8);
                        throw;
                    } finally {
                        if(service.Created) {
                            int prior=step;
                            step=400;
                            try {service.Remove();}
                            catch {
                                if(originalFailure!=0)history.Record("errore-prima-della-rimozione",originalFailure.ToString());
                                throw;
                            }
                            report.Mark(8192);
                            step=401;
                            history.Record("rimosso",TrialMedia.ServiceName);
                            step=prior;
                        }
                    }
                }
            }
        }

        [STAThread]
        public static int Main(string[] args)
        {
            if(!SetDefaultDllDirectories(0x800))return 1;
            if(args.Length==1 && args[0]=="--inspect-closed-trial") {
                try {return 80+TrialHistory.InspectBoth();}
                catch {return 89;}
            }
            if(args.Length!=0)return 1;
            string message;
            int result=1;
            FileStream guard=null;
            System.Threading.Mutex session=null;
            try {
                TrialMedia.VerifyGuest();
                step=2;
                bool created;
                session=new System.Threading.Mutex(false,@"Global\KernAid-Lab-Temporary-Service-Trial",out created);
                Check.Require(created,"Un altro collaudo è aperto.");
                report=new TrialReport();
                report.Mark(1|16384);
                report.Write("PLAN");
                step=11;
                guard=Store.Lock();
                report.Mark(2);
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                using(var hold=File.OpenRead(TrialMedia.Binary)) {
                    bool completed=Run();
                    step=500;
                    Check.Require(!completed || report.Flags==65535,"Mancano conferme di collaudo.");
                    if(completed) {
                        step=501;
                        guard.Dispose();
                        guard=null;
                        TrialMedia.VerifyGuest();
                        var start=new ProcessStartInfo(TrialMedia.Image,"--inspect-closed-trial") {
                            UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Environment.SystemDirectory
                        };
                        using(var child=Process.Start(start)) {
                            Check.Require(child!=null && child.WaitForExit(20000) && child.ExitCode==80+observedOnly,
                                "Il processo indipendente non ha confermato i due registri.");
                        }
                    }
                    result=completed?0:2;
                    message=completed?"Servizio temporaneo rimosso. Due ripristini verificati anche da un secondo processo.":
                        "Prova annullata. Nessun altro intervento previsto.";
                    if(completed && observedOnly!=0)message="Servizio rimosso. Due stati finali verificati. "+
                        "Windows non ha confermato almeno un arresto (1061). Esito distinto da un collaudo completo.";
                }
            } catch(Exception ex) {
                int code=ex is TrialException ? ((TrialException)ex).Code : step;
                result=code;
                var reason=ex.InnerException??ex;
                message="Prova interrotta. Codice "+code+". "+
                    (originalFailure!=0 && originalFailure!=code ? "Prima anomalia "+originalFailure+". " : "")+
                    reason.GetType().Name+" ("+reason.HResult.ToString("X8")+").\r\n"+
                    (reason is Refusal ? reason.Message : "Conserva i dati di laboratorio per la verifica.");
            }
            try {
                if(report!=null) {
                    if(result==0 && observedOnly!=0){report.Write("RECONCILED",observedOnly);result=76;}
                    else report.Write(result==0?"FINISHED":result==2 && step==500?"CANCELLED":"FAILED",result);
                }
            } catch {message+="\r\nEsito Hyper-V non disponibile.";}
            finally {
                if(report!=null)report.Dispose();
                if(guard!=null)guard.Dispose();
                if(session!=null)session.Dispose();
            }
            MessageBox.Show(message,"KernAid-LAB",MessageBoxButtons.OK,result==0?MessageBoxIcon.Information:MessageBoxIcon.Warning);
            return result;
        }
    }
}
