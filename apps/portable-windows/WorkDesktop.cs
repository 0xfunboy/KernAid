using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;

namespace KernAid.Portable
{
    internal sealed partial class Desktop
    {
        readonly List<CaseFile> currentWork=new List<CaseFile>();
        void AddRescueHandoff()
        {
            var menu=Find<StackPanel>("Menu");
            var button=ControlButton("",ShowRescueHandoff,"Nav");
            var row=new StackPanel {Orientation=Orientation.Horizontal};
            row.Children.Add(Icon("\uE8B7","#A6C8D6",16));
            row.Children.Add(Label("Da Rescue",14,"#D7E6F1"));
            button.Content=row;
            button.ToolTip="Confronta i codici di Rescue e ripeti la verifica locale dopo l’avvio";
            System.Windows.Automation.AutomationProperties.SetName(button,"Da Rescue");
            menu.Children.Insert(menu.Children.IndexOf(Btn("Resume"))+1,button);
        }

        // This modal has no path back to a repair request, case archive or
        // provider. Both checks are operator-initiated and read-only.
        void ShowRescueHandoff()
        {
            if(active!=null)return;
            DockPanel root;
            var window=Dialog("Da Rescue · verifica dopo l’avvio",640,out root);
            Top(root,Label("Solo su questo PC. Nessun dato inviato. La pratica aperta resta invariata.",14,"#086F67"));
            var controls=Bottom(root);
            var close=ControlButton("Chiudi",()=>window.Close());
            close.IsCancel=true;
            var content=Viewer("Verifico i registri degli interventi e i backup locali…");
            var probe=ControlButton("Verifica rete ora",()=>{},"Primary");
            probe.IsEnabled=false;
            probe.Margin=new Thickness(0,0,10,0);
            controls.Children.Add(probe);
            controls.Children.Add(close);
            root.Children.Add(content);
            using(var cancel=new CancellationTokenSource()) {
                var token=cancel.Token;
                string history="";
                window.Closed+=delegate {cancel.Cancel();};
                window.Loaded+=async delegate {
                    try {
                        history=await Task.Run(()=>RescueHandoff.Read(token),token);
                    } catch(Exception) {
                        history="Rapporto locale non verificabile. Usa i riferimenti annotati in Rescue.";
                    }
                    if(!token.IsCancellationRequested){content.Text=history;probe.IsEnabled=true;}
                };
                probe.Click+=async delegate {
                    probe.IsEnabled=false;
                    content.Text="Controllo le schede di rete e WinHTTP su questo PC…";
                    string state;
                    try {
                        var test=Task.Run(()=>ConnectionProbe.Run().Summary,token);
                        state=await Task.WhenAny(test,Task.Delay(12000,token))==test ? await test :
                            "Tempo scaduto. Misure non disponibili.";
                    } catch(Exception) {state="Misure locali non disponibili.";}
                    if(token.IsCancellationRequested)return;
                    content.Text="Windows adesso · "+state+"\r\nVerifica separatamente la connessione e la ricerca degli aggiornamenti.\r\n\r\n"+history;
                    content.ScrollToHome();
                    probe.IsEnabled=true;
                };
                window.ShowDialog();
            }
        }

        // Presentation only. Retain the origin of a diagnosis across the
        // local recheck without copying AI claims into the new observation.
        // Tie provenance to each displayed measurement, including historical
        // entries still visible after a second check or a new chat request.
        sealed class InitialAnalysis
        {
            public readonly int References;
            public readonly bool Requested;
            public InitialAnalysis(CaseFile first)
            {
                References=first.Consulted ? first.Citations.Length : 0;
                Requested=first.Requests.Count>0;
            }
        }
        readonly ConditionalWeakTable<CaseFile,InitialAnalysis> earlierOpinions=new ConditionalWeakTable<CaseFile,InitialAnalysis>();
        readonly ConditionalWeakTable<CaseFile,string> comparisons=new ConditionalWeakTable<CaseFile,string>();

        // Summaries compare only the selection that the technician repeated,
        // never a model reply or another job that happened to use the same tool.
        internal void RememberComparison(CaseFile before,CaseFile after)
        {
            if(before.Archived || after.Archived || after.Superseded || before.CaseId!=after.CaseId ||
                before.Topic!=after.Topic || before.Question!=after.Question || before.Scope!=after.Scope ||
                before.ObservedUtc>=after.ObservedUtc || before.MediaWarning || after.MediaWarning)return;
            string values=Triage.Difference(before,after);
            if(String.IsNullOrWhiteSpace(values))return;
            comparisons.GetValue(after,key=>before.ObservedUtc.ToLocalTime().ToString("dd/MM HH:mm:ss")+" → "+
                after.ObservedUtc.ToLocalTime().ToString("dd/MM HH:mm:ss")+"\n"+values);
        }

        internal Expander ComparisonPanel(CaseFile current)
        {
            string data;
            if(current.Superseded || current.Archived || !comparisons.TryGetValue(current,out data))return null;
            return new Expander{Header="Prima e dopo · "+TopicTitle(current),Content=Label(data,14,"#176760"),
                Margin=new Thickness(0,7,0,0)};
        }
        Border summary;
        bool backupPending, supportWarning, interruptedWork;
        // A second scan replaces the latest measurement, not the reason
        // maintenance was suspended. Only a new work order resets both holds.
        CaseFile scanHold;
        Evidence isolatedScan;
        string scanNotice="";
        bool incomplete {
            get{return interruptedWork || scanHold!=null;}
            set{
                interruptedWork=value;
                if(!value){scanHold=null;scanNotice="";isolatedScan=null;}
            }
        }
        CaseFile restoreRequired;
        string orderNotice="";
        string consoleReceipt="";
        WorkMode Mode {get{return Find<RadioButton>("Auto").IsChecked==true ? WorkMode.Automatic :
            Find<RadioButton>("Assist").IsChecked==true ? WorkMode.Assisted : WorkMode.Diagnosis;}}
        string SendLabel {get{return Mode==WorkMode.Automatic?"Avvia lavoro":Mode==WorkMode.Assisted?"Invia":"Analizza";}}
        bool MediaSelected {get{return Mode!=WorkMode.Diagnosis && MaintenanceLink.Included && Find<CheckBox>("Media").IsChecked==true;}}
        bool CanMaintain {get{return Mode!=WorkMode.Diagnosis && MaintenanceLink.Included && !MediaSelected && !backupPending && !incomplete &&
            !supportWarning && !cases.Any(c=>c.MediaWarning);}}

        internal void KeepOpinion(CaseFile before,CaseFile after)
        {
            if(before.CaseId!=after.CaseId || before.Topic!=after.Topic || before.Question!=after.Question || before.Scope!=after.Scope ||
                before.Archived || after.Archived || after.ObservedUtc<=before.ObservedUtc || after.Consulted || after.Requests.Count!=0)return;
            InitialAnalysis first;
            if(!earlierOpinions.TryGetValue(before,out first))first=new InitialAnalysis(before);
            earlierOpinions.GetValue(after,key=>first);
        }

        internal string OriginLabel(CaseFile c)
        {
            InitialAnalysis first;
            if(c.Archived)return "Pratica salvata · dati storici";
            if(c.SystemIntegrity && c.IntegrityGuidance!="")return "GemRouter · indicazioni per il piano locale";
            if(c.Consulted && c.Citations.Length>0)return (c.Superseded?"GemRouter · dati precedenti":"GemRouter")+
                " · "+ReferencesText(c.Citations.Length);
            if(c.Requests.Count>0)return "Analisi locale · senza parere AI convalidato";
            if(!earlierOpinions.TryGetValue(c,out first))return "Analisi locale";
            if(first.References>0)return "Prima misura con GemRouter · "+ReferencesText(first.References)+" · ricontrollo locale";
            return first.Requested?"GemRouter senza parere convalidato · ricontrollo locale":"Ricontrollo locale";
        }

        static string ReferencesText(int count)
        {
            return count==1?"1 riferimento verificato":count+" riferimenti verificati";
        }

        // Search and resource pressure share an investigation key. Keep the
        // label contextual without changing routing, proposals or approvals.
        internal static string TopicTitle(CaseFile item)
        {
            if(item.SystemIntegrity)return BenchPolicy.IntegrityTitle;
            if(item.Topic!="performance")return Triage.Labels[item.Topic];
            // Saved cases discard the original question intentionally.
            if(item.Archived)return "Prestazioni e ricerca";
            if(!Harness.SearchSymptom(item.Question))return PerformanceDiagnosis.FrameRate(item.Question)?"Prestazioni nei giochi":Triage.Labels[item.Topic];
            return ServiceTarget.Ambiguous(item)?"Prestazioni e Windows Search":"Windows Search";
        }

        static string RequestTitle(string topic,string question)
        {
            return TopicTitle(new CaseFile {Topic=topic,Question=question});
        }

        static string DraftTitles(WorkOrder order)
        {
            return String.Join("  ·  ",order.Topics.Select(topic=>RequestTitle(topic,order.Question)));
        }

        internal static string PlanDetails(CaseFile item)
        {
            string text=Harness.Details(item);
            if(item.Topic!="performance")return text;
            return text.Replace("\nPiano locale · "+Triage.Labels[item.Topic]+"\n","\nPiano locale · "+TopicTitle(item)+"\n");
        }

        internal static string WorkReceipt(CaseFile item)
        {
            if(item.Archived)return "";
            if(item.Receipt!="")return CaseArchive.Receipt(item.Receipt);
            var before=item.Baseline;
            if(before==null || before.Archived || !before.Superseded || before.CaseId!=item.CaseId ||
                before.Question!=item.Question || before.Topic!=item.Topic || before.Scope!=item.Scope ||
                item.ObservedUtc<=before.ObservedUtc || before.ExecutionLog=="" || item.ExecutionLog=="")return "";
            return CaseArchive.Receipt(before.Receipt);
        }

        internal static bool VerifiedStart(CaseFile item,DateTime now)
        {
            if(item.Mode==WorkMode.Diagnosis || !WorkOrder.Fresh(item,now) ||
                item.Receipt!="" || item.Baseline==null || item.Baseline.Receipt!="Applied" || WorkReceipt(item)=="")return false;
            // A matched service restart is reversible even when the device,
            // queue or index test is inconclusive. Keep that test open.
            if(!item.Verified && !Execution.HealthyMedia(item))return false;
            var service=ServiceTarget.For(item);
            return service!=null && ServiceTarget.For(item.Baseline)==service &&
                service.State(item.Baseline)==0 && service.State(item)==1;
        }

        internal static string IncompleteReadings(CaseFile sample)
        {
            var titles=sample.Items.Where(e=>!e.Comparable && Workers.HostTool(e.Id)).Select(e=>Workers.Titles[e.Id]).Distinct().ToArray();
            return titles.Length==0 ? "Mancano dati confrontabili." : "Dati incompleti · "+String.Join(", ",titles)+".";
        }

        void UpdatePhase(bool busy)
        {
            var phase=Text("Phase");
            phase.Text=busy?"LAVORO IN CORSO":supportWarning?"PROTEGGI I DATI":
                restoreRequired!=null?"RIPRISTINO DA PROVARE":backupPending?"COPIA DA VERIFICARE":
                scanHold!=null && !interruptedWork?"MANUTENZIONE SOSPESA":
                IntegritySummary!=""?"CONTROLLO LOCALE":incomplete?"LAVORO SOSPESO":Last==null?"BANCO ASSISTENZA":
                Last.Archived?"PRATICA RIPRESA":currentWork.Any(c=>c.Verified && !c.Functional)?
                    "PROVA FUNZIONALE":currentWork.Count>1?"RIEPILOGO DEL LAVORO":"ULTIMO CONTROLLO";
            phase.Foreground=Ink(!busy && (supportWarning || incomplete || backupPending)?"#954616":"#507083");
            if(!busy && currentWork.Count>1)Text("Section").Text=currentWork.Count+" ambiti nel lavoro";
            else if(!busy && currentWork.Count==1)Text("Section").Text=TopicTitle(currentWork[0]);
        }

        // Local, disposable preview only. Begin rebuilds the order on submit,
        // checks its context and requests consent separately.
        void PreviewScope()
        {
            var preview=Text("ScopePreview");
            string value=Prompt.Text.Trim();
            string disclosure=LocalOnly?"Solo locale":Find<CheckBox>("AI").IsChecked==true ?
                (sharing==Sharing.Review?"GemRouter con anteprima":"GemRouter · domanda e misure aggregate") :
                Find<CheckBox>("Web").IsChecked==true?"Microsoft Learn attivo":"AI e web disattivati";
            string message=disclosure+"   ·   Maiusc + Invio per andare a capo";
            string color="#506980";
            if(value.Length>0 && active==null) {
                var reference=Mode==WorkMode.Automatic && !MediaSelected && !incomplete && !backupPending &&
                    !supportWarning && restoreRequired==null ? WorkOrder.Continuation(value,currentWork,Last,DateTime.UtcNow) : null;
                var draft=new WorkOrder(WorkOrder.WithContext(value,reference),Mode,Last==null?"":Last.Topic,MediaSelected);
                bool readOnlyBackup=draft.Backup && (Mode==WorkMode.Diagnosis || !MaintenanceLink.Included);
                string warning=draft.Limited ? "Oltre quattro ambiti. Dividi la richiesta." :
                    BenchPolicy.NeedsImage(draft.Question) ? (Mode==WorkMode.Diagnosis || !MaintenanceLink.Included ?
                        "Solo locale · nessuna modifica" : "Solo locale · piano e backup prima di riparare") :
                    readOnlyBackup ? "Sola diagnosi · nessuna copia dei dati." : "";
                color=warning!=""?"#954616":"#11685F";
                bool sensitive=Agent.Sensitive(value);
                if(sensitive)color="#954616";
                message=(sensitive?"Dati riservati · solo locale":warning!=""?warning:disclosure)+"   /   "+DraftTitles(draft);
            }
            if(value.Length==0 && SuggestionVisible)
                message=disclosure+"   ·   Tab per inserire   ·   Esc per ignorare";
            if(acceptedSource!=null && value==NextAction.ScanPrompt)
                message="ClamAV · file locali fino a 64 MiB · può durare ore · "+(LocalOnly?"solo firme locali":"possibile aggiornamento firme");
            else if(acceptedSource!=null && value==NextAction.DriverPrompt)
                message="Catalogo online di Windows Update · nessun driver verrà installato";
            preview.Text=message;
            preview.ToolTip=message;
            preview.Foreground=Ink(color);
        }

        void ModeChanged()
        {
            bool diagnose=Mode==WorkMode.Diagnosis;
            bool automatic=Mode==WorkMode.Automatic;
            Text("StatusBadge").Text=diagnose?"Sola lettura":automatic?"Full Auto":"Assistita";
            Text("ModeHint").Text=diagnose ? "Esamino questo PC e preparo il rapporto. Nessuna modifica al sistema." :
                !MaintenanceLink.Included ? "Questa copia è solo diagnostica. Per gli interventi serve la versione con Manutenzione." :
                automatic ? (askChecks ? "Eseguo i controlli e ti mostro il piano prima di intervenire." :
                "Se chiedi una riparazione supportata, la eseguo con backup e verifica. Windows può richiedere i privilegi.") :
                "Esaminiamo i risultati insieme. Scegli tu i controlli e gli interventi da approvare.";
            if(MediaSelected)Text("ModeHint").Text="Premi Invia o Avvia lavoro per scegliere le cartelle. Fino alla verifica della copia la manutenzione resta sospesa.";
            Text("Hint").Text=diagnose ? "Descrivi il guasto o il controllo che vuoi eseguire…" :
                automatic ? "Es. «Salva i PDF sulla chiavetta, poi risolvi il problema dello scanner»" :
                "Es. «Da ieri non sento l’audio. Cosa possiamo verificare?»";
            Text("SendText").Text=SendLabel;
            Find<CheckBox>("Media").Visibility=diagnose || !MaintenanceLink.Included ? Visibility.Collapsed : Visibility.Visible;
            Btn("Maintenance").IsEnabled=CanMaintain;
            Btn("Maintenance").ToolTip=diagnose ? "Per intervenire scegli Assistita o Full Auto." :
                CanMaintain ? "Apri la console per esaminare i piani manualmente, consultare il registro o ripristinare." : "Interventi sospesi per proteggere i dati.";
            PreviewScope();
            RefreshSummary();
        }

        void ClearOrder()
        {
            ResetSuggestion();
            backupPending=supportWarning=incomplete=false;
            restoreRequired=null;
            Find<CheckBox>("Media").IsChecked=false;
            currentWork.Clear();summary=null;orderNotice="";consoleReceipt="";
            ModeChanged();
        }

        void InvalidateReadings()
        {
            foreach(var c in cases.Concat(currentWork).Where(x=>!x.Archived && x.CopiedFiles==0)) {
                c.Superseded=true;
                c.Verified=c.Functional=false;
                c.Outcome="Misure precedenti alla manutenzione. Ripeti il controllo.";
            }
        }

        string IntegritySummary
        {
            get {
                if(currentWork.Count!=1 || supportWarning || backupPending || restoreRequired!=null ||
                    scanHold!=null || currentWork[0].Archived || !currentWork[0].SystemIntegrity)return "";
                return currentWork[0].IntegrityHeadline;
            }
        }
        bool CanReviewIntegrity(CaseFile c)
        {
            return !closing && MaintenanceLink.Included && Mode!=WorkMode.Diagnosis && c.Mode!=WorkMode.Diagnosis &&
                currentWork.Contains(c) && c.SystemIntegrity && WorkOrder.Fresh(c,DateTime.UtcNow) &&
                !backupPending && !supportWarning && !MediaSelected && restoreRequired==null && scanHold==null &&
                !cases.Any(x=>x.MediaWarning);
        }
        // Only a new, explicit request can open a signed one-shot session.
        // The operator identifies the backup disk inside the elevated app.
        async Task ReviewIntegrity(CaseFile c,WorkOrder order,bool direct)
        {
            if(!CanReviewIntegrity(c) || order.Question!=c.Question)return;
            if(direct) {
                if(active==null || active.IsCancellationRequested || askChecks || Mode!=WorkMode.Automatic ||
                    currentWork.Count!=1 || c!=Last || !BenchPolicy.MayOpenIntegrity(order,c,DateTime.UtcNow))return;
                orderNotice="Full Auto · Indica il disco di backup in Manutenzione. Riparo solo i danni confermati dopo aver verificato l’immagine.";
                Text("State").Text="Full Auto · Attendo i dati per il backup…";
                RefreshSummary();
                if(summary!=null)ShowReply(summary);
            } else if(active!=null)return;
            var view=BenchPolicy.IntegrityView(order);
            MaintenanceLink.Handoff answer;
            if(direct) {
                var session=active;
                Func<bool> current=()=>session==active && !session.IsCancellationRequested && CanReviewIntegrity(c) &&
                    !askChecks && Mode==WorkMode.Automatic && currentWork.Count==1 && c==Last &&
                    BenchPolicy.MayOpenIntegrity(order,c,DateTime.UtcNow) && BenchPolicy.IntegrityView(order)==view;
                answer=await MaintenanceLink.ApplyAutomatic(view,current,session.Token);
            } else answer=await MaintenanceLink.OpenReview(MainWindow,view,false,askChecks);
            if(closing || !currentWork.Contains(c))return;
            RecordIntegrity(c,answer,direct);
            RefreshReplies();
            if(!direct && summary!=null)ShowReply(summary);
        }
        void RecordIntegrity(CaseFile c,MaintenanceLink.Handoff answer,bool automatic=false)
        {
            if(answer.Invalidate)InvalidateReadings();
            c.IntegrityHeadline=answer.IntegrityHeadline!="" ? answer.IntegrityHeadline :
                answer.Uncertain ? "Esito non verificabile" : "Nessun intervento confermato";
            c.BenchNote=c.Outcome=answer.Note!="" ? answer.Note : "Controlla il registro locale di Manutenzione.";
            c.ExecutionLog=(automatic?"Full Auto":"Manutenzione manuale")+" · "+c.IntegrityHeadline+" · "+c.BenchNote;
            c.Activity.Add(c.ExecutionLog);
            if(currentWork.Count==1)orderNotice="";
        }
        bool HasUndo(CaseFile c)
        {
            return VerifiedStart(c,DateTime.UtcNow) || ((c.Topic=="network" || c.Topic=="updates") &&
                WorkOrder.Fresh(c,DateTime.UtcNow) && WorkReceipt(c)!="");
        }
        async void OpenMaintenance(CaseFile target=null,string view="")
        {
            if(active!=null || closing || !CanMaintain || (LocalOnly && view=="online"))return;
            if(target!=null && (!currentWork.Contains(target) || !WorkOrder.Fresh(target,DateTime.UtcNow) ||
               target.Mode==WorkMode.Diagnosis || (view!="" && view!=WorkOrder.View(target,DateTime.UtcNow)))) {
                MessageBox.Show(MainWindow,"Ripeti il controllo nella modalità di lavoro scelta per aggiornare il piano.","KernAid");return;
            }
            // An unbound launch has no case identity. Never attribute a receipt to
            // the last open chat just because the technician visited Maintenance.
            var handoff=await MaintenanceLink.OpenReview(MainWindow,view,false,askChecks);
            string result=handoff.Result;
            if(closing)return;
            if(handoff.Invalidate)InvalidateReadings();
            if(result.Length==0){
                orderNotice=handoff.Note;
                if(handoff.Uncertain)MessageBox.Show(MainWindow,orderNotice,"KernAid",MessageBoxButton.OK,MessageBoxImage.Warning);
                RefreshReplies();return;
            }
            bool bound=handoff.Matched && target!=null && view!="";
            if(bound)target.Receipt=result;
            consoleReceipt=DateTime.Now.ToString("dd/MM/yyyy HH:mm")+" · "+
                (bound?Execution.Caption(view):"Ultima operazione nella console, anche su un altro componente")+" · "+CaseArchive.Receipt(result);
            orderNotice=consoleReceipt;
            RefreshReplies();
            if(bound && Mode==WorkMode.Automatic && target.Mode==Mode && result=="Applied") {
                Begin(target.Question,false,false,target,true);
                return;
            }
            if(askChecks)MessageBox.Show(MainWindow,consoleReceipt+"\nRicontrolla il problema segnalato.","KernAid");
        }

        void RefreshReplies()
        {
            foreach(var group in turns) {
                var item=group.Tag as CaseFile;
                if(item==null || item.Archived)continue;
                group.Children.RemoveAt(group.Children.Count-1);
                Present(group,item);
            }
            RefreshSummary();
        }

        FrameworkElement Present(Panel group,CaseFile report)
        {
            if(report.Mode!=WorkMode.Automatic)return AddReply(group,report);
            var body=new StackPanel();
            AddReply(body,report);
            var more=new Expander{Header=Label(TopicTitle(report)+" · "+OriginLabel(report),13,"#31536E",true), Content=body,
                Padding=new Thickness(3),Margin=new Thickness(0,8,0,0)};
            group.Children.Add(more);
            return more;
        }

        internal static string SummaryTitle(IList<CaseFile> work,bool blocked)
        {
            if(blocked)return "Lavoro sospeso";
            var first=work[0];
            if(first.Mode==WorkMode.Diagnosis)return "Diagnosi disponibile";
            int confirmed=work.Count(c=>!c.Archived && !c.Superseded && c.Verified && c.Functional);
            int open=work.Count(c=>c.Archived || c.Superseded ||
                (c.Topic=="data" ? c.CopiedFiles==0 || (c.ApplicationExport && !c.RestoreConfirmed) : !c.Verified || !c.Functional));
            if(confirmed>0 && open==0)return "Verifiche concluse";
            if(confirmed>0)return open==1?"Prova confermata · resta un ambito aperto":"Prova confermata · "+open+" ambiti aperti";
            if(work.Count==1 && first.CopiedFiles>0)return "Copia verificata · controlla la selezione";
            if(work.Any(c=>c.Verified && !c.Functional && !c.Archived && !c.Superseded))return "Misure aggiornate · prova la funzione";
            if(work.Count==1 && first.Topic=="storage" && !first.Archived && !first.Superseded && WorkReceipt(first)=="")
                return "Spazio su disco · esito del controllo";
            return work.Any(c=>WorkReceipt(c)!="")?"Esito dell’intervento":"In breve";
        }

        // A recheck can carry a prior observation that ends with the same
        // next step. Retain the timing and finding, show the instruction once.
        // Do not collapse substrings of unrelated or conflicting instructions.
        internal static string SummaryObservation(string note,string next)
        {
            if(String.IsNullOrEmpty(note) || String.IsNullOrEmpty(next))return note;
            if(note==next)return "";
            if(note.StartsWith("Prima dell’intervento · ",StringComparison.Ordinal) &&
                note.EndsWith(". "+next,StringComparison.Ordinal))
                return note.Substring(0,note.Length-next.Length-1);
            return note;
        }

        void RefreshSummary()
        {
            UpdatePhase(active!=null);
            UpdateSuggestion();
            if(summary!=null){Log.Children.Remove(summary);summary=null;}
            if(currentWork.Count==0)return;
            var first=currentWork[0];
            bool auto=first.Mode==WorkMode.Automatic;
            bool diagnosis=first.Mode==WorkMode.Diagnosis;
            if(!auto && !incomplete && !backupPending && !supportWarning && orderNotice=="" && currentWork.Count==1 &&
               first.Topic!="protection" && WorkOrder.View(first,DateTime.UtcNow)=="" && first.CopiedFiles==0)return;
            var content=new StackPanel();
            bool blocked=incomplete || supportWarning || backupPending;
            string title=ScanHeadline()??(IntegritySummary!="" ? IntegritySummary : SummaryTitle(currentWork,blocked));
            content.Children.Add(Label(title,18,blocked?"#91451A":"#086F67",true));
            if(orderNotice.Length>0)content.Children.Add(Label(orderNotice,14,"#91451A",true));
            if(scanHold!=null)content.Children.Add(Label(scanNotice,14,"#91451A",true));
            if(backupPending && restoreRequired==null)content.Children.Add(Label("Copia richiesta ancora da verificare. Manutenzione sospesa.",14,"#91451A",true));
            if(restoreRequired!=null) {
                var test=ControlButton("Ho verificato dati e allegati dopo il ripristino",()=>{
                    if(active!=null || Mode==WorkMode.Diagnosis || restoreRequired==null || supportWarning)return;
                    if((Mode!=WorkMode.Automatic || askChecks) && MessageBox.Show(MainWindow,"Hai ripristinato l’esportazione su un sistema di prova separato e controllato dati e allegati? Conferma soltanto dopo aver eseguito questa prova.",
                        "Prova di ripristino",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
                    restoreRequired.RestoreConfirmed=true;
                    restoreRequired.Activity.Add("Prova di ripristino dell’esportazione confermata dal tecnico.");
                    restoreRequired=null;backupPending=false;Find<CheckBox>("Media").IsChecked=false;
                    orderNotice="Prova di ripristino confermata. Invia il guasto rimanente per eseguire nuovi controlli.";
                    ModeChanged();Prompt.Clear();Prompt.Focus();
                },"Primary");
                test.IsEnabled=Mode!=WorkMode.Diagnosis && !supportWarning;
                test.HorizontalAlignment=HorizontalAlignment.Left;test.Margin=new Thickness(0,8,0,4);content.Children.Add(test);
            }
            if(supportWarning)content.Children.Add(Label("Supporto a rischio. Ferma le prove sull’originale e proteggi i dati.",14,"#91451A",true));
            foreach(var c in currentWork) {
                var line=Label(TopicTitle(c)+(c.Remeasured && !c.Superseded?" · ricontrollato dopo l’intervento":"")+
                    "   /   "+OriginLabel(c),13,"#506576",true);
                line.Margin=new Thickness(0,11,0,5);content.Children.Add(line);
                string next=(c.Topic=="data" && c.CopiedFiles>0) ||
                    (c.Topic=="protection" && c.Find("clam_scan")!=null && !String.IsNullOrEmpty(c.BenchNote)) ? "" : c.Functional ?
                    "Prova confermata dal tecnico." : WorkOrder.Next(c);
                if(!blocked && !c.Superseded && !c.Archived && !c.Verified && !c.Functional &&
                    c.CopiedFiles==0 && WorkReceipt(c)=="" && c.ExecutionLog=="" && c.BenchNote=="") {
                    var brief=NextAction.For(c,!LocalOnly,Mode==WorkMode.Automatic && CanMaintain && currentWork.Count==1).Summary;
                    if(!String.IsNullOrEmpty(brief))next=brief;
                }
                var observation=SummaryObservation(c.BenchNote,next);
                if(!AppendSweep(content,c) && !String.IsNullOrEmpty(observation)) {
                    var note=Label(observation,14,"#264963",true);
                    if(c.Topic=="protection")note.Tag=c;
                    content.Children.Add(note);
                }
                AppendScanFindings(content,c);
                if(c.SystemIntegrity && !c.Archived && !c.Superseded && c.IntegrityGuidance!="" &&
                    c.Requests.Count>0 && c.Requests.Last().Status==200) {
                    var hint=Label("GemRouter · "+c.IntegrityGuidance,14,"#086F67",true);
                    System.Windows.Automation.AutomationProperties.SetAutomationId(hint,"IntegrityAdviceVerified");
                    content.Children.Add(hint);
                }
                if(!String.IsNullOrEmpty(c.Notice))content.Children.Add(Label(c.Notice,13,"#91451A"));
                if(c.CopiedFiles>0)content.Children.Add(Label("Copia verificata con SHA-256 · "+c.CopiedFiles+" file nella selezione. Originali conservati."));
                if(c.ApplicationExport)content.Children.Add(Label(c.RestoreConfirmed ?
                    "Ripristino confermato dal tecnico." : "Ripristino dell’applicazione da verificare separatamente."));
                if(!String.IsNullOrEmpty(next)) {
                    var lead=Label(next,15,"#173E46",true);
                    lead.LineHeight=22;
                    content.Children.Add(lead);
                }
                var comparison=ComparisonPanel(c);
                if(comparison!=null)content.Children.Add(comparison);
                var buttons=new WrapPanel();
                Action<string,Action,bool> action=(titleText,click,primary)=>{
                    var b=ControlButton(titleText,()=>{if(active==null)click();},primary?"Primary":null);
                    System.Windows.Automation.AutomationProperties.SetName(b,titleText+" · "+TopicTitle(c));
                    b.Margin=new Thickness(0,7,8,0);b.Padding=new Thickness(11,7,11,7);buttons.Children.Add(b);
                };
                var view=WorkOrder.View(c,DateTime.UtcNow);
                if(c.Topic=="protection" && !supportWarning && !c.Archived && !c.Superseded && ClamScanner.Available) {
                    action("Scansione completa · unità fisse",()=>ScanSelected(c,2),true);
#if !KERNAID_DIAGNOSIS_ONLY
                    if(FolderIsolation(c))content.Children.Add(Label("Cartella · "+FolderNotice(true,AskChecks),13,"#91451A",true));
                    action("Cartella",()=>ScanSelected(c,1),false);
#endif
                    action("Singolo file",()=>ScanSelected(c),false);
                }
#if !KERNAID_DIAGNOSIS_ONLY
                if(c.Topic=="protection" && MaintenanceLink.Included)
                    action("Quarantena · verifica e ripristina",OpenQuarantine,false);
#endif
                if(CanReviewIntegrity(c)) {
                    var review=new WorkOrder(c.Question,c.Mode,"",false);
                    action(BenchPolicy.IntegrityCaption(BenchPolicy.IntegrityView(review))+" (admin)",
                        async ()=>await ReviewIntegrity(c,review,false),true);
                    if(BenchPolicy.IntegrityView(review)=="integrity_both")
                        System.Windows.Automation.AutomationProperties.SetAutomationId(buttons.Children[buttons.Children.Count-1],"IntegrityReviewBoth");
                    buttons.ToolTip="Apre solo il piano. Prima di correggere un danno serve una nuova immagine su un disco dedicato.";
                }
                if(!blocked && CanMaintain && view!="" && !(LocalOnly && view=="online")) {
                    string caption=Execution.Caption(view);
                    action("Manutenzione · "+caption+" (admin)",()=>OpenMaintenance(c,view),true);
                    buttons.ToolTip="Apre la verifica sul PC di prova come amministratore. Ogni modifica richiede il piano approvato.";
                }
                if(!LocalOnly && !blocked && !diagnosis && Mode!=WorkMode.Diagnosis && !MediaSelected && c.Topic=="drivers" && c.Find("driver_online")==null)
                    action("Cerca driver online",()=>Begin(c.Question,true,false,c),false);
                if(!blocked && !c.Functional && !Triage.Advisory(c.Topic) && c.CopiedFiles==0)
                    action(WorkOrder.RepeatCaption,()=>Begin(c.Question,false,false,c),false);
                if(CanConfirm(c))
                    action("Ho riprovato e il problema è risolto",()=>ConfirmFunction(c),true);
                if(!blocked && CanMaintain && HasUndo(c)) {
                    // This opens the ordinary consented, unbound History
                    // window. Neither the chat nor the case selects an undo.
                    action("Registro e ripristino (admin)",()=>{
                        if(currentWork.Contains(c) && HasUndo(c))OpenMaintenance();
                        else MessageBox.Show(MainWindow,"Misura scaduta. Apri Manutenzione e controlla la scheda Ripristino.","KernAid");
                    },false);
                    content.Children.Add(Label("Per annullare la modifica apri il registro e verifica componente e orario prima del ripristino.",13,"#506576"));
                }
                if(buttons.Children.Count>0)content.Children.Add(buttons);
                if(auto && !c.Superseded && !c.Functional && !c.Verified && !String.IsNullOrWhiteSpace(c.Reply) && c.Reply!=next) {
                    var details=new Expander{Header=Label(c.Consulted?"Analisi e verifiche con GemRouter":"Dettagli della diagnosi locale",14,"#245F65",true),
                        IsExpanded=c.Consulted && !blocked && currentWork.Count==1,Content=ReplyBody(c.Reply),Margin=new Thickness(0,11,0,4)};
                    content.Children.Add(details);
                }
            }
            var reports=new WrapPanel{Margin=new Thickness(0,10,0,0)};
            reports.Children.Add(ControlButton("Rapporto tecnico",()=>{if(active==null)Export(false);}));
            reports.Children.Add(ControlButton("Rapporto cliente",()=>{if(active==null)Export(true);}));
            reports.Children.Add(ControlButton("Salva pratica",SavePractice));
            foreach(Button b in reports.Children){b.Margin=new Thickness(0,4,8,0);b.Padding=new Thickness(12,7,12,7);}
            content.Children.Add(reports);
            summary=new Border{Child=content,Background=Ink("#FFFFFF"),BorderBrush=Ink("#CBDFDC"),BorderThickness=new Thickness(1),
                CornerRadius=new CornerRadius(14),Padding=new Thickness(18,16,18,16),Margin=new Thickness(0,4,0,16)};
            Log.Children.Add(summary);
        }

        // The last measured topic in a paired job is Search. The final,
        // independent print reading belongs to the same job. Only this
        // reading, never an old card or archive, can confirm actual output.
        internal static CaseFile LatestForTest(CaseFile c,IList<CaseFile> work,CaseFile last,DateTime now)
        {
            if(c==null || last==null || c==last || work.Count!=2 || !work.Contains(c) || !work.Contains(last) ||
                c.Topic!="print" || last.Topic!="performance" || !c.Remeasured || !c.Verified ||
                c.CaseId!=last.CaseId || c.Question!=last.Question || c.ObservedUtc<last.ObservedUtc ||
                !VerifiedStart(c,now) || !VerifiedStart(last,now) || !ServicePair.Requested(c.Question))return last;
            return c;
        }

        bool CanConfirm(CaseFile c)
        {
            return c!=null && c==LatestForTest(c,currentWork,Last,DateTime.UtcNow) && c.Verified && !c.Functional && !c.Archived && !c.Superseded &&
                !incomplete && !supportWarning && !backupPending && restoreRequired==null && !currentWork.Any(x=>x.MediaWarning);
        }

        bool ConfirmFunction(CaseFile c)
        {
            if(active!=null || !CanConfirm(c))return false;
            if((Mode!=WorkMode.Automatic || askChecks) && MessageBox.Show(MainWindow,"Hai ripetuto l’operazione segnalata nelle stesse condizioni e verificato che il difetto è scomparso?","Conferma del tecnico",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return false;
            var now=DateTime.UtcNow;
            if(!Harness.Confirm(c,LatestForTest(c,currentWork,Last,now),now)) {
                MessageBox.Show(MainWindow,"Ripeti il controllo. Occorre l’ultima misurazione, eseguita da meno di 15 minuti.","KernAid");return false;
            }
            RefreshSummary();return true;
        }

        bool AllowUpdateSearch()
        {
            if(LocalOnly)return false;
            if(!askChecks)return true;
            return MessageBox.Show(MainWindow,"Windows contatterà il servizio Windows Update configurato su questo PC per cercare driver compatibili. Il servizio può aggiornare i dati locali della ricerca. La ricerca non scarica né installa pacchetti. Un eventuale intervento richiede un piano separato.\n\nAvviare la ricerca?","Ricerca driver online",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes;
        }

        async Task RunActions(Execution execution,CancellationToken cancel)
        {
            var steps=new StackPanel();
            CaseFile inspected=null;
            CaseFile updated=null;
            MaintenanceLink.Handoff handoff=null;
            try {
                updated=await execution.Run(currentWork,()=>!closing && Mode==WorkMode.Automatic && CanMaintain && restoreRequired==null,
                    async (target,view)=>{
                        inspected=target;
#if KERNAID_CHAT_TRIAL
                        handoff=await MaintenanceLink.OpenReview(MainWindow,view,true);
#else
                        Func<bool> current=()=>!closing && !cancel.IsCancellationRequested && active!=null &&
                            active.Token==cancel && !askChecks && Mode==WorkMode.Automatic && CanMaintain &&
                            restoreRequired==null && execution.CanCommit(target,currentWork,view,DateTime.UtcNow);
                        if(askChecks)
                            handoff=await MaintenanceLink.OpenReview(MainWindow,view,true);
                        else if(current()) {
                            target.Activity.Add("Full Auto · "+Execution.Caption(view)+" · richiesta del tecnico e requisiti locali verificati.");
                            handoff=await MaintenanceLink.ApplyAutomatic(view,current,cancel);
                        } else {
                            handoff=new MaintenanceLink.Handoff(note:view=="online" || view=="drivers" ?
                                "Offerta rilevata. Il driver richiede verifica di compatibilità e licenza in Manutenzione. Nessuna installazione automatica." :
                                "Controllo concluso. Per intervenire chiedi esplicitamente la riparazione del componente interessato.");
                        }
#endif
                        // This must happen before any asynchronous recheck can be
                        // cancelled, time out or fail to read the new state.
                        if(handoff.Invalidate)InvalidateReadings();
                        return handoff;
                    },before=>Task.Run(()=>{
                        var probe=new Agent {RepeatTopic=before.Topic,Web=false,CurrentQuestionOnly=true};
                        probe.Progress=s=>UI(()=>Text("State").Text="Nuova misura · "+s);
                        return probe.Measure(before.Question,before,cancel);
                    },cancel),progress=>{
                        if(closing)return;
                        if(!Log.Children.Contains(steps))Log.Children.Add(steps);
                        steps.Children.Clear();
                        foreach(var item in progress.plan) {
                            var icon=item.status=="completed"?"✓  ":item.status=="in_progress"?"›  ":"·  ";
                            steps.Children.Add(Label(icon+item.step,14,item.status=="pending"?"#566C72":"#086F67",item.status=="in_progress"));
                        }
                        Text("State").Text=progress.explanation;
                        if(inspected!=null)orderNotice=progress.explanation;
                        EndScroll();
                    },cancel);
                if(closing)return;
                if(inspected==null) {
                    if(CanMaintain) {
                        var now=DateTime.UtcNow;
                        if(ServicePair.Offer(currentWork,Last,now)) {
                            orderNotice+=(orderNotice==""?"":"\n")+ServicePair.Finding;
                            return;
                        }
                        foreach(var item in currentWork) {
                            string why=execution.Blocker(item,currentWork,now);
                            if(why=="")continue;
                            item.Activity.Add("Intervento non avviato · "+why);
                            orderNotice+=(orderNotice==""?"":"\n")+why;
                        }
                    }
                    return;
                }
                if(updated!=null) {
                    if(handoff.Matched && WorkOrder.Fresh(updated,DateTime.UtcNow)) {
                        foreach(var prior in currentWork.ToArray()) {
                            if(closing || supportWarning)break;
                            if(prior==inspected || prior.CopiedFiles>0 || prior.Topic=="data" || Triage.Advisory(prior.Topic))continue;
                            try {
                                var probe=new Agent {Web=false,Progress=s=>UI(()=>Text("State").Text=
                                    "Ricontrollo "+TopicTitle(prior)+" · "+s)};
                                var sample=await Task.Run(()=>Execution.Revisit(prior,inspected,updated,probe,cancel),cancel);
                                if(closing)return;
                                AddMeasurement(prior,sample);
                                if(!sample.Remeasured) {
                                    incomplete=true;
                                    orderNotice+=" Ricontrollo di "+TopicTitle(prior)+" inconcludente. "+IncompleteReadings(sample);
                                }
                            } catch {
                                incomplete=true;
                                orderNotice+=" Ricontrollo di "+TopicTitle(prior)+" incompleto. La misura precedente non è più valida.";
                                break;
                            }
                        }
                    }
#if KERNAID_CHAT_TRIAL
                    string trial=TrialChat.Complete(inspected,updated);
                    orderNotice=incomplete?trial+" "+orderNotice:trial;
#endif
                    AddMeasurement(inspected,updated);
                    Last=updated;
                }
            } catch {
                if(inspected==null || (handoff!=null && !handoff.Invalidate))throw;
                // A failed measurement cannot erase the preceding maintenance
                // receipt or turn pre-intervention observations back into facts.
                InvalidateReadings();
                incomplete=true;
                orderNotice=InterruptedReview(handoff);
                inspected.ExecutionLog=orderNotice;
                inspected.Activity.Add(orderNotice);
            } finally {
#if KERNAID_CHAT_TRIAL
                TrialChat.Close();
#endif
                Log.Children.Remove(steps);
            }
            RefreshReplies();
        }

        void AddMeasurement(CaseFile previous,CaseFile updated)
        {
            KeepOpinion(previous,updated);
            if(previous.BenchNote!="" && updated.BenchNote=="") {
                updated.BenchNote="Prima dell’intervento · "+previous.BenchNote;
                updated.Activity.Add(updated.BenchNote);
            }
            RememberComparison(previous,updated);
            currentWork[currentWork.IndexOf(previous)]=updated;
            cases.Add(updated);
            if(cases.Count>10)cases.RemoveAt(0);
            supportWarning|=updated.MediaWarning;
            var group=new StackPanel {Tag=updated,Margin=new Thickness(0,12,0,8)};
            group.Children.Add(Label("Nuova misura · "+TopicTitle(updated),16,"#173E46",true));
            turns.Add(group);Log.Children.Add(group);Present(group,updated);
            if(turns.Count>10){Log.Children.Remove(turns[0]);turns.RemoveAt(0);}
        }

        internal static string InterruptedReview(MaintenanceLink.Handoff handoff)
        {
            string result=handoff==null || handoff.Uncertain || handoff.Result=="" ?
                "Esito di Manutenzione non ricevuto." :
                (handoff.Matched?"Manutenzione · ":"Esito non attribuito al dispositivo · ")+CaseArchive.Receipt(handoff.Result);
            return result+" Verifica interrotta. Apri KernAid.Maintenance.exe dalla stessa cartella, controlla Registro e ripristino e ripeti la diagnosi.";
        }

        async void Begin(string question, bool online, bool shortcut, CaseFile origin=null,bool recheck=false)
        {
            if(active!=null || closing)return;
            if(restoreRequired!=null && Mode!=WorkMode.Diagnosis) {
                if(summary!=null)ShowReply(summary);
                return;
            }
            if(origin!=null && MediaSelected){Prompt.Text=origin.Question;Prompt.Focus();return;}
            if(online && (Mode==WorkMode.Diagnosis || origin==null || origin.Topic!="drivers" || backupPending || supportWarning))return;
            if(online && (LocalOnly || Agent.Sensitive(question)))return;
            bool media=MediaSelected;
            var reference=Mode==WorkMode.Automatic && !shortcut && !online && !recheck && origin==null &&
                !media && !incomplete && !backupPending && !supportWarning && restoreRequired==null ?
                WorkOrder.Continuation(question,currentWork,Last,DateTime.UtcNow) : null;
            string scoped=WorkOrder.WithContext(question,reference);
            var order=new WorkOrder(scoped,Mode,shortcut || Last==null?"":Last.Topic,media,origin==null?null:origin.Topic);
#if KERNAID_INTEGRITY_PRIVATE
            if(controlledSession){
                CaptureControllerRequest(order,!shortcut && !recheck && !online && origin==null && reference==null &&
                    !media && !incomplete && !backupPending && !supportWarning && restoreRequired==null && currentWork.Count==0);
                return;
            }
#endif
            var execution=new Execution(order,!shortcut && origin==null && !recheck && !online);
            bool freshRequest=!shortcut && !recheck && !online && origin==null && reference==null && !media &&
                !incomplete && !backupPending && !supportWarning && restoreRequired==null && scanHold==null &&
                question==order.Question && Prompt.Text.Trim()==question;
            bool retain=origin!=null && currentWork.Contains(origin) && order.Mode==origin.Mode && !incomplete;
            if(!retain){currentWork.Clear();incomplete=false;orderNotice="";}
            if(summary!=null){Log.Children.Remove(summary);summary=null;}
            if(order.Backup)backupPending=true;
            if(!shortcut && Prompt.Text.Trim()==question)Prompt.Clear();
            Find<StackPanel>("Welcome").Visibility=Visibility.Collapsed;
            Log.Visibility=Visibility.Visible;
            var cts=active=new CancellationTokenSource();
            var token=cts.Token;
            Text("State").Text="Preparo i controlli…";Wait(true);
            FrameworkElement reply=null;
            Panel group=null;
            try {
                var policy=sharing;
                bool permitNetwork=!recheck && !LocalOnly && !Agent.Sensitive(question) && !Agent.Sensitive(order.Question);
                bool useAI=permitNetwork && Find<CheckBox>("AI").IsChecked==true && Ready &&
                    (origin==null || (origin.Consulted && !origin.Archived));
                bool imageRequired=BenchPolicy.NeedsImage(order.Question);
                bool consultIntegrity=imageRequired && useAI && freshRequest && IntegrityConsult.Eligible(order);
                if(imageRequired){incomplete=true;orderNotice=BenchPolicy.IntegrityBarrier(order);useAI=false;}
                bool localFirst=false;
                if(!shortcut && !recheck && origin==null && order.Automatic && !order.Backup &&
                    (BenchPolicy.ConnectionIntent(order.Question,"network") || BenchPolicy.ConnectionIntent(order.Question,"updates"))) {
                    var state=await Task.Run(()=>Workers.Run("connectivity",false,token),token);
                    token.ThrowIfCancellationRequested();
                    if(state.Comparable && (state.SafeFacts.Split(' ').Contains("nic_disabled=1") ||
                        (order.Topics.Contains("updates") && state.SafeFacts.Split(' ').Contains("proxy_stale=1")))) {
                        localFirst=true;useAI=false;
                        orderNotice="Anomalia di rete locale. Verifico prima la configurazione sul PC. Dopo la correzione ripeti la prova online.";
                    }
                }
                permitNetwork=permitNetwork && !localFirst && !imageRequired;
                if(useAI && !order.Review(order.Question,x=>Consent(x,order),policy)) {
                    useAI=false;permitNetwork=false;
                    orderNotice="Richiesta mantenuta sul PC. Nessun invio.";
                }
                if(online && (!permitNetwork || !AllowUpdateSearch()))online=false;
                Evidence initialNet=null, initialQuery=null, queryResult=null;
                if(permitNetwork && !shortcut && !recheck && origin==null && !backupPending && !supportWarning &&
                    !localFirst && BenchPolicy.MayProbe(order) &&
                    (!askChecks || MessageBox.Show(MainWindow,"Vuoi provare la ricerca software di Windows Update? Windows contatterà il servizio configurato sul PC e potrà aggiornare la cache locale. Nessuna installazione o modifica dei criteri.\n\nSe la rete è assente e la ricerca fallisce, riproverò una volta se la stessa scheda torna connessa durante la diagnosi.",
                        "Verifica Windows Update",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes)) {
                    initialNet=await Task.Run(()=>Workers.Run("network",false,token),token);
                    initialQuery=await CollectSoftware(token);
                    token.ThrowIfCancellationRequested();
                }
                var routing=new List<Model.Trace>();
                string planning="";
                if(useAI && !shortcut && origin==null && !order.Topics.Any(Triage.Advisory)) {
                    Text("State").Text="GemRouter interpreta la richiesta e propone i controlli…";
                    try {
                        using(var limit=CancellationTokenSource.CreateLinkedTokenSource(token)) {
                            limit.CancelAfter(TimeSpan.FromSeconds(35));
                            var raw=await Task.Run(()=>Model.PlanWork(order.Question,manual,limit.Token,routing.Add),limit.Token);
                            limit.Token.ThrowIfCancellationRequested();
                            order.Adopt(WorkProposal.Parse(raw));
                            if(order.Backup)backupPending=true;
                            planning="Proposta AI verificata · "+DraftTitles(order);
                            if(order.Proposal.Kind=="extensions")planning+=" · "+String.Join(" ",order.Proposal.Extensions);
                            if(!order.Backup && order.Proposal.Clarification!="") {
                                incomplete=true;orderNotice="Serve un chiarimento. Specifica il sintomo e la priorità, poi invia di nuovo il lavoro.";
                            }
                        }
                    } catch(FormatException error) {
                        var issue=error as WorkProposal.Invalid;
                        planning="Piano AI scartato per "+(issue==null?"dati non validi":issue.Reason)+
                            ". Uso gli ambiti scelti sul PC · "+DraftTitles(order)+".";
                    }
                      catch(ModelException) {planning="GemRouter non disponibile. Uso i controlli locali.";useAI=false;}
                      catch(OperationCanceledException) {token.ThrowIfCancellationRequested();planning="Pianificazione scaduta. Proseguo in locale.";useAI=false;}
                    if(order.Proposal==null)orderNotice=planning;
                }
                if(initialQuery!=null) {
                    Evidence retry=null;
                    if(initialQuery.Status!="ok" && BenchPolicy.LostLink(initialNet) && order.Topics.Contains("updates") && !order.Backup) {
                        var currentNet=await Task.Run(()=>Workers.Run("network",false,token),token);
                        if(BenchPolicy.CanRetry(initialNet,currentNet,initialQuery))retry=await CollectSoftware(token);
                    }
                    queryResult=BenchPolicy.SearchResult(initialNet,initialQuery,retry);
                    if(!order.Topics.Contains("updates"))orderNotice+=" "+queryResult.Summary;
                }
                for(int index=0;index<order.Topics.Length;index++) {
                    token.ThrowIfCancellationRequested();
                    string requested=order.Topics[index];
                    string subject=RequestTitle(requested,order.Question);
                    var previous=cases.LastOrDefault(x=>x.Topic==requested);
                    string prefix=order.Topics.Length==1?"":(index+1)+" / "+order.Topics.Length+"   ·   ";
                    group=new StackPanel { Margin=new Thickness(0,12,0,8) };
                    turns.Add(group);Log.Children.Add(group);
                    if(turns.Count>10){ Log.Children.Remove(turns[0]); turns.RemoveAt(0); }
                    if(index==0) {
                        var bubble=Label(recheck?"Verifica dopo Manutenzione · "+subject:
                            reference==null?order.Question:question,16,"#173E46",true);
                        group.Children.Add(new Border { Background=Ink("#DAF4EF"),CornerRadius=new CornerRadius(14,14,2,14),
                            HorizontalAlignment=HorizontalAlignment.Right,MaxWidth=620,Padding=new Thickness(16,12,16,12),Child=bubble });
                        if(planning.Length>0)group.Children.Add(Label(planning,13,"#345477"));
                        if(reference!=null)group.Children.Add(Label("Riprendo "+reference.Caption+
                            " dalla diagnosi precedente. Verifico di nuovo il guasto prima di intervenire.",14,"#086F67"));
                    }
                    var heading=Label(prefix+subject+"   /   "+DateTime.Now.ToString("HH:mm"),13,"#547184",true);
                    heading.Margin=new Thickness(2,12,0,6);group.Children.Add(heading);
                    Text("Section").Text=prefix+subject;EndScroll();
                    bool search=permitNetwork && (online || (CanMaintain && execution.Search(requested,AllowUpdateSearch)));
                    var agent=new Agent { Web=permitNetwork && Find<CheckBox>("Web").IsChecked==true, Online=search,
                        RepeatTopic=requested, Team=true, CurrentQuestionOnly=true,
                        Investigation=Find<CheckBox>("Plan").IsChecked==true };
                    if(requested=="updates")agent.AuthorizedQuery=queryResult;
                    var requests=index==0?routing:new List<Model.Trace>();
                    if(useAI && !(order.Backup && requested=="data" && order.Proposal!=null)) {
                        agent.Ask=(s,t)=>Model.Complete(s,manual,t,trace=>{lock(requests)requests.Add(trace);});
                        agent.Approve=s=>{bool ok=false;UI(()=>{ if(!token.IsCancellationRequested)
                            ok=order.Review(s,x=>Consent(x,order),policy); });return ok;};
                    }
                    agent.Progress=s=>UI(()=>{Text("State").Text=prefix+s;Text("State").ToolTip=s;});
                    Panel evidence=group;
                    if(order.Automatic) {
                        evidence=new StackPanel();
                        group.Children.Add(new Expander{Header="Controlli sul PC",Content=evidence,IsExpanded=false});
                    }
                    agent.Collected=(e,ms,m)=>UI(()=>{evidence.Children.Add(ResultRow(e,ms,m));EndScroll();});
                    var result=await Task.Run(()=>agent.Run(order.Question,previous,token),token);
                    if(closing)return;
                    token.ThrowIfCancellationRequested();
                    if(Last!=null)result.CaseId=Last.CaseId;
                    result.Mode=order.Mode;
                    if(consultIntegrity && !closing && result.SystemIntegrity) {
                        string input=IntegrityConsult.Input(order,result);
                        if(input!="" && order.Review(input,x=>Consent(x,order),policy)) {
                            Text("State").Text="GemRouter verifica le precauzioni per questo intervento…";
                            try {
                                using(var limit=CancellationTokenSource.CreateLinkedTokenSource(token)){
                                    limit.CancelAfter(TimeSpan.FromSeconds(60));
                                    string raw=await Task.Run(()=>Model.Complete(input,manual,limit.Token,
                                        t=>{lock(requests)requests.Add(t);}),limit.Token);
                                    limit.Token.ThrowIfCancellationRequested();
                                    if(requests.Count>0 && requests.Last().Status==200)
                                        result.IntegrityGuidance=IntegrityConsult.Interpret(raw,order);
                                }
                            } catch(ModelException) {result.IntegrityGuidance="";}
                              catch(OperationCanceledException) {token.ThrowIfCancellationRequested();}
                            if(closing)return;
                            token.ThrowIfCancellationRequested();
                            if(result.IntegrityGuidance=="")result.Notice="Consulto non convalidato. Restano disponibili le verifiche locali.";
                            else result.Activity.Add("GemRouter · "+result.IntegrityGuidance);
                        }
                    }
                    if(planning.Length>0)result.Activity.Add(planning);
                    result.Requests.AddRange(requests);
                    result.Activity.Add("Modalità · "+Text("StatusBadge").Text);
                    if(order.Automatic && origin==null && !shortcut && !incomplete && !supportWarning &&
                        !backupPending && Execution.NeedsSample(result)) {
                        var before=result;
                        var probe=new Agent {Web=agent.Web && requested=="network",Progress=agent.Progress,Collected=agent.Collected};
                        result=await Task.Run(()=>Execution.SampleAgain(before,order.Question,probe,token),token);
                        KeepOpinion(before,result);
                        token.ThrowIfCancellationRequested();
                        if(closing)return;
                        cases.Add(before);
                        if(cases.Count>10)cases.RemoveAt(0);
                        if(before.Consulted)result.Activity.Add("Il parere AI si riferiva alla prima misura. Nuove letture confrontate localmente.");
                    }
                    Last=result;cases.Add(result);group.Tag=result;
                    if(cases.Count>10)cases.RemoveAt(0);
                    if(retain) {
                        if(recheck)KeepOpinion(origin,result);
                        if(origin==previous)RememberComparison(origin,result);
                        currentWork[currentWork.IndexOf(origin)]=result;
                    }
                    else currentWork.Add(result);
                    reply=Present(group,result);
                    if(result.MediaWarning) {supportWarning=true;if(order.Backup)Prompt.Text=question;break;}
                    if(requested=="data" && order.Backup) {
                        if(Mode==WorkMode.Diagnosis || !MaintenanceLink.Included) {
                            orderNotice="Per copiare i dati scegli Assistita o Automatica nella versione con Manutenzione e invia di nuovo il lavoro.";
                            Prompt.Text=question;
                        } else {
                            if(supportWarning || !await CopySelection(result,order,token)) {
                                if(result.ApplicationExport && !result.RestoreConfirmed) {
                                    restoreRequired=result;
                                    group.Children.RemoveAt(group.Children.Count-1);
                                    reply=Present(group,result);
                                }
                                Prompt.Text=question;
                                break;
                            }
                            backupPending=false;
                            Find<CheckBox>("Media").IsChecked=false;
                            group.Children.RemoveAt(group.Children.Count-1);
                            reply=Present(group,result);
                        }
                    }
                }
                if(order.Limited){incomplete=true;orderNotice+=" Controllati i primi quattro ambiti. Invia separatamente gli altri problemi.";}
                if(imageRequired && !closing && currentWork.Count==1 && Last==currentWork[0] && Last.SystemIntegrity) {
                    token.ThrowIfCancellationRequested();
                    Last.IntegrityHeadline=!CanReviewIntegrity(Last) ? "Dati locali · nessuna modifica" :
                        !Execution.HealthyMedia(Last) ? "Stato dei dischi da verificare" : "Piano da verificare in Manutenzione";
                    if(freshRequest && order.Automatic)await ReviewIntegrity(Last,order,true);
                }
                if(!closing && !incomplete && order.Automatic) {
                    await RunActions(execution,token);
                    token.ThrowIfCancellationRequested();
                    if(!closing && CanMaintain && !shortcut && !recheck && origin==null &&
                        (Execution.CanReplanConnection(order,currentWork,Last,DateTime.UtcNow) ||
                         ServicePair.CanContinue(order,currentWork,Last,DateTime.UtcNow))) {
                        await RunActions(new Execution(order,true),token);
                        if(!closing && !incomplete && !supportWarning && ServicePair.Requested(order.Question) &&
                           currentWork.Count==2 && currentWork.All(c=>c.Verified && VerifiedStart(c,DateTime.UtcNow)) &&
                           currentWork.Any(c=>c.Topic=="print") && currentWork.Any(c=>c.Topic=="performance"))
                            orderNotice="Ho riattivato stampa e ricerca. Prova a stampare una pagina e a cercare un file noto.";
                    }
                    else if(!closing && CanMaintain && ServicePair.Requested(order.Question) &&
                        currentWork.Any(c=>c.Topic=="performance" && c.Remeasured && Harness.ServiceState(c)==0)) {
                        orderNotice+=" Windows Search è ancora fermo. Verifica lo stato dello spooler e la coda, poi ripeti il controllo di Windows Search.";
                        RefreshSummary();
                    }
                }
            } catch(OperationCanceledException) {
                incomplete=true;
                orderNotice+=(orderNotice==""?"":"\n")+"Lavoro interrotto. I risultati parziali restano consultabili.";
            } catch {
                incomplete=true;
                orderNotice+=(orderNotice==""?"":"\n")+"Analisi incompleta. Ripeti i controlli in modalità locale.";
            } finally {
                active=null;cts.Dispose();
                if(!closing) {
                    if(incomplete && currentWork.Count==0) {
                        (group??Log).Children.Add(Label(orderNotice,14,"#934923",true));Prompt.Text=question;
                    }
                    Wait(false);ModeChanged();
                    if(summary!=null)ShowReply(summary);else if(reply!=null)ShowReply(reply);else EndScroll();
                }
            }
        }
    }
}
