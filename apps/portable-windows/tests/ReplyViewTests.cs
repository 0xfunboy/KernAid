using System;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace KernAid.Portable
{
    // Compiled into the QA executable only. No worker, network or elevated
    // process is launched by these tests, including during Tab acceptance.
    internal sealed partial class Desktop
    {
        static void UserFlow(bool valid,[System.Runtime.CompilerServices.CallerLineNumber]int line=0)
        {
            if(!valid) {
                OfflineWindowTests.ReplyFailure=line;
                throw new InvalidOperationException("Reply interaction at "+line);
            }
        }

#if !KERNAID_DIAGNOSIS_ONLY
        void CheckIsolationFlow(CaseFile av)
        {
            const string first=@"C:\Users\Cliente\Downloads\Fatture à\prova.pdf";
            const string other=@"C:\Users\Cliente\Downloads\demo.exe";
            var targets=new[]{first,other};
            UserFlow(LocalFolderName(first) && LocalFolderName(@"D:\") && LocalFolderName(@"D:\Report mensile\"));
            foreach(var bad in new[]{null,"","fixture",@"\\server\share",@"\\?\C:\file",@"C:relative",@"C:\folder\..\Windows",
                    @"C:\file:second", "C:\\file\nspoof", "C:\\file\u202Eexe.pdf", @"C:\folder\.*"})
                UserFlow(!LocalFolderName(bad));
            UserFlow(FolderIsolation(av)==MaintenanceLink.Included && AllowRestore()==MaintenanceLink.Included);
            UserFlow(FolderNotice(true,false).Contains("automaticamente") && FolderNotice(true,true).Contains("conferma") &&
                FolderNotice(false,false).Contains("sola lettura"));
            foreach(var mode in new[]{WorkMode.Diagnosis,WorkMode.Assisted}) {
                av.Mode=mode;UserFlow(!FolderIsolation(av));av.Mode=WorkMode.Automatic;
                Find<RadioButton>(mode==WorkMode.Diagnosis?"Diagnose":"Assist").IsChecked=true;
                UserFlow(!FolderIsolation(av) && (mode!=WorkMode.Diagnosis || !AllowRestore()));
                Find<RadioButton>("Auto").IsChecked=true;
            }
            av.Archived=true;UserFlow(!FolderIsolation(av));av.Archived=false;
            av.Superseded=true;UserFlow(!FolderIsolation(av));av.Superseded=false;
            backupPending=true;UserFlow(!FolderIsolation(av) && !AllowRestore());backupPending=false;
            supportWarning=true;UserFlow(!FolderIsolation(av) && !AllowRestore());supportWarning=false;
            incomplete=true;UserFlow(!FolderIsolation(av) && !AllowRestore());incomplete=false;
            var found=new ClamResult {Status="detected",Scanned=5,Roots=1,Detected=2,Partial=false,LocalFindings=first};
            UserFlow(VerifiedSelection(found,targets) && !VerifiedSelection(found,new[]{first,first.ToLowerInvariant()}) &&
                !VerifiedSelection(found,new[]{first}) && !VerifiedSelection(found,new[]{first,(string)null}));
            found.Partial=true;UserFlow(!VerifiedSelection(found,targets));found.Partial=false;
            found.Skipped=1;UserFlow(!VerifiedSelection(found,targets));found.Skipped=0;
            found.Roots=2;UserFlow(!VerifiedSelection(found,targets));found.Roots=1;
            found.Status="cancelled";UserFlow(!VerifiedSelection(found,targets));found.Status="detected";
            var record=new IsolationOutcome();
            UserFlow(record.Accept("Isolated",true) && !record.Accept("Conflict",false));
            var evidence=BenchPolicy.ScanResult(found,record.Describe(found.Detected));
            var view=SweepCard(found,evidence.Summary,evidence.Details);
            UserFlow(view.Children.OfType<TextBlock>().Any(x=>x.Text.Contains("Isolati 1 · Saltati 0 · Da verificare 1")) &&
                !(evidence.Summary+evidence.Details+evidence.SafeFacts).Contains("Cliente") &&
                !view.Children.OfType<TextBlock>().Any(x=>x.Text.Contains("Cliente")));
            var refused=new IsolationOutcome();
            UserFlow(!refused.Accept("Blocked",false) && refused.Describe(2).Contains("Isolati 0 · Saltati 2"));
            var unverified=new IsolationOutcome();
            UserFlow(!unverified.Accept("Isolated",false) && unverified.Uncertain==1 && unverified.Isolated==0);
            var receipt=new ClamQuarantine.Receipt{Id="local",State="Isolated",OriginalPath=first,CanRestore=true};
            UserFlow(RestoreTarget(receipt));
            receipt.State="Pending";UserFlow(RestoreTarget(receipt));
            receipt.State="Conflict";UserFlow(!RestoreTarget(receipt));
            receipt.State="Isolated";receipt.CanRestore=false;UserFlow(!RestoreTarget(receipt));
            // Repeat the live flow. A clean rescan after moving the file
            // replaces the warning evidence but must not hide manual recovery.
            var isolated=new IsolationOutcome();
            UserFlow(isolated.Accept("Isolated",true) && isolated.Accept("Isolated",true));
            RecordScan(av,found,1,isolated);
            UserFlow(!FolderIsolation(av) && AllowRestore()==MaintenanceLink.Included && !CanMaintain &&
                av.Find("clam_scan").Status=="warning" && scanNotice.Contains("erano in quarantena"));
            RefreshSummary();
            var displayed=(StackPanel)summary.Child;
            UserFlow(Text("Phase").Text=="MANUTENZIONE SOSPESA" &&
                ((TextBlock)displayed.Children[0]).Text=="Scansione conclusa · verifica la quarantena");
            var buttons=displayed.Children.OfType<WrapPanel>().SelectMany(p=>p.Children.OfType<Button>()).ToArray();
            var findings=displayed.Children.OfType<Expander>().Single();
            findings.IsExpanded=true;
            ShowScanProgress(av);
            UserFlow(Text("Phase").Text=="SCANSIONE IN CORSO" && !findings.IsExpanded &&
                findings.Header.ToString().Contains("precedente") && !CanMaintain &&
                buttons.SequenceEqual(displayed.Children.OfType<WrapPanel>().SelectMany(p=>p.Children.OfType<Button>())));
            var clean=new ClamResult {Status="clean",Scanned=3,Roots=1,Partial=false,Summary="Nessun rilevamento."};
            RecordScan(av,clean,1,null);
            RefreshSummary();
            UserFlow(av.Items.Count(e=>e.Id=="clam_scan")==1 && av.Find("clam_scan").Status=="ok" &&
                !CanMaintain && !FolderIsolation(av) && AllowRestore()==MaintenanceLink.Included &&
                ScanHeadline()=="Rilevamento precedente da verificare" &&
                ((StackPanel)summary.Child).Children.OfType<TextBlock>().Any(x=>x.Text.Contains("rilevamento precedente")));
            av.Archived=true;UserFlow(!AllowRestore());av.Archived=false;
            av.Superseded=true;UserFlow(!AllowRestore());av.Superseded=false;
            backupPending=true;UserFlow(!AllowRestore());backupPending=false;
            supportWarning=true;UserFlow(!AllowRestore());supportWarning=false;
            Find<RadioButton>("Diagnose").IsChecked=true;UserFlow(!AllowRestore());
            Find<RadioButton>("Auto").IsChecked=true;
            found.Partial=true;
            RecordScan(av,found,1,isolated);
            UserFlow(ScanHeadline()=="Rilevamenti da verificare" && scanNotice.Contains("Non aprire") && !CanMaintain);
            found.Partial=false;
            RecordScan(av,found,1,record);
            UserFlow(ScanHeadline()=="Rilevamenti da verificare" && !CanMaintain);
            incomplete=true;orderNotice=BenchPolicy.Barrier;
            UserFlow(!AllowRestore());
            RecordScan(av,found,1,record);
            UserFlow(!AllowRestore() && !CanMaintain && orderNotice==BenchPolicy.Barrier && ScanHeadline()==null &&
                scanNotice.Contains("Non aprire") && !scanNotice.Contains("erano in quarantena"));
            incomplete=false;orderNotice="";
            UserFlow(scanHold==null && scanNotice=="" && FolderIsolation(av)==MaintenanceLink.Included);
            av.Items.RemoveAll(e=>e.Id=="clam_scan");av.BenchNote="";scanFindings.Remove(av);
            var cancelled=new ClamResult {Status="cancelled",Summary="Nessun file verificato."};
            RecordScan(av,cancelled,1,null);
            RefreshSummary();
            var previous=((StackPanel)summary.Child).Children.OfType<StackPanel>().Single();
            var details=previous.Children.OfType<Expander>().Single();
            UserFlow(details.IsExpanded && previous.Children.OfType<TextBlock>().Any(x=>x.Text.Contains("interrotta")));
            ShowScanProgress(av);
            UserFlow(!details.IsExpanded && details.Header.ToString().Contains("precedente") &&
                previous.Children.OfType<TextBlock>().All(x=>x.Visibility==Visibility.Collapsed) &&
                ((TextBlock)((StackPanel)summary.Child).Children[0]).Text=="ClamAV · controllo in corso");
            RecordScan(av,clean,1,null);
            RefreshSummary();
            UserFlow(((StackPanel)summary.Child).Children.OfType<StackPanel>().Single().Children.OfType<TextBlock>()
                .Any(x=>x.Visibility==Visibility.Visible && x.Text.Contains("Nessun rilevamento")));
            av.Items.RemoveAll(e=>e.Id=="clam_scan");av.BenchNote="";
            Console.WriteLine("PASS WPF active scan, cancelled retry, isolated findings, partial results and independent holds");
            Console.WriteLine("PASS WPF detection, isolation, clean rescan and explicit restore with independent maintenance holds");
            Console.WriteLine("PASS WPF selected-folder quarantine, consent gates, coverage, aggregate counts and manual recovery");
        }
#endif

        void CheckIntegrityTurn()
        {
            const string request="Ripara i file di sistema con SFC e DISM.";
            Find<RadioButton>("Auto").IsChecked=true;
            Prompt.Text=request;
            string preview=Text("ScopePreview").Text;
            UserFlow(preview.Contains("Solo locale") && preview.EndsWith(BenchPolicy.IntegrityTitle,StringComparison.Ordinal));
            var order=new WorkOrder(request,Mode,Last==null?"":Last.Topic,false);
            var agent=new Agent {RepeatTopic=order.Topics.Single(),CurrentQuestionOnly=true,
                Collect=(id,online,cancel)=>id=="physical" && !online ?
                    new Evidence(id,"info","Disco di prova","","disks=1 health_warning=0 unhealthy=0 health_unknown=0 complete=0") :
                    AgentTests.Fake(id,online,cancel),
                Approve=text=>{throw new InvalidOperationException("Unexpected outbound request.");},
                Ask=(text,token)=>{throw new InvalidOperationException("Unexpected provider.");}};
            var item=agent.Run(request,Last,System.Threading.CancellationToken.None);
            item.Mode=Mode;
            UserFlow(item.SystemIntegrity && item.Items.Select(e=>e.Id).SequenceEqual(new[]{"system","storage","physical"}) &&
                !item.Consulted && !item.Verified && !item.Functional && item.Receipt=="" &&
                WorkOrder.View(item,DateTime.UtcNow)=="" && WorkOrder.Next(item)==BenchPolicy.IntegrityOutcome &&
                PlanDetails(item).Contains(BenchPolicy.IntegrityTitle));
            Prompt.Clear();
            currentWork.Clear();currentWork.Add(item);Last=item;
            incomplete=true;orderNotice=BenchPolicy.IntegrityBarrier(order);
            RefreshSummary();
            var panel=(StackPanel)summary.Child;
            var actions=panel.Children.OfType<WrapPanel>().SelectMany(p=>p.Children.OfType<Button>())
                .Select(b=>System.Windows.Automation.AutomationProperties.GetName(b)).Where(s=>!String.IsNullOrEmpty(s)).ToArray();
            UserFlow(Text("Section").Text==BenchPolicy.IntegrityTitle && !SuggestionVisible &&
                panel.Children.OfType<TextBlock>().Any(x=>x.Text==BenchPolicy.IntegrityOutcome) &&
                panel.Children.OfType<TextBlock>().Any(x=>x.Text.Contains("nuova immagine") && x.Text.Contains("WinRE")) &&
                actions.Length==1 && actions[0].StartsWith("Piano combinato · prima DISM, poi SFC") && actions[0].EndsWith(BenchPolicy.IntegrityTitle));
            UserFlow(CanReviewIntegrity(item) && !CanMaintain);
            backupPending=true;UserFlow(!CanReviewIntegrity(item));backupPending=false;
            supportWarning=true;UserFlow(!CanReviewIntegrity(item));supportWarning=false;
            Find<RadioButton>("Diagnose").IsChecked=true;
            RefreshSummary();
            UserFlow(!CanReviewIntegrity(item) && !((StackPanel)summary.Child).Children.OfType<WrapPanel>().SelectMany(p=>p.Children.OfType<Button>())
                .Any(b=>System.Windows.Automation.AutomationProperties.GetName(b).StartsWith("Piano combinato")));
            Find<RadioButton>("Auto").IsChecked=true;
            foreach(int code in new[]{89076,89202,89502,89505,89306}) {
                var answer=MaintenanceLink.Decode("integrity_both",code);
                RecordIntegrity(item,answer);
                RefreshSummary();
                var labels=((StackPanel)summary.Child).Children.OfType<TextBlock>().Select(t=>t.Text).ToArray();
                UserFlow(labels.First()==answer.IntegrityHeadline && labels.Count(s=>s==answer.Note)==1 &&
                    !labels.Contains(BenchPolicy.IntegrityOutcome) && WorkOrder.Next(item)==answer.Note &&
                    item.Receipt=="" && !item.Verified && !item.Functional && !CanMaintain &&
                    CanReviewIntegrity(item)==!answer.Invalidate && item.Superseded==answer.Invalidate);
                var technical=CaseArchive.Report(new[]{item},false);
                UserFlow(technical.Contains(answer.Note) && technical.Contains(BenchPolicy.IntegrityTitle) &&
                    technical.Contains("Risoluzione da verificare.") && !CaseArchive.Report(new[]{item},true).Contains(answer.Note));
            }
            Reset();
        }

        void ReplyFrame(string destination,string name,int width,int height)
        {
            var panel=(FrameworkElement)MainWindow.Content;
            var size=new Size(width,height);
            panel.Measure(size);panel.Arrange(new Rect(size));panel.UpdateLayout();
            ShowReply(summary);
            panel.UpdateLayout();
            var scroll=Find<ScrollViewer>("Scroll");
            var position=summary.TranslatePoint(new Point(),scroll);
            UserFlow(position.Y>=-1 && position.Y<scroll.ActualHeight-40);
            UserFlow(Prompt.ActualWidth>300 && Text("SuggestText").ActualHeight>0 &&
                Btn("Send").TranslatePoint(new Point(),panel).Y+Btn("Send").ActualHeight<=height);
            var img=new RenderTargetBitmap(width,height,96,96,PixelFormats.Pbgra32);
            RenderTests.Capture(img,panel);
            var enc=new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(img));
            using(var output=File.Create(Path.Combine(destination,name+".png")))enc.Save(output);
        }

        internal void CheckReplyFlow(string destination)
        {
            var body=ReplyBody("Riscontro locale\r\nUn dato\r\n\r\nVerifica finale\n<Hyperlink NavigateUri='test'>Prova</Hyperlink>");
            var all=body.Document.Blocks.Cast<Paragraph>().ToArray();
            UserFlow(body.IsReadOnly && !body.IsDocumentEnabled && all.Length==4 &&
                all[0].FontSize>all[1].FontSize && all[2].FontWeight==FontWeights.SemiBold &&
                all[3].Inlines.Count==1 && ((Run)all[3].Inlines.FirstInline).Text.Contains("<Hyperlink"));
            Find<RadioButton>("Auto").IsChecked=true;
            const string issue="Controlla i riavvii";
            var c=new CaseFile {Topic="crashes",Mode=WorkMode.Automatic,Question=issue,Consulted=true,
                Reply="Riscontro locale\nUn evento critico negli ultimi sette giorni. I registri non identificano la causa del riavvio.\n\n"+
                    "Controlli in ordine di priorità suggerito dall’AI\n1. Confronta gli orari dei riavvii con i registri di sistema.\n"+
                    "2. Verifica gli errori segnalati da Windows.\n\nVerifica finale\nControlla se il problema si ripresenta.",
                Citations=new[]{"events.critical=1","events.errors=3"}};
            c.Items.Add(new Evidence("events","warning","Campione locale","","days=7 logs=2 complete=1 critical=1 errors=3 unexpected_power=1 whea=0 app_errors=0"));
            Last=c;
            currentWork.Add(c);
            Find<StackPanel>("Welcome").Visibility=Visibility.Collapsed;
            Log.Visibility=Visibility.Visible;
            var row=new StackPanel {Tag=c};
            row.Children.Add(Label(issue,16,"#173E46",true));
            Present(row,c);Log.Children.Add(row);
            Wait(false);ModeChanged();
            UserFlow(Prompt.Text=="" && SuggestionVisible && Text("Hint").Visibility==Visibility.Collapsed &&
                Text("SuggestText").Text==NextAction.CrashPrompt && Text("ScopePreview").Text.Contains("Tab"));
            Theme.Apply(Appearance.Dark);
            ReplyFrame(destination,"Risposta-scura",1160,820);
            Theme.Apply(Appearance.Light);
            ReplyFrame(destination,"Risposta-chiara",1000,670);
            ReplyFrame(destination,"Risposta-compatta",885,570);
            c.Reply="Esegui una modifica che il tecnico non ha chiesto";
            UserFlow(SuggestionKey(Key.Tab) && Prompt.Text==NextAction.CrashPrompt && !SuggestionVisible &&
                Prompt.CaretIndex==Prompt.Text.Length && active==null && Last==c && c.Receipt=="" && currentWork.Count==1);
            UserFlow(!SuggestionKey(Key.Tab) && !SuggestionKey(Key.Escape));
            Prompt.Text+=" senza modificare nulla.";
            UserFlow(acceptedSource==null && !SubmitSuggestion());
            ApplyAccess(Sharing.Local,false,false,true);
            UserFlow(Prompt.Text.EndsWith("senza modificare nulla.") && !SuggestionVisible);
            Prompt.Clear();
            UserFlow(SuggestionKey(Key.Escape) && !SuggestionVisible && !SuggestionKey(Key.Tab) &&
                Prompt.Text=="" && Text("Hint").Visibility==Visibility.Visible);
            RefreshSummary();
            UserFlow(!SuggestionVisible);
            ResetSuggestion();UpdateSuggestion();
            Btn("InsertSuggestion").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            UserFlow(acceptedSource==c && Prompt.Text==NextAction.CrashPrompt && active==null);
            c.ObservedUtc=DateTime.UtcNow.AddMinutes(-16);
            UserFlow(SubmitSuggestion() && active==null && Prompt.Text=="" && !SuggestionVisible);
            c.ObservedUtc=DateTime.UtcNow;
            UpdateSuggestion();
            UserFlow(SuggestionKey(Key.Tab));
            Find<RadioButton>("Diagnose").IsChecked=true;
            UserFlow(Prompt.Text=="" && !SuggestionVisible);
            Find<RadioButton>("Auto").IsChecked=true;
            UserFlow(SuggestionVisible);
            c.Superseded=true;
            UserFlow(SuggestionKey(Key.Tab) && Prompt.Text=="" && !SuggestionVisible);
            c.Superseded=false;
            foreach(string gate in new[]{"incomplete","backup","warning","recovery","expired","archive"}) {
                incomplete=gate=="incomplete";backupPending=gate=="backup";supportWarning=gate=="warning";
                restoreRequired=gate=="recovery"?c:null;c.Archived=gate=="archive";
                c.ObservedUtc=DateTime.UtcNow.AddMinutes(gate=="expired"?-16:0);
                UpdateSuggestion();
                UserFlow(!SuggestionVisible && !SuggestionKey(Key.Tab));
            }
            c.Archived=false;
            Reset();
            UserFlow(!SuggestionVisible && Prompt.Text=="" && Last==null);
            if(CanMaintain) {
                var id=Guid.NewGuid().ToString("N");
                foreach(string kind in new[]{"performance","print"}) {
                    var service=new CaseFile {Topic=kind,Mode=WorkMode.Automatic,CaseId=id,
                        Question="La stampante non stampa e la ricerca di Windows non funziona. Controlla entrambi i problemi."};
                    service.Items.Add(new Evidence("services","info","","",
                        "spooler_running=0 spooler_clean=1 spooler_failed=0 wsearch_running=0 wsearch_clean=1 wsearch_failed=0"));
                    service.Items.Add(new Evidence("physical","info","","",
                        "disks=1 health_warning=0 unhealthy=0 health_unknown=0"));
                    currentWork.Add(service);
                    Last=service;
                }
                UpdateSuggestion();
                UserFlow(SuggestionVisible && SuggestionKey(Key.Tab) && Prompt.Text==ServicePair.Draft && active==null);
                currentWork[0].Superseded=true;
                UserFlow(SubmitSuggestion() && active==null && Prompt.Text=="" && !SuggestionVisible);
                Reset();
            }
            // Offline QA media intentionally omit the scanner. Its absence
            // must hide every scan button, not just the Tab suggestion.
            var av=new CaseFile {Topic="protection",Question="Controlla lo stato della protezione e le opzioni di scansione con ClamAV.",Mode=WorkMode.Automatic};
            av.Items.Add(Collectors.AntivirusStatus(0,0,ClamScanner.Available));
            currentWork.Add(av);
            Last=av;
            RefreshSummary();
            var controls=((StackPanel)summary.Child).Children.OfType<WrapPanel>()
                .SelectMany(p=>p.Children.OfType<Button>()).Select(b=>System.Windows.Automation.AutomationProperties.GetName(b)).ToArray();
            UserFlow(controls.Any(n=>n.StartsWith(WorkOrder.RepeatCaption)) &&
                controls.Any(n=>n.StartsWith("Scansione completa"))==ClamScanner.Available &&
                controls.Any(n=>n.StartsWith("Singolo file"))==ClamScanner.Available &&
                controls.Any(n=>n.StartsWith("Cartella"))==ClamScanner.Available &&
                SuggestionVisible==ClamScanner.Available);
#if !KERNAID_DIAGNOSIS_ONLY
            UserFlow(controls.Any(n=>n.StartsWith("Quarantena"))==MaintenanceLink.Included);
            CheckIsolationFlow(av);
#endif
            var sweep=new ClamResult { Status="incomplete",Summary="Esclusioni · accesso o lettura 1.",
                Scanned=1256,Roots=1,ElapsedSeconds=61,AgeHours=27,DailyVersion=124,UpdateFailed=true };
            sweep.Skip(ClamSkip.Access);
            var evidence=BenchPolicy.ScanResult(sweep);
            av.Items.Add(evidence);
            av.BenchNote=evidence.Summary;
            sweepResults.Add(evidence,sweep);
            RefreshSummary();
            var bodyPanel=(StackPanel)summary.Child;
            var results=bodyPanel.Children.OfType<StackPanel>().Single(x=>x.Children.OfType<TextBlock>()
                .Any(t=>t.Text.StartsWith("Copertura parziale.")));
            UserFlow(results.Children.OfType<Expander>().Single().IsExpanded==false &&
                ((TextBlock)results.Children.OfType<Expander>().Single().Content).Text==evidence.Summary &&
                results.Children.OfType<TextBlock>().Any(x=>x.Text.Contains("00:01:01") && x.Text.Contains("27 ore")) &&
                results.Children.OfType<TextBlock>().Any(x=>x.Text.Contains("non riuscito")) &&
                results.Children.OfType<WrapPanel>().Single().Children.Count==4);
            av.BenchNote="Nuovo tentativo interrotto.";
            UserFlow(!AppendSweep(new StackPanel(),av));
            av.BenchNote=evidence.Summary;
            av.Archived=true;
            UserFlow(!AppendSweep(new StackPanel(),av));
            av.Archived=false;
            sweep.Detected=1;sweep.Status="detected";sweep.LocalFindings="PRIVATE_PATH";
            var alert=SweepCard(sweep,evidence.Summary).Children.OfType<TextBlock>().Select(t=>t.Text).ToArray();
            UserFlow(alert.First().Contains("Possibili minacce") && !alert.Any(x=>x.Contains("PRIVATE_PATH")));
            Console.WriteLine("PASS WPF coverage, local fallback, alert, cancellation and archive isolation");
            CheckIntegrityTurn(); // following the antivirus request
            CheckIntegrityTurn(); // as a first request
            Console.WriteLine("PASS WPF local system integrity, first turn and after ClamAV, combined plan, backup and postboot notices, no case closure");
            Theme.Apply(Appearance.System);
            Console.WriteLine("PASS WPF typed headings, literal text, three viewports, editable Tab and click, Escape, stale suggestions, gates and reset");
        }
    }
}
