using System;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace KernAid.Portable
{
    internal static class OfflineWindowTests
    {
        static int stage;
        internal static int ReplyFailure;
        static void CheckBenchComparison(Desktop view)
        {
            var start=DateTime.UtcNow.AddSeconds(-40);
            Func<int,CaseFile> sample=seconds=>new CaseFile{Topic="network",CaseId="bench",
                Question="Il PC è lento e internet non funziona.",ObservedUtc=start.AddSeconds(seconds)};
            var first=sample(0);
            first.Items.Add(new Evidence("network","warning","","","interfaces=1 up=0 addressed=0 gateway=0 dns=0 configured=0 unknown=0"));
            foreach(WorkMode mode in Enum.GetValues(typeof(WorkMode))) {
                first.Mode=mode;
                if(!WorkOrder.Next(first).Contains(WorkOrder.RepeatCaption))
                    throw new InvalidOperationException("The next step must identify the action in the current mode.");
            }
            Func<CaseFile> measured=()=>{
                var result=sample(5);
                result.Difference="MODEL_OR_STALE";
                result.Items.Add(new Evidence("network","ok","","","interfaces=1 up=1 addressed=1 gateway=1 dns=1 configured=1 unknown=0"));
                return result;
            };
            foreach(Action<CaseFile> change in new Action<CaseFile>[] {
                c=>c.CaseId="other",c=>c.Question="Altra prova",c=>c.Archived=true,c=>c.Scope="other",
                c=>c.Topic="drivers",c=>c.ObservedUtc=start,c=>c.Items.Clear()
            }) {
                var invalid=measured();
                change(invalid);view.RememberComparison(first,invalid);
                if(view.ComparisonPanel(invalid)!=null)throw new InvalidOperationException("Unrelated comparison.");
            }
            var current=measured();
            view.RememberComparison(first,current);
            var panel=view.ComparisonPanel(current);
            var text=panel==null?"":((TextBlock)panel.Content).Text;
            if(!text.Contains("0 → 1") || text.Contains("MODEL_OR_STALE") || current.Verified || current.Functional)
                throw new InvalidOperationException("Comparison must use measured values without claiming a repair.");
            current.Superseded=true;
            if(view.ComparisonPanel(current)!=null)throw new InvalidOperationException("Stale comparison.");
            Console.WriteLine("PASS WPF before and after for the selected scope only, fresh local counters and recheck guidance");
        }
        static void CheckMixedWork(Desktop view)
        {
            const string text="La ricerca di Windows non trova i file. Riattiva Windows Search.";
            var time=DateTime.UtcNow.AddSeconds(-20);
            var initial=new CaseFile{Topic="generic",Question=text,ObservedUtc=time,Consulted=true,
                Citations=new[]{"a","b","c","d"},Superseded=true,Mode=WorkMode.Automatic};
            Func<string,int,CaseFile> sample=(topic,seconds)=>new CaseFile{Topic=topic,Question=text,
                CaseId=initial.CaseId,ObservedUtc=time.AddSeconds(seconds),Mode=WorkMode.Automatic};
            var generic=sample("generic",2);
            generic.Remeasured=true;
            view.KeepOpinion(initial,generic);
            var target=sample("performance",1);
            target.Requests.Add(new Model.Trace(new Model.Attempt {Status=200},1));
            target.Superseded=true;
            target.Items.Add(new Evidence("services","warning","","","wsearch_running=0 wsearch_clean=1"));
            var search=sample("performance",2);
            search.Items.Add(new Evidence("services","info","","","wsearch_running=1"));
            search.Items.Add(new Evidence("physical","ok","","","disks=1 health_warning=0 unhealthy=0 health_unknown=0"));
            search.Items.Add(new Evidence("index_query","ok","","","responded=1"));
            Harness.Review(search,target,"Applied");
            view.KeepOpinion(initial,search); // same request and ID, different subject
            view.KeepOpinion(target,search);
            if(!view.OriginLabel(generic).Contains("4 riferimenti") || !view.OriginLabel(search).Contains("senza parere") ||
                view.OriginLabel(search).Contains("riferimenti") || search.Consulted || search.Citations.Length!=0)
                throw new InvalidOperationException("The other topic and HTTP success cannot attest a Search diagnosis.");
            var work=new[]{generic,search};
            const string earlier="Prima dell’intervento · Prima misura.";
            const string instruction="Ricontrolla lo stato del dispositivo.";
            if(Desktop.SummaryObservation(earlier+" "+instruction,instruction)!=earlier ||
                Desktop.SummaryObservation(instruction,instruction)!="" ||
                Desktop.SummaryObservation(earlier+" Non procedere.",instruction)!=earlier+" Non procedere." ||
                Desktop.SummaryObservation(earlier,"")!=earlier)
                throw new InvalidOperationException("Keep prior findings and differing advice in the work summary.");
            if(!Desktop.SummaryTitle(work,false).Contains("prova la funzione") ||
                !Harness.Confirm(search,search,DateTime.UtcNow) ||
                !Desktop.SummaryTitle(work,false).Contains("resta un ambito aperto") || generic.Functional ||
                Desktop.SummaryTitle(work,true)!="Lavoro sospeso" || Desktop.SummaryTitle(new[]{search},false)!="Verifiche concluse")
                throw new InvalidOperationException("Confirmation must resolve only the verified goal.");
            var backup=sample("data",2);
            backup.CopiedFiles=2;backup.ApplicationExport=true;
            if(Desktop.SummaryTitle(new[]{backup,search},false)=="Verifiche concluse")throw new InvalidOperationException("Untested restore.");
            backup.RestoreConfirmed=true;
            if(Desktop.SummaryTitle(new[]{backup,search},false)!="Verifiche concluse")throw new InvalidOperationException("Verified restore.");
            var consulted=sample("performance",3);
            consulted.Consulted=true;consulted.Citations=new[]{"services.wsearch_running=0"};
            var again=sample("performance",4);
            var final=sample("performance",5);
            view.KeepOpinion(consulted,again);
            view.KeepOpinion(again,final);
            if(!view.OriginLabel(again).Contains("1 riferimento") || !view.OriginLabel(final).Contains("1 riferimento") ||
                !view.OriginLabel(final).Contains("locale") || final.Consulted)
                throw new InvalidOperationException("Rechecks must retain, but not inherit, original model evidence.");
            Console.WriteLine("PASS WPF independent mixed case confirmations and scoped consultation history");
        }
        static void CheckSearchPresentation(Desktop view)
        {
            var file=System.Diagnostics.FileVersionInfo.GetVersionInfo(typeof(Desktop).Assembly.Location);
            if(file.FilePrivatePart<=0 || !view.Find<TextBlock>("BuildLabel").Text.Contains("P"+file.FilePrivatePart+" preview"))
                throw new InvalidOperationException("The visible preview number must match the application's file version.");
            var prompt=view.Find<TextBox>("Prompt");
            var preview=view.Find<TextBlock>("ScopePreview");
            foreach(var pair in new[]{
                new[]{"La barra di ricerca non risponde.","Windows Search"},
                new[]{"Riattiva WSearch.","Windows Search"},
                new[]{"Durante il gioco ho cali di FPS.","Prestazioni nei giochi"},
                new[]{"La CPU è al massimo e Windows Search non va.","Prestazioni e Windows Search"},
                new[]{"Il PC è lento.","PC lento"}}) {
                prompt.Text=pair[0];
                var test=new CaseFile {Topic="performance",Question=pair[0]};
                test.Activity.Add("Piano locale · "+Triage.Labels[test.Topic]);
                if(Desktop.TopicTitle(test)!=pair[1] || !preview.Text.EndsWith(pair[1],StringComparison.Ordinal) ||
                    !Desktop.PlanDetails(test).Contains("Piano locale · "+pair[1]+"\n") || test.Topic!="performance")
                    throw new InvalidOperationException("The Search label must reflect the actual task.");
                var row=(StackPanel)((Border)view.FindingsPanel(new[]{test},false).Children[0]).Child;
                if(!((TextBlock)row.Children[0]).Text.StartsWith(pair[1],StringComparison.Ordinal))
                    throw new InvalidOperationException("Findings header does not match preview.");
            }
            prompt.Clear();
            var now=DateTime.UtcNow;
            var first=new CaseFile {Topic="performance",Question="Riattiva WSearch.",Mode=WorkMode.Automatic,
                ObservedUtc=now.AddSeconds(-5),Receipt="Applied",ExecutionLog="Verifica",Superseded=true};
            var after=new CaseFile {Topic=first.Topic,Question=first.Question,Mode=first.Mode,CaseId=first.CaseId,
                ObservedUtc=now,ExecutionLog="Misura",Baseline=first,Verified=true};
            first.Items.Add(new Evidence("services","warning","","","wsearch_running=0"));
            after.Items.Add(new Evidence("services","info","","","wsearch_running=1"));
            if(!Desktop.VerifiedStart(after,now) || Desktop.VerifiedStart(after,now.AddMinutes(16)))
                throw new InvalidOperationException("Missing history action or stale measurement.");
            first.Receipt="Restored";
            if(Desktop.VerifiedStart(after,now))throw new InvalidOperationException("Already restored.");
            first.Receipt="Applied";
            after.Mode=WorkMode.Diagnosis;
            if(Desktop.VerifiedStart(after,now))throw new InvalidOperationException("Read-only session.");
            after.Mode=WorkMode.Automatic;
            after.Superseded=true;
            if(Desktop.VerifiedStart(after,now))throw new InvalidOperationException("Superseded measurement.");
            after.Archived=true;
            if(Desktop.TopicTitle(after)!="Prestazioni e ricerca" || Triage.Labels["performance"]!="PC lento")
                throw new InvalidOperationException("An archive does not include the original request.");
            Console.WriteLine("PASS WPF search task titles, history link eligibility, archive and existing routing key");
        }

        static void CheckWorkbench(Desktop view,FrameworkElement screen,string destination,string version)
        {
            var cards=view.Find<System.Windows.Controls.Primitives.UniformGrid>("Cards").Children.OfType<Button>().ToList();
            if(cards.Any(b=>b.ToolTip!=null))throw new InvalidOperationException("Draft tooltips can obscure review windows.");
            CheckSearchPresentation(view);
            CheckMixedWork(view);
            CheckBenchComparison(view);
            var prompt=view.Find<TextBox>("Prompt");
            Action<int> select=i=>cards[i].RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Func<WorkOrder> order=()=>new WorkOrder(prompt.Text,WorkMode.Diagnosis,"",false);
            string[] topics={"performance","network","drivers","print","crashes","data"};
            for(int i=0;i<topics.Length;i++) {
                select(i);
                if(!order().Topics.SequenceEqual(new[]{topics[i]}) || view.Last!=null)
                    throw new InvalidOperationException("Draft must select exactly the requested investigation.");
                select(i);
                if(prompt.Text!="")throw new InvalidOperationException("Draft did not toggle off.");
            }
            const string free="Conserva i miei documenti.";
            prompt.Text=free;
            select(1);select(3);select(5);
            var combined=order();
            if(!combined.Backup || !combined.Topics.SequenceEqual(new[]{"data","network","print"}) ||
                !prompt.Text.Contains(free) || !view.Find<TextBlock>("ScopePreview").Text.Contains("nessuna copia") ||
                view.Find<Button>("Maintenance").IsEnabled || view.Last!=null)
                throw new InvalidOperationException("Multi-select must preserve text and prioritize backup without authorizing it.");
            select(3);
            if(!order().Topics.SequenceEqual(new[]{"data","network"}) || !prompt.Text.Contains(free))
                throw new InvalidOperationException("Removing one symptom must preserve the remaining request.");
            select(0);select(2);select(4);
            if(!order().Limited || !view.Find<TextBlock>("ScopePreview").Text.Contains("Dividi"))
                throw new InvalidOperationException("A truncated draft must be signaled.");
            prompt.Clear();
            select(0);select(1);select(2);
            var size=new Size(1000,670);
            screen.Measure(size);screen.Arrange(new Rect(size));screen.UpdateLayout();
            if(view.Find<ScrollViewer>("Scroll").ScrollableHeight>1 ||
                view.Find<Button>("Send").TranslatePoint(new Point(),screen).Y+view.Find<Button>("Send").ActualHeight>size.Height)
                throw new InvalidOperationException("Workbench actions must fit in the compact viewport.");
            var image=new RenderTargetBitmap(1000,670,96,96,PixelFormats.Pbgra32);
            RenderTests.Capture(image,screen);
            var png=new PngBitmapEncoder();png.Frames.Add(BitmapFrame.Create(image));
            using(var output=File.Create(Path.Combine(destination,"Banco-"+version+".png")))png.Save(output);
            prompt.Clear();

            var mixed=new CaseFile{Topic="print",Consulted=true,Superseded=true,Citations=new[]{"services.spooler_running=0"}};
            mixed.Items.Add(new Evidence("services","warning","Servizio fermo","","spooler_running=0"));
            mixed.Items.Add(new Evidence("network","info","Rete configurata","","configured=1"));
            mixed.Items.Add(Evidence.Missing("physical","PRIVATE_TEST_ONLY"));
            mixed.Items.Add(Knowledge.Local(mixed.Topic));
            var partial=Desktop.IncompleteReadings(mixed);
            if(!partial.Contains(Workers.Titles["physical"]) || partial.Contains("PRIVATE_TEST_ONLY") ||
                !view.OriginLabel(mixed).Contains("GemRouter") || !view.OriginLabel(mixed).Contains("1 riferimento"))
                throw new InvalidOperationException("Use only trusted titles and verified references in work summaries.");
            foreach(bool filtered in new[]{false,true}) {
                var list=view.FindingsPanel(new[]{mixed},filtered);
                var details=(StackPanel)((Border)list.Children[0]).Child;
                if(details.Children.OfType<Button>().Count()!=(filtered?2:3))
                    throw new InvalidOperationException("Check status must be independent from documentation.");
            }
            mixed.ExecutionLog="Simulazione";
            mixed.Receipt="Restored";
            var sample=new CaseFile {Topic=mixed.Topic,Baseline=mixed,ExecutionLog="Verifica locale",
                ObservedUtc=mixed.ObservedUtc.AddSeconds(1)};
            view.KeepOpinion(mixed,sample);
            if(view.OriginLabel(sample).Contains("GemRouter") || Desktop.WorkReceipt(sample)!="")
                throw new InvalidOperationException("Do not attribute consultations or repairs across cases.");
            sample.CaseId=mixed.CaseId;
            view.KeepOpinion(mixed,sample);
            if(!view.OriginLabel(sample).Contains("GemRouter") || !view.OriginLabel(sample).Contains("locale") ||
                Desktop.WorkReceipt(sample)!=CaseArchive.Receipt("Restored") || sample.Consulted || sample.Receipt!="" || sample.Verified)
                throw new InvalidOperationException("A fresh local observation must remain separate from the previous diagnosis and rollback.");
            mixed.Consulted=false;
            if(view.OriginLabel(mixed).Contains("GemRouter"))throw new InvalidOperationException("A profile is not a diagnosis.");
            Console.WriteLine("PASS WPF workbench draft composition, backup priority, local preview, evidence filters and provider attribution");
        }
        static void CheckReply(Desktop view, string topic, Evidence evidence, bool expectMaintenance)
        {
            var report=new CaseFile { Topic=topic, Mode=WorkMode.Assisted, Reply="Diagnosi locale" };
            if(evidence!=null)report.Items.Add(evidence);
            var group=new StackPanel();
            var content=(StackPanel)view.AddReply(group,report).Child;
            var actions=content.Children.OfType<WrapPanel>().Single().Children.OfType<Button>()
                .Select(b=>b.Content as string).ToArray();
            bool hint=content.Children.OfType<TextBlock>().Any(t=>t.Text.Contains("Manutenzione"));
            if(!actions.Contains("Ripeti e confronta") || actions.Contains("Manutenzione")!=expectMaintenance ||
                hint!=expectMaintenance)
                throw new InvalidOperationException("Unexpected maintenance controls for "+topic+" / "+
                    (evidence==null?"absent":evidence.SafeFacts));
        }

        static void CheckReplyPosition(Desktop view, FrameworkElement panel, int width, int height)
        {
            var transcript=view.Find<StackPanel>("Transcript");
            var scroll=view.Find<ScrollViewer>("Scroll");
            view.Find<StackPanel>("Welcome").Visibility=Visibility.Collapsed;
            transcript.Visibility=Visibility.Visible;
            transcript.Children.Clear();
            transcript.Children.Add(new Border { Height=height });
            var longReply=view.AddReply(transcript,new CaseFile {
                Topic="drivers",Reply=String.Join("\n",Enumerable.Repeat("Rilevamento delle periferiche",65))
            });
            panel.Measure(new Size(width,height));
            panel.Arrange(new Rect(0,0,width,height));
            panel.UpdateLayout();
            scroll.ScrollToEnd();
            panel.UpdateLayout();
            stage++;
            if(longReply.TranslatePoint(new Point(),scroll).Y>=0)
                throw new InvalidOperationException("Test needs a clipped reply at the end of the transcript");
            view.ShowReply(longReply);
            panel.UpdateLayout();
            double top=longReply.TranslatePoint(new Point(),scroll).Y;
            stage++;
            if(top<0 || top>40 || scroll.VerticalOffset>=scroll.ScrollableHeight)
                throw new InvalidOperationException("First line of long reply not in view at "+width+"x"+height);
            var brief=view.AddReply(transcript,new CaseFile { Topic="network", Reply="Controllo completato" });
            view.ShowReply(brief);
            panel.UpdateLayout();
            var start=brief.TranslatePoint(new Point(),scroll).Y;
            stage++;
            if(start<0 || start+brief.ActualHeight>scroll.ActualHeight+1)
                throw new InvalidOperationException("Short reply actions not in view at "+width+"x"+height);
        }

        static void CheckMaintenanceSuggestions(Desktop view, bool candidate)
        {
            var applied=Desktop.InterruptedReview(new MaintenanceLink.Handoff("Applied",true));
            var rollback=Desktop.InterruptedReview(new MaintenanceLink.Handoff("Restored",true));
            var lost=Desktop.InterruptedReview(null);
            if(!applied.Contains(CaseArchive.Receipt("Applied")) || !rollback.Contains(CaseArchive.Receipt("Restored")) ||
                lost==applied || lost==rollback || applied==rollback || !applied.Contains("KernAid.Maintenance.exe") ||
                lost!=Desktop.InterruptedReview(new MaintenanceLink.Handoff(uncertain:true)))
                throw new InvalidOperationException("Lost measurement must retain the exact maintenance status.");
            var ai=new CaseFile { Topic="print", Reply="Controllo stampa", Consulted=true };
            ai.Items.Add(Knowledge.Local(ai.Topic));
            ai.Requests.Add(new Model.Trace(new Model.Attempt {Status=200, ServedModel="test-model"},1));
            var reply=(StackPanel)view.AddReply(new StackPanel(),ai).Child;
            var buttons=reply.Children.OfType<WrapPanel>().Single().Children.OfType<Button>().Select(x=>x.Content as string);
            if(!buttons.Contains("Guida al caso") || !buttons.Contains("Richieste AI") ||
                !reply.Children.OfType<TextBlock>().Any(x=>x.Text.Contains("test-model") && x.Text.Contains("200")))
                throw new InvalidOperationException("Missing case guide or technical request data");
            var stopped=new Evidence("services","warning","Servizio fermo","DHCP",
                "selected=12 running=11 disabled=0 auto_stopped=1");
            CheckReply(view,"network",null,false);
            CheckReply(view,"network",Evidence.Missing("services","Controllo interrotto"),false);
            CheckReply(view,"network",new Evidence("services","info","","",
                "selected=12 running=12 disabled=0 auto_stopped=0"),false);
            CheckReply(view,"network",stopped,false);
            CheckReply(view,"updates",new Evidence("services","warning","","",
                "selected=2 running=1 disabled=0 auto_stopped=1 complete=0"),false);
            CheckReply(view,"audio",stopped,false);
            CheckReply(view,"drivers",new Evidence("driver_online","ok","","","source=online result=complete offers=0"),false);
            CheckReply(view,"drivers",new Evidence("driver_online","warning","","","source=online result=partial offers=1"),false);
            CheckReply(view,"drivers",new Evidence("driver_online","info","","","source=online result=complete offers=1"),candidate);
            CheckReply(view,"drivers",new Evidence("drivers","info","","",
                "drivers=2 signed=2 unsigned=0 signature_unknown=0 version_unknown=0 complete=1"),candidate);
        }

        static void SyntheticImage(string testDir,int size,int firstStage)
        {
            stage=firstStage;
            string path=Path.Combine(testDir,"ocr-"+Guid.NewGuid().ToString("N")+".png");
            var sample=new TextBlock {Background=Brushes.White,Foreground=Brushes.Black,FontSize=size,FontFamily=new FontFamily("Segoe UI"),
                Text="Windows Update   KB5044284",Padding=new Thickness(27,22,10,5)};
            sample.Measure(new Size(850,120));sample.Arrange(new Rect(0,0,850,120));sample.UpdateLayout();
            var picture=new RenderTargetBitmap(850,120,96,96,PixelFormats.Pbgra32);
            RenderTests.Capture(picture,sample);
            var encoder=new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(picture));
            using(var output=new FileStream(path,FileMode.CreateNew,FileAccess.Write))encoder.Save(output);
            try {
                stage=firstStage+1;
                var ids=ScreenshotCodes.Read(path,System.Threading.CancellationToken.None);
                stage=firstStage+2;
                if(ids.Length!=1 || ids[0]!="KB5044284")throw new InvalidDataException("Synthetic OCR code mismatch");
                Console.WriteLine("PASS OCR isolated worker, synthetic PNG and extracted KB only at size "+size);
            } catch(NotSupportedException) {
                if(new DriveInfo(Path.GetPathRoot(typeof(OfflineWindowTests).Assembly.Location)).DriveType==DriveType.CDRom)throw;
                Console.WriteLine("SKIP OCR engine unavailable, manual code entry required");
            } finally {File.Delete(path);}
        }

        [STAThread]
        public static int Main(string[] args)
        {
            if(args.Length==1 && args[0]=="--image-code")return OcrReader.Child();
            // Return a bounded, machine-readable failure through the lab
            // channel. Do not copy stack traces, image text or local paths.
            stage=10;
            try { return Run(args); }
            catch(Exception e) {
                var cause=e.GetBaseException();
                if(stage==67 && ReplyFailure>0)stage=300+ReplyFailure;
                if(stage==65 && PreferencesTests.FailureLine>0)stage=100+PreferencesTests.FailureLine;
                int kind=cause is InvalidDataException ? 1 : cause is InvalidOperationException ? 2 :
                    cause is IOException ? 3 : cause is ArgumentException ? 4 :
                    cause is System.Runtime.InteropServices.COMException ? 5 : cause is NotSupportedException ? 6 :
                    cause is NullReferenceException ? 7 : cause is UnauthorizedAccessException ? 8 : 9;
                Console.WriteLine("FAIL offline window stage="+stage+" kind="+kind);
                return stage*10+kind;
            }
        }

        internal static FrameworkElement Named(DependencyObject root,string name)
        {
            var item=root as FrameworkElement;
            if(item!=null && item.Name==name)return item;
            foreach(var child in LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>()) {
                var match=Named(child,name);
                if(match!=null)return match;
            }
            return null;
        }

        static void CheckPreferences(Desktop view,string destination)
        {
            // Create the owner HWND without showing or activating any window.
            new System.Windows.Interop.WindowInteropHelper(view.MainWindow).EnsureHandle();
            bool systemDark=Theme.IsDark;
            var w=view.PreferencesWindow(1);
            Func<string,RadioButton> radio=id=>(RadioButton)Named(w.Content as DependencyObject,id);
            Func<string,CheckBox> box=id=>(CheckBox)Named(w.Content as DependencyObject,id);
            Action<string> save=name=>{
                var panel=(FrameworkElement)w.Content;
                ((Panel)panel).Background=w.Background;
                var size=new Size(762,586);
                panel.Measure(size);panel.Arrange(new Rect(size));panel.UpdateLayout();
                var image=new RenderTargetBitmap(762,586,96,96,PixelFormats.Pbgra32);
                RenderTests.Capture(image,panel);
                var png=new PngBitmapEncoder();png.Frames.Add(BitmapFrame.Create(image));
                using(var output=File.Create(Path.Combine(destination,name+".png")))png.Save(output);
            };
            if(radio("PrivacyMode0").IsChecked!=true || box("UseWeb").IsChecked!=true)throw new InvalidOperationException("Sharing defaults");
            radio("Page2").IsChecked=true;
            if(radio("Style0").IsChecked!=true)throw new InvalidOperationException("System is the default theme");
            radio("Style2").IsChecked=true;
            if(!Theme.IsDark)throw new InvalidOperationException("Dark preview");
            save("Aspetto");
            radio("Page1").IsChecked=true;
            save("Privacy");
            radio("PrivacyMode2").IsChecked=true;
            if(box("UseProvider").IsEnabled || box("UseWeb").IsEnabled)throw new InvalidOperationException("Local settings");
            radio("Page0").IsChecked=true;
            box("AskChecks").IsChecked=true;
            radio("Work1").IsChecked=true;
            Action apply=()=>((Button)Named((DependencyObject)w.Content,"ApplyPreferences")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            apply();
            if(!view.LocalOnly || !view.AskChecks || view.Find<CheckBox>("Web").IsChecked!=false ||
                view.Find<RadioButton>("Assist").IsChecked!=true || !Theme.IsDark)throw new InvalidOperationException("Apply settings");
            w=view.PreferencesWindow(0);
            radio("Page2").IsChecked=true;
            radio("Style1").IsChecked=true;
            if(Theme.IsDark)throw new InvalidOperationException("Light preview");
            radio("Page0").IsChecked=true;
            save("Lavoro");
            radio("Page1").IsChecked=true;
            radio("PrivacyMode1").IsChecked=true;
            w.Close();
            if(!Theme.IsDark || !view.LocalOnly)throw new InvalidOperationException("Cancel settings");
            w=view.PreferencesWindow(2);
            radio("Style0").IsChecked=true;
            radio("Page1").IsChecked=true;
            radio("PrivacyMode1").IsChecked=true;
            apply();
            if(Theme.IsDark!=systemDark || view.SharingMode!=Sharing.Review || view.Find<CheckBox>("Web").IsChecked!=true)
                throw new InvalidOperationException("Restore web and system appearance");
            Console.WriteLine("PASS WPF privacy, workflow, themes, cancel and apply without showing windows");
        }

        static int Run(string[] args)
        {
            if(args.Length!=2 || File.Exists(Model.ProfilePath))return 2;
            RenderTests.Initialize();
            RenderTests.RejectEmptyFrames();
            var app=new Application();
            stage=11;
            var view=new Desktop();
            var window=view.MainWindow;
            bool extra=args[1]=="candidate";
            if(((CheckBox)window.FindName("AI")).IsChecked!=false ||
               ((CheckBox)window.FindName("Web")).IsChecked!=true ||
               ((RadioButton)window.FindName(extra?"Auto":"Diagnose")).IsChecked!=true ||
               ((Button)window.FindName("Maintenance")).IsEnabled!=extra ||
               ((Button)window.FindName("Maintenance")).Visibility!=(extra?Visibility.Visible:Visibility.Collapsed))return 3;
            if(view.SharingMode!=Sharing.Automatic || view.AskChecks || view.Find<Button>("Privacy")==null)return 4;
            view.Find<RadioButton>("Diagnose").IsChecked=true;
            stage=12;
            CheckMaintenanceSuggestions(view,extra);
            if(extra) {
                SyntheticImage(args[0],50,20);
                SyntheticImage(args[0],40,23);
                SyntheticImage(args[0],52,26);
            }
            Console.WriteLine("PASS offline reply actions for missing, unavailable, healthy, stopped and partial service observations and driver review");
            stage=30;
            var panel=(FrameworkElement)window.Content;
            CheckWorkbench(view,panel,args[0],args[1]);
            panel.Measure(new Size(1174,760));
            panel.Arrange(new Rect(0,0,1174,760));
            panel.UpdateLayout();
            stage=31;
            var img=new RenderTargetBitmap(1174,760,96,96,PixelFormats.Pbgra32);
            RenderTests.Capture(img,panel);
            var enc=new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(img));
            using(var output=File.Create(Path.Combine(args[0],"Agent-"+args[1]+".png")))enc.Save(output);
            stage=32;
            view.Find<RadioButton>("Assist").IsChecked=true;
            if(view.Find<Button>("Maintenance").IsEnabled!=extra)return 32;
            view.Find<RadioButton>("Auto").IsChecked=true;
            var cards=view.Find<System.Windows.Controls.Primitives.UniformGrid>("Cards");
            ((Button)cards.Children[0]).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if(view.Last!=null || view.Find<TextBox>("Prompt").Text.Length==0 || view.Find<TextBlock>("SendText").Text!="Avvia lavoro")return 33;
            panel.Measure(new Size(885,570));panel.Arrange(new Rect(0,0,885,570));panel.UpdateLayout();
            var compact=new RenderTargetBitmap(885,570,96,96,PixelFormats.Pbgra32);
            RenderTests.Capture(compact,panel);
            var png=new PngBitmapEncoder();png.Frames.Add(BitmapFrame.Create(compact));
            using(var output=File.Create(Path.Combine(args[0],"Auto-"+args[1]+".png")))png.Save(output);
            if(extra) {
                view.Find<CheckBox>("Media").IsChecked=true;
                if(view.Find<Button>("Maintenance").IsEnabled)return 34;
                view.Find<CheckBox>("Media").IsChecked=false;
                if(!view.Find<Button>("Maintenance").IsEnabled)return 35;
            }
            view.Find<RadioButton>("Diagnose").IsChecked=true;
            if(view.Find<Button>("Maintenance").IsEnabled || view.Find<CheckBox>("Media").Visibility!=Visibility.Collapsed)return 36;
            Console.WriteLine("PASS WPF work modes, editable prompt, pending copy and diagnostic maintenance gates");
            stage=40;
            CheckReplyPosition(view,panel,1174,625);
            stage=50;
            CheckReplyPosition(view,panel,885,570);
            stage=60;
            Console.WriteLine("PASS long and short WPF reply positions at two viewport sizes");
            if(extra)CheckPreferences(view,args[0]);
            stage=65;
            if(extra)PreferencesTests.Run(args[0]);
            if(extra) {
                stage=66;
                NextActionTests.Run();
                stage=67;
                var tester=new Desktop();
                try {tester.CheckReplyFlow(args[0]);}finally {tester.MainWindow.Close();}
            }
            window.Close();
            app.Shutdown();
            Console.WriteLine("PASS offline agent window, " + args[1] + " controls, no collectors or provider");
            return 0;
        }
    }
}
