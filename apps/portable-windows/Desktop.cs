using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;
using Microsoft.Win32;

[assembly:System.Reflection.AssemblyTitle("KernAid Agent")]
[assembly:System.Reflection.AssemblyProduct("KernAid")]
[assembly:System.Reflection.AssemblyCompany("0xfunboy")]
[assembly:System.Reflection.AssemblyVersion("0.3.0.0")]
[assembly:System.Reflection.AssemblyFileVersion("0.3.0.96")]

namespace KernAid.Portable
{
    internal sealed partial class Desktop
    {
        public Window MainWindow;
        public CaseFile Last { get; private set; }
        CancellationTokenSource active;
        string manual;
        bool closing;
        readonly List<CaseFile> cases = new List<CaseFile>();
        readonly List<Panel> turns = new List<Panel>();
        public T Find<T>(string name) where T: class { return MainWindow.FindName(name) as T; }
        StackPanel Log { get {return Find<StackPanel>("Transcript");} }
        Button Btn(string name) { return Find<Button>(name); }
        TextBlock Text(string name) {return Find<TextBlock>(name);}
        TextBox Prompt {get {return Find<TextBox>("Prompt");}}
        static SolidColorBrush Ink(string hex) {return Theme.Ink(hex);}
        static TextBlock Label(string s, double sz=14,string color="#19354C",bool bold=false)
        {
            return new TextBlock { Text=s, TextWrapping=TextWrapping.Wrap, FontSize=sz, Foreground=Ink(color),
                FontWeight=bold ? FontWeights.SemiBold : FontWeights.Normal, VerticalAlignment=VerticalAlignment.Center };
        }

        static TextBlock Icon(string glyph,string color,double size=17)
        {
            var t=Label(glyph,size,color);
            t.FontFamily=new FontFamily("Segoe MDL2 Assets"); t.Margin=new Thickness(0,0,12,0);
            return t;
        }

        Button ControlButton(string s, Action click, string style=null)
        {
            var b=new Button { Content=s };
            b.Style=(Style)MainWindow.FindResource(style==null ? (object)typeof(Button) : style);
            b.Click += delegate {click();};
            return b;
        }

        [STAThread]
        public static int Main(string[] args)
        {
            ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
            using(var current=System.Security.Principal.WindowsIdentity.GetCurrent())
            if(new System.Security.Principal.WindowsPrincipal(current).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator)) {
                if(args.Length==0) MessageBox.Show("Apri KernAid con un account standard o senza elevazione. Soltanto la manutenzione richiede privilegi amministrativi.","KernAid");
                return 2;
            }
#if KERNAID_INTEGRITY_PRIVATE
            if(args.Length==1 && args[0]=="--controlled-integrity")return ControllerChat.Run();
#endif
            if(args.Length==1 && args[0]=="--image-code")return OcrReader.Child();
            bool portable=args.Length==1 && args[0]=="--portable-profile";
            if(args.Length>0 && !portable) return Workers.Child(args);
            try {
                if(portable) {
                    if(!Console.IsInputRedirected)return 2;
                    using(var input=Console.OpenStandardInput())Model.ReadPortableProfile(input);
                }
                var app = new Application();
                var desk=new Desktop();
                return app.Run(desk.MainWindow);
            } catch {
                MessageBox.Show("Avvio non riuscito. Verifica che Windows x64 disponga di .NET Framework 4.8.","KernAid");
                return 1;
            }
        }

        public Desktop()
        {
            using (var stream=typeof(Desktop).Assembly.GetManifestResourceStream("Window.xaml"))
                MainWindow=(Window)XamlReader.Load(stream);
            int revision=FileVersionInfo.GetVersionInfo(typeof(Desktop).Assembly.Location).FilePrivatePart;
            Find<TextBlock>("BuildLabel").Text="Windows  x64    /    P"+revision+" preview";
            Theme.Attach(MainWindow,appearance);
            Find<RadioButton>(MaintenanceLink.Included?"Auto":"Diagnose").IsChecked=true;
            MainWindow.Width=Math.Min(MainWindow.Width,SystemParameters.WorkArea.Width-8);
            MainWindow.Height=Math.Min(MainWindow.Height,SystemParameters.WorkArea.Height-8);
            MainWindow.MinWidth=Math.Min(890,SystemParameters.WorkArea.Width-8);
            MainWindow.MinHeight=Math.Min(608,SystemParameters.WorkArea.Height-8);
            MainWindow.Closing+=delegate{closing=true;if(active!=null)active.Cancel();manual=null;};
            MainWindow.ContentRendered+=delegate{ Prompt.Focus(); };
            AddChoice("drivers","\uE950","Controlla i driver presenti e cerca aggiornamenti pertinenti.");
            AddChoice("network","\uE701","La rete non funziona. Controlla la connessione e il Wi-Fi.");
            AddChoice("crashes","\uE7BA","Cerca le possibili cause di blocchi e riavvii improvvisi.");
            AddChoice("updates","\uE895","Perché Windows Update non si completa?");
            AddChoice("protection","\uE83D","Controlla lo stato della protezione e le opzioni di scansione con ClamAV.");
            AddChoice("performance","\uE9D9","Ottimizza il PC. Misura il carico e individua la causa dei rallentamenti.");
            AddChoice("storage","\uEDA2","Controlla lo spazio su disco e gli eventi recenti.");
            AddChoice("generic","\uE9D2","Esegui un controllo generale e indica le priorità.");
            AddExample("\uE9D9","PC lento","CPU, memoria e processi","Il PC è lento. Trova la causa dei rallentamenti.");
            AddExample("\uE701","Rete e Wi-Fi","Connessione, IP e DNS","Non riesco a navigare. Verifica la connessione.");
            AddExample("\uE950","Driver e dispositivi","Errori e compatibilità","Controlla le periferiche e individua i driver mancanti.");
            AddExample("\uE749","Non stampa","Coda e servizi Windows","La stampante non stampa. Controlla la coda e lo spooler.");
            AddExample("\uE7BA","Blocchi e riavvii","Eventi e stabilità","Il PC si riavvia da solo. Cerca la causa nei registri.");
            AddExample("\uE74E","Backup dati","File o esportazioni","Prima salva i dati che selezionerò sulla chiavetta.",true);
            foreach(var name in new[]{"Diagnose","Assist","Auto"})Find<RadioButton>(name).Checked+=delegate{ModeChanged();};
            Find<CheckBox>("Media").Checked+=delegate{ModeChanged();};
            Find<CheckBox>("Media").Unchecked+=delegate{if(active==null)ModeChanged();};
            Btn("New").Click+=delegate { Reset(); };
            Btn("Profile").Click+=delegate { Preferences(0); };
            Btn("Privacy").Click+=delegate { Preferences(1); };
            if(MaintenanceLink.Included) {
                Btn("Maintenance").Visibility=Visibility.Visible;
                Btn("Maintenance").Click+=delegate {OpenMaintenance();};
#if !KERNAID_DIAGNOSIS_ONLY
                var quarantine=ControlButton("",OpenQuarantine,"Nav");
                var row=new StackPanel {Orientation=Orientation.Horizontal};
                row.Children.Add(Icon("\uE72E","#A6C8D6",16));
                row.Children.Add(Label("Quarantena",14,"#D7E6F1"));
                quarantine.Content=row;
                System.Windows.Automation.AutomationProperties.SetName(quarantine,"Quarantena");
                var menu=Find<StackPanel>("Menu");
                menu.Children.Insert(menu.Children.IndexOf(Btn("Maintenance"))+1,quarantine);
#endif
            }
            Btn("Guides").Click+=delegate { Library(); };
            Btn("Export").Click+=delegate { Export(false); };
            Btn("Customer").Click+=delegate { Export(true); };
            Btn("Resume").Click+=delegate { ResumePractice(); };
            AddRescueHandoff();
            Btn("Archive").Click+=delegate { SavePractice(); };
            Btn("Practice").Click+=delegate { Overview(); };
            Btn("Findings").Click+=delegate { ShowFindings(); };
            Btn("Screenshot").Click+=delegate { ImageCode(); };
            Btn("Send").Click+=delegate { Submit(); };
            Prompt.TextChanged+=delegate{ DraftChanged(); };
            Btn("InsertSuggestion").Click+=delegate { AcceptSuggestion(); };
            Prompt.PreviewKeyDown+=(s,e)=>{
                if(e.Handled || Keyboard.Modifiers!=ModifierKeys.None)return;
                if(e.Key==Key.Tab || e.Key==Key.Escape)e.Handled=SuggestionKey(e.Key);
                else if(e.Key==Key.Enter){e.Handled=true; if(!e.IsRepeat && active==null)Submit();}
            };
            ConfigureSharing();
#if KERNAID_CHAT_TRIAL
            ApplyAccess(Sharing.Local,false,false,true);
            MainWindow.Title="KernAid-LAB   ·   "+TrialChat.Name;
            foreach(var name in new[]{"Web","AI"}) {
                Find<CheckBox>(name).IsChecked=false;
                Find<CheckBox>(name).IsEnabled=false;
            }
            Btn("Profile").IsEnabled=false;
            Btn("Privacy").IsEnabled=false;
            Text("ProfileLabel").Text="Prova locale";
            Text("ProfileDetail").Text=TrialChat.Name;
#endif
            SetReportButtons(false);
            ModeChanged();
        }
        bool Ready { get { return !String.IsNullOrEmpty(manual) || Model.Configured(); } }

        void AddChoice(string topic,string glyph,string question)
        {
            Action go=()=>{ if (active==null) Begin(question,false,true); };
            var b=ControlButton("",go,"Nav");
            var row=new StackPanel { Orientation=Orientation.Horizontal };
            row.Children.Add(Icon(glyph,"#A6C8D6",16));
            row.Children.Add(Label(topic=="protection"?"Antivirus":Triage.Labels[topic],14,"#D7E6F1"));
            b.Content=row;
            Find<StackPanel>("Shortcuts").Children.Add(b);
        }

        // Build an editable order without launching collectors or granting a
        // permission. Only remove a line if the operator has not changed it.
        void AddExample(string glyph,string title,string detail,string example,bool first=false)
        {
            Func<string[]> lines=()=>Prompt.Text.Split(new[]{"\r\n","\r","\n"},StringSplitOptions.None);
            var card=ControlButton("",()=>{
                if(active!=null)return;
                var existing=lines().ToList();
                string text;
                if(existing.Remove(example))text=String.Join(Environment.NewLine,existing);
                else if(Prompt.Text=="")text=example;
                else text=first ? example+Environment.NewLine+Prompt.Text : Prompt.Text+Environment.NewLine+example;
                if(text.Length>Prompt.MaxLength) {
                    MessageBox.Show(MainWindow,"Accorcia la richiesta prima di aggiungere un’altra voce.","KernAid");return;
                }
                Prompt.Text=text;
                Prompt.CaretIndex=first ? Math.Min(example.Length,text.Length) : text.Length;
                Prompt.Focus();
            });
            card.HorizontalContentAlignment=HorizontalAlignment.Stretch;
            card.Padding=new Thickness(12,10,12,11);card.Margin=new Thickness(4);
            var body=new StackPanel();
            var head=new DockPanel();
            var sign=Icon("\uE710","#507083",12);
            sign.Margin=new Thickness(5,0,0,0);
            DockPanel.SetDock(sign,Dock.Right);head.Children.Add(sign);
            var icon=Icon(glyph,"#086F67",16);icon.Margin=new Thickness(0,0,9,0);
            head.Children.Add(icon);
            head.Children.Add(Label(title,14,"#19334B",true));
            body.Children.Add(head);
            var note=Label(detail,13,"#506C81");
            note.Margin=new Thickness(0,5,0,0);body.Children.Add(note);
            card.Content=body;
            System.Windows.Automation.AutomationProperties.SetName(card,"Aggiungi · "+title);
            Prompt.TextChanged+=delegate {
                bool selected=lines().Contains(example);
                sign.Text=selected?"\uE73E":"\uE710";
                sign.Foreground=Ink(selected?"#056352":"#507083");
                card.Background=Ink(selected?"#DDF6F0":"#FFFFFF");
                card.BorderBrush=Ink(selected?"#269F92":"#D8E3EB");
                System.Windows.Automation.AutomationProperties.SetName(card,(selected?"Rimuovi · ":"Aggiungi · ")+title);
            };
            Find<UniformGrid>("Cards").Children.Add(card);
        }

        void Submit()
        {
            if (active!=null) {active.Cancel(); Text("State").Text="Interruzione in corso…";return;}
            if (String.IsNullOrWhiteSpace(Prompt.Text)) {
                if(MediaSelected)Prompt.Text="Salva i dati su USB.";
                else {Prompt.Focus();return;}
            }
            if(!SubmitSuggestion())Begin(Prompt.Text.Trim(),false,false);
        }
        async void ImageCode()
        {
            if(active!=null)return;
            var open=new OpenFileDialog {Title="Cerca codici sul PC · nessun invio della foto · limite 6 MiB",Filter="Immagini (*.png, *.jpg, *.jpeg)|*.png;*.jpg;*.jpeg",CheckFileExists=true};
            if(open.ShowDialog(MainWindow)!=true)return;
            var cts=active=new CancellationTokenSource();
            var token=cts.Token;
            string path=open.FileName;
            Text("State").Text="Cerco codici KB e 0x nell’immagine sul PC…";Wait(true);
            try {
                var codes=await Task.Run(()=>ScreenshotCodes.Read(path,token),token);
                if(closing || token.IsCancellationRequested)return;
                if(codes.Length==0){MessageBox.Show(MainWindow,"Nessun codice KB o 0x riconosciuto. Puoi digitarlo nella domanda.","KernAid");return;}
                DockPanel p;
                var dialog=Dialog("Verifica il codice sull’originale",335,out p);
                Top(p,Label("Verrà aggiunto alla domanda solo il codice scelto. L’immagine e il testo completo restano fuori dalla chat."));
                var pick=new ComboBox {ItemsSource=codes,SelectedIndex=0,Padding=new Thickness(9)};
                Top(p,pick);
                var bottom=Bottom(p);
                var close=ControlButton("Annulla",()=>dialog.Close());close.IsCancel=true;bottom.Children.Add(close);
                bottom.Children.Add(ControlButton("Inserisci nella domanda",()=>{dialog.DialogResult=true;},"Primary"));
                if(dialog.ShowDialog()==true && pick.SelectedIndex>=0) {
                    string value=(Prompt.Text+" "+codes[pick.SelectedIndex]).Trim();
                    if(value.Length>Prompt.MaxLength)MessageBox.Show(MainWindow,"Accorcia la domanda prima di aggiungere il codice.","KernAid");
                    else { Prompt.Text=value; Prompt.CaretIndex=value.Length; }
                }
            } catch(OperationCanceledException) {
            } catch {
                if(!closing && !token.IsCancellationRequested)MessageBox.Show(MainWindow,"Immagine non leggibile o riconoscimento locale non disponibile. Inserisci il codice nella domanda.","KernAid");
            } finally {active=null;cts.Dispose();if(!closing)Wait(false);}
        }

        void Reset()
        {
            if (active!=null) return;
            Log.Children.Clear(); Log.Visibility=Visibility.Collapsed;
            Find<StackPanel>("Welcome").Visibility=Visibility.Visible;
            Last=null; cases.Clear(); turns.Clear(); ClearOrder(); Wait(false);
            Text("Section").Text="Nuovo lavoro"; Prompt.Clear(); Prompt.Focus();
        }
        void SetReportButtons(bool enabled)
        {
            foreach(var name in new[]{"Archive","Export","Customer"}) {
                Btn(name).IsEnabled=enabled;
                Btn(name).Visibility=Last==null?Visibility.Collapsed:Visibility.Visible;
            }
        }
        void Wait(bool busy)
        {
            if(busy)ResetSuggestion();
            foreach(string k in new[]{"Menu","New","Profile","Privacy","AI","Web","Plan","Prompt","Cards","Modes","Media"}) Find<UIElement>(k).IsEnabled=!busy;
            if(!busy)RefreshAccess();
#if KERNAID_CHAT_TRIAL
            foreach(string k in new[]{"Profile","Privacy","AI","Web","Media"})Find<UIElement>(k).IsEnabled=false;
#endif
            foreach(string k in new[]{"Busy","State"}) Find<UIElement>(k).Visibility=busy?Visibility.Visible:Visibility.Collapsed;
            SetReportButtons(!busy && Last!=null);
            Btn("Practice").IsEnabled=!busy;
            Btn("Findings").Visibility=!busy && currentWork.Count>0 ? Visibility.Visible : Visibility.Collapsed;
            UpdatePhase(busy);
            Btn("Practice").Content=Last==null ? "Apri pratica" : "Pratica · "+Last.CaseId.Substring(0,6).ToUpperInvariant();
            Text("SendText").Text=busy?"Ferma":SendLabel;
            Text("Arrow").Text=busy?"\uE71A":"\uE74A";
            Btn("Send").Background=Ink(busy?"#973D38":"#08786F");
            if (!busy) Prompt.Focus();
        }
        void EndScroll() {Find<ScrollViewer>("Scroll").ScrollToEnd();}
        internal void ShowReply(FrameworkElement reply)
        {
            var scroll=Find<ScrollViewer>("Scroll");
            // Removing the progress bar changes the viewport. Anchor to the start
            // of the reply after layout so a long answer doesn't open at its footer.
            scroll.UpdateLayout();
            double top=reply.TranslatePoint(new Point(),(UIElement)scroll.Content).Y;
            scroll.ScrollToVerticalOffset(Math.Max(0,top-4));
        }
        void UI(Action a) { if(!closing && !MainWindow.Dispatcher.HasShutdownStarted) MainWindow.Dispatcher.Invoke(()=>{if(!closing)a();}); }

        Button ResultRow(Evidence e,long ms,bool model)
        {
            var b=ControlButton("",()=>Details(e));
            b.Margin=new Thickness(0,2,0,2);b.Padding=new Thickness(13,9,13,9);
            b.HorizontalContentAlignment=HorizontalAlignment.Stretch;
            var p=new DockPanel();
            var meta=Label((model?"AI  ·  ":"")+(ms/1000.0).ToString("0.0")+" s    ›",12,"#587285");
            meta.Margin=new Thickness(10,0,0,0);DockPanel.SetDock(meta,Dock.Right);p.Children.Add(meta);
            var status=Icon(!e.Usable?"\uE946":e.Status=="warning"?"\uE7BA":"\uE73E",!e.Usable?"#586A7A":e.Status=="warning"?"#AD6200":"#057F6C",15);
            p.Children.Add(status);
            var title=Label(Workers.Titles[e.Id],14,"#1C3954",true);
            title.Width=205;p.Children.Add(title);
            p.Children.Add(Label(e.Summary,13,"#496373"));
            b.Content=p;
            // Rows move while collectors finish. A tooltip can stay on top of
            // the next view even after the row has scrolled out of sight.
            System.Windows.Automation.AutomationProperties.SetName(b,"Apri dettagli · "+Workers.Titles[e.Id]+" · "+e.Summary);
            return b;
        }

        internal Border AddReply(Panel parent, CaseFile report)
        {
            var content=new StackPanel();
            var h=Label(TopicTitle(report)+"   /   "+OriginLabel(report),15,"#086F67",true);
            h.Margin=new Thickness(0,0,0,8);content.Children.Add(h);
            string lead=report.Outcome;
            if(!report.Archived && !report.Superseded && report.Receipt=="" && report.ExecutionLog=="" &&
                !report.Verified && !report.MediaWarning && !String.IsNullOrEmpty(report.Question)) {
                var brief=NextAction.For(report,false,false).Summary;
                if(!String.IsNullOrEmpty(brief))lead=brief;
            }
            var outcome=Label(lead,15,report.Verified ? "#086F67" : "#173E46",true);
            if(lead.Length>0) {
                var pane=new Border {Child=outcome,Padding=new Thickness(12,9,12,9),Margin=new Thickness(0,0,0,10),
                    Background=Ink(report.Verified ? "#DAF4EF" : "#EDF4FA"),CornerRadius=new CornerRadius(8)};
                content.Children.Add(pane);
            }
            if(report.Requests.Count>0) {
                var last=report.Requests.Last();
                string served=last.ServedModel.Length>0 ? last.ServedModel : "modello non comunicato";
                string status=last.Status>0 ? "HTTP "+last.Status : "senza risposta HTTP";
                var info=Label("Ultima richiesta · "+status+"  ·  "+served+"  ·  "+last.ElapsedMs+" ms",12,"#506576");
                info.Margin=new Thickness(0,0,0,10); content.Children.Add(info);
            }
            if(!String.IsNullOrEmpty(report.Notice)) {
                var warn=Label(report.Notice,14,"#9B4D14",true);warn.Margin=new Thickness(0,0,0,10);content.Children.Add(warn);
            }
            var body=report.Reply??"";
            if(!report.Consulted && !String.IsNullOrEmpty(report.Outcome) &&
                (body==report.Outcome || body.StartsWith(report.Outcome+"\n",StringComparison.Ordinal) ||
                 body.StartsWith(report.Outcome+"\r\n",StringComparison.Ordinal)))
                body=body.Substring(report.Outcome.Length).TrimStart('\r','\n');
            if(body.Length>0)content.Children.Add(ReplyBody(body));
            string matches=Triage.Matches(report);
            if(matches.Length>0) {
                var match=Label(matches,14,"#145B65");
                match.Margin=new Thickness(0,12,0,0);content.Children.Add(match);
            }
            if(!String.IsNullOrEmpty(report.Difference)) {
                var diff=Label("Confronto con il controllo precedente\n"+report.Difference,14,"#176760");
                diff.Margin=new Thickness(0,12,0,0);content.Children.Add(diff);
            }
            bool canReviewDrivers=report.Mode==WorkMode.Assisted && !report.Archived && !report.Superseded && MaintenanceLink.Included && report.Topic=="drivers" &&
                (report.Find("driver_online")==null || Triage.CompleteOffers(report,true)>0);
            if(canReviewDrivers) {
                const string hint="In Manutenzione scegli Windows Update o Pacchetto INF. Il controllo verifica la singola periferica e prepara il backup del driver OEM. Senza un driver esportabile non è possibile procedere.";
                var note=Label("Solo su Windows di prova   ·   "+hint,14,"#7F4B1A");
                note.TextWrapping=TextWrapping.Wrap;
                note.Margin=new Thickness(0,12,0,0);content.Children.Add(note);
            }
            var actions=new WrapPanel {Margin=new Thickness(0,14,0,0)};
            Action<string,Action> add=(title,run)=>{
                var b=ControlButton(title,()=>{if(active==null)run();});b.Margin=new Thickness(0,3,7,3);b.FontSize=13;
                b.Padding=new Thickness(11,7,11,7);actions.Children.Add(b);
            };
            if(report.Plan.Length>0)add("Piano e verifiche",()=>ReadOnly("Pratica · "+TopicTitle(report),PlanDetails(report),null));
            if(CanConfirm(report))add("Ho riprovato e il problema è risolto",()=>{
                if(ConfirmFunction(report))outcome.Text="Prova funzionale confermata dal tecnico.";
            });
            if(report.Topic=="drivers" && !report.Archived && report.Mode!=WorkMode.Diagnosis) {
                if(!LocalOnly)add("Cerca driver online",()=>Begin(report.Question,true,false,report));
                add("Gestione dispositivi",()=>{if(Mode!=WorkMode.Diagnosis)OpenPanel("devices");});
                add("Windows Update",()=>{if(Mode!=WorkMode.Diagnosis)OpenPanel("updates");});
            } else if(!report.SystemIntegrity && !report.Archived && report.Mode!=WorkMode.Diagnosis && !Triage.Advisory(report.Topic)) {
                add("Apri strumenti Windows",()=>{if(Mode!=WorkMode.Diagnosis)OpenPanel(report.Topic);});
            }
            if(!Triage.Advisory(report.Topic)) add(WorkOrder.RepeatCaption,()=>Begin(report.Question,!LocalOnly && Mode!=WorkMode.Diagnosis && !report.Archived && report.Find("driver_online")!=null,false,report));
            if(canReviewDrivers)
                add("Manutenzione",()=>OpenMaintenance(report));
            if(report.Mode==WorkMode.Diagnosis && !report.Archived)
                add("Rapporto tecnico",()=>Export(false));
            var guide=report.Find("knowledge");
            if(guide!=null && guide.Usable) add("Guida al caso",()=>Details(guide));
            if(report.Citations.Length>0) add("Dati citati",()=>ReadOnly("Riferimenti della risposta",String.Join("\n",report.Citations),null));
            if(report.Requests.Count>0) add("Richieste AI",()=>ReadOnly("GemRouter · dati tecnici",
                "Modello richiesto · "+Model.Name+"\nOgni fase può essere servita da un modello diverso. HTTP 0 indica assenza di risposta.\n\n"+
                (report.Validation.Count==0 ? "" : "Risposte scartate dal controllo locale\n"+String.Join("\n",report.Validation)+"\n\n")+
                String.Join("\n\n",report.Requests.Select(t=>t.ToString())),null));
            content.Children.Add(actions);
            var reply=new Border{Background=Ink("#FFFFFF"),CornerRadius=new CornerRadius(12),Padding=new Thickness(19,15,19,15),
                Margin=new Thickness(0,13,0,0),BorderBrush=Ink("#D7E4EA"),BorderThickness=new Thickness(1),Child=content};
            parent.Children.Add(reply);
            return reply;
        }
    }
}
