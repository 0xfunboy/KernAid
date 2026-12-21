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
[assembly:System.Reflection.AssemblyVersion("0.2.0.0")]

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
        static SolidColorBrush Ink(string hex) {return (SolidColorBrush)new BrushConverter().ConvertFromString(hex);}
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
            if(args.Length>0) return Workers.Child(args);
            try {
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
            MainWindow.Width=Math.Min(MainWindow.Width,SystemParameters.WorkArea.Width-8);
            MainWindow.Height=Math.Min(MainWindow.Height,SystemParameters.WorkArea.Height-8);
            MainWindow.MinWidth=Math.Min(890,SystemParameters.WorkArea.Width-8);
            MainWindow.MinHeight=Math.Min(608,SystemParameters.WorkArea.Height-8);
            MainWindow.Closing+=delegate{closing=true;if(active!=null)active.Cancel();manual=null;};
            MainWindow.ContentRendered+=delegate{ Prompt.Focus(); };
            AddChoice("drivers","\uE950","Verifica driver e dispositivi","Controlla problemi e offerte disponibili","Verifica i driver e i dispositivi di questo PC. Ci sono aggiornamenti pertinenti?");
            AddChoice("network","\uE701","Problemi di rete","Controlla schede, gateway e DNS","Verifica la connessione di rete e il Wi-Fi su questo PC.");
            AddChoice("crashes","\uE7BA","Blocchi e riavvii","Analizza gli eventi degli ultimi 7 giorni","Cerca le possibili cause di blocchi e riavvii improvvisi.");
            AddChoice("updates","\uE895","Windows Update","Verifica errori e riavvii in sospeso","Perché Windows Update non si completa?");
            AddChoice("performance","\uE9D9",null,null,"Il computer è lento. Individua le risorse sotto pressione.");
            AddChoice("storage","\uEDA2",null,null,"Controlla lo spazio su disco e gli eventi recenti.");
            AddChoice("generic","\uE9D2",null,null,"Esegui un controllo generale e indica le priorità.");
            Btn("New").Click+=delegate { Reset(); };
            Btn("Profile").Click+=delegate { Profile(); };
            if(MaintenanceLink.Included) {
                Btn("Maintenance").Visibility=Visibility.Visible;
                Btn("Maintenance").Click+=delegate {MaintenanceLink.Open(MainWindow);};
            }
            Btn("Guides").Click+=delegate { Library(); };
            Btn("Export").Click+=delegate { Export(); };
            Btn("Send").Click+=delegate { Submit(); };
            Prompt.TextChanged+=delegate{Text("Hint").Visibility=Prompt.Text.Length==0?Visibility.Visible:Visibility.Collapsed;};
            Prompt.PreviewKeyDown+=(s,e)=>{if(e.Key==Key.Enter && Keyboard.Modifiers==ModifierKeys.None){e.Handled=true; if(active==null)Submit();}};
            Find<CheckBox>("AI").Checked+=delegate{
                if (!Ready) { Profile(); if(!Ready) Find<CheckBox>("AI").IsChecked=false; }
            };
            SetProfile();
        }
        bool Ready { get { return !String.IsNullOrEmpty(manual) || Model.Configured(); } }
        void SetProfile()
        {
            Find<CheckBox>("AI").IsChecked=Ready;
            Text("ProfileLabel").Text=Ready ? "Gemrouter" : "Diagnosi locale";
            Text("ProfileDetail").Text=!Ready ? "Configura AI" : String.IsNullOrEmpty(manual) ? "Profilo privato" : "Profilo in memoria";
            Find<System.Windows.Shapes.Ellipse>("Light").Fill=Ink(Ready?"#61E7CB":"#95ACBD");
        }

        void AddChoice(string topic,string glyph,string title,string hint,string question)
        {
            Action go=()=>{ if (active==null) Begin(question,false,true); };
            var b=ControlButton("",go,"Nav");
            var row=new StackPanel { Orientation=Orientation.Horizontal };
            row.Children.Add(Icon(glyph,"#A6C8D6",16));
            row.Children.Add(Label(Triage.Labels[topic],14,"#D7E6F1"));
            b.Content=row;
            Find<StackPanel>("Shortcuts").Children.Add(b);
            if(title==null)return;
            var card=ControlButton("",go);
            card.Padding=new Thickness(17,17,14,17);card.Margin=new Thickness(6);
            card.HorizontalContentAlignment=HorizontalAlignment.Stretch;
            var p=new DockPanel();
            var icon=Icon(glyph,"#0C8278",21); DockPanel.SetDock(icon,Dock.Left); p.Children.Add(icon);
            var pair=new StackPanel();
            pair.Children.Add(Label(title,15,"#19334B",true));
            var sub=Label(hint,13,"#5A7285");sub.Margin=new Thickness(0,4,0,0);pair.Children.Add(sub);
            p.Children.Add(pair);card.Content=p;
            Find<UniformGrid>("Cards").Children.Add(card);
        }

        void Submit()
        {
            if (active!=null) {active.Cancel(); Text("State").Text="Interruzione in corso…";return;}
            if (String.IsNullOrWhiteSpace(Prompt.Text)) {Prompt.Focus();return;}
            Begin(Prompt.Text.Trim(),false,false);
        }
        void Reset()
        {
            if (active!=null) return;
            Log.Children.Clear(); Log.Visibility=Visibility.Collapsed;
            Find<StackPanel>("Welcome").Visibility=Visibility.Visible;
            Last=null; cases.Clear(); turns.Clear(); Btn("Export").IsEnabled=false;
            Text("Section").Text="Nuova diagnosi"; Prompt.Clear(); Prompt.Focus();
        }
        void Wait(bool busy)
        {
            foreach(string k in new[]{"Menu","New","Profile","AI","Web","Prompt","Cards"}) Find<UIElement>(k).IsEnabled=!busy;
            foreach(string k in new[]{"Busy","State"}) Find<UIElement>(k).Visibility=busy?Visibility.Visible:Visibility.Collapsed;
            Btn("Export").IsEnabled=!busy && Last!=null;
            Text("SendText").Text=busy?"Ferma":"Analizza";
            Text("Arrow").Text=busy?"\uE71A":"\uE74A";
            Btn("Send").Background=Ink(busy?"#973D38":"#08786F");
            if (!busy) Prompt.Focus();
        }
        void EndScroll() {Find<ScrollViewer>("Scroll").ScrollToEnd();}
        void UI(Action a) { if(!closing && !MainWindow.Dispatcher.HasShutdownStarted) MainWindow.Dispatcher.Invoke(()=>{if(!closing)a();}); }

        async void Begin(string question, bool online, bool shortcut, CaseFile origin=null)
        {
            if(active!=null || closing)return;
            var previous=origin ?? (shortcut ? null : Last);
            if(online && MessageBox.Show(MainWindow,"Windows contatterà il servizio Windows Update configurato su questo PC per cercare driver compatibili. Il servizio può aggiornare i dati locali della ricerca. KernAid non scaricherà né installerà pacchetti.\n\nAvviare la ricerca?","Ricerca driver online",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes) return;
            var cts=active=new CancellationTokenSource();
            var token=cts.Token;
            var agent=new Agent { Web=Find<CheckBox>("Web").IsChecked==true, Online=online };
            if(Find<CheckBox>("AI").IsChecked==true && Ready) {
                agent.Ask=(s,t)=>Model.Complete(s,manual,t);
                agent.Approve=s=>{bool ok=false;UI(()=>{ if(!token.IsCancellationRequested)ok=Consent(s); });return ok;};
            }
            if (!shortcut && Prompt.Text.Trim()==question) Prompt.Clear();
            Find<StackPanel>("Welcome").Visibility=Visibility.Collapsed;
            Log.Visibility=Visibility.Visible;
            var group=new StackPanel { Margin=new Thickness(0,12,0,16) };
            turns.Add(group);Log.Children.Add(group);
            if(turns.Count>10){ Log.Children.Remove(turns[0]); turns.RemoveAt(0); }
            var bubble=Label(question,16,"#173E46",true);
            group.Children.Add(new Border { Background=Ink("#DAF4EF"),CornerRadius=new CornerRadius(14,14,2,14),
                HorizontalAlignment=HorizontalAlignment.Right,MaxWidth=620,Padding=new Thickness(16,12,16,12),Child=bubble });
            var heading=Label("CONTROLLI   /   " + DateTime.Now.ToString("HH:mm"),11,"#547184",true);
            heading.Margin=new Thickness(2,17,0,6);group.Children.Add(heading);
            Text("Section").Text=Triage.Labels[Triage.Topic(question,previous==null?"":previous.Topic)];
            Text("State").Text="Preparo i controlli…"; Wait(true); EndScroll();
            agent.Progress=s=>UI(()=>{ Text("State").Text=s; Text("State").ToolTip=s; });
            agent.Collected=(e,ms,m)=>UI(()=>{group.Children.Add(ResultRow(e,ms,m));EndScroll();});
            try {
                var report=await Task.Run(()=>agent.Run(question,previous,token),token);
                if (closing)return;
                token.ThrowIfCancellationRequested();
                Last=report; cases.Add(report);
                if (cases.Count>10) cases.RemoveAt(0);
                AddReply(group,report);
            } catch(OperationCanceledException) {
                if(!closing)group.Children.Add(Label("Analisi interrotta. I risultati parziali restano consultabili.",14,"#934923",true));
            } catch {
                if(!closing)group.Children.Add(Label("Analisi incompleta. Nessuna conclusione disponibile. Riprova in modalità locale.",14,"#934923",true));
            } finally {
                active=null; cts.Dispose();
                if(!closing) { Wait(false); EndScroll(); }
            }
        }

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
            b.Content=p; b.ToolTip="Apri dettagli raccolti sul PC";return b;
        }

        void AddReply(Panel parent, CaseFile report)
        {
            var content=new StackPanel();
            var h=Label(report.Consulted?"Gemrouter  ·  Parere AI da verificare":"KernAid  ·  Analisi locale",15,"#086F67",true);
            h.Margin=new Thickness(0,0,0,8);content.Children.Add(h);
            if(!String.IsNullOrEmpty(report.Notice)) {
                var warn=Label(report.Notice,14,"#9B4D14",true);warn.Margin=new Thickness(0,0,0,10);content.Children.Add(warn);
            }
            var answer=new TextBox { IsReadOnly=true,TextWrapping=TextWrapping.Wrap,Text=report.Reply,
                Padding=new Thickness(0),BorderThickness=new Thickness(0), Background=Brushes.Transparent,
                FontSize=15,Foreground=Ink("#203C51"),Cursor=Cursors.IBeam, IsUndoEnabled=false };
            TextBlock.SetLineHeight(answer,22);
            content.Children.Add(answer);
            string matches=Triage.Matches(report);
            if(matches.Length>0) {
                var match=Label(matches,14,"#145B65");
                match.Margin=new Thickness(0,12,0,0);content.Children.Add(match);
            }
            if(!String.IsNullOrEmpty(report.Difference)) {
                var diff=Label("Confronto con il controllo precedente\n"+report.Difference,14,"#176760");
                diff.Margin=new Thickness(0,12,0,0);content.Children.Add(diff);
            }
            bool canReview=MaintenanceLink.Included && !Triage.Advisory(report.Topic) &&
                (report.Topic=="drivers" || report.Find("services")!=null);
            if(canReview) {
                string hint=report.Topic=="drivers" ?
                    "In Manutenzione scegli Windows Update o Pacchetto INF. Il controllo verifica la singola periferica e prepara il backup del driver OEM. Senza un driver esportabile non è possibile procedere." :
                    "In Manutenzione scegli Servizi per verificare se un servizio automatico arrestato per errore può essere riavviato in sicurezza.";
                var note=Label("Solo su Windows di prova   ·   "+hint,14,"#7F4B1A");
                note.TextWrapping=TextWrapping.Wrap;
                note.Margin=new Thickness(0,12,0,0);content.Children.Add(note);
            }
            var actions=new WrapPanel {Margin=new Thickness(0,14,0,0)};
            Action<string,Action> add=(title,run)=>{
                var b=ControlButton(title,()=>{if(active==null)run();});b.Margin=new Thickness(0,3,7,3);b.FontSize=13;
                b.Padding=new Thickness(11,7,11,7);actions.Children.Add(b);
            };
            if(report.Topic=="drivers") {
                add("Cerca driver online",()=>Begin(report.Question,true,false,report));
                add("Gestione dispositivi",()=>OpenPanel("devices"));
                add("Windows Update",()=>OpenPanel("updates"));
            } else if(!Triage.Advisory(report.Topic)) {
                add("Apri strumenti Windows",()=>OpenPanel(report.Topic));
            }
            if(!Triage.Advisory(report.Topic)) add("Ripeti e confronta",()=>Begin(report.Question,report.Find("driver_online")!=null,false,report));
            if(canReview)
                add("Manutenzione",()=>MaintenanceLink.Open(MainWindow));
            if(report.Citations.Length>0) add("Dati citati",()=>ReadOnly("Riferimenti della risposta",String.Join("\n",report.Citations),null));
            content.Children.Add(actions);
            parent.Children.Add(new Border{Background=Brushes.White,CornerRadius=new CornerRadius(12),Padding=new Thickness(19,15,19,15),
                Margin=new Thickness(0,13,0,0),BorderBrush=Ink("#D7E4EA"),BorderThickness=new Thickness(1),Child=content});
        }
    }
}
