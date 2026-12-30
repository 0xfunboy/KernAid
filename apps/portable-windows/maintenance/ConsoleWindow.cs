using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;

[assembly:System.Reflection.AssemblyTitle("KernAid Manutenzione Windows")]
[assembly:System.Reflection.AssemblyProduct("KernAid")]
[assembly:System.Reflection.AssemblyCompany("0xfunboy")]
[assembly:System.Reflection.AssemblyVersion("0.3.0.0")]
[assembly:System.Reflection.AssemblyFileVersion("0.3.0.97")]

namespace KernAid.Maintenance
{
    internal sealed class ConsoleWindow
    {
        [DllImport("kernel32.dll")] static extern bool SetDefaultDllDirectories(uint paths);
        [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
        internal readonly Window Window;
        readonly ListBox list;
        readonly Dictionary<string,Action<Journal>> historyRows=new Dictionary<string,Action<Journal>>(StringComparer.Ordinal);
        readonly TextBlock status,heading;
        readonly TextBox details,inf;
        readonly WrapPanel actions;
        bool busy;
        // A guided service launch is limited to one plan and uses a separate
        // result range. The general console reports its last attempted action.
        readonly View entry;
        AutomaticPipe integrityChannel;
        byte integrityCode;
        int receipt;
        T Control<T>(string id) where T:class {return Window.FindName(id) as T;}
        // The elevated window only reads the Windows appearance preference.
        // Never load a theme, resource dictionary or setting from the USB.
        void SystemAppearance()
        {
            bool dark=false;
            try {
                using(var key=Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",false))
                    dark=key!=null && Object.Equals(key.GetValue("AppsUseLightTheme",1),0);
            } catch(System.Security.SecurityException) {}
              catch(UnauthorizedAccessException) {}
              catch(IOException) {}
            ApplyPalette(dark,SystemParameters.HighContrast);
        }
        internal void ApplyPalette(bool dark,bool contrast)
        {
            var resources=Window.Resources;
            var converter=new BrushConverter();
            Action<string,string,string,Brush> set=(name,day,night,accessible)=>{
                resources[name]=contrast ? accessible : (Brush)converter.ConvertFromString(dark ? night : day);
            };
            set("CanvasBrush","#F3F7FA","#0E1926",SystemColors.WindowBrush);
            set("PanelBrush","#FFFFFF","#162637",SystemColors.WindowBrush);
            set("TextBrush","#153349","#E6F0F7",SystemColors.WindowTextBrush);
            set("BodyBrush","#29485C","#C9DCE9",SystemColors.WindowTextBrush);
            set("HintBrush","#435F71","#ACC6D5",SystemColors.WindowTextBrush);
            set("LineBrush","#CCDCE6","#40576D",SystemColors.WindowTextBrush);
            set("AccentBrush","#04665D","#60DEC7",SystemColors.WindowTextBrush);
            set("WarningBrush","#A54319","#FFBA88",SystemColors.WindowTextBrush);
            set("HoverBrush","#EBF4F7","#243C51",SystemColors.WindowBrush);
            set("SelectedBrush","#D5F2ED","#144B4D",SystemColors.HighlightBrush);
            set("SelectedText","#153349","#F0FFFB",SystemColors.HighlightTextBrush);
            set("ActionBrush","#05766D","#62EBD3",SystemColors.HighlightBrush);
            set("ActionText","#FFFFFF","#082B30",SystemColors.HighlightTextBrush);
        }

        // A launch argument can select a read-only view, never an operation,
        // a plan, or a target identifier supplied by another process.
        internal enum View { Invalid, History, Audio, Scanner, Search, DriverCache, DriverOnline, ResumeSearch, ResumeAudio, ResumeSpooler, Ethernet, UpdateProxy, ImageBackup, IntegritySfc, IntegrityDism, IntegrityBoth }
        static bool IntegrityView(View view) {
            return view==View.ImageBackup || view==View.IntegritySfc || view==View.IntegrityDism || view==View.IntegrityBoth;
        }
        static bool Dedicated(View view) {
            return ServiceView(view) || view==View.Ethernet || view==View.UpdateProxy || IntegrityView(view);
        }
        internal static View ParseView(string[] args)
        {
            if(args.Length==0)return View.History;
            if(args.Length!=1)return View.Invalid;
            switch(args[0]) {
                case "--review-audio": return View.Audio;
                case "--review-scanner": return View.Scanner;
                case "--review-search": return View.Search;
                case "--review-resume-search": return View.ResumeSearch;
                case "--review-resume-audio": return View.ResumeAudio;
                case "--review-resume-spooler": return View.ResumeSpooler;
                case "--review-ethernet": return View.Ethernet;
                case "--review-update-proxy": return View.UpdateProxy;
                case "--review-integrity-backup": return View.ImageBackup;
                case "--review-integrity-sfc": return View.IntegritySfc;
                case "--review-integrity-dism": return View.IntegrityDism;
                case "--review-integrity-both": return View.IntegrityBoth;
                case "--review-driver-cache": return View.DriverCache;
                case "--review-driver-online": return View.DriverOnline;
                default: return View.Invalid;
            }
        }

        [STAThread]
        public static int Main(string[] args)
        {
            if(args.Length>0 && args[0]=="--auto")return Automatic(args);
            var view=ParseView(args);
            if(view==View.Invalid || !Environment.Is64BitProcess || !Environment.UserInteractive)return 2;
            try {
                if(!SetDefaultDllDirectories(0x800))return 2;
                Environment.CurrentDirectory=Environment.SystemDirectory;
                Check.Require(GetSystemMetrics(0x1000)==0,"Apri la manutenzione direttamente sul PC interessato.");
                using(var lease=Store.Lock()) {
                    var app=new Application();
                    var form=new ConsoleWindow(view);
                    EventHandler start=null;
                    start=delegate {
                        form.Window.ContentRendered-=start;
                        form.LoadHistory(view);
                    };
                    form.Window.ContentRendered+=start;
                    int result=app.Run(form.Window);
                    return result==0 ? form.receipt : 1;
                }
            } catch(Exception e){
                MessageBox.Show(e is Refusal ? e.Message : "Impossibile aprire il registro protetto. Chiudi altre sessioni di manutenzione e verifica i permessi.","KernAid");
                return 1;
            }
        }

        internal static View AutoView(byte code)
        {
            switch(code) {
                case 81: return View.Audio;
                case 82: return View.Scanner;
                case 83: return View.Search;
                case 84: return View.ResumeSearch;
                case 85: return View.ResumeAudio;
                case 86: return View.ResumeSpooler;
                case 87: return View.Ethernet;
                case 88: return View.UpdateProxy;
                case 91: return View.IntegritySfc;
                case 92: return View.IntegrityDism;
                case 93: return View.IntegrityBoth;
                default: return View.Invalid;
            }
        }
        internal static int Basis(View view)
        {
            return view==View.Ethernet?87000:view==View.UpdateProxy?88000:IntegrityView(view)?89000:ServiceBase(view);
        }
        internal static void VerifyScope(View view,Plan plan)
        {
            plan.Validate();
            if(ServiceView(view)) {
                bool resume=view==View.ResumeSearch || view==View.ResumeAudio || view==View.ResumeSpooler;
                Check.Require(plan.Kind==Plan.Service && plan.Target==ServiceName(view) && plan.Desired=="Running" &&
                    plan.IsExplicitResume()==resume,"Piano servizio non corrispondente.");
                return;
            }
            Check.Require((view==View.Ethernet && plan.Kind==Plan.Link) ||
                (view==View.UpdateProxy && plan.Kind==Plan.Proxy),"Piano di rete non corrispondente.");
        }

        // Full Auto accepts exactly one scope from the verified running chat.
        // It cannot open history, undo, install drivers, invoke free-form tools,
        // remove files, or change a target specified by chat or model text.
        static int Automatic(string[] args)
        {
            int failure=AutomaticPipe.Untrusted;
            try {
                if(!Environment.Is64BitProcess || !Environment.UserInteractive ||
                    !SetDefaultDllDirectories(0x800) || GetSystemMetrics(0x1000)!=0)return failure;
                Environment.CurrentDirectory=Environment.SystemDirectory;
                using(var channel=new AutomaticPipe()) {
                    byte scope=channel.Connect(args);
                    var view=AutoView(scope);
                    if(view==View.Invalid)return failure;
                    int basis=Basis(view);
                    failure=basis+3;
                    using(var lease=Store.Lock()) {
                        List<Journal> items;
                        var interrupted=Journal.Interrupted(out items);
                        if(FirstView(view,interrupted.Count,items.Select(j=>j.Last))!=view)return failure;
                        if(AutomaticPipe.Integrity(scope)) {
                            if(IntegrityRecords.Open()!=null)return 89003;
                            var app=new Application();
                            var form=new ConsoleWindow(view){integrityChannel=channel,integrityCode=scope};
                            EventHandler start=null;
                            start=delegate {
                                form.Window.ContentRendered-=start;
                                form.ReviewRepair(scope==91?IntegrityRepair.Scope.Sfc:
                                    scope==92?IntegrityRepair.Scope.Dism:IntegrityRepair.Scope.Both);
                            };
                            form.Window.ContentRendered+=start;
                            return app.Run(form.Window)==0 ? form.receipt : failure;
                        }
                        failure=basis+4;
                        if(ServiceView(view)) {
                            var row=InspectServices(view).Single();
                            if(!row.CanStart)return basis+(row.Running?1:2);
                            var preview=PreviewTarget(view,row);
                            VerifyScope(view,preview.Item);
                            failure=basis+5;
                            long granted=channel.Authorize(scope,preview.Digest);
                            failure=basis+3;
                            ApplyService(view,preview,granted,code=>failure=code);
                            return failure;
                        }
                        var plan=LinkOperation.Prepare(view==View.Ethernet?Plan.Link:Plan.Proxy);
                        VerifyScope(view,plan);
                        string digest=plan.Digest();
                        failure=basis+5;
                        long approved=channel.Authorize(scope,digest);
                        failure=basis+3;
                        return basis+Completion(ApplyConnection(view,plan,digest,approved,code=>failure=code));
                    }
                }
            } catch {return failure;}
        }

        public ConsoleWindow(View launch=View.History)
        {
            entry=launch;
            using(var stream=typeof(ConsoleWindow).Assembly.GetManifestResourceStream("Maintenance.xaml"))
                Window=(Window)XamlReader.Load(stream);
            SystemAppearance();
            Window.Activated+=delegate{SystemAppearance();};
            Window.Width=Math.Min(Window.Width,SystemParameters.WorkArea.Width-8);
            Window.Height=Math.Min(Window.Height,SystemParameters.WorkArea.Height-8);
            list=Control<ListBox>("Entries");status=Control<TextBlock>("Status");heading=Control<TextBlock>("Heading");
            details=Control<TextBox>("Details");inf=Control<TextBox>("Inf");actions=Control<WrapPanel>("Actions");
            if(Dedicated(entry))Control<WrapPanel>("Tabs").Visibility=Visibility.Collapsed;
            Control<Button>("History").Click+=delegate{History();};
            Control<Button>("Integrity").Click+=delegate{LoadHistory(View.ImageBackup);};
            Control<Button>("Services").Click+=delegate{Services();};
            Control<Button>("Cached").Click+=delegate{Drivers(false,false);};
            Control<Button>("Online").Click+=delegate{Online(false);};
            Control<Button>("Local").Click+=delegate{Drivers(false,true);};
            Window.Closing+=(s,e)=>{if(busy)e.Cancel=true;};
            list.SelectionChanged+=delegate{
                var row=list.SelectedItem as ListBoxItem;
                if(row!=null && row.Tag is Action) ((Action)row.Tag)();
            };
            Reset("Manutenzione");
        }

        void Reset(string title)
        {
            historyRows.Clear();
            list.Items.Clear();
            Control<TextBlock>("ListTitle").Text=title;
            Show("Manutenzione locale", "Seleziona un controllo. Sono disponibili interventi singoli su servizi e driver. Prima di ogni modifica esamina il backup e il piano di ripristino.\r\n\r\nQuesta versione è destinata alle prove in un ambiente sacrificabile. Non usarla su PC di clienti.");
        }
        void Show(string title,string text)
        {
            heading.Text=title;details.Text=text;details.ScrollToHome();
            actions.Children.Clear();inf.Clear();Control<StackPanel>("PathBox").Visibility=Visibility.Collapsed;
            inf.MaxLength=258;Control<TextBlock>("PathLabel").Text="Percorso completo del file INF su disco locale";
            Control<TextBox>("Source").Clear();Control<StackPanel>("SourceBox").Visibility=Visibility.Collapsed;
        }
        TextBlock Row(string title,string sub,Action onSelect)
        {
            var p=new StackPanel();
            p.Children.Add(new TextBlock{Text=title,TextWrapping=TextWrapping.Wrap,FontWeight=FontWeights.SemiBold});
            var caption=new TextBlock{Text=sub,FontSize=12,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,4,0,0)};
            p.Children.Add(caption);
            list.Items.Add(new ListBoxItem{Content=p,Tag=onSelect});
            return caption;
        }
        static string StageCaption(Journal j)
        {
            return Stage.Label(j.Last)+"   ·   "+new DateTime(j.Item.Created,DateTimeKind.Utc).ToLocalTime().ToString("g");
        }
        internal void HistoryRow(Journal j)
        {
            // Refresh the label and the journal captured by the selection handler
            // together. A reread can replace the object for the same operation.
            var current=j;
            var caption=Row(j.Item.Title,StageCaption(j),()=>Review(current));
            historyRows.Add(j.Item.Id,updated=>{current=updated;caption.Text=StageCaption(updated);});
        }
        void Button(string caption,Action run,bool primary=false)
        {
            var b=new Button{Content=caption};
            if(primary){
                b.SetResourceReference(System.Windows.Controls.Control.BackgroundProperty,"ActionBrush");
                b.SetResourceReference(System.Windows.Controls.Control.ForegroundProperty,"ActionText");
            }
            b.Click+=delegate{if(!busy && actions.Children.Contains(b))run();};actions.Children.Add(b);
        }
        bool Confirm(string message)
        {
            return MessageBox.Show(Window,message,"KernAid   /   Conferma locale",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)==MessageBoxResult.Yes;
        }
        void SetBusy(bool wait,string message)
        {
            busy=wait;
            list.IsEnabled=actions.IsEnabled=inf.IsEnabled=Control<TextBox>("Source").IsEnabled=Control<WrapPanel>("Tabs").IsEnabled=!wait;
            Control<ProgressBar>("Busy").Visibility=wait?Visibility.Visible:Visibility.Collapsed;
            status.Text=message;status.SetResourceReference(TextBlock.ForegroundProperty,"AccentBrush");
        }
        async void Work<T>(string message,Func<T> task,Action<T> done)
        {
            if(busy)return;
            SetBusy(true,message);
            IntegrityRepair.Activity=null;
            var elapsed=System.Diagnostics.Stopwatch.StartNew();
            var timer=new System.Windows.Threading.DispatcherTimer { Interval=TimeSpan.FromSeconds(1) };
            timer.Tick+=delegate {
                if(busy && timer.IsEnabled)
                    status.Text=(IntegrityRepair.Activity ?? message)+"   ·   "+elapsed.Elapsed.ToString(@"hh\:mm\:ss");
            };
            timer.Start();
            try {
                T value;
                try {value=await Task.Run(task);}
                finally {timer.Stop();IntegrityRepair.Activity=null;}
                SetBusy(false,"Operazione completata. Leggi i risultati prima di proseguire.");
                done(value);
            } catch(Exception ex) {
                // A failed operation can have written an event before throwing.
                // Require a fresh history read instead of offering obsolete rows.
                if(historyRows.Count>0)Reset("Registro da rileggere");
                SetBusy(false,"Controllo interrotto. Verifica la scheda Ripristino prima di riprovare.");
                status.SetResourceReference(TextBlock.ForegroundProperty,"WarningBrush");
                string msg=ex is Refusal || ex is InvalidOperationException ? Check.Display(ex.Message,600) :
                    "Dati o privilegi insufficienti per completare il controllo (0x"+ex.HResult.ToString("X8")+").";
                if(IntegrityView(entry)) {
                    Show("Integrità di Windows · controllo sospeso",msg);
                    status.Text="Riparazioni SFC e DISM sospese.";
                    Button("Torna all’assistente",Window.Close,true);
                    return;
                }
                Show("Operazione sospesa",msg+"\r\n\r\nSe era già iniziata una modifica, consulta il registro prima di intervenire."+
                    (entry==View.DriverOnline || entry==View.DriverCache ?
                    " Il pacchetto preparato può restare nell’archivio driver di Windows." : ""));
                if(Dedicated(entry)) {
                    Button("Torna all’assistente",Window.Close,true);
                    status.Text="Intervento sospeso. Apri Manutenzione dall’assistente e controlla Ripristino.";
                } else Button("Apri ripristino",History,true);
            }
        }
        internal static string ServiceName(View view)
        {
            switch(view) {
                case View.Audio: case View.ResumeAudio: return "Audiosrv";
                case View.Scanner: return "StiSvc";
                case View.Search: case View.ResumeSearch: return "WSearch";
                case View.ResumeSpooler: return "Spooler";
                default: throw new InvalidOperationException();
            }
        }
        internal static bool ServiceView(View view)
        {
            return view==View.Audio || view==View.Scanner || view==View.Search || view==View.ResumeSearch || view==View.ResumeAudio || view==View.ResumeSpooler;
        }
        internal static int ServiceBase(View view)
        {
            switch(view) {
                case View.Audio: return 81000;
                case View.Scanner: return 82000;
                case View.Search: return 83000;
                case View.ResumeSearch: return 84000;
                case View.ResumeAudio: return 85000;
                case View.ResumeSpooler: return 86000;
                default: throw new InvalidOperationException();
            }
        }
        static List<ServiceRepair> InspectServices(View view)
        {
            if(view==View.History)return ServiceRepair.Inspect();
            string name=ServiceName(view);
            try {return new List<ServiceRepair>{view==View.ResumeSearch?ServiceRepair.ReadRequestedSearch():
                view==View.ResumeAudio?ServiceRepair.ReadRequestedAudio():
                view==View.ResumeSpooler?ServiceRepair.ReadRequestedSpooler():ServiceRepair.Read(name)};}
            catch(Refusal ex) {
                return new List<ServiceRepair>{new ServiceRepair {Name=name,
                    Title=name=="Audiosrv"?"Audio di Windows":view==View.Scanner?"Acquisizione immagini Windows":
                        view==View.ResumeSpooler?"Spooler di stampa":"Windows Search",
                    Summary=Check.Display(ex.Message,600)+" Nessun intervento disponibile."}};
            }
        }
        void Services(View view=View.History)
        {
            Reset("Servizi Windows");
            Work("Controllo configurazione, dipendenze ed errori…",()=>InspectServices(view),items=>{
                if(ServiceView(entry))ShowTarget(items.Single());
                else ShowServices(items);
            });
        }
        internal void ShowTarget(ServiceRepair row)
        {
            string required=ServiceName(entry);
            int basis=ServiceBase(entry);
            Check.Require(row.Name==required,"Servizio diverso da quello richiesto.");
            Row(row.Title,required,()=>{});
            list.SelectedIndex=0;
            if(!row.CanStart) {
                receipt=basis+(row.Running?1:2);
                Show(row.Title,row.Summary+"\r\n\r\nNessun servizio modificato. Se il problema persiste, verifica la periferica e le impostazioni del programma.");
                status.Text="Il controllo non ha rilevato un avvio idoneo.";
                Button("Torna all’assistente",Window.Close,true);
                return;
            }
            var preview=PreviewTarget(entry,row);
            receipt=basis+4;
            Show("Esamina il piano",preview.Item.Review());
            status.Text="Solo su PC di prova. Dopo l’approvazione ricontrollo il servizio e verifico il backup prima di procedere.";
            Button("Approva e applica",()=>ApplyTarget(preview),true);
            Button("Annulla",Window.Close);
        }
        static ServiceOperation.Preview PreviewTarget(View view,ServiceRepair row)
        {
            Check.Require((view==View.ResumeSearch)==row.RequestedSearch && (view==View.ResumeAudio)==row.RequestedAudio &&
                (view==View.ResumeSpooler)==row.RequestedSpooler,
                "Tipo di piano non corrispondente.");
            return new ServiceOperation.Preview(row,ServiceName(view));
        }
        internal static int TargetResult(View view,ServiceOperation.Preview preview,Journal journal)
        {
            journal.Fresh();
            Check.Require(journal.Item.Kind==Plan.Service && journal.Item.Target==ServiceName(view) &&
                (view==View.ResumeSearch || view==View.ResumeAudio || view==View.ResumeSpooler)==journal.Item.IsExplicitResume() &&
                journal.Item.Digest()==preview.Digest && journal.Last!=Stage.Ready,
                "Il registro non attesta un intervento su questo piano.");
            return ServiceBase(view)+Completion(journal.Last);
        }
        static string ApplyService(View view,ServiceOperation.Preview preview,long approvedAt,Action<int> record)
        {
            var journal=preview.Seal(ServiceName(view),approvedAt);
            var approval=new Approval(journal,false,approvedAt);
            try {
                Operations.CheckOutstanding();
                Engine.Apply(journal,Operations.From(journal),approval);
            } catch {
                if(journal.Last!=Stage.Ready)record(TargetResult(view,preview,journal));
                throw;
            }
            record(TargetResult(view,preview,journal));
            return journal.Last;
        }
        void ApplyTarget(ServiceOperation.Preview preview)
        {
            long approvedAt=DateTime.UtcNow.Ticks;
            receipt=ServiceBase(entry)+3;
            Work("Verifica del servizio, backup e controllo dopo l’avvio…",
                ()=>ApplyService(entry,preview,approvedAt,code=>receipt=code),stage=>{
                if(stage==Stage.Verified || stage==Stage.Restored) {
                    Window.Close();
                    return;
                }
                Show(Stage.Label(stage),"L’avvio del servizio non è confermato. Consulta il registro dall’assistente prima di intervenire ancora.");
                Button("Torna all’assistente",Window.Close,true);
            });
        }
        internal void ShowServices(List<ServiceRepair> items)
        {
            foreach(var s in items) {
                var row=s;
                Row(row.Title,row.CanStart?"Avvio proposto":row.Running?"In esecuzione":"Esamina stato",()=>{
                    Show(row.Title,row.Summary+"\r\n\r\nL’avvio è disponibile solo per servizi automatici con un errore documentato, un profilo noto e un processo dedicato. Il tipo di avvio e i servizi dipendenti restano invariati.");
                    if(row.CanStart)Button("Prepara riparazione",()=>Work("Salvataggio dello stato iniziale…",()=>ServiceOperation.Prepare(row),Review),true);
                });
            }
            if(list.Items.Count>0)list.SelectedIndex=0;
        }
        internal sealed class Choice
        {
            internal Hardware Device;
            internal DriverSource Source;
        }
        static List<Choice> Options(bool online,bool local)
        {
            var result=new List<Choice>();
            var offers=local?null:DriverSource.Discover(online);
            var devices=Hardware.Read();
            if(local) {
                foreach(var h in devices.Where(x=>x.Eligible).OrderBy(x=>x.Name))
                    result.Add(new Choice{Device=h});
            } else {
                foreach(var offer in offers) {
                    var h=Hardware.Match(devices,offer);
                    if(h!=null)result.Add(new Choice{Device=h,Source=offer});
                }
            }
            return result;
        }
        void Online(bool guided)
        {
            if(Confirm("Cerca sul servizio Windows Update configurato su questo computer? Questa ricerca può aggiornare i dati della cache. Non installa pacchetti."))Drivers(true,false,guided);
            else if(guided)Window.Close();
        }
        void Drivers(bool online,bool local,bool guided=false)
        {
            Reset(local?"Dispositivi con driver OEM":online?"Offerte Windows Update":"Offerte in cache");
            Work("Identificazione dei dispositivi e delle offerte compatibili…",()=>Options(online,local),items=>{
                foreach(var c in items) {
                    var row=c;
                    Row(row.Device.Name,row.Device.Category+"   ·   "+row.Device.Version,()=>Choose(row));
                }
                if(list.Items.Count==0)
                    Show("Nessuna proposta idonea","Una ricerca vuota non prova che i driver siano aggiornati. Sono ammessi solo driver OEM firmati, dispositivi presenti e classi selezionate. Per le offerte online servono un identificativo hardware univoco e licenze già accettate.\r\n\r\nSono esclusi firmware, pacchetti multipli e driver critici per avvio e archiviazione. Per un pacchetto originale del produttore già estratto usa Pacchetto INF.");
                else if(guided)
                    Show("Scegli una periferica",(online?"Offerte di Windows Update. ":"Offerte nella cache locale. ")+
                        "Seleziona la periferica pertinente al guasto per verificare la versione e le condizioni del piano.");
                else list.SelectedIndex=0;
            });
        }
        internal void Choose(Choice c)
        {
            var h=c.Device;var source=c.Source;
            Show(h.Name,"Driver installato  "+h.Version+"   ·   "+h.Category+"\r\nCodice Windows  "+h.Problem+"\r\n\r\n"+
                (source==null?"Usa una cartella dedicata su un disco locale NTFS con un unico INF, catalogo firmato e file del produttore. Non sono ammessi programmi di installazione, archivi o percorsi di rete.":
                "Offerta Windows Update\r\n"+Check.Display(source.Title,180)+"\r\n"+Check.Display(source.Vendor,80)+"   ·   "+Check.Display(source.Model,100)+
                "\r\n\r\nLa preparazione ricontrolla l’offerta online e scarica il pacchetto se necessario.")+
                "\r\n\r\nPrima dell’installazione verranno esportati i file del driver attuale e controllate le firme, le versioni e la corrispondenza con la periferica.");
            Control<StackPanel>("PathBox").Visibility=source==null?Visibility.Visible:Visibility.Collapsed;
            Button("Prepara e verifica",()=>{
                string path=inf.Text.Trim();
                if(!Confirm("Preparare i file per "+h.Name+"?\n\n"+(source==null?"Verranno copiati i file della cartella indicata.":"Windows Update potrà scaricare il pacchetto selezionato.")+
                    " Il backup verrà salvato sul disco di sistema. L’installazione richiederà una conferma separata."))return;
                Work("Esportazione, controllo delle firme e preparazione del piano…",()=>DriverOperation.Prepare(h,source,path),Review);
            },true);
        }

        internal static int HistoryPriority(string stage)
        {
            if(stage==Stage.Verified || Stage.Closed(stage))return 2;
            // An unreviewed plan gets attention after any uncertain change.
            return stage==Stage.Ready ? 1 : 0;
        }
        internal static View FirstView(View requested,int interrupted,IEnumerable<string> history)
        {
            if(interrupted!=0 || history.Any(stage=>HistoryPriority(stage)<2))return View.History;
            return requested;
        }
        void History() { LoadHistory(View.History); }
        bool ImageLetter()
        {
            if(inf.Text.Length==1 && ((inf.Text[0]>='A' && inf.Text[0]<='Z') || (inf.Text[0]>='a' && inf.Text[0]<='z')))return true;
            status.Text="Indica la lettera del disco USB, ad esempio E.";
            status.SetResourceReference(TextBlock.ForegroundProperty,"WarningBrush");
            inf.Focus();inf.SelectAll();
            return false;
        }
        void VerifyIntegrity(IntegrityCheck.Probe target)
        {
            var name=target==IntegrityCheck.Probe.ProtectedFiles ? "SFC /verifyonly" : "DISM /ScanHealth";
            Show("Verifica di Windows",name+"\r\n\r\nIl controllo può richiedere diversi minuti. Non richiede riparazioni, download o riavvii. Windows può aggiornare i registri e lo stato diagnostico del sistema.");
            Button("Avvia il controllo",()=>{
                Work("Controllo di Windows in corso. Mantieni collegata l’alimentazione…",
                    ()=>IntegrityCheck.Run(target),result=>{
                        receipt=IntegrityCheck.Receipt(result);
                        Show(name,result.Summary());
                        status.Text="Le riparazioni richiedono un ripristino qualificato.";
                        Button("Torna all’assistente",Window.Close,true);
                    });
            },true);
            Button("Indietro",BackupImage);
        }
        internal void BackupImage()
        {
            Reset("Immagine di sistema");
            Row("Ripara con SFC","File protetti di Windows",()=>ReviewRepair(IntegrityRepair.Scope.Sfc));
            Row("Ripara con DISM","Archivio componenti",()=>ReviewRepair(IntegrityRepair.Scope.Dism));
            Row("DISM e poi SFC","Un’immagine prima di entrambi",()=>ReviewRepair(IntegrityRepair.Scope.Both));
            Row("Riprendi o ripristina","Controllo dopo il riavvio e guida WinRE",()=>Recovery(null));
            status.Text="I controlli di integrità non richiedono il disco USB. Nessuna riparazione automatica.";
            Show("Integrità e backup di Windows","Per verificare senza riparare scegli File protetti o Archivio componenti. Per una copia completa indica la lettera del disco.\r\n\r\nUsa un disco USB fisso dedicato, GPT e NTFS, con BitLocker attivo e sbloccato. Evita la chiavetta di KernAid. L’immagine conterrà dati riservati.\r\n\r\n"+
                "Nuova copia · scegli un disco vuoto e controlla la destinazione prima di approvare il piano.\r\n\r\n"+
                "Copia esistente · sullo stesso PC e con lo stesso account, verifica il catalogo e rileggi i file. Può richiedere ore. Il ripristino e l’avvio richiedono una prova separata.");
            Control<TextBlock>("PathLabel").Text="Lettera del volume di destinazione (solo una lettera)";
            Control<StackPanel>("PathBox").Visibility=Visibility.Visible;
            inf.MaxLength=1;
            inf.Focus();
            Button("File protetti · SFC",()=>VerifyIntegrity(IntegrityCheck.Probe.ProtectedFiles));
            Button("Archivio componenti · DISM",()=>VerifyIntegrity(IntegrityCheck.Probe.ComponentStore));
            Button("Controlla destinazione",()=>{
                if(!ImageLetter())return;
                char letter=inf.Text[0];
                Work("Controllo dei dischi e dei requisiti…",()=>IntegrityBackup.Preview(letter),offer=>{
                    Show("Esamina il backup",offer.Review);
                    status.Text="Destinazione controllata. La copia inizierà solo dopo l’approvazione.";
                    Button("Approva e crea l’immagine",()=>{
                        Work("Creazione in corso. Mantieni collegati alimentazione e disco…",()=>offer.Create(),message=>{
                            receipt=89071;
                            Show("Risultato del backup",message);
                            Button("Torna all’assistente",Window.Close,true);
                        });
                    },true);
                    Button("Annulla",Window.Close);
                });
            },true);
            Button("Verifica immagine esistente",()=>{
                if(!ImageLetter())return;
                char letter=inf.Text[0];
                Work("Verifica del catalogo e dei file. Mantieni collegati alimentazione e disco…",
                    ()=>IntegrityBackup.VerifyExisting(letter),message=>{
                        receipt=89076;
                        Show("Risultato della verifica",message);
                        Button("Torna all’assistente",Window.Close,true);
                    });
            });
            Button("Annulla",Window.Close);
        }
        void BackupLetter(string prompt,bool dvd)
        {
            Control<TextBlock>("PathLabel").Text=prompt;
            Control<StackPanel>("PathBox").Visibility=Visibility.Visible;
            Control<StackPanel>("SourceBox").Visibility=dvd?Visibility.Visible:Visibility.Collapsed;
            inf.MaxLength=1;inf.Focus();
        }
        void RepairResult(IntegrityRepair.Result result)
        {
            receipt=result.Receipt;
            Show(result.State=="Verified"?"Verificato dopo il riavvio":
                result.State=="AwaitingColdBoot"?"Riavvio richiesto":
                result.State=="Healthy"?"Controllo concluso":"Intervento da verificare",result.Summary);
            status.Text="Leggi l’esito e conserva il supporto di backup.";
            Button("Torna all’assistente",Window.Close,true);
        }
        internal void ReviewRepair(IntegrityRepair.Scope scope)
        {
            bool automatic=integrityChannel!=null;
            string name=scope==IntegrityRepair.Scope.Sfc?"SFC":scope==IntegrityRepair.Scope.Dism?"DISM":"DISM e poi SFC";
            bool dism=scope!=IntegrityRepair.Scope.Sfc;
            Reset("Riparazione con backup");
            Row("1 · Controlla Windows",name,null);
            Row(automatic?"2 · Piano automatico":"2 · Esamina il piano",automatic?"Controllo danni, origine e dischi":"Conferma i dischi e le operazioni",null);
            Row("3 · Ripara e verifica","Conserva l’immagine fino al collaudo",null);
            Show(name+" · prima il controllo",(automatic?
                "Full Auto · Indica il disco di backup e l’eventuale sorgente. Con «Avvia con backup» controllerò il Windows in esecuzione. Se rilevo danni, creerò e verificherò l’immagine prima di riparare i componenti richiesti. Windows può sostituire file protetti. Nessun riavvio automatico.\r\n\r\n":
                "Controllo il Windows in esecuzione. Se rilevo un danno riparabile ti mostro il piano esatto. "+
                "Solo dopo l’approvazione creo e verifico un’immagine completa dei volumi critici sul disco indicato. Se la copia non è verificabile mi fermo.\r\n\r\n")+
                "Usa un disco USB fisso dedicato e vuoto, GPT e NTFS, con BitLocker attivo e sbloccato. Tieni la chiave di ripristino a parte. La chiavetta KernAid va lasciata libera.\r\n\r\n"+
                (dism?"Per DISM puoi indicare un DVD Windows originale con install.wim della stessa edizione, lingua e revisione. Lascia vuoto per usare i soli componenti locali. Windows Update è escluso.\r\n\r\n":"")+
                "Controlla che il ripristino da immagine sia disponibile in WinRE. Collega l’alimentazione. La copia e i controlli possono durare ore.");
            BackupLetter("Disco di backup · solo la lettera",dism);
            status.Text="La prima fase controlla Windows. Nessuna riparazione avviata.";
            Button(automatic?"Avvia con backup":"Controlla e prepara il piano",()=>{
                if(!ImageLetter())return;
                string text=Control<TextBox>("Source").Text;
                if(text.Length>1 || text=="-" || (!dism && text.Length!=0)){
                    status.Text="Indica una sola lettera per il DVD oppure lascia il campo vuoto.";return;
                }
                char drive=inf.Text[0],source=text.Length==0?'-':text[0];
                receipt=IntegrityRepair.Code(scope,"Refused");
                Work("Controllo Windows, sorgente e destinazione. Mantieni i supporti collegati…",
                    ()=>IntegrityRepair.Prepare(scope,drive,source),plan=>{
                        if(!plan.Ready){
                            receipt=plan.Receipt;
                            Show("Controllo iniziale",plan.Review);
                            Button("Torna all’assistente",Window.Close,true);
                            return;
                        }
                        receipt=0;
                        string reviewed=plan.Digest;
                        Show(name+" · esamina il piano",plan.Review);
                        if(automatic) {
                            receipt=IntegrityRepair.Code(scope,"Refused");
                            Work("Full Auto · verifica della richiesta e del piano…",()=>{
                                integrityChannel.Authorize(integrityCode,reviewed);
                                receipt=IntegrityRepair.Code(scope,"Interrupted");
                                return plan.Apply(reviewed,integrityChannel.CheckLive);
                            },RepairResult);
                            return;
                        }
                        status.Text="Verifica dischi, rischi e ripristino. Il piano scade fra 10 minuti.";
                        Button("Approvo il backup e la riparazione",()=>{
                            receipt=IntegrityRepair.Code(scope,"Interrupted");
                            Work("Immagine, verifica, intervento e controllo. Non scollegare i dischi…",
                                ()=>plan.Apply(reviewed),RepairResult);
                        },true);
                        Button("Annulla",Window.Close);
                    });
            },true);
            if(entry==View.ImageBackup || entry==View.History)Button("Indietro",BackupImage);
            Button("Annulla",Window.Close);
        }
        void Recovery(IntegrityRecords pending)
        {
            Reset("Verifica e ripristino");
            string description="Collega e sblocca il disco usato per il backup. Indica la lettera attuale. Rileggo la copia, controllo la ricevuta e mostro le istruzioni per il ripristino da immagine in WinRE. "+
                "Il ripristino completo richiede una decisione separata e può sovrascrivere dati successivi.\r\n\r\n"+
                "Se Windows è stato riavviato dopo un intervento completato, ripeto i controlli richiesti. Non ripeto comandi di riparazione.";
            if(pending!=null) {
                receipt=IntegrityRepair.Code(pending.Scope,pending.State);
                string kind=pending.Scope==IntegrityRepair.Scope.Both?"DISM e SFC":
                    pending.Scope==IntegrityRepair.Scope.Sfc?"SFC":"DISM";
                description="Immagine · ID Windows "+pending.Version+" (UTC) · "+kind+"\r\n"+
                    (pending.State=="AwaitingColdBoot"?"Se hai già riavviato Windows, verifica ora il risultato. Altrimenti riavvia prima di verificare.":
                    "Intervento non convalidato. Conserva la copia. Controlla i registri di Windows. Se Windows è ancora al lavoro attendi prima di riavviare.")+
                    "\r\n\r\n"+description+"\r\n\r\n"+pending.Details+"\r\n"+pending.Review;
            }
            Show("Riprendi o ripristina",description);
            BackupLetter("Disco con l’immagine · solo la lettera",false);
            status.Text="Nessuna sovrascrittura automatica.";
            Button("Verifica e mostra il ripristino",()=>{
                if(!ImageLetter())return;
                char drive=inf.Text[0];
                if(pending!=null)receipt=IntegrityRepair.Code(pending.Scope,"Interrupted");
                Work("Rilettura dell’immagine e verifica di Windows…",()=>IntegrityRepair.Resume(drive),RepairResult);
            },true);
            if(pending==null)Button("Indietro",BackupImage);
            Button("Torna all’assistente",Window.Close);
        }
        static string ApplyConnection(View view,Plan plan,string digest,long approved,Action<int> record)
        {
            VerifyScope(view,plan);
            Operations.CheckOutstanding();
            var journal=Journal.PrepareConnection(plan,digest);
            try {
                Engine.Apply(journal,new LinkOperation(journal),new Approval(journal,false,approved));
            } finally {
                journal.Fresh();
                Check.Require(journal.Item.Kind==plan.Kind && journal.Item.Digest()==digest, "Esito non associato al piano.");
                if(journal.Last!=Stage.Ready)record(Basis(view)+Completion(journal.Last));
            }
            return journal.Last;
        }
        void Connection(View view)
        {
            string kind=view==View.Ethernet?Plan.Link:Plan.Proxy;
            int basis=view==View.Ethernet?87000:88000;
            receipt=basis+4;
            Reset("Connettività");
            Work("Controllo dell’identità e della configurazione…",()=>LinkOperation.Prepare(kind),plan=>{
                var digest=plan.Digest();
                Show("Esamina il piano",plan.Review());
                Row(plan.Title,plan.Target,()=>{});
                Button("Approva e applica",()=>{
                    long approved=DateTime.UtcNow.Ticks;
                    receipt=basis+3;
                    Work("Backup, intervento e verifica…",()=>ApplyConnection(view,plan,digest,approved,code=>receipt=code),stage=>{
                        receipt=basis+Completion(stage);
                        if(stage==Stage.Verified || stage==Stage.Restored){Window.Close();return;}
                        Show(Stage.Label(stage),"Controlla il registro prima di proseguire.");
                        Button("Torna all’assistente",Window.Close,true);
                    });
                },true);
                Button("Annulla",Window.Close);
            });
        }
        void LoadHistory(View requested)
        {
            Reset("Registro e ripristino");
            Work("Verifica del registro di manutenzione…",()=>{
                List<Journal> items;
                var interrupted=Journal.Interrupted(out items);
                return new { Items=items, Interrupted=interrupted, Integrity=IntegrityRecords.Open() };
            },result=>{
                if(result.Integrity!=null && (requested==View.History || IntegrityView(requested))) {
                    Recovery(result.Integrity);return;
                }
                var destination=FirstView(requested,result.Interrupted.Count,result.Items.Select(j=>j.Last));
                if(ServiceView(destination)){Services(destination);return;}
                switch(destination) {
                    case View.ImageBackup: BackupImage();return;
                    case View.IntegritySfc: ReviewRepair(IntegrityRepair.Scope.Sfc);return;
                    case View.IntegrityDism: ReviewRepair(IntegrityRepair.Scope.Dism);return;
                    case View.IntegrityBoth: ReviewRepair(IntegrityRepair.Scope.Both);return;
                    case View.Ethernet: case View.UpdateProxy: Connection(destination);return;
                    case View.DriverCache: Drivers(false,false,true);return;
                    case View.DriverOnline: Online(true);return;
                }
                if(Dedicated(entry)) {
                    receipt=Basis(entry)+3;
                    Show("Registro da controllare","Un piano o una registrazione richiede attenzione. Apri Manutenzione e controlla Ripristino prima di ripetere la diagnosi.");
                    status.Text="Avvio del servizio sospeso.";
                    Button("Torna all’assistente",Window.Close,true);
                    return;
                }
                if(result.Interrupted.Count>0) {
                    foreach(var item in result.Interrupted) {
                        var pending=item;
                        Row(Check.Display(pending.Title,180),"Registrazione interrotta",()=>ReviewInterrupted(pending));
                    }
                    list.SelectedIndex=0;
                    status.Text="Registro sospeso. Controlla ogni registrazione interrotta prima di proseguire.";
                    return;
                }
                foreach(var j in result.Items.OrderBy(item=>HistoryPriority(item.Last)))HistoryRow(j);
                if(requested!=View.History) {
                    status.Text="Controllo richiesto sospeso. Verifica prima il registro.";
                    Show("Intervento precedente da esaminare","Scegli la registrazione in sospeso. Verifica il piano e lo stato attuale prima di iniziare un altro controllo.");
                }
                else if(list.Items.Count>0)list.SelectedIndex=0;
                else status.Text="Nessun intervento registrato. Scegli un controllo in alto.";
            });
        }
        internal void ReviewInterrupted(Journal.InterruptedSeal pending)
        {
            Show("Pubblicazione del registro interrotta",
                Check.Display(pending.Title,180)+"\r\nOperazione  "+pending.Id+
                "\r\nFase registrata  "+Stage.Label(pending.Stage)+
                "\r\nSHA-256 del piano  "+pending.PlanHash+"\r\nSHA-256 del record  "+pending.Digest+
                "\r\n\r\nKernAid ha trovato il punto di controllo originale già scritto. Il contenuto coincide con il record e le identità dei file sono verificate."+
                "\r\n\r\nSe confermi, KernAid controllerà di nuovo l’intera sequenza e assegnerà il nome definitivo al punto di controllo. Il record e il backup restano intatti."+
                "\r\n\r\nLa pubblicazione è definitiva. Se hai dubbi, lascia il registro sospeso. Questa operazione non interviene su Windows e non autorizza riparazioni."+
                "\r\n\r\nDopo il completamento, controlla lo stato effettivo nella scheda Ripristino.");
            Button("Completa registrazione",()=>{
                if(!Confirm("Pubblicare il punto di controllo originale per l’operazione "+pending.Id+
                    "?\n\nRecord  "+pending.Digest+"\n\nIl registro conserverà questa fase. Nessuna modifica a servizi o driver.")) return;
                Work("Controllo e pubblicazione del punto di controllo…",()=>{
                    Journal.CompleteInterrupted(pending);
                    return true;
                },done=>History());
            },true);
            Button("Rileggi registro",History);
        }
        internal void ReviewConnectionArchive(Journal j,Journal.ConnectionReview proof)
        {
            string state=j.Item.Kind==Plan.Link?"La scheda Ethernet del piano risulta abilitata (codice 0).":
                "Il profilo WinHTTP del piano risulta impostato su accesso diretto.";
            Show("Mantieni la configurazione attuale?",state+
                "\r\n\r\nManca la prova che la modifica sia stata effettuata da KernAid. "+
                "La chiusura conserva lo stato attuale e il backup. Non attesta la risoluzione del guasto. "+
                "Il ripristino automatico e quello manuale da questo piano restano bloccati.\r\n\r\n"+
                "KernAid ricontrollerà lo stato e registrerà la decisione senza cambiare la rete. "+
                "La chiusura è definitiva. Se hai dubbi, lascia il piano in sospeso.\r\n\r\n"+
                "Operazione  "+proof.Id+"\r\nStato osservato  "+proof.Witness+"\r\nPiano  "+proof.PlanHash+
                "\r\nRegistro  "+proof.Head+"\r\n\r\nPiano originale\r\n"+j.Item.Review());
            Button("Mantieni e archivia",()=>{
                if(!Confirm(state+"\n\nConservare questa configurazione e archiviare definitivamente il piano?"+
                    "\n\nOperazione  "+proof.Id+"\nStato osservato  "+proof.Witness+
                    "\n\nIntervento non verificato. Ripristino bloccato."))return;
                Work("Controllo della configurazione e archiviazione…",()=>{
                    Operations.CheckOutstanding(proof.Id);
                    proof.Accept();
                    return j;
                },updated=>{Review(updated);status.Text="Piano archiviato. Nessuna modifica alla rete.";});
            });
            Button("Lascia in sospeso",History);
        }
        void ReviewArchive(Journal j,ServiceOperation.ArchiveReview proof)
        {
            string title=j.Item.Target=="Audiosrv"?"Audio di Windows":j.Item.Target=="Spooler"?"Spooler di stampa":"Windows Search";
            Show("Mantieni "+title+" in esecuzione?",
                title+" è attivo con la configurazione originale. Manca la prova che sia stato KernAid ad avviarlo.\r\n\r\n"+
                "Se confermi, chiudi la sospensione e conservi l’istanza attuale. Il servizio non verrà modificato. "+
                "L’intervento resterà non verificato e il ripristino resterà bloccato.\r\n\r\n"+
                "KernAid ricontrollerà processo, configurazione e backup, poi aggiungerà la tua decisione al registro protetto. "+
                "La chiusura è definitiva. Se hai dubbi, lascia la pratica in sospeso.\r\n\r\n"+
                "Operazione  "+proof.Id+"\r\nIstanza osservata  "+proof.Instance+"\r\nPiano  "+proof.PlanHash+
                "\r\nRegistro  "+proof.Head);
            Button("Archivia senza arrestare",()=>{
                if(!Confirm("Lasciare "+title+" in esecuzione e archiviare definitivamente il piano?"+
                    "\n\nOperazione  "+proof.Id+"\nIstanza  "+proof.Instance+
                    "\n\nNessun arresto. Intervento non verificato. Ripristino bloccato."))return;
                Work("Controllo dell’istanza e archiviazione…",()=>{
                    Operations.CheckOutstanding(proof.Id);
                    proof.Accept(j,ServiceOperation.ArchiveReview.ReadCurrent(j));
                    return j;
                },updated=>{Review(updated);status.Text="Piano archiviato. Nessuna modifica al servizio.";});
            });
            Button("Lascia in sospeso",History);
        }
        internal void Review(Journal j)
        {
            Action<Journal> update;
            if(historyRows.TryGetValue(j.Item.Id,out update))update(j);
            bool identified=!String.IsNullOrEmpty(j.Token);
            string warning=j.Last==Stage.Conflict && !identified ?
                "Ripristino bloccato. Lo stato corrente non è attribuibile con certezza a questo intervento. "+
                "Conserva il backup e verifica il dispositivo o il servizio prima di proseguire.\r\n\r\n" : "";
            if(Stage.IsConnectionRetained(j.Last))warning="Configurazione di rete conservata alla chiusura. "+
                "Intervento non verificato. Ripristino bloccato.\r\nStato osservato  "+j.RetainedInstance+
                "\r\n\r\nPiano originale\r\n";
            else if(Stage.IsRetained(j.Last))warning="Il servizio era attivo alla chiusura. Intervento non verificato. "+
                "L’istanza è stata conservata senza assegnarne il controllo a KernAid. Ripristino bloccato.\r\n"+
                "Istanza osservata  "+j.RetainedInstance+"\r\n\r\nPiano originale\r\n";
            Show(Stage.Label(j.Last),warning+j.Item.Review());
            string viewed=Check.Join(j.LastHash,j.Item.Digest());
            if(j.Last==Stage.Ready) {
                Button("Approva e applica",()=>Execute(j,false,viewed),true);
                Button("Annulla piano",()=>Work("Chiusura del piano…",()=>{j.Append(Stage.Cancelled,"");return j;},Review));
            } else if(!Stage.Closed(j.Last)) {
                Button("Rileggi e verifica",()=>Work("Verifica dello stato effettivo…",()=>{Engine.Reconcile(j,Operations.From(j));return j;},Review));
                if(j.CanArchiveResume)
                    Button("Esamina chiusura",()=>Work("Controllo del servizio e del backup…",
                        ()=>new ServiceOperation.ArchiveReview(j,ServiceOperation.ArchiveReview.ReadCurrent(j)),proof=>ReviewArchive(j,proof)));
                if(j.CanArchiveConnection)
                    Button("Esamina chiusura",()=>Work("Controllo della configurazione e del backup…",
                        ()=>new Journal.ConnectionReview(j),proof=>ReviewConnectionArchive(j,proof)));
                if(identified && (j.Last==Stage.Verified || j.Last==Stage.Conflict || j.Last==Stage.Applied))
                    Button("Ripristina",()=>Execute(j,true,viewed),true);
            }
            Button("Registro",History);
        }
        static int Completion(string stage)
        {
            return stage==Stage.StopObserved ? 76 : stage==Stage.Verified ? 71 : stage==Stage.Restored ? 72 :
                stage==Stage.Conflict ? 73 : stage==Stage.Ready || stage==Stage.Unchanged ? 75 : 74;
        }
        // The ready screen shows the complete plan, including its digest.
        // Its one explicit approval click is sufficient. Undo has its own
        // decision because it changes the newly observed configuration.
        internal static bool ConfirmReview(Journal j,bool undo,Func<string,bool> confirm)
        {
            if(!undo)return j.Last==Stage.Ready;
            if(String.IsNullOrEmpty(j.Token) ||
                (j.Last!=Stage.Verified && j.Last!=Stage.Applied && j.Last!=Stage.Conflict))return false;
            return confirm("Ripristinare lo stato precedente?"+
                "\n\n"+j.Item.Title+"\n\n"+j.Item.Risk+"\n\n"+j.Item.Rollback+
                "\n\nPiano  "+j.Item.Digest().Substring(0,16)+"\nVersione in prova. Usa solo un ambiente sacrificabile.");
        }
        void Execute(Journal j,bool undo,string viewed)
        {
            if(viewed!=Check.Join(j.LastHash,j.Item.Digest())){History();return;}
            if(!ConfirmReview(j,undo,Confirm))return;
            var approval=new Approval(j,undo);
            receipt=75;
            Work("Intervento in corso. Mantieni collegati alimentazione e dispositivo…",()=>{
                try {
                    var op=Operations.From(j);
                    if(undo) { Operations.CheckOutstanding(j.Item.Id); Engine.Undo(j,op,approval); }
                    else {Operations.CheckOutstanding();Engine.Apply(j,op,approval);}
                } catch {
                    receipt=j.Last==Stage.StopObserved ? 76 : j.Last==Stage.Restored ? 72 : j.Last==Stage.Conflict ? 73 :
                        j.Last==Stage.Ready || j.Last==Stage.Unchanged ? 75 : 74;
                    throw;
                }
                receipt=Completion(j.Last);
                return j;
            },updated=>{
                Review(updated);
                status.Text=Stage.Label(updated.Last)+"   ·   Il registro resta su questo PC.";
            });
        }
    }
}
