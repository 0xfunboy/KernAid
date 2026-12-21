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
[assembly:System.Reflection.AssemblyVersion("0.2.0.0")]

namespace KernAid.Maintenance
{
    internal sealed class ConsoleWindow
    {
        [DllImport("kernel32.dll")] static extern bool SetDefaultDllDirectories(uint paths);
        [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
        internal readonly Window Window;
        readonly ListBox list;
        readonly TextBlock status,heading;
        readonly TextBox details,inf;
        readonly WrapPanel actions;
        bool busy;
        T Control<T>(string id) where T:class {return Window.FindName(id) as T;}
        static SolidColorBrush Paint(string hex) {return (SolidColorBrush)new BrushConverter().ConvertFromString(hex);}

        [STAThread]
        public static int Main(string[] args)
        {
            if(args.Length!=0 || !Environment.Is64BitProcess || !Environment.UserInteractive)return 2;
            try {
                if(!SetDefaultDllDirectories(0x800))return 2;
                Environment.CurrentDirectory=Environment.SystemDirectory;
                Check.Require(GetSystemMetrics(0x1000)==0,"Apri la manutenzione direttamente sul PC interessato.");
                using(var lease=Store.Lock()) {
                    var app=new Application();
                    var form=new ConsoleWindow();
                    form.Window.ContentRendered+=delegate{form.History();};
                    return app.Run(form.Window);
                }
            } catch(Exception e){
                MessageBox.Show(e is Refusal ? e.Message : "Impossibile aprire il registro protetto. Chiudi altre sessioni di manutenzione e verifica i permessi.","KernAid");
                return 1;
            }
        }

        public ConsoleWindow()
        {
            using(var stream=typeof(ConsoleWindow).Assembly.GetManifestResourceStream("Maintenance.xaml"))
                Window=(Window)XamlReader.Load(stream);
            Window.Width=Math.Min(Window.Width,SystemParameters.WorkArea.Width-8);
            Window.Height=Math.Min(Window.Height,SystemParameters.WorkArea.Height-8);
            list=Control<ListBox>("Entries");status=Control<TextBlock>("Status");heading=Control<TextBlock>("Heading");
            details=Control<TextBox>("Details");inf=Control<TextBox>("Inf");actions=Control<WrapPanel>("Actions");
            Control<Button>("History").Click+=delegate{History();};
            Control<Button>("Services").Click+=delegate{Services();};
            Control<Button>("Cached").Click+=delegate{Drivers(false,false);};
            Control<Button>("Online").Click+=delegate{
                if(Confirm("Cerca sul servizio Windows Update configurato su questo computer? Questa ricerca può aggiornare i dati della cache. Non installa pacchetti."))Drivers(true,false);
            };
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
            list.Items.Clear();
            Control<TextBlock>("ListTitle").Text=title;
            Show("Manutenzione locale", "Seleziona un controllo. Sono disponibili interventi singoli su servizi e driver. Prima di ogni modifica esamina il backup e il piano di ripristino.\r\n\r\nQuesta versione è destinata alle prove in un ambiente sacrificabile. Non usarla su PC di clienti.");
        }
        void Show(string title,string text)
        {
            heading.Text=title;details.Text=text;details.ScrollToHome();
            actions.Children.Clear();inf.Clear();Control<StackPanel>("PathBox").Visibility=Visibility.Collapsed;
        }
        void Row(string title,string sub,Action onSelect)
        {
            var p=new StackPanel();
            p.Children.Add(new TextBlock{Text=title,TextWrapping=TextWrapping.Wrap,FontWeight=FontWeights.SemiBold});
            p.Children.Add(new TextBlock{Text=sub,FontSize=12,TextWrapping=TextWrapping.Wrap,Foreground=Paint("#4F6879"),Margin=new Thickness(0,4,0,0)});
            list.Items.Add(new ListBoxItem{Content=p,Tag=onSelect});
        }
        void Button(string caption,Action run,bool primary=false)
        {
            var b=new Button{Content=caption};
            if(primary){b.Background=Paint("#05766D");b.Foreground=Brushes.White;}
            b.Click+=delegate{if(!busy)run();};actions.Children.Add(b);
        }
        bool Confirm(string message)
        {
            return MessageBox.Show(Window,message,"KernAid   /   Conferma locale",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)==MessageBoxResult.Yes;
        }
        void SetBusy(bool wait,string message)
        {
            busy=wait;
            list.IsEnabled=actions.IsEnabled=inf.IsEnabled=Control<WrapPanel>("Tabs").IsEnabled=!wait;
            Control<ProgressBar>("Busy").Visibility=wait?Visibility.Visible:Visibility.Collapsed;
            status.Text=message; status.Foreground=Paint("#156E65");
        }
        async void Work<T>(string message,Func<T> task,Action<T> done)
        {
            if(busy)return;
            SetBusy(true,message);
            try {
                T value=await Task.Run(task);
                SetBusy(false,"Operazione completata. Leggi i risultati prima di proseguire.");
                done(value);
            } catch(Exception ex) {
                SetBusy(false,"Controllo interrotto. Verifica la scheda Ripristino prima di riprovare.");
                status.Foreground=Paint("#A54319");
                string msg=ex is Refusal || ex is InvalidOperationException ? Check.Display(ex.Message,600) :
                    "Dati o privilegi insufficienti per completare il controllo (0x"+ex.HResult.ToString("X8")+").";
                Show("Operazione sospesa",msg+"\r\n\r\nSe era già iniziata una modifica, consulta il registro prima di intervenire. Il pacchetto preparato può restare nell’archivio driver di Windows.");
                Button("Apri ripristino",History,true);
            }
        }
        void Services()
        {
            Reset("Servizi Windows");
            Work("Controllo configurazione, dipendenze ed errori…",ServiceRepair.Inspect,items=>{
                foreach(var s in items) {
                    var row=s;
                    Row(row.Title,row.CanStart?"Avvio proposto":row.Running?"In esecuzione":"Esamina stato",()=>{
                        Show(row.Title,row.Summary+"\r\n\r\nL’avvio è disponibile solo per servizi automatici con un errore documentato, un profilo noto e un processo dedicato. Il tipo di avvio e i servizi dipendenti restano invariati.");
                        if(row.CanStart)Button("Prepara riparazione",()=>Work("Salvataggio dello stato iniziale…",()=>ServiceOperation.Prepare(row),Review),true);
                    });
                }
                if(list.Items.Count>0)list.SelectedIndex=0;
            });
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
        void Drivers(bool online,bool local)
        {
            Reset(local?"Dispositivi con driver OEM":online?"Offerte Windows Update":"Offerte in cache");
            Work("Identificazione dei dispositivi e delle offerte compatibili…",()=>Options(online,local),items=>{
                foreach(var c in items) {
                    var row=c;
                    Row(row.Device.Name,row.Device.Category+"   ·   "+row.Device.Version,()=>Choose(row));
                }
                if(list.Items.Count==0)
                    Show("Nessuna proposta idonea","Una ricerca vuota non prova che i driver siano aggiornati. Sono ammessi solo driver OEM firmati, dispositivi presenti e classi selezionate. Per le offerte online servono un identificativo hardware univoco e licenze già accettate.\r\n\r\nSono esclusi firmware, pacchetti multipli e driver critici per avvio e archiviazione. Per un pacchetto originale del produttore già estratto usa Pacchetto INF.");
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

        void History()
        {
            Reset("Registro e ripristino");
            Work("Verifica del registro di manutenzione…",Journal.History,items=>{
                foreach(var j in items){
                    var row=j;
                    Row(row.Item.Title,Stage.Label(row.Last)+"   ·   "+new DateTime(row.Item.Created,DateTimeKind.Utc).ToLocalTime().ToString("g"),()=>Review(row));
                }
                if(list.Items.Count>0)list.SelectedIndex=0;
                else status.Text="Nessun intervento registrato. Scegli un controllo in alto.";
            });
        }
        internal void Review(Journal j)
        {
            Show(Stage.Label(j.Last),j.Item.Review());
            string viewed=Check.Join(j.LastHash,j.Item.Digest());
            if(j.Last==Stage.Ready) {
                Button("Approva e applica",()=>Execute(j,false,viewed),true);
                Button("Annulla piano",()=>Work("Chiusura del piano…",()=>{j.Append(Stage.Cancelled,"");return j;},Review));
            } else if(!Stage.Closed(j.Last)) {
                Button("Rileggi e verifica",()=>Work("Verifica dello stato effettivo…",()=>{Engine.Reconcile(j,Operations.From(j));return j;},Review));
                if(j.Last==Stage.Verified || j.Last==Stage.Conflict || j.Last==Stage.Applied)
                    Button("Ripristina",()=>Execute(j,true,viewed),true);
            }
            Button("Registro",History);
        }
        void Execute(Journal j,bool undo,string viewed)
        {
            if(viewed!=Check.Join(j.LastHash,j.Item.Digest())){History();return;}
            if(!Confirm((undo?"Ripristinare lo stato precedente?":"Applicare questa modifica a Windows?")+
                "\n\n"+j.Item.Title+"\n\n"+j.Item.Risk+"\n\n"+j.Item.Rollback+
                "\n\nPiano  "+j.Item.Digest().Substring(0,16)+"\nVersione in prova. Usa solo un ambiente sacrificabile."))return;
            var approval=new Approval(j,undo);
            Work("Intervento in corso. Mantieni collegati alimentazione e dispositivo…",()=>{
                var op=Operations.From(j);
                if(undo) { Operations.CheckOutstanding(j.Item.Id); Engine.Undo(j,op,approval); }
                else {Operations.CheckOutstanding();Engine.Apply(j,op,approval);}
                return j;
            },updated=>{
                Review(updated);
                status.Text=Stage.Label(updated.Last)+"   ·   Il registro resta su questo PC.";
            });
        }
    }
}
