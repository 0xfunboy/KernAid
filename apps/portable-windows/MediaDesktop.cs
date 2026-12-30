using System;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;

namespace KernAid.Portable
{
    internal sealed partial class Desktop
    {
#if KERNAID_DIAGNOSIS_ONLY
        Task<bool> CopySelection(CaseFile report,WorkOrder order,CancellationToken cancel)
        {
            return Task.FromResult(false);
        }
#else
        sealed class FolderOwner : System.Windows.Forms.IWin32Window
        {
            public IntPtr Handle {get;set;}
        }
        string PickFolder(string description)
        {
            var owner=new FolderOwner{Handle=new System.Windows.Interop.WindowInteropHelper(MainWindow).Handle};
            using(var pick=new System.Windows.Forms.FolderBrowserDialog{Description=description,ShowNewFolderButton=false}) {
                return pick.ShowDialog(owner)==System.Windows.Forms.DialogResult.OK ? pick.SelectedPath : null;
            }
        }

        sealed class Selection
        {
            public bool Whole,Export;
            public string[] Extensions=new string[0];
        }

        Selection SelectData(WorkOrder order,bool direct)
        {
            DockPanel root;
            var w=Dialog("Quali dati devo salvare?",550,out root);
            var proposed=order.Proposal;
            Top(root,Label(direct ?
                "Controlla la selezione. La copia parte quando scegli la destinazione USB. Salvo anche i file nascosti e verifico la copia con SHA-256." :
                proposed==null || proposed.Kind=="clarify" ?
                "Precisa la selezione. Puoi scegliere i formati, una cartella intera o un’esportazione dell’applicazione." :
                "Controlla la selezione proposta dall’agente. Più avanti potrai verificare l’elenco esatto dei file."));
            var mode=new ComboBox {Padding=new Thickness(9),ItemsSource=new[]{"Tipi di file","Cartella completa","Esportazione di un’applicazione"},
                SelectedIndex=order.ApplicationBackup ? 2 : proposed!=null && proposed.Kind=="folder"?1:0};
            mode.IsEnabled=!order.ApplicationBackup;
            Top(root,mode);
            var types=new TextBox {Text=proposed==null?"":String.Join(" ",proposed.Extensions),Padding=new Thickness(9),
                MaxLength=3200,MaxHeight=82,TextWrapping=TextWrapping.Wrap,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
            Top(root,types);
            var hint=Label("",14,"#345477");Top(root,hint);
            Action describe=()=>{
                types.Visibility=mode.SelectedIndex==0?Visibility.Visible:Visibility.Collapsed;
                hint.Text=mode.SelectedIndex==0?"Inserisci le estensioni, per esempio PDF DOCX ODT. Saranno incluse le sottocartelle della cartella scelta." :
                    mode.SelectedIndex==1?"Tutti i file della cartella, anche nascosti e senza estensione, oltre alle sottocartelle. Verifica che non contenga segreti." :
                    "Scegli il programma e usa il suo backup nativo. Per proseguire serviranno un’esportazione coerente e una prova di ripristino separata.";
            };
            mode.SelectionChanged+=delegate{describe();};describe();
            var error=Label("",13,"#913A24",true);Top(root,error);
            var bottom=Bottom(root);
            var no=ControlButton("Sospendi",()=>w.Close());no.IsCancel=true;bottom.Children.Add(no);
            var selection=new Selection();
            var next=ControlButton("Continua",()=>{
                selection.Whole=mode.SelectedIndex>0;
                selection.Export=mode.SelectedIndex==2;
                if(!selection.Whole) {
                    try {selection.Extensions=WorkProposal.ExtensionsFromText(types.Text);}
                    catch(FormatException){error.Text="Scegli da 1 a 96 estensioni distinte, senza caratteri jolly o percorsi.";return;}
                }
                w.DialogResult=true;
            },"Primary");
            next.Margin=new Thickness(10,0,0,0);bottom.Children.Add(next);
            root.Children.Add(Label("Solo dati autorizzati e già controllati. File e registro dei nomi saranno in chiaro. Escludi credenziali e dati riservati. Conservo gli originali. Non copio permessi, attributi o flussi alternativi.",13,"#8A4A1A"));
            return w.ShowDialog()==true?selection:null;
        }

        bool ChooseApplication(string[] labels,string requested,bool direct)
        {
            DockPanel root;
            var w=Dialog("Backup dell’applicazione",610,out root);
            Top(root,Label("Quale applicazione vuoi salvare? L’elenco è locale e può essere incompleto. Nessun nome o percorso selezionato qui viene inviato all’AI."));
            string[] matches=ApplicationCatalog.Match(labels,requested);
            var app=new ComboBox {ItemsSource=matches.Length>0?matches:labels,IsEditable=true,
                IsTextSearchEnabled=false,Text=requested,Padding=new Thickness(9),MaxDropDownHeight=170};
            Top(root,app);
            var ready=new CheckBox { Content="Ho preparato e controllato l’esportazione nativa per questa applicazione.", VerticalContentAlignment=VerticalAlignment.Center };
            if(!direct)Top(root,ready);
            var buttons=Bottom(root);
            var close=ControlButton("Mi serve l’esportazione",()=>w.Close());close.IsCancel=true;buttons.Children.Add(close);
            Func<bool> chosen=()=>!String.IsNullOrWhiteSpace(app.Text) && app.Text.Length<=160 && (direct || ready.IsChecked==true);
            var ok=ControlButton(direct?"Scegli l’esportazione verificata":"Scegli l’esportazione",()=>{if(chosen())w.DialogResult=true;},"Primary");
            ok.Margin=new Thickness(8,0,0,0);ok.IsEnabled=chosen();buttons.Children.Add(ok);
            app.AddHandler(TextBox.TextChangedEvent,new TextChangedEventHandler((s,e)=>{ready.IsChecked=false;ok.IsEnabled=chosen();}));
            app.SelectionChanged+=delegate{ready.IsChecked=false;ok.IsEnabled=chosen();};
            ready.Checked+=delegate{ok.IsEnabled=chosen();};
            ready.Unchecked+=delegate{ok.IsEnabled=chosen();};
            root.Children.Add(Viewer("1. Apri la funzione Backup o Esporta del programma e verifica che includa gli archivi e gli allegati richiesti. Per database attivi serve una copia coerente prodotta dal programma.\r\n\r\n2. Salva il risultato in una cartella locale dedicata. Verifica che non contenga credenziali. Scegli solo questa cartella, non la cartella di installazione.\r\n\r\n3. Dopo la copia su USB prova il ripristino in un ambiente separato. Non sovrascrivere l’originale. Se il formato non è supportato, sospendi il lavoro."));
            return w.ShowDialog()==true;
        }

        bool ReviewCopy(MediaBackup.Plan plan)
        {
            DockPanel root;
            var w=Dialog("Verifica il piano di copia",680,out root);
            var bottom=Bottom(root);
            var cancel=ControlButton("Annulla",()=>w.Close());cancel.IsCancel=true;bottom.Children.Add(cancel);
            var copy=ControlButton("Approvo e avvio la copia",()=>{w.DialogResult=true;},"Primary");
            copy.Margin=new Thickness(10,0,0,0);bottom.Children.Add(copy);
            var tabs=new TabControl();
            tabs.Items.Add(new TabItem { Header="Piano e ripristino", Content=Viewer(plan.Review) });
            tabs.Items.Add(new TabItem { Header="File inclusi · "+plan.Count, Content=Viewer(plan.Manifest) });
            root.Children.Add(tabs);
            return w.ShowDialog()==true;
        }

        async Task<bool> CopySelection(CaseFile report,WorkOrder order,CancellationToken cancel)
        {
            if(report!=Last || report.MediaWarning || report.Topic!="data" || !backupPending ||
               !MaintenanceLink.Included || Mode==WorkMode.Diagnosis || closing)return false;
            MediaBackup.Plan plan=null;
            bool attempted=false;
            bool direct=BenchPolicy.WithoutReview(Mode,order.Mode,AskChecks);
            try {
                cancel.ThrowIfCancellationRequested();
                var selection=SelectData(order,direct);
                if(selection==null)return false;
                if(selection.Export) {
                    Text("State").Text="Cerco i nomi delle applicazioni sul PC…";
                    string[] apps=await Task.Run(()=>ApplicationCatalog.Read(cancel),cancel);
                    cancel.ThrowIfCancellationRequested();
                    if(closing || !ChooseApplication(apps,order.Proposal==null?"":order.Proposal.Application,direct)) {
                        orderNotice="Serve l’esportazione nativa dell’applicazione. Riprendi il lavoro quando è disponibile.";
                        return false;
                    }
                }
                Text("State").Text="Seleziona le cartelle. I nomi restano sul PC e sulla USB.";
                var from=PickFolder(selection.Export ? "1 di 2 · Seleziona la cartella NTFS della sola esportazione nativa." :
                    "1 di 2 · Scegli la cartella di origine NTFS. Includo le sottocartelle.");
                if(String.IsNullOrEmpty(from))return false;
                var to=PickFolder(direct ?
                    "2 di 2 · Scegli una cartella USB rimovibile NTFS separata. Con OK avvii la copia in una nuova cartella." :
                    "2 di 2 · Scegli una cartella su una chiavetta USB rimovibile NTFS separata.");
                if(String.IsNullOrEmpty(to))return false;
                Action<string> progress=s=>UI(()=>Text("State").Text=s);
                plan=await Task.Run(()=>MediaBackup.Prepare(from,to,selection.Extensions,selection.Whole,progress,cancel),cancel);
                cancel.ThrowIfCancellationRequested();
                if(closing || (!direct && !ReviewCopy(plan)))return false;
                cancel.ThrowIfCancellationRequested();
                attempted=true;
                var receipt=await Task.Run(()=>MediaBackup.Copy(plan,progress,cancel),cancel);
                report.CopiedFiles=plan.Count;
                report.Activity.Add("Copia locale · "+plan.Count+" file verificati con SHA-256.");
                report.Outcome=receipt;
                // Verification covers copied bytes only. Do not silently relax
                // the requested scope when no operator reviewed the inventory.
                if(direct && !plan.CompleteSelection) {
                    orderNotice="Copia parziale. Nessun file trovato per "+plan.MissingFormats+
                        ". Controlla l’origine e la selezione. Manutenzione sospesa.";
                    report.Outcome=orderNotice+" "+receipt;
                    return false;
                }
                if(selection.Export) {
                    report.ApplicationExport=true;
                    bool tested=!direct && !closing && MessageBox.Show(MainWindow,
                        receipt+"\n\nHai ripristinato l’esportazione in un ambiente separato e verificato che si apra con i dati e gli allegati richiesti? In caso di dubbio scegli No. Le riparazioni resteranno sospese.",
                        "Verifica dell’applicazione",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes;
                    report.RestoreConfirmed=tested;
                    if(!tested){orderNotice="Ripristino dell’applicazione da verificare. La sola copia dei file è conclusa.";return false;}
                    report.Activity.Add("Prova di ripristino dell’esportazione confermata dal tecnico.");
                }
                return true;
            } catch(OperationCanceledException) {
                orderNotice="Copia interrotta.";
            } catch(MediaBackup.Refusal e) {
                orderNotice=e.Message;
            } catch {
                orderNotice="Non ho potuto verificare la copia. Controlla origine, supporto e autorizzazioni.";
            }
            if(attempted && plan!=null && !closing) {
                if(direct)orderNotice+=" Conserva gli originali. Considera incompleta l’eventuale copia e controlla il registro "+
                    System.IO.Path.GetFileName(plan.JournalPath)+" sulla chiavetta.";
                else MessageBox.Show(MainWindow,"Considera incompleta l’eventuale copia in\n"+plan.OutputDirectory+
                    "\nConserva gli originali e verifica il registro sulla chiavetta.","KernAid",MessageBoxButton.OK,MessageBoxImage.Warning);
            }
            return false;
        }
#endif
    }
}
