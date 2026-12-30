using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;

namespace KernAid.Portable
{
    internal sealed partial class Desktop
    {
        Window Dialog(string title, double height, out DockPanel root)
        {
            root=new DockPanel {Margin=new Thickness(25)};
            var panel=new Window {Owner=MainWindow,Title="KernAid   /   "+title,WindowStartupLocation=WindowStartupLocation.CenterOwner,
                Width=Math.Min(780,Math.Max(510,MainWindow.ActualWidth-34)),Height=Math.Min(height,Math.Max(295,MainWindow.ActualHeight-30)),
                MinHeight=295,MinWidth=510,Background=Ink("#F5F8FB"),Content=root,FontFamily=MainWindow.FontFamily,
                FontSize=14,ShowInTaskbar=false};
            var label=Label(title,21,"#142D42",true);
            label.Margin=new Thickness(0,0,0,14);DockPanel.SetDock(label,Dock.Top);root.Children.Add(label);
            Theme.AttachDialog(panel);
            return panel;
        }
        static void Top(DockPanel p, FrameworkElement element)
        {
            element.Margin=new Thickness(0,0,0,12);DockPanel.SetDock(element,Dock.Top);p.Children.Add(element);
        }
        static StackPanel Bottom(DockPanel p)
        {
            var buttons=new StackPanel {Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right, Margin=new Thickness(0,15,0,0)};
            DockPanel.SetDock(buttons,Dock.Bottom);p.Children.Add(buttons);return buttons;
        }
        static TextBox Viewer(string body)
        {
            return new TextBox{IsReadOnly=true,Text=body,TextWrapping=TextWrapping.Wrap,FontSize=14,Foreground=Ink("#203C51"),
                BorderBrush=Ink("#D5E1E9"),Padding=new Thickness(14),VerticalScrollBarVisibility=ScrollBarVisibility.Auto,IsUndoEnabled=false};
        }

        bool Consent(string text,WorkOrder order)
        {
            DockPanel p;
            var w=Dialog("Esamina i dati da inviare",625,out p);
            Top(p,Label("GemRouter   /   "+Model.Name+"   ·   gemr.airewardrop.xyz",14,"#086F67",true));
            Top(p,Label("Una sola scelta per questa richiesta. GemRouter riceverà la domanda, le misure aggregate e i riferimenti dei controlli pertinenti. Nomi e percorsi scelti per la copia restano sul PC."));
            Top(p,Label("Una proposta iniziale e fino a "+(Find<CheckBox>("Plan").IsChecked==true?6:4)+" richieste per ambito, con un nuovo tentativo in caso di errore temporaneo. Nessun permesso di modifica.",13,"#506576"));
            var bottom=Bottom(p);
            var cancel=ControlButton("Resta in locale",()=>w.Close()); cancel.IsCancel=true; bottom.Children.Add(cancel);
            var send=ControlButton("Autorizza per questo lavoro",()=>{ w.DialogResult=true; },"Primary");
            send.Margin=new Thickness(10,0,0,0);bottom.Children.Add(send);
            p.Children.Add(Viewer(text.Replace("},{","},\r\n{").Replace("\",\"","\",\r\n\"")));
            return w.ShowDialog()==true;
        }

        static bool Reference(string value)
        {
            Uri uri;
            return Uri.TryCreate(value,UriKind.Absolute,out uri) && uri.Scheme=="https" && uri.IsDefaultPort && uri.UserInfo.Length==0 &&
                new[]{"learn.microsoft.com","support.microsoft.com","support.apple.com","manpages.debian.org"}.Contains(uri.Host);
        }

        void ReadOnly(string title,string body,string[] links)
        {
            DockPanel p;
            var w=Dialog(title,650,out p);
            var view=Viewer(body);
            var search=new TextBox{Padding=new Thickness(7),BorderBrush=Ink("#CADAE3"),ToolTip="Filtra righe e contesto"};
            Top(p,Label("Cerca nei dettagli",13,"#486579"));
            Top(p,search);
            search.TextChanged+=delegate {
                string query=search.Text.Trim();
                if(query.Length==0){view.Text=body;return;}
                var lines=body.Replace("\r","").Split('\n');
                var hits=new SortedSet<int>();
                for(int i=0;i<lines.Length;i++)
                    if(lines[i].IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0)
                        for(int j=Math.Max(0,i-1);j<=i+1 && j<lines.Length;j++) hits.Add(j);
                view.Text=hits.Count==0?"Nessuna corrispondenza.":String.Join("\r\n",hits.Select(j=>lines[j]));
            };
            var bottom=Bottom(p);
            if(links!=null) {
                int n=0;
                foreach(string url in links.Where(Reference).Distinct().Take(5)){
                    string target=url;
                    var open=ControlButton("Fonte "+(++n),()=>Launch(target));
                    open.ToolTip=target;open.Margin=new Thickness(0,0,8,0);bottom.Children.Add(open);
                }
            }
            var cancel=ControlButton("Chiudi",()=>w.Close(),"Primary");cancel.IsCancel=true;bottom.Children.Add(cancel);
            p.Children.Add(view);w.ShowDialog();
        }
        void Details(Evidence e)
        {
            string body=e.Details ?? "";
            bool guide=e.Id=="knowledge" || e.Id=="web";
            ReadOnly(Workers.Titles[e.Id],body,guide ? body.Split(new[]{'\n','\r'},StringSplitOptions.RemoveEmptyEntries):null);
        }
        void Library()
        {
            DockPanel p;
            var w=Dialog("Guide tecniche",600,out p);
            Top(p,Label("Disponibili anche offline. Linux e macOS offrono consulenza senza scansioni del PC Windows."));
            var choices=new ComboBox {ItemsSource=Triage.Labels.Values,SelectedItem=Last==null ? Triage.Labels["drivers"] : Triage.Labels[Last.Topic],Padding=new Thickness(9)};
            Top(p,choices);
            var preview=Viewer("");
            Func<Evidence> entry=()=>Knowledge.Local(Triage.Labels.First(k=>k.Value==(string)choices.SelectedItem).Key);
            choices.SelectionChanged+=delegate{preview.Text=entry().Details;};
            preview.Text=entry().Details;
            var buttons=Bottom(p);
            var sources=ControlButton("Consulta le fonti",()=>{var e=entry();w.Close();Details(e);});
            sources.Margin=new Thickness(0,0,8,0);buttons.Children.Add(sources);
            var close=ControlButton("Chiudi",()=>w.Close(),"Primary");close.IsCancel=true;buttons.Children.Add(close);
            p.Children.Add(preview);w.ShowDialog();
        }

        // Local operator actions only. The model never supplies an executable,
        // protocol, file or argument and has no path to this method.
        void OpenPanel(string section)
        {
            switch(section) {
                case "devices": Launch(Path.Combine(Environment.SystemDirectory,"mmc.exe"),Path.Combine(Environment.SystemDirectory,"devmgmt.msc"));break;
                case "network": Launch("ms-settings:network-status");break;
                case "updates": Launch("ms-settings:windowsupdate");break;
                case "storage": case "data": case "reset": Launch("ms-settings:storagesense");break;
                case "display": Launch("ms-settings:display");break;
                case "office": Launch("ms-settings:network-status");break;
                case "protection": Launch("ms-settings:windowsdefender");break;
                case "print": Launch("ms-settings:printers");break;
                case "audio": Launch("ms-settings:sound");break;
                case "performance": Launch(Path.Combine(Environment.SystemDirectory,"Taskmgr.exe"));break;
                case "crashes": case "boot": Launch(Path.Combine(Environment.SystemDirectory,"perfmon.exe"),"/rel");break;
                default: Launch("ms-settings:about");break;
            }
        }
        void Launch(string destination,string argument="")
        {
            try {
                var info=new ProcessStartInfo {FileName=destination, WorkingDirectory=Environment.SystemDirectory, UseShellExecute=true, Arguments=argument};
                Process.Start(info);
            } catch {MessageBox.Show(MainWindow,"Non riesco ad aprire lo strumento. Puoi usare la ricerca di Windows.","KernAid");}
        }
        // A drill-down over the same typed readings used by the local
        // verifier. It never refreshes observations or runs maintenance.
        internal StackPanel FindingsPanel(IEnumerable<CaseFile> work,bool exceptionsOnly)
        {
            var list=new StackPanel();
            foreach(var item in work) {
                var readings=item.Items.Where(e=>Workers.HostTool(e.Id)).ToArray();
                var flagged=readings.Where(e=>!e.Comparable || e.Status=="warning").ToArray();
                if(exceptionsOnly && flagged.Length==0 && readings.Length>0)continue;
                var panel=new StackPanel();
                string state=item.Archived?"Misure storiche":item.Superseded?"Misure precedenti all’intervento":
                    item.Functional?"Prova confermata":item.Verified?"Prova funzionale necessaria":"Da verificare";
                panel.Children.Add(Label(TopicTitle(item)+"   /   "+state,16,"#17384D",true));
                panel.Children.Add(Label(item.ObservedUtc.ToLocalTime().ToString("dd/MM  HH:mm:ss")+"   ·   "+OriginLabel(item),13,"#506576"));
                if(item.CopiedFiles>0)panel.Children.Add(Label("Copia verificata · "+item.CopiedFiles+" file"+
                    (item.ApplicationExport?(item.RestoreConfirmed?" · ripristino confermato":" · ripristino da provare"):""),14,"#086F67",true));
                string receipt=WorkReceipt(item);
                if(receipt!="")panel.Children.Add(Label("Manutenzione · "+receipt,14,"#805022",true));
                if(!String.IsNullOrWhiteSpace(item.Difference)) {
                    var comparison=new Expander{Header="Confronto con la misura precedente",Content=Label(item.Difference,13,"#245F65"),
                        IsExpanded=true,Margin=new Thickness(0,10,0,2)};
                    panel.Children.Add(comparison);
                }
                if(readings.Length==0)panel.Children.Add(Label("Nessuna misura locale disponibile per questo ambito.",13,"#805022"));
                foreach(var e in (exceptionsOnly ? flagged : readings).OrderByDescending(x=>x.Status=="warning").ThenBy(x=>x.Comparable)) {
                    var row=new DockPanel();
                    var badge=Label(!e.Comparable?"Incompleto":e.Status=="warning"?"Avviso":"Rilevato",12,
                        !e.Comparable || e.Status=="warning"?"#954616":"#137263",true);
                    badge.Width=95;
                    row.Children.Add(badge);
                    var data=new StackPanel();
                    data.Children.Add(Label(Workers.Titles[e.Id],14,"#1C3954",true));
                    data.Children.Add(Label(e.Summary,13,"#486579"));
                    row.Children.Add(data);
                    var more=ControlButton("",()=>Details(e));
                    more.Content=row;more.ToolTip="Esamina i dati locali";
                    more.HorizontalContentAlignment=HorizontalAlignment.Stretch;
                    more.Margin=new Thickness(0,6,0,0);
                    panel.Children.Add(more);
                }
                list.Children.Add(new Border{Background=Ink("#FFFFFF"),Child=panel,Padding=new Thickness(14),
                    CornerRadius=new CornerRadius(10),Margin=new Thickness(0,0,8,10)});
            }
            if(list.Children.Count==0)list.Children.Add(Label("Nessun avviso o dato incompleto nelle misure locali. La prova della funzione resta separata."));
            return list;
        }

        void ShowFindings()
        {
            if(active!=null || currentWork.Count==0)return;
            DockPanel root;
            var window=Dialog("Riscontri dell’ultimo lavoro",650,out root);
            var filter=new CheckBox{Content="Solo avvisi e dati incompleti",VerticalContentAlignment=VerticalAlignment.Center};
            Top(root,filter);
            var close=ControlButton("Chiudi",()=>window.Close(),"Primary");
            close.IsCancel=true;Bottom(root).Children.Add(close);
            var scroll=new ScrollViewer{VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled};
            root.Children.Add(scroll);
            Action draw=()=>{scroll.Content=FindingsPanel(currentWork,filter.IsChecked==true);scroll.ScrollToTop();};
            filter.Checked+=delegate{draw();};filter.Unchecked+=delegate{draw();};
            draw();window.ShowDialog();
        }

        void Overview()
        {
            if(active!=null)return;
            if(Last==null){ResumePractice();return;}
            DockPanel root;
            var window=Dialog("Pratica · "+Last.CaseId.Substring(0,6).ToUpperInvariant(),660,out root);
            int calls=cases.Sum(x=>x.Requests.Count);
            Top(root,Label(cases.Count+" controlli in cronologia   ·   "+calls+" richieste AI in questa sessione   ·   Ultimi 10 controlli",13,"#506576"));
            var bottom=Bottom(root);
            Action<string,Action> action=(title,run)=>{
                var button=ControlButton(title,()=>{window.Close();run();});
                button.Margin=new Thickness(5,0,0,0);
                button.Padding=new Thickness(10,8,10,8);
                bottom.Children.Add(button);
            };
            action("Salva pratica",SavePractice);
            action("Rapporto tecnico",()=>Export(false));
            action("Rapporto cliente",()=>Export(true));
            action("Chiudi",()=>{});
            var list=new StackPanel();
            foreach(var item in cases.AsEnumerable().Reverse()) {
                var row=new StackPanel();
                var title=TopicTitle(item)+"   ·   "+item.ObservedUtc.ToLocalTime().ToString("dd/MM  HH:mm:ss");
                row.Children.Add(Label(title,15,"#123847",true));
                row.Children.Add(Label(OriginLabel(item),13,"#506576"));
                string state=item.Archived ? "Storico da aggiornare" : item.Superseded ? "Misure precedenti all’intervento" : item.Functional ? "Confermato dal tecnico" :
                    item.Verified ? "Prova funzionale da confermare" : "Da verificare";
                row.Children.Add(Label(state+"   ·   "+item.Outcome,14,item.Verified ? "#086F67" : "#805022"));
                foreach(var e in item.Items.Where(x=>x.Status=="warning" && x.Id!="web" && x.Id!="knowledge"))
                    row.Children.Add(Label(Workers.Titles[e.Id]+" · "+e.Summary,13,"#80421D"));
                var missing=item.Items.Where(e=>!e.Comparable).Select(e=>Workers.Titles[e.Id]).ToArray();
                if(missing.Length>0)row.Children.Add(Label("Dati incompleti · "+String.Join(", ",missing),13,"#526678"));
                var buttons=new WrapPanel{Margin=new Thickness(0,9,0,0)};
                buttons.Children.Add(ControlButton("Piano e verifiche",()=>{window.Close(); ReadOnly(title,PlanDetails(item),null);}));
                if(!Triage.Advisory(item.Topic)) {
                    var again=ControlButton(WorkOrder.RepeatCaption,()=>{window.Close();Begin(item.Question,false,false,item);});
                    again.Margin=new Thickness(8,0,0,0); buttons.Children.Add(again);
                }
                row.Children.Add(buttons);
                list.Children.Add(new Border { Background=Ink("#FFFFFF"),Padding=new Thickness(16),Child=row,
                    CornerRadius=new CornerRadius(10),Margin=new Thickness(0,0,8,10) });
            }
            root.Children.Add(new ScrollViewer {Content=list,VerticalScrollBarVisibility=ScrollBarVisibility.Auto});
            window.ShowDialog();
        }

        void SavePractice()
        {
            if(Last==null || active!=null)return;
            var save=new SaveFileDialog {Title="Misure cifrate · ultimi 10 controlli · solo questo account e PC",
                Filter="Pratica KernAid (*.kac)|*.kac",DefaultExt=".kac",FileName="Pratica-"+DateTime.Now.ToString("yyyyMMdd-HHmmss")+".kac",
                OverwritePrompt=true,AddExtension=true};
            if(save.ShowDialog(MainWindow)!=true)return;
            try {CaseArchive.Save(save.FileName,cases);}
            catch {MessageBox.Show(MainWindow,"Salvataggio non riuscito. Scegli un nome nuovo su un’unità locale scrivibile. Sono ammesse solo le misure valide.","KernAid");}
        }
        void ResumePractice()
        {
            if(active!=null)return;
            var open=new OpenFileDialog {Title="Riprendi sullo stesso PC con lo stesso account Windows",Filter="Pratica KernAid (*.kac)|*.kac",CheckFileExists=true};
            if(open.ShowDialog(MainWindow)!=true)return;
            List<CaseFile> history;
            try {history=CaseArchive.Load(open.FileName);}
            catch {MessageBox.Show(MainWindow,"Pratica illeggibile o salvata con un altro account o PC. La diagnosi aperta è intatta.","KernAid");return;}
            if(Last!=null && MessageBox.Show(MainWindow,"Sostituire la diagnosi aperta? I controlli non salvati andranno persi.","Riprendi pratica",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
            Reset();
            Find<StackPanel>("Welcome").Visibility=Visibility.Collapsed;
            Log.Visibility=Visibility.Visible;
            FrameworkElement latest=null;
            foreach(var item in history) {
                var group=new StackPanel {Margin=new Thickness(0,12,0,16)};
                Log.Children.Add(group); turns.Add(group); cases.Add(item); Last=item; group.Tag=item;
                group.Children.Add(Label(TopicTitle(item)+"   ·   "+item.ObservedUtc.ToLocalTime().ToString("dd/MM/yyyy HH:mm"),14,"#345477",true));
                latest=AddReply(group,item);
            }
            supportWarning=cases.Any(c=>c.MediaWarning);
            ModeChanged();
            Text("Section").Text="Ripresa · "+TopicTitle(Last);
            Wait(false); ShowReply(latest);
        }
        void Export(bool customer)
        {
            if(Last==null || active!=null)return;
            string report;
            try {report=CaseArchive.Report(cases,customer);}
            catch {MessageBox.Show(MainWindow,"Non è possibile convalidare tutte le misure del rapporto.","KernAid");return;}
            if(!customer && consoleReceipt!="")report+="\r\n"+consoleReceipt+"\r\nL’esito della console non attesta la risoluzione dei guasti segnalati.\r\n";
            var save=new SaveFileDialog {Title="Salva solo i riepiloghi e i confronti, senza conversazione o inventario",DefaultExt=".txt",
                InitialDirectory=Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Filter="Rapporto KernAid (*.txt)|*.txt",FileName=(customer?"KernAid-Cliente-":"KernAid-Tecnico-")+DateTime.Now.ToString("yyyyMMdd-HHmmss")+".txt",OverwritePrompt=true,AddExtension=true};
            if(save.ShowDialog(MainWindow)==true){
                try {
                    using(var output=new FileStream(save.FileName,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                    using(var writer=new StreamWriter(output,new UTF8Encoding(true)))writer.Write(report);
                } catch {MessageBox.Show(MainWindow,"Impossibile creare il rapporto. Scegli un nome nuovo e una cartella scrivibile.","KernAid");}
            }
        }
    }
}
