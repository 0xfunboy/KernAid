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
                Width=Math.Min(780,MainWindow.ActualWidth-34),Height=Math.Min(height,MainWindow.ActualHeight-30),
                MinHeight=295,MinWidth=510,Background=Ink("#F5F8FB"),Content=root,FontFamily=MainWindow.FontFamily,
                FontSize=14,ShowInTaskbar=false};
            var label=Label(title,21,"#142D42",true);
            label.Margin=new Thickness(0,0,0,14);DockPanel.SetDock(label,Dock.Top);root.Children.Add(label);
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
        void Profile()
        {
            DockPanel p;
            var w=Dialog("Accesso a Gemrouter",385,out p);
            Top(p,Label(Model.Name+"   ·   gemr.airewardrop.xyz",15,"#08786F",true));
            Top(p,Label(Model.Configured() ? "Profilo privato sulla chiavetta. Chi ha accesso alla cartella può riutilizzare la chiave. Non distribuirla." :
                "Inserisci una chiave per questa sessione. Resterà in memoria fino alla chiusura dell’app."));
            var secret=new PasswordBox{MaxLength=4096,Padding=new Thickness(10)};
            Top(p,secret);
            Top(p,Label("Lascia vuoto per usare il profilo disponibile. Deseleziona AI Gemrouter per lavorare in locale.",13,"#506576"));
            var b=Bottom(p);var close=ControlButton("Annulla",()=>w.Close());close.IsCancel=true;b.Children.Add(close);
            var apply=ControlButton("Applica",()=>{manual=secret.Password.Trim();secret.Clear();SetProfile();w.Close();},"Primary");
            apply.Margin=new Thickness(10,0,0,0);b.Children.Add(apply);p.LastChildFill=false;w.ShowDialog();
        }

        bool Consent(string text)
        {
            DockPanel p;
            var w=Dialog("Esamina i dati da inviare",625,out p);
            Top(p,Label("Gemrouter   /   "+Model.Name+"   ·   gemr.airewardrop.xyz",14,"#08786F",true));
            Top(p,Label("Verifica domanda, eventuale contesto, misure e riferimenti. Rimuovi dati privati dalla domanda prima di proseguire. L’AI può richiedere altri controlli locali. Prima di inviare nuovi risultati comparirà una nuova anteprima."));
            Top(p,Label("Fino a quattro richieste per analisi, incluse la scelta degli strumenti e la sintesi.",13,"#506576"));
            var bottom=Bottom(p);
            var cancel=ControlButton("Resta in locale",()=>w.Close()); cancel.IsCancel=true; bottom.Children.Add(cancel);
            var send=ControlButton("Invia questi dati",()=>{ w.DialogResult=true; },"Primary");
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
            var choices=new ComboBox {ItemsSource=Triage.Labels.Values,SelectedIndex=0,Padding=new Thickness(9)};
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
                case "storage": Launch("ms-settings:storagesense");break;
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
        void Export()
        {
            if(Last==null || active!=null)return;
            var report=new StringBuilder();
            report.AppendLine("KernAid   /   Diagnosi Windows").AppendLine(DateTime.Now.ToString("yyyy-MM-dd HH:mm zzz"));
            report.AppendLine("Riepiloghi diagnostici. Gli interventi di manutenzione hanno un registro separato.").AppendLine();
            foreach(var item in cases){
                report.AppendLine(Triage.Labels[item.Topic]);
                foreach(var e in item.Items) report.AppendLine(Workers.Titles[e.Id]+" ["+e.Status+"]  "+e.Summary);
                report.AppendLine(item.Difference);
                if(item.Citations.Length>0)report.AppendLine("Misure citate dall'AI  "+String.Join(", ",item.Citations));
                report.AppendLine();
            }
            var save=new SaveFileDialog {Title="Salva solo i riepiloghi e i confronti, senza conversazione o inventario",DefaultExt=".txt",
                Filter="Rapporto KernAid (*.txt)|*.txt",FileName="KernAid-"+DateTime.Now.ToString("yyyyMMdd-HHmmss")+".txt",OverwritePrompt=true,AddExtension=true};
            if(save.ShowDialog(MainWindow)==true){
                try {
                    using(var output=new FileStream(save.FileName,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                    using(var writer=new StreamWriter(output,new UTF8Encoding(true)))writer.Write(report.ToString());
                } catch {MessageBox.Show(MainWindow,"Impossibile creare il rapporto. Scegli un nome nuovo e una cartella scrivibile.","KernAid");}
            }
        }
    }
}
