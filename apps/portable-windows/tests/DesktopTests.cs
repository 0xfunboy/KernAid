using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace KernAid.Portable
{
    // In-process UI integration against an unconfigured testing build.
    // No API calls, external panels, driver installation or online Windows Update.
    internal static class DesktopTests
    {
        static void Save(Window window, string name, int width, int height)
        {
            var surface=(FrameworkElement)window.Content;
            surface.Measure(new Size(width,height));
            surface.Arrange(new Rect(0,0,width,height));
            surface.UpdateLayout();
            var img=new RenderTargetBitmap(width,height,96,96,PixelFormats.Pbgra32);
            RenderTests.Capture(img,surface);
            var enc=new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(img));
            using(var file=File.Create(name))enc.Save(file);
        }
        static void Click(Button b)
        {
            if (b==null || !b.IsEnabled) throw new InvalidOperationException();
            b.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        }

        static void Until(Func<bool> ready)
        {
            var end=DateTime.UtcNow.AddSeconds(55);
            var f=new DispatcherFrame();
            var t=new DispatcherTimer {Interval=TimeSpan.FromMilliseconds(150)};
            t.Tick+=delegate { if(ready() || DateTime.UtcNow>end || Application.Current.Windows.Count>1) f.Continue=false; };
            t.Start();
            Dispatcher.PushFrame(f);
            t.Stop();
            if(!ready())throw new TimeoutException();
        }
        [STAThread]
        public static int Main(string[] args)
        {
            if(args.Length>0 && args[0]=="--collect") return Workers.Child(args);
            if(args.Length!=1 || !Directory.Exists(args[0]))return 1;
            RenderTests.Initialize();
            var app=new Application();
            System.Threading.SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
            var desk=new Desktop();
            var w=desk.MainWindow;
            w.ShowActivated=false;w.ShowInTaskbar=false;w.WindowStartupLocation=WindowStartupLocation.Manual;
            w.Left=-20000;w.Top=-20000;w.Show();
            desk.Find<CheckBox>("AI").IsChecked=false;
            desk.Find<RadioButton>("Diagnose").IsChecked=true;
            Save(w,Path.Combine(args[0],"KernAid-Agent.png"),1174,760);
            Save(w,Path.Combine(args[0],"Compact.png"),885,570);
            if(desk.Find<CheckBox>("Web").IsChecked!=true) return 2;
            desk.ApplyAccess(Sharing.Local,false,false,true);
            var prompt=desk.Find<TextBox>("Prompt");
            prompt.Text="Devi aggiornare tutti i driver dell'OS";
            Click(desk.Find<Button>("Send"));
            Until(()=>desk.Find<Button>("New").IsEnabled);
            var result=desk.Last;
            if(result==null || result.Topic!="drivers" || result.Consulted || result.Find("driver_online")!=null || result.Find("web")!=null) return 3;
            if(desk.Find<Button>("Findings").Visibility!=Visibility.Visible || !desk.Find<Button>("Customer").IsEnabled)return 41;
            foreach(var e in result.Items)
                Console.WriteLine("UI " + e.Id + " " + e.Status + " detail_length=" + e.Details.Length);
            if(!result.Find("drivers").Usable || !result.Find("devices").Usable || !result.Find("driver_cache").Usable)return 4;
            Console.WriteLine("UI PnP complete="+result.Count("driver_cache","pnp_complete")+" count="+result.Count("driver_cache","pnp_present")+
                " faults="+result.Count("driver_cache","pnp_faults")+" offers="+result.Count("driver_cache","offers"));
            string archive=Path.Combine(args[0],"driver.kac");
            CaseArchive.Save(archive,new[]{result});
            var history=CaseArchive.Load(archive);
            if(history.Count!=1 || history[0].CaseId!=result.CaseId || history[0].Verified ||
               !DriverDiagnosis.ValidEvidence(history[0].Find("pnp")) ||
               history[0].Find("pnp").LocalState!=result.Find("pnp").LocalState ||
               String.IsNullOrEmpty(CaseArchive.Report(history,true)) || String.IsNullOrEmpty(CaseArchive.Report(history,false)))return 9;
            Console.WriteLine("UI Driver archive and technical/customer reports passed");
            var transcript=desk.Find<StackPanel>("Transcript");
            var first=(StackPanel)transcript.Children[0];
            var footer=(StackPanel)((Border)first.Children[first.Children.Count-1]).Child;
            w.UpdateLayout();
            var scroll=desk.Find<ScrollViewer>("Scroll");
            double top=footer.TranslatePoint(new Point(),scroll).Y;
            if(top<0 || top+footer.Children[0].RenderSize.Height>scroll.ActualHeight)return 8;
            Console.WriteLine("UI driver reply heading visible after diagnosis");
            Save(w,Path.Combine(args[0],"Local-case.png"),1174,760);
            var commands=(WrapPanel)footer.Children[footer.Children.Count-1];
            Click(commands.Children.OfType<Button>().Single(b=>(string)b.Content=="Ripeti e confronta"));
            Until(()=>desk.Find<Button>("New").IsEnabled);
            if(desk.Last==result || String.IsNullOrEmpty(desk.Last.Difference))return 5;
            if(new DriveInfo(Path.GetPathRoot(typeof(DesktopTests).Assembly.Location)).DriveType==DriveType.CDRom) {
                if(!GuestFaultTests.IsLab())return 30;
                var labels=ApplicationCatalog.Read(System.Threading.CancellationToken.None);
                if(labels.Length>1024 || labels.Any(s=>String.IsNullOrWhiteSpace(s) || s.Length>160))return 38;
                Console.WriteLine("PASS bounded guest application picker. No installed name exported.");
                int driverResult=GuestDriverTests.Exercise(result,desk.Last);
                if(driverResult!=0)return driverResult+20;
                Console.WriteLine("PASS PnP fault injection in memory on two independent guest inventories. No driver change.");
            }
            Click(desk.Find<Button>("New"));
            if(desk.Last!=null || transcript.Children.Count>0)return 6;
            if(desk.Find<Button>("Findings").Visibility!=Visibility.Collapsed || desk.Find<Button>("Customer").IsEnabled)return 42;
            Click((Button)desk.Find<StackPanel>("Shortcuts").Children[1]);
            Click(desk.Find<Button>("Send"));
            Until(()=>desk.Find<Button>("New").IsEnabled);
            if(desk.Last!=null)return 7;
            Console.WriteLine("UI driver request, fresh comparison, new session, cancellation passed");
            Click(desk.Find<Button>("New"));
            desk.Find<RadioButton>("Auto").IsChecked=true;
            prompt.Text="Non va la rete e non sento l’audio. Risolvi tutto.";
            Click(desk.Find<Button>("Send"));
            Until(()=>desk.Find<Button>("New").IsEnabled);
            var multi=transcript.Children.OfType<StackPanel>().Select(p=>p.Tag as CaseFile).ToArray();
            if(multi.Length!=2 || multi.Any(c=>c==null || c.Mode!=WorkMode.Automatic || c.Functional || c.Consulted ||
                c.Find("web")!=null || c.Find("driver_online")!=null) || multi[0].Topic!="network" || multi[1].Topic!="audio" ||
                multi[0].Find("network")==null || multi[1].Find("services")==null || multi[0].CaseId!=multi[1].CaseId ||
                !transcript.Children.OfType<Border>().Any() || String.IsNullOrEmpty(CaseArchive.Report(multi,false)))return 31;
            if(desk.FindingsPanel(multi,false).Children.Count!=2 || desk.Find<Button>("Findings").Visibility!=Visibility.Visible)return 43;
            Save(w,Path.Combine(args[0],"Banco-multi.png"),1000,670);
            Click(desk.Find<Button>("New"));
            desk.Find<RadioButton>("Diagnose").IsChecked=true;
            prompt.Text="Salva foto e video su USB e poi risolvi il problema dello scanner.";
            Click(desk.Find<Button>("Send"));
            Until(()=>desk.Find<Button>("New").IsEnabled);
            if(desk.Last==null)return 32;
            if(desk.Last.CopiedFiles!=0)return 39;
            if(desk.Last.Mode!=WorkMode.Diagnosis)return 40;
            desk.Find<RadioButton>("Assist").IsChecked=true;
            if(desk.Find<Button>("Maintenance").IsEnabled || prompt.Text.Length==0)return 33;
            Console.WriteLine("PASS two-symptom automatic job with real collectors, read-only media request and retained backup gate");
            w.Close();app.Shutdown();return 0;
        }
    }
}
