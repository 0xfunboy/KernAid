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
            img.Render(surface);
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
            var app=new Application();
            System.Threading.SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
            var desk=new Desktop();
            var w=desk.MainWindow;
            w.ShowActivated=false;w.ShowInTaskbar=false;w.WindowStartupLocation=WindowStartupLocation.Manual;
            w.Left=-20000;w.Top=-20000;w.Show();
            desk.Find<CheckBox>("AI").IsChecked=false;
            Save(w,Path.Combine(args[0],"KernAid-Agent.png"),1174,760);
            Save(w,Path.Combine(args[0],"Compact.png"),885,570);
            if(desk.Find<CheckBox>("Web").IsChecked!=false) return 2;
            var prompt=desk.Find<TextBox>("Prompt");
            prompt.Text="Devi aggiornare tutti i driver dell'OS";
            Click(desk.Find<Button>("Send"));
            Until(()=>desk.Find<Button>("New").IsEnabled);
            var result=desk.Last;
            if(result==null || result.Topic!="drivers" || result.Consulted || result.Find("driver_online")!=null || result.Find("web")!=null) return 3;
            foreach(var e in result.Items)
                Console.WriteLine("UI " + e.Id + " " + e.Status + " detail_length=" + e.Details.Length);
            if(!result.Find("drivers").Usable || !result.Find("devices").Usable || !result.Find("driver_cache").Usable)return 4;
            Save(w,Path.Combine(args[0],"Local-case.png"),1174,760);
            var transcript=desk.Find<StackPanel>("Transcript");
            var first=(StackPanel)transcript.Children[0];
            var footer=(StackPanel)((Border)first.Children[first.Children.Count-1]).Child;
            var commands=(WrapPanel)footer.Children[footer.Children.Count-1];
            Click(commands.Children.OfType<Button>().Single(b=>(string)b.Content=="Ripeti e confronta"));
            Until(()=>desk.Find<Button>("New").IsEnabled);
            if(desk.Last==result || String.IsNullOrEmpty(desk.Last.Difference))return 5;
            Click(desk.Find<Button>("New"));
            if(desk.Last!=null || transcript.Children.Count>0)return 6;
            Click((Button)desk.Find<StackPanel>("Shortcuts").Children[1]);
            Click(desk.Find<Button>("Send"));
            Until(()=>desk.Find<Button>("New").IsEnabled);
            if(desk.Last!=null)return 7;
            Console.WriteLine("UI driver request, fresh comparison, new session, cancellation passed");
            w.Close();app.Shutdown();return 0;
        }
    }
}
