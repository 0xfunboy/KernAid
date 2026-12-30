using System;
using System.IO;
using System.Reflection;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace KernAid.Portable
{
    // Use the packaged assembly, its own working directory and its real child processes.
    // Always decline remote transmission. Do not retain local inventory in screenshots.
    public sealed class PackageTests : MarshalByRefObject
    {
        [STAThread]
        public static int Main(string[] args)
        {
            if(args.Length!=2)return 2;
            var domain=AppDomain.CreateDomain("Product",null,new AppDomainSetup {ApplicationBase=Path.GetFullPath(args[0])});
            var runner=(PackageTests)domain.CreateInstanceFromAndUnwrap(typeof(PackageTests).Assembly.Location,typeof(PackageTests).FullName);
            return runner.Check(Path.GetFullPath(args[1]));
        }

        public int Check(string output)
        {
            var binary=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"KernAid.exe");
            var product=Assembly.LoadFrom(binary);
            var app=new Application();
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
            var type=product.GetType("KernAid.Portable.Desktop",true);
            var desk=Activator.CreateInstance(type);
            var w=(Window)type.GetField("MainWindow").GetValue(desk);
            w.ShowActivated=false;w.ShowInTaskbar=false;w.WindowStartupLocation=WindowStartupLocation.Manual;
            w.Left=-20000;w.Top=-20000;w.Show();
            if(((CheckBox)w.FindName("AI")).IsChecked!=true || ((CheckBox)w.FindName("Web")).IsChecked!=true ||
                ((RadioButton)w.FindName("Auto")).IsChecked!=true || !((Button)w.FindName("Maintenance")).IsEnabled ||
                (string)((Button)w.FindName("Privacy")).Content!="Privacy")return 3;
            var panel=(FrameworkElement)w.Content;
            panel.Measure(new Size(1174,760));panel.Arrange(new Rect(0,0,1174,760));panel.UpdateLayout();
            var img=new RenderTargetBitmap(1174,760,96,96,PixelFormats.Pbgra32);
            img.Render(panel);var enc=new PngBitmapEncoder();enc.Frames.Add(BitmapFrame.Create(img));
            using(var file=File.Create(Path.Combine(output,"KernAid-Windows.png")))enc.Save(file);
            Console.WriteLine("PASS private profile, Learn default and Full Auto startup");
            // Invoke the product's preference boundary. Do not send anything
            // from this offline test, even if a future default changes.
            var flags=System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic;
            var policy=product.GetType("KernAid.Portable.Sharing",true);
            type.GetMethod("ApplyAccess",flags).Invoke(desk,new object[]{Enum.Parse(policy,"Review"),true,false,true});
            ((RadioButton)w.FindName("Assist")).IsChecked=true;
            if((string)((Button)w.FindName("Privacy")).Content!="Anteprima" ||
               ((CheckBox)w.FindName("Web")).IsChecked==true)return 7;
            var frame=new DispatcherFrame();
            int declined=0;
            var t=new DispatcherTimer {Interval=TimeSpan.FromMilliseconds(100)};
            DateTime end=DateTime.UtcNow.AddSeconds(65);
            t.Tick+=delegate {
                foreach(Window other in app.Windows) {
                    if(other==w) continue;
                    if(!other.Title.Contains("dati da inviare")) throw new Exception("Unexpected dialog");
                    declined++;
                    other.Close();break;
                }
                if(((Button)w.FindName("New")).IsEnabled || DateTime.UtcNow>end) frame.Continue=false;
            };
            ((TextBox)w.FindName("Prompt")).Text="Controlla i driver presenti";
            // Planning can request review synchronously, before any collector
            // runs. The timer must be listening before dispatching Send.
            t.Start();
            try {
                ((Button)w.FindName("Send")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Dispatcher.PushFrame(frame);
            } finally {t.Stop();}
            var last=type.GetProperty("Last").GetValue(desk,null);
            if(declined!=1 || last==null || (bool)last.GetType().GetField("Consulted").GetValue(last) ||
                ((System.Collections.ICollection)last.GetType().GetField("Requests").GetValue(last)).Count!=0) return 4;
            var expected=new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal) {
                "system","devices","drivers","driver_cache","physical","knowledge","pnp"
            };
            foreach(object item in (System.Collections.IEnumerable)last.GetType().GetField("Items").GetValue(last)){
                var id=(string)item.GetType().GetProperty("Id").GetValue(item,null);
                bool ok=(bool)item.GetType().GetProperty("Usable").GetValue(item,null);
                if(!ok || !expected.Remove(id))return 5;
            }
            if(expected.Count!=0)return 6;
            Console.WriteLine("PASS packaged executable, local driver tools, review and decline");
            w.Close();app.Shutdown();return 0;
        }
    }
}
