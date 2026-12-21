using System;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace KernAid.Portable
{
    internal static class OfflineWindowTests
    {
        [STAThread]
        public static int Main(string[] args)
        {
            if(args.Length!=2 || File.Exists(Model.ProfilePath))return 2;
            var app=new Application();
            var view=new Desktop();
            var window=view.MainWindow;
            bool extra=args[1]=="candidate";
            if(((CheckBox)window.FindName("AI")).IsChecked!=false ||
               ((CheckBox)window.FindName("Web")).IsChecked!=false ||
               ((Button)window.FindName("Maintenance")).Visibility!=(extra?Visibility.Visible:Visibility.Collapsed))return 3;
            var panel=(FrameworkElement)window.Content;
            panel.Measure(new Size(1174,760));
            panel.Arrange(new Rect(0,0,1174,760));
            panel.UpdateLayout();
            var img=new RenderTargetBitmap(1174,760,96,96,PixelFormats.Pbgra32);
            img.Render(panel);
            var enc=new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(img));
            using(var output=File.Create(Path.Combine(args[0],"Agent-"+args[1]+".png")))enc.Save(output);
            window.Close();
            app.Shutdown();
            Console.WriteLine("PASS offline agent window, " + args[1] + " controls, no collectors or provider");
            return 0;
        }
    }
}
