using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;

namespace KernAid.Portable
{
    internal enum Appearance { System, Light, Dark }

    // The WPF tree and its brushes belong to a single dispatcher. Reading the
    // user's Windows preference never changes the host or installs a watcher.
    internal static class Theme
    {
        static readonly string[,] Colors = {
            // Resource name, light value, dark value.
            {"Canvas",      "#F4F7FA", "#101922"},
            {"Surface",     "#FFFFFF", "#192633"},
            {"Soft",        "#E6EDF3", "#223342"},
            {"Hover",       "#F9FCFE", "#2B4153"},
            {"Line",        "#D8E3EB", "#354B5D"},
            {"FieldLine",   "#A7BDCC", "#506A7D"},
            {"Text",        "#172F44", "#EDF4FA"},
            {"Secondary",   "#365169", "#C6D9E7"},
            {"Subtle",      "#4E687C", "#A9BDCB"},
            {"GoodText",    "#07665F", "#7EE9D4"},
            {"GoodSurface", "#E1F5F0", "#12443F"},
            {"Focus",       "#087F78", "#5ADAC4"},
            {"PrimaryFill", "#08756C", "#096D65"},
            {"ScrollGrip",  "#98AFC0", "#526E82"},
            {"Selection",   "#3CBFB5", "#3CBFB5"}
        };

        [ThreadStatic] static Palette current;
        static Palette Current { get {return current ?? (current=new Palette());} }
        internal static bool IsDark { get {return Current.Dark;} }

        sealed class Palette
        {
            internal Appearance Preference;
            internal bool Dark;
            internal readonly ResourceDictionary Resources=new ResourceDictionary();
            internal readonly Dictionary<string,SolidColorBrush> Brushes=
                new Dictionary<string,SolidColorBrush>(StringComparer.OrdinalIgnoreCase);
            internal readonly List<WeakReference> Windows=new List<WeakReference>();
        }

        static bool WindowsIsDark()
        {
            if(SystemParameters.HighContrast) {
                var c=SystemColors.WindowColor;
                return 299*c.R+587*c.G+114*c.B<128000;
            }
            try {
                using(var key=Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",false))
                    return key!=null && Object.Equals(key.GetValue("AppsUseLightTheme",1),0);
            } catch(System.Security.SecurityException) { return false; }
              catch(UnauthorizedAccessException) { return false; }
              catch(System.IO.IOException) { return false; }
        }

        // Existing controls created by the chat use light colours directly.
        // Keep their brush references live, including already completed turns.
        static Color Tone(string key,bool dark)
        {
            string value=key;
            if(dark)switch(key.ToUpperInvariant()) {
                case "#F4F7FA": case "#F5F8FB": value="#101922";break;
                case "#FFFFFF": value="#192633";break;
                case "#E7EFF4": value="#223342";break;
                case "#EDF4FA": value="#20394A";break;
                case "#DAF4EF": case "#DDF6F0": case "#E1F5F0": value="#12443F";break;
                case "#CBDFDC": case "#D5E1E9": case "#D7E4EA": case "#D8E3EB":
                case "#CADAE3": value="#395164";break;
                case "#269F92": value="#5ADAC4";break;
                case "#973D38": value="#A43C3A";break;
                case "#08786F": value="#096D65";break;
                case "#056352": case "#057F6C": case "#086F67": case "#11685F":
                case "#137263": case "#145B65": case "#176760": case "#245F65":
                case "#07665F": value="#7EE9D4";break;
                case "#7F4B1A": case "#80421D": case "#805022": case "#8A4A1A":
                case "#913A24": case "#91451A": case "#934923": case "#954616":
                case "#9B4D14": case "#AD6200": value="#FFC288";break;
                case "#486579": case "#496373": case "#506576": case "#506980":
                case "#506C81": case "#507083": case "#526678": case "#547184":
                case "#566C72": case "#586A7A": case "#587285": value="#ADC4D4";break;
                case "#264963": case "#31536E": case "#345477": value="#C6DDEB";break;
                case "#123847": case "#142D42": case "#17384D": case "#173E46":
                case "#19334B": case "#19354C": case "#1C3954": case "#203C51":
                case "#172F44": value="#EDF4FA";break;
            }
            return (Color)ColorConverter.ConvertFromString(value);
        }

        internal static SolidColorBrush Ink(string lightHex)
        {
            var palette=Current;
            SolidColorBrush brush;
            if(!palette.Brushes.TryGetValue(lightHex,out brush) || brush.IsFrozen) {
                brush=new SolidColorBrush(Tone(lightHex,palette.Dark));
                palette.Brushes[lightHex]=brush;
            }
            return brush;
        }

        internal static void Attach(Window window,Appearance preference)
        {
            Apply(preference);
            window.Resources.MergedDictionaries.Add(Current.Resources);
            Register(window);
        }

        internal static void AttachDialog(Window window)
        {
            // Reuse implicit styles as well as named brushes on modal windows.
            window.Resources.MergedDictionaries.Add(window.Owner==null ? Current.Resources : window.Owner.Resources);
            window.SetResourceReference(Window.ForegroundProperty,"Text");
            window.SetResourceReference(Window.BackgroundProperty,"Canvas");
            Register(window);
        }

        static void Register(Window window)
        {
            var windows=Current.Windows;
            windows.RemoveAll(w=>!w.IsAlive);
            var entry=new WeakReference(window);
            windows.Add(entry);
            window.Closed+=delegate {windows.Remove(entry);};
            window.SourceInitialized+=delegate {
                IntPtr handle=new WindowInteropHelper(window).Handle;
                var source=HwndSource.FromHwnd(handle);
                if(source!=null)source.AddHook(WatchWindows);
                TitleBar(handle);
            };
        }

        internal static void Apply(Appearance preference)
        {
            var palette=Current;
            palette.Preference=preference;
            bool dark=preference==Appearance.Dark || (preference==Appearance.System && WindowsIsDark());
            if(palette.Resources.Count>0 && palette.Dark==dark)return;
            palette.Dark=dark;
            for(int i=0;i<Colors.GetLength(0);i++) {
                var brush=new SolidColorBrush((Color)ColorConverter.ConvertFromString(Colors[i,dark?2:1]));
                brush.Freeze();
                palette.Resources[Colors[i,0]]=brush;
            }
            foreach(var pair in palette.Brushes)
                if(!pair.Value.IsFrozen)pair.Value.Color=Tone(pair.Key,dark);
            foreach(var entry in palette.Windows.ToArray()) {
                var window=entry.Target as Window;
                if(window!=null)TitleBar(new WindowInteropHelper(window).Handle);
            }
        }

        static IntPtr WatchWindows(IntPtr hwnd,int message,IntPtr wp,IntPtr lp,ref bool handled)
        {
            const int SettingChange=0x1A,ThemeChanged=0x031A;
            if((message==SettingChange || message==ThemeChanged) && Current.Preference==Appearance.System)
                Apply(Appearance.System);
            return IntPtr.Zero;
        }

        [DllImport("dwmapi.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int DwmSetWindowAttribute(IntPtr handle,int attribute,ref int value,int bytes);

        static void TitleBar(IntPtr handle)
        {
            if(handle==IntPtr.Zero)return;
            const int ImmersiveDarkMode=20;
            int value=IsDark?1:0;
            try {DwmSetWindowAttribute(handle,ImmersiveDarkMode,ref value,sizeof(int));}
            catch(DllNotFoundException) {}
            catch(EntryPointNotFoundException) {}
        }
    }
}
