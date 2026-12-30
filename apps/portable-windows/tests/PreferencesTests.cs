using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;

namespace KernAid.Portable
{
    internal static class PreferencesTests
    {
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
        static extern bool CreateHardLink(string link,string existing,IntPtr security);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
        [return:MarshalAs(UnmanagedType.U1)]
        static extern bool CreateSymbolicLink(string link,string target,int flags);

        // Return just a test location to the isolated lab, never local data.
        internal static int FailureLine;
        static void Check(bool success,[System.Runtime.CompilerServices.CallerLineNumber]int line=0)
        {
            if(success)return;
            FailureLine=line;
            throw new InvalidOperationException("Portable preferences");
        }
        static void Reject(Action operation,[System.Runtime.CompilerServices.CallerLineNumber]int line=0)
        {
            try {operation();}
            catch(IOException) {return;}
            catch(InvalidDataException) {return;}
            catch(UnauthorizedAccessException) {return;}
            FailureLine=line;
            throw new InvalidOperationException("Unexpected access to portable preferences");
        }

        static void ReopenWindow(string folder,string file)
        {
            var view=new Desktop();
            Func<PreferenceFile> open=()=>new PreferenceFile(folder);
            try {
                view.RestorePreferences(open);
                Check(view.LocalOnly && view.AskChecks && view.Find<RadioButton>("Diagnose").IsChecked==true &&
                    !view.Find<CheckBox>("Web").IsEnabled && view.Find<CheckBox>("Plan").IsChecked==true && Theme.IsDark);
                new System.Windows.Interop.WindowInteropHelper(view.MainWindow).EnsureHandle();
                var editor=view.PreferencesWindow(1);
                Func<string,FrameworkElement> find=name=>OfflineWindowTests.Named((DependencyObject)editor.Content,name);
                ((RadioButton)find("PrivacyMode1")).IsChecked=true;
                ((RadioButton)find("Page0")).IsChecked=true;
                ((RadioButton)find("Work1")).IsChecked=true;
                ((CheckBox)find("DeepChecks")).IsChecked=false;
                ((CheckBox)find("AskChecks")).IsChecked=false;
                ((RadioButton)find("Page2")).IsChecked=true;
                ((RadioButton)find("Style1")).IsChecked=true;
                ((Button)find("ApplyPreferences")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            } finally {view.MainWindow.Close();}
            view=new Desktop();
            try {
                view.RestorePreferences(open);
                Check(view.SharingMode==Sharing.Review);
                Check(view.Find<RadioButton>("Assist").IsChecked==true);
                Check(!view.AskChecks && !Theme.IsDark);
                Check(view.Find<CheckBox>("Plan").IsChecked==false);
                Check(view.Find<CheckBox>("Web").IsChecked==true);
                Check(view.Find<CheckBox>("AI").IsChecked==false);
                Check(view.Find<TextBlock>("ProfileLabel").Text.Contains("USB"));
                var web=view.Find<CheckBox>("Web");
                web.IsChecked=false;web.RaiseEvent(new RoutedEventArgs(CheckBox.ClickEvent));
                var stored=open().Load();
                Check(!stored.Web && stored.Provider && stored.Privacy==Sharing.Review && stored.Mode==WorkMode.Assisted);
            } finally {view.MainWindow.Close();}

            var damaged=File.ReadAllBytes(file);
            damaged[16]^=1;File.WriteAllBytes(file,damaged);
            view=new Desktop();
            try {
                view.RestorePreferences(open);
                Check(view.LocalOnly && view.AskChecks && !view.Find<CheckBox>("Web").IsEnabled &&
                    view.Find<RadioButton>("Diagnose").IsChecked==true &&
                    view.Find<TextBlock>("ProfileDetail").Text.Contains("Solo sessione"));
                Check(damaged.SequenceEqual(File.ReadAllBytes(file)));
            } finally {view.MainWindow.Close();}
            Console.WriteLine("PASS WPF apply and reopen, keyless provider preference, quick control, corrupt USB document keeps work local");
        }

        internal static void Run(string output)
        {
            var descriptor=new byte[48];
            descriptor[4]=48;descriptor[28]=7;
            Check(PreferenceFile.IsUsb(2,descriptor,48) && PreferenceFile.IsUsb(3,descriptor,48) &&
                !PreferenceFile.IsUsb(5,descriptor,48) && !PreferenceFile.IsUsb(2,descriptor,36));
            descriptor[28]=17;
            Check(!PreferenceFile.IsUsb(3,descriptor,48) && !PreferenceFile.IsUsb(2,descriptor,48));
            Reject(()=>PreferenceValues.Decode(new byte[]{1,1,1,0,1,1,255}));
            Reject(()=>PreferenceValues.Decode(new byte[]{1,3,1,0,1,1,0}));

            string path=Path.GetFullPath(output);
            if(!path.StartsWith(@"D:\ailab\",StringComparison.OrdinalIgnoreCase) && !GuestFaultTests.IsLab())return;
            string folder=Path.Combine(path,"prefs-"+Guid.NewGuid().ToString("N"));
            string file=Path.Combine(folder,PreferenceFile.Name);
            string other=Path.Combine(folder,"other.dat");
            string link=Path.Combine(folder,"link.dat");
            Directory.CreateDirectory(folder);
            try {
                var privateMode=new PreferenceValues {Privacy=Sharing.Local,Mode=WorkMode.Diagnosis,Style=Appearance.Dark,
                    Deep=true,Confirm=true,Provider=true,Web=true};
                var preview=new PreferenceValues {Privacy=Sharing.Review,Mode=WorkMode.Assisted,Style=Appearance.Light};
                var first=new PreferenceFile(folder);
                Check(first.Load()==null && !File.Exists(file));
                first.Save(privateMode);
                var second=new PreferenceFile(folder);
                Check(second.Load().Encode().SequenceEqual(privateMode.Encode()));
                second.Save(preview);
                Reject(()=>first.Save(privateMode));
                var third=new PreferenceFile(folder);
                Check(third.Load().Encode().SequenceEqual(preview.Encode()));
                third.Save(privateMode);
                Check(new PreferenceFile(folder).Load().Encode().SequenceEqual(privateMode.Encode()));
                var snapshot=File.ReadAllBytes(file);
                Check(snapshot.Length==8192);
                third.Save(privateMode);
                Check(snapshot.SequenceEqual(File.ReadAllBytes(file)));
                using(var writer=File.Open(file,FileMode.Open,FileAccess.ReadWrite,FileShare.None))
                    Reject(()=>third.Save(preview));
                if(CreateHardLink(link,file,IntPtr.Zero)) {
                    Reject(()=>new PreferenceFile(folder).Load());
                    Reject(()=>third.Save(preview));
                    File.Delete(link);
                }
                Check(snapshot.SequenceEqual(File.ReadAllBytes(file)));
                snapshot[17]^=1;
                File.WriteAllBytes(file,snapshot);
                var broken=new PreferenceFile(folder);
                Reject(()=>broken.Load());Reject(()=>broken.Save(preview));
                Check(snapshot.SequenceEqual(File.ReadAllBytes(file)));
                File.WriteAllBytes(file,new byte[4095]);
                Reject(()=>new PreferenceFile(folder).Load());
                snapshot[17]^=1;
                File.WriteAllBytes(file,snapshot);
                File.Move(file,other);
                if(CreateSymbolicLink(file,other,2)) {
                    Reject(()=>new PreferenceFile(folder).Load());
                    Check(snapshot.SequenceEqual(File.ReadAllBytes(other)));
                    File.Delete(file);
                }
                File.Move(other,file);
                ReopenWindow(folder,file);
                Console.WriteLine("PASS USB preference file, checked slots across reopen, stale/concurrent changes, corruption and bounded settings");
            } finally {
                File.Delete(link);File.Delete(file);File.Delete(other);Directory.Delete(folder,false);
            }
        }
    }
}
