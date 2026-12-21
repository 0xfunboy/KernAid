using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace KernAid.Maintenance
{
    internal static class IsolatedTests
    {
        static void Assert(bool test,string name)
        {
            if(!test)throw new InvalidOperationException(name);
        }
        static void Reject(Action action)
        {
            try {action();}catch(Refusal){return;}
            throw new Exception("Test expected refusal");
        }
        static Hardware Device(string name)
        {
            return new Hardware {Instance=name,Name="Adattatore audio di prova",Signed=true,Inf="oem123.inf",
                Version="1.0.0.0",ClassGuid="4d36e96c-e325-11ce-bfc1-08002be10318",Category="MEDIA",
                Ids=new[]{@"USB\VID_1001&PID_2002"},Compatible=new string[0],Problem=0};
        }
        static Plan Example(string id)
        {
            var h=Device("fixture");
            return new Plan {Id=id,Kind=Plan.Driver,Title="Adattatore audio di prova   ·   1.0.0.0 → 2.0.0.0",
                Target=h.Instance,Before=h.Before,Config=h.Config,Hardware=h.Ids[0],ClassGuid=h.ClassGuid,
                OriginalProblem="0",OldVersion=h.Version,NewVersion="2.0.0.0",OldInf="old.inf",NewInf="new.inf",
                OldHash=Check.Join("old"),NewHash=Check.Join("new"),OldCatalog=Check.Join("cat_old"),NewCatalog=Check.Join("cat_new"),
                Desired=Check.Join(h.Config,Check.Join("new"),"2.0.0.0",Check.Join("cat_new")),
                Origin="Simulazione isolata",BackupTree=Check.Join("before"),CandidateTree=Check.Join("after"),
                Evidence="Simulazione con dati sintetici. Nessun dispositivo reale verrà modificato.",
                Risk="Possibile perdita temporanea dell’audio. Windows può richiedere un riavvio.",
                Preconditions="Un solo dispositivo associato, alimentazione collegata e nessun riavvio pendente.",
                Backup="Copia del driver precedente con controllo dei file e del catalogo.",
                Validation="Controlla versione, identità del pacchetto e stato del dispositivo.",
                Rollback="Associa nuovamente il driver precedente solo alla stessa periferica."};
        }
        static void Identity()
        {
            foreach(string stage in new[]{Stage.Ready,Stage.Importing})
                Assert(DriverOperation.RequiresCandidate(stage),"candidate required before binding");
            foreach(string stage in new[]{Stage.Verified,Stage.Applied,Stage.Pending,Stage.Reboot,Stage.Conflict,Stage.Restoring,Stage.RestoreReboot})
                Assert(!DriverOperation.RequiresCandidate(stage),"restore depends on downloaded payload");
            var a=Device("fixture");var b=Device("other");var list=new List<Hardware>{a};
            var p=Example(Guid.NewGuid().ToString("N"));
            var source=new DriverSource {HardwareId=a.Ids[0],Category="Sound"};
            Assert(Hardware.Match(list,source)==a,"direct");
            list.Add(b);Assert(Hardware.Match(list,source)==null,"ambiguous direct");
            b.Compatible=b.Ids;b.Ids=new[]{"OTHER"};Assert(Hardware.Match(list,source)==null,"ambiguous compatible");
            list.Remove(b);
            string id=a.Ids[0];
            a.Ids=new[]{"other"};a.Compatible=new[]{id};
            Assert(Hardware.Match(list,source)==null,"compatible only");
            a=Device("fixture");a.Category="Firmware";Assert(!a.Eligible,"firmware");
            a=Device("fixture");a.Signed=false;Assert(!a.Eligible,"unsigned");
            a=Device("fixture");a.Inf="inbox.inf";Assert(!a.Eligible,"inbox");
            a=Device("fixture");a.Problem=22;Assert(!a.Eligible,"disabled by user");
            a=Device("fixture");a.ClassGuid="00000000-0000-0000-0000-000000000000";Assert(!a.Eligible,"class drift");
            a=Device("fixture");
            Assert(DriverOperation.Classify(p,a,p.OldHash,p.OldCatalog,true).Position==Position.Original,"baseline");
            a.Problem=43;Assert(DriverOperation.Classify(p,a,p.OldHash,p.OldCatalog,false).Position==Position.Other,"unhealthy after restore");
            p.OriginalProblem="43";a.Problem=0;
            Assert(DriverOperation.Classify(p,a,p.OldHash,p.OldCatalog,false).Healthy,"improved after restore");
            a.Version=p.NewVersion;
            Assert(DriverOperation.Classify(p,a,p.NewHash,p.NewCatalog,false).Token==p.Desired,"candidate");
            Assert(DriverOperation.Classify(p,a,p.NewHash,p.OldCatalog,false).Position==Position.Other,"wrong catalog");
            a.Problem=10;
            Assert(!DriverOperation.Classify(p,a,p.NewHash,p.NewCatalog,false).Healthy,"post-check problem");
            a.Instance="other";Assert(DriverOperation.Classify(p,a,p.NewHash,p.NewCatalog,false).Position==Position.Other,"identity drift");
            p.NewVersion=p.OldVersion;p.Host="test";Reject(()=>p.Validate());
        }
        static void Manifest(string folder)
        {
            string inf=Path.Combine(folder,"test.inf"),cat=Path.Combine(folder,"test.cat");
            File.WriteAllText(inf,"[Version]\r\nClass=MEDIA\r\n");
            Reject(()=>Packages.Inspect(folder,false));
            File.WriteAllText(cat,"Simulated bytes for file-manifest integrity only");
            string digest=Packages.Inspect(folder,true).Tree;
            Assert(digest==Packages.Inspect(folder,false).Tree,"manifest stability");
            File.AppendAllText(cat,"different");
            Assert(digest!=Packages.Inspect(folder,false).Tree,"altered payload");
            File.AppendAllText(inf,"CopyINF=second.inf\r\n");
            Reject(()=>Packages.Inspect(folder,false));
            File.Delete(inf);File.Delete(cat);
        }
        static void Screenshot(ConsoleWindow view,string target)
        {
            var panel=(FrameworkElement)view.Window.Content;
            panel.Measure(new Size(1080,705)); panel.Arrange(new Rect(0,0,1080,705)); panel.UpdateLayout();
            var img=new RenderTargetBitmap(1080,705,96,96,PixelFormats.Pbgra32);
            img.Render(panel);var enc=new PngBitmapEncoder();enc.Frames.Add(BitmapFrame.Create(img));
            using(var f=File.Create(target))enc.Save(f);
        }
        static void Render(string dir,string screenshot)
        {
            var j=Journal.Prepare(dir,Example(Path.GetFileName(dir)));
            var app=new Application();
            var view=new ConsoleWindow();
            // The test entry point never invokes ConsoleWindow.Main or subscribes
            // to its automatic history load. No button is pressed in this process.
            var entries=(ListBox)view.Window.FindName("Entries");
            entries.Items.Add(new ListBoxItem{Content="Simulazione isolata"});
            entries.SelectedIndex=0;
            view.Review(j);
            Screenshot(view,screenshot);
            var actions=(WrapPanel)view.Window.FindName("Actions");
            Assert(actions.Children.Count==3,"ready actions");
            j.Append(Stage.Pending,"","boot-a");j.Append(Stage.Applied,j.Item.Desired);j.Append(Stage.Verified,j.Item.Desired);
            view.Review(j);
            Assert(actions.Children.OfType<Button>().Any(b=>(string)b.Content=="Ripristina"),"rollback action missing");
            Assert(!actions.Children.OfType<Button>().Any(b=>(string)b.Content=="Approva e applica"),"ready action still enabled");
            view.Window.Close();app.Shutdown();
        }
        static void Interrupt(string dir)
        {
            var j=Journal.Prepare(dir,Example(Path.GetFileName(dir)));
            j.Append(Stage.Pending,"","test boot");
            // Abruptly end only this disposable child, before recording an outcome.
            Process.GetCurrentProcess().Kill();
        }
        static void Cleanup(string dir)
        {
            Store.Plain(dir);
            foreach(string path in Directory.GetFiles(dir)) {
                if(!System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(path),@"\A(?:[0-9]{3}\.(?:event|seal)|Plan\.bin|test\.inf|test\.cat)\z"))throw new InvalidOperationException();
                Store.Plain(path);File.Delete(path);
            }
            Directory.Delete(dir,false);
        }

        [STAThread]
        public static int Main(string[] args)
        {
            if(args.Length==2 && args[0]=="--interrupted-fixture") {
                Guid guid;
                if(!Guid.TryParseExact(args[1],"N",out guid))return 2;
                string dir=Path.Combine(Path.GetTempPath(),guid.ToString("N"));
                Store.Plain(dir);
                if(Directory.GetFileSystemEntries(dir).Length!=0)return 3;
                Interrupt(dir);return 4;
            }
            if(args.Length!=1 || !Directory.Exists(args[0]))return 1;
            DriverCabTests.Run();Console.WriteLine("PASS disposable CAB extraction, path, size, structure and duplicate checks");
            DriverSourceTests.Run();Console.WriteLine("PASS WUA offer identity, class, approval, package selection, failure handling (fake COM)");
            DriverBindingTests.Run();Console.WriteLine("PASS INF, catalog, signature-path, driver node checks (synthetic)");
            ServiceRepairTests.Run();Console.WriteLine("PASS SCM profile and start/stop instance rules (synthetic)");
            EngineTests.Run();Console.WriteLine("PASS transaction verification, automatic restore, recovery, reboot and tamper matrix");
            Identity();Console.WriteLine("PASS device correlation, catalog replacement, version and PnP baseline");
            string first=Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N"));
            string second=Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N"));
            if(Directory.Exists(first)||Directory.Exists(second))throw new IOException();
            Directory.CreateDirectory(first);Directory.CreateDirectory(second);
            try {
                Manifest(first);
                Console.WriteLine("PASS package manifest roundtrip, missing catalog and changed content");
                using(var child=Process.Start(new ProcessStartInfo {FileName=typeof(IsolatedTests).Assembly.Location,
                    Arguments="--interrupted-fixture "+Path.GetFileName(second),UseShellExecute=false,CreateNoWindow=true})){
                    Assert(child.WaitForExit(15000) && child.ExitCode!=0,"child did not exit");
                }
                Assert(Journal.Load(second).Last==Stage.Pending,"lost durable pending state");
                Console.WriteLine("PASS fresh process detects interrupted fixture transaction");
                Render(first,Path.Combine(args[0],"Maintenance-preview.png"));
                Console.WriteLine("PASS offscreen WPF plan and rollback controls (no administrative launch)");
            } finally { Cleanup(first);Cleanup(second); }
            return 0;
        }
    }
}
