using System;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Drawing;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows.Forms;
using System.Collections.Generic;

[assembly:AssemblyTitle("KernAid · Assistente Windows portatile")]
[assembly:AssemblyProduct("KernAid")]
[assembly:AssemblyCompany("BISP&D S.R.L.")]
[assembly:AssemblyVersion("0.3.0.0")]

namespace KernAid.Single
{
    internal static class Launcher
    {
        [DllImport("kernel32.dll")]
        static extern bool SetDefaultDllDirectories(uint flags);
        const string Profile="Gemrouter.private";
        static Form splash;
        static Label status;
        static ProgressBar bar;
        static void ShowProgress(string message,int value)
        {
            status.Text=message;
            bar.Value=value;
            Application.DoEvents();
        }
        static void ShowSplash()
        {
            splash=new Form { Text="KernAid",StartPosition=FormStartPosition.CenterScreen,MaximizeBox=false,MinimizeBox=false,
                ControlBox=false,FormBorderStyle=FormBorderStyle.FixedSingle,ClientSize=new Size(440,133),
                BackColor=Color.FromArgb(17,35,52),ForeColor=Color.White,AutoScaleMode=AutoScaleMode.Dpi,
                AutoScaleDimensions=new SizeF(96,96),Icon=Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location) };
            splash.Controls.Add(new PictureBox { Image=splash.Icon.ToBitmap(),Left=23,Top=22,Width=36,Height=36 });
            splash.Controls.Add(new Label {Text="KernAid",Left=66,Top=17,AutoSize=true,Font=new Font("Segoe UI",18,FontStyle.Bold)});
            status=new Label {Left=23,Top=65,AutoSize=true,Font=new Font("Segoe UI",10),ForeColor=Color.FromArgb(196,223,236)};
            bar=new ProgressBar {Left=26,Top=99,Width=388,Height=8};
            splash.Controls.Add(status);
            splash.Controls.Add(bar);
            splash.Show();
            ShowProgress("Controllo del pacchetto…",3);
        }

        static void CheckRoot(Storage folder)
        {
            // No executable sidecars, alternate profile, DLLs, config or .local.
            // Updated definition slots are independently verified by the scanner.
            foreach(var item in Directory.EnumerateFileSystemEntries(folder.Root)){
                string leaf=Path.GetFileName(item);
                if(leaf=="KernAid.preferenze.v1"){
                    Storage.Require(folder.Persistent && (File.GetAttributes(item)&(FileAttributes.ReparsePoint|FileAttributes.Directory))==0);
                } else Storage.Require(leaf=="Antivirus" || leaf=="Sources" || (leaf!=Profile && Bundle.Files.ContainsKey(leaf)));
            }
        }

        static void Prepare(ZipArchive zip,Storage folder,bool create)
        {
            int count=0;
            var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach(var entry in zip.Entries){
                string name=entry.FullName;
                Storage.Require(seen.Add(name) && Bundle.Files.ContainsKey(name));
                if(name==Profile)continue;
                string path=Path.Combine(folder.Root,name.Replace('/','\\'));
                Storage.Require(Path.GetFullPath(path)==path && path.StartsWith(folder.Root+"\\",StringComparison.Ordinal) &&
                    path.Length<248 && entry.Length>0 && entry.Length<=268435456);
                folder.Subdirectory(Path.GetDirectoryName(path),create);
                string part=name.StartsWith("Antivirus/",StringComparison.Ordinal)?"antivirus":
                    name.StartsWith("Sources/",StringComparison.Ordinal)?"documentazione e sorgenti":"applicazione";
                ShowProgress((create?"Preparazione · ":"Verifica · ")+part,10+80*count++/zip.Entries.Count);
                if(create)using(var data=entry.Open())folder.Write(path,data,entry.Length);
                folder.Check(path,Bundle.Files[name],entry.Length);
            }
            Storage.Require(seen.Count==Bundle.Files.Count);
            CheckRoot(folder);
        }

        static Storage Open(ZipArchive zip)
        {
            string cache=Storage.UsbCache(typeof(Launcher).Assembly.Location);
            if(cache!=null){
                // Only an authenticated complete extraction becomes reusable.
                // A failed/interrupted copy cannot replace an earlier cache.
                if(!Directory.Exists(cache)){
                    string pending=cache+"-"+Guid.NewGuid().ToString("N").Substring(0,12);
                    Storage stage=null;
                    try{stage=new Storage(pending,true,true);}
                    catch(UnauthorizedAccessException){}
                    catch(IOException){}
                    if(stage!=null){
                        using(stage)Prepare(zip,stage,true);
                        Directory.Move(pending,cache);
                    }
                }
                if(Directory.Exists(cache)){
                    var ready=new Storage(cache,true,false);
                    try{Prepare(zip,ready,false);return ready;}
                    catch{ready.Dispose();throw;}
                }
            }
            var local=Storage.LocalSession();
            try{Prepare(zip,local,true);return local;}
            catch{local.Dispose();throw;}
        }

        static byte[] ReadProfile(ZipArchive zip)
        {
            var profile=zip.GetEntry(Profile);
            if(profile==null)return new byte[0];
            Storage.Require(profile.Length>0 && profile.Length<=4096);
            using(var src=profile.Open())
            using(var mem=new MemoryStream()){
                src.CopyTo(mem);
                try {
                    mem.Position=0;
                    Storage.Require(mem.Length==profile.Length && Storage.Hash(mem)==Bundle.Files[Profile]);
                    return mem.ToArray();
                } finally {Array.Clear(mem.GetBuffer(),0,(int)mem.Length);}
            }
        }

        static int Run(ZipArchive zip,Storage folder)
        {
            ShowProgress("Apertura dell’assistente Windows…",96);
            var info=new ProcessStartInfo(Path.Combine(folder.Root,"KernAid.exe"),"--portable-profile"){
                WorkingDirectory=folder.Root,UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true
            };
            var profile=ReadProfile(zip);
            try {
                CheckRoot(folder);
                using(var child=Process.Start(info)){
                    using(var writer=child.StandardInput){
                        writer.BaseStream.Write(profile,0,profile.Length);
                        writer.BaseStream.Flush();
                    }
                    Array.Clear(profile,0,profile.Length);
                    for(int i=0;i<100 && !child.HasExited && child.MainWindowHandle==IntPtr.Zero;i++){
                        Application.DoEvents();
                        System.Threading.Thread.Sleep(100);
                        child.Refresh();
                    }
                    splash.Close();
                    child.WaitForExit();
                    return child.ExitCode;
                }
            } finally {Array.Clear(profile,0,profile.Length);}
        }

        [STAThread]
        internal static int Main(string[] args)
        {
            if(args.Length!=0 || !SetDefaultDllDirectories(0x800))return 2;
            using(var user=WindowsIdentity.GetCurrent())
            if(new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator)){
                MessageBox.Show("Apri KernAid con un doppio clic, senza «Esegui come amministratore». La manutenzione chiederà i privilegi quando servono.","KernAid");
                return 2;
            }
            try{
                Application.EnableVisualStyles();
                ShowSplash();
                using(var stream=typeof(Launcher).Assembly.GetManifestResourceStream("KernAid.Bundle")){
                    Storage.Require(stream!=null && stream.Length==Bundle.Bytes && Storage.Hash(stream)==Bundle.Digest);
                    stream.Position=0;
                    using(var zip=new ZipArchive(stream,ZipArchiveMode.Read,false))
                    using(var storage=Open(zip))return Run(zip,storage);
                }
            } catch(Exception e){
                if(splash!=null)splash.Close();
                string phase=status==null?"Avvio":status.Text;
                MessageBox.Show("Non sono riuscito ad aprire KernAid.\n\n"+phase+"\nControlla lo spazio libero e l’integrità della copia. Se il problema continua, usa una nuova copia del pacchetto.\n\nCodice "+e.HResult.ToString("X8"),
                    "KernAid",MessageBoxButtons.OK,MessageBoxIcon.Warning);
                return 1;
            } finally {if(splash!=null)splash.Dispose();}
        }
    }
}
