using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Windows;

namespace KernAid.Portable
{
    // One fixed sibling image, hash pinned in this build. No path, plan,
    // command, prompt, credentials or environment data from model output.
    internal static class MaintenanceLink
    {
        internal static bool Included {get{return typeof(MaintenanceLink).Assembly.GetManifestResourceInfo("Broker.sha256")!=null;}}
        static string Pinned()
        {
            using(var f=typeof(MaintenanceLink).Assembly.GetManifestResourceStream("Broker.sha256"))
            using(var r=new StreamReader(f,Encoding.ASCII))return r.ReadToEnd().Trim();
        }
        internal static void Verify(string path,Stream file)
        {
            if(!Included || Path.GetFileName(path)!="KernAid.Maintenance.exe" || File.Exists(path+".config") ||
                Directory.Exists(path+".local") || File.Exists(path+".local"))throw new InvalidDataException();
            for(string p=path;!String.IsNullOrEmpty(p);p=Path.GetDirectoryName(p))
                if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException();
            using(var sha=SHA256.Create()){
                var digest=BitConverter.ToString(sha.ComputeHash(file)).Replace("-","").ToLowerInvariant();
                if(digest!=Pinned())throw new InvalidDataException();
            }
        }
        public static void Open(Window owner)
        {
            if(!Included || MessageBox.Show(owner,
                "Si aprirà un componente separato con autorizzazione amministratore. La chat non avrà accesso ai privilegi. Ogni modifica richiede un piano e una conferma locale.\n\nVersione sperimentale. Usa esclusivamente su Windows di prova con un backup indipendente. Aprire la manutenzione?",
                "KernAid   /   Manutenzione",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
            try {
                string dir=AppDomain.CurrentDomain.BaseDirectory;
                string path=Path.Combine(dir,"KernAid.Maintenance.exe");
                if(!Path.IsPathRooted(path) || path.StartsWith(@"\\")) throw new InvalidDataException();
                using(var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                    Verify(path,file);
                    using(var proc=Process.Start(new ProcessStartInfo {FileName=path,Arguments="",UseShellExecute=true,
                        WorkingDirectory=Environment.SystemDirectory,Verb="runas"})) { }
                }
            } catch(System.ComponentModel.Win32Exception) {
                MessageBox.Show(owner,"Avvio annullato o autorizzazione amministratore non disponibile.","KernAid");
            } catch {
                MessageBox.Show(owner,"Il componente non è disponibile o non corrisponde a questa versione. Usa la cartella di prova originale.","KernAid");
            }
        }
    }
}
