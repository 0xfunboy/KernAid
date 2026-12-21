using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Maintenance
{
    internal sealed class Packages
    {
        const long PackageLimit=3L*1024*1024*1024;
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandle(SafeFileHandle h,StringBuilder name,int len,int flags);

        internal static void VerifyFile(FileStream file)
        {
            Store.SingleLink(file);
            var name=new StringBuilder(1024);
            uint n=GetFinalPathNameByHandle(file.SafeFileHandle,name,name.Capacity,0);
            Check.Require(n>0 && n<name.Capacity &&
                String.Equals(name.ToString(),@"\\?\"+file.Name,StringComparison.OrdinalIgnoreCase),
                "Il percorso effettivo del file è cambiato.");
        }
        internal static string Hash(string file)
        {
            Store.Plain(file);
            using(var f=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read))
            using(var hash=SHA256.Create()) {
                Check.Require(f.Length>0 && f.Length<=PackageLimit,"Dimensione del file non ammessa.");
                return Check.Hex(hash.ComputeHash(f));
            }
        }

        public string Tree,Inf,InfHash;
        private long bytes;
        private int nodes;
        private bool cat;
        readonly List<string> parts=new List<string>();
        static void ValidatePart(string name)
        {
            Check.Require(name!="" && name.Length<=150 && name==name.TrimEnd(' ','.') &&
                !Regex.IsMatch(name,@"[\p{C}:*?""<>|\\/]|^(?:con|nul|prn|aux|com\d|lpt\d)(?:\.|$)",
                    RegexOptions.IgnoreCase|RegexOptions.CultureInvariant),"Nome file ambiguo nel pacchetto.");
        }

        static void VerifyInf(string path)
        {
            var file=new FileInfo(path);
            Check.Require(file.Length>0 && file.Length<=16*1024*1024,"Dimensione INF inattesa.");
            string text=File.ReadAllText(path,Encoding.Default);
            Check.Require(text.IndexOf('\0')<0 &&
                !Regex.IsMatch(text,@"(?im)^\s*(?:CopyINF|RunPreSetupCommands|RunPostSetupCommands|CoInstallers32|RegisterDlls|UnregisterDlls|UpdateInis|AddSoftware|AddComponent|AddFirmware)\s*=|FirmwareFilename|FirmwareId|FirmwareVersion|UEFI\\RES_"),
                "Pacchetto con operazioni aggiuntive o firmware non consentito.");
        }

        // Only a new, unjournalled broker copy may need its DOS read-only
        // flag removed for Flush(true). An original or retained backup never
        // reaches this operation, even if a caller requests a writable scan.
        static void CheckNewCopy(string root)
        {
            string transaction=Path.GetDirectoryName(root);
            string leaf=Path.GetFileName(root);
            Guid id;
            Check.Require((leaf=="Backup" || leaf=="Candidate") &&
                Guid.TryParseExact(Path.GetFileName(transaction),"N",out id) && id!=Guid.Empty &&
                String.Equals(root,Path.Combine(Store.Root,id.ToString("N"),leaf),StringComparison.OrdinalIgnoreCase),
                "Attributi modificabili solo su una nuova copia privata.");
            foreach(string folder in new[]{Store.Home,Store.Root,transaction,root}) Store.Private(folder);
            Check.Require(Directory.EnumerateFileSystemEntries(transaction).All(entry=>
                Path.GetFileName(entry)=="Backup" || Path.GetFileName(entry)=="Candidate"),
                "La transazione è già registrata. Il pacchetto resta invariato.");
        }

        [StructLayout(LayoutKind.Sequential)]
        struct BasicInfo
        {
            public long Created,Accessed,Written,Changed;
            public FileAttributes Attributes;
        }

        [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
        static extern bool SetFileInformationByHandle(SafeFileHandle file,int infoClass,ref BasicInfo info,int size);

        static void NormalizeCopy(string path)
        {
            Store.Plain(path);
            using(var file=new FileStream(path,FileMode.Open,FileSystemRights.Read|FileSystemRights.WriteAttributes,
                FileShare.Read,4096,FileOptions.None)) {
                VerifyFile(file);
                var attributes=File.GetAttributes(path);
                if((attributes&FileAttributes.ReadOnly)==0)return;
                attributes &= ~FileAttributes.ReadOnly;
                // FileBasicInfo on the exact single-link handle. Zero times
                // leave existing timestamps alone. No file data is written.
                var info=new BasicInfo{ Attributes=attributes==0 ? FileAttributes.Normal : attributes };
                Check.Require(SetFileInformationByHandle(file.SafeFileHandle,0,ref info,Marshal.SizeOf(typeof(BasicInfo))),
                    "Impossibile preparare la copia privata in sola lettura.");
            }
        }

        private void Walk(string root,string relative,int depth,bool flush)
        {
            Check.Require(depth<10 && ++nodes<4096,"Pacchetto troppo complesso.");
            string folder=Path.Combine(root,relative);
            Store.Plain(folder);
            foreach(string path in Directory.EnumerateFileSystemEntries(folder).OrderBy(f=>f,StringComparer.Ordinal)) {
                string name=Path.GetFileName(path);
                ValidatePart(name);
                Check.Require(path.Length<255 && ++nodes<4096,"Percorso troppo lungo o troppi file.");
                Store.Plain(path);
                string rel=Path.Combine(relative,name);
                if(Directory.Exists(path)){Walk(root,rel,depth+1,flush);continue;}
                if(flush && (File.GetAttributes(path)&FileAttributes.ReadOnly)!=0) {
                    CheckNewCopy(root);
                    NormalizeCopy(path);
                }
                using(var f=new FileStream(path,FileMode.Open,flush?FileAccess.ReadWrite:FileAccess.Read,FileShare.Read))
                using(var hash=SHA256.Create()){
                    VerifyFile(f);
                    Check.Require(f.Length<=PackageLimit && (bytes+=f.Length)<=PackageLimit,"Pacchetto troppo grande.");
                    if(flush)f.Flush(true);
                    string digest=Check.Hex(hash.ComputeHash(f));
                    parts.Add(Check.Join(rel,digest,f.Length.ToString(CultureInfo.InvariantCulture)));
                    if(name.EndsWith(".inf",StringComparison.OrdinalIgnoreCase)) {
                        Check.Require(Inf==null,"Serve una cartella dedicata con un solo file INF.");
                        Inf=rel; InfHash=digest;
                    }
                    if(name.EndsWith(".cat",StringComparison.OrdinalIgnoreCase) && f.Length>0) cat=true;
                }
            }
        }

        public static Packages Inspect(string folder,bool flush)
        {
            var p=new Packages();
            p.Walk(folder,"",0,flush);
            Check.Require(p.cat && p.Inf!=null,"Pacchetto incompleto. Mancano il catalogo o il file INF.");
            VerifyInf(Path.Combine(folder,p.Inf));
            p.Tree=Check.Join(p.parts.ToArray());
            return p;
        }

        public static void CopyLocal(string inf,string folder)
        {
            DriverBinding.ValidatePath(inf);
            string source=Path.GetDirectoryName(inf);
            var drive=new DriveInfo(Path.GetPathRoot(source));
            Check.Require(drive.DriveType==DriveType.Fixed && drive.DriveFormat=="NTFS" &&
                !String.Equals(drive.RootDirectory.FullName,source,StringComparison.OrdinalIgnoreCase)
                && !folder.StartsWith(source+"\\",StringComparison.OrdinalIgnoreCase)
                && !source.StartsWith(Store.Home,StringComparison.OrdinalIgnoreCase),
                "Usa una cartella dedicata con il pacchetto del produttore estratto su un disco locale NTFS.");
            for(string p=source;p!=null;p=Path.GetDirectoryName(p))Store.Plain(p);
            var original=Inspect(source,false);
            Check.Require(String.Equals(original.Inf,Path.GetFileName(inf),StringComparison.OrdinalIgnoreCase),
                "Il pacchetto selezionato è cambiato.");
            int count=0;
            long total=0;
            CopyTree(source,folder,0,ref count,ref total);
            var copy=Inspect(folder,true);
            Check.Require(copy.Tree==original.Tree,"La copia del pacchetto non corrisponde all’originale.");
        }

        static void CopyTree(string src,string dest,int level,ref int count,ref long size)
        {
            Store.Plain(src);
            Check.Require(level<10,"Albero troppo profondo.");
            foreach(var path in Directory.EnumerateFileSystemEntries(src)){
                string name=Path.GetFileName(path);
                ValidatePart(name);
                string to=Path.Combine(dest,name);
                Check.Require(to.Length<255 && ++count<4096,"Limite dei file superato.");
                Store.Plain(path);
                if(Directory.Exists(path)){
                    Store.Create(to);
                    CopyTree(path,to,level+1,ref count,ref size);
                } else {
                    using(var from=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
                        VerifyFile(from);
                        Check.Require(from.Length<=PackageLimit && (size+=from.Length)<=PackageLimit,"Pacchetto troppo grande.");
                        using(var output=new FileStream(to,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                            from.CopyTo(output);
                            output.Flush(true);
                        }
                    }
                }
            }
        }

        public static Packages Export(string oem,string dest)
        {
            Check.Require(Regex.IsMatch(oem,@"\Aoem[0-9]{1,10}\.inf\z",RegexOptions.CultureInvariant|RegexOptions.IgnoreCase) &&
                Directory.GetFileSystemEntries(dest).Length==0 && dest.IndexOf('"')<0,"Esportazione non ammessa.");
            string file=Path.Combine(Environment.SystemDirectory,"pnputil.exe");
            var psi=new ProcessStartInfo {FileName=file,Arguments="/export-driver "+oem+" \""+dest+"\"",
                UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Environment.SystemDirectory};
            psi.EnvironmentVariables.Clear();
            psi.EnvironmentVariables["SystemRoot"]=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            psi.EnvironmentVariables["windir"]=psi.EnvironmentVariables["SystemRoot"];
            psi.EnvironmentVariables["PATH"]=Environment.SystemDirectory;
            using(var p=Process.Start(psi)){
                if(!p.WaitForExit(120000)){
                    try{p.Kill();p.WaitForExit(3000);}catch{}
                    throw new Refusal("Esportazione scaduta. Nessun aggiornamento eseguito.");
                }
                Check.Require(p.ExitCode==0,"Windows non è riuscito a esportare il driver attuale.");
            }
            return Inspect(dest,true);
        }
    }
}
