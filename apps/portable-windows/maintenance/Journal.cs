using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Maintenance
{
    internal static class Store
    {
        static readonly SecurityIdentifier Admin = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        static readonly SecurityIdentifier SystemUser = new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        static bool Trusted(IdentityReference sid) { return Admin.Equals(sid)||SystemUser.Equals(sid); }
        public static string Home {get {return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"KernAid Maintenance");}}
        public static string Root {get {return Path.Combine(Home,"Transactions");}}
        public static string Checkpoints {get {return Path.Combine(Home,"Checkpoints");}}
        public static string Host()
        {
            using(var h=Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine,Microsoft.Win32.RegistryView.Registry64))
            using(var k=h.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography",false)) {
                Guid id;
                Check.Require(Guid.TryParse(k.GetValue("MachineGuid") as string,out id) && id!=Guid.Empty,"Identità Windows non disponibile.");
                return Check.Join("KernAidMaintenance",id.ToString("N"),Environment.SystemDirectory);
            }
        }
        public static void Plain(string path)
        {
            Check.Require((File.GetAttributes(path)&FileAttributes.ReparsePoint)==0,"Sono presenti collegamenti nel percorso protetto.");
        }
        public static void Private(string path)
        {
            Plain(path);
            FileSystemSecurity acl=Directory.Exists(path) ? (FileSystemSecurity)Directory.GetAccessControl(path) : File.GetAccessControl(path);
            Check.Require(Trusted(acl.GetOwner(typeof(SecurityIdentifier))),"Proprietario della cartella di ripristino non attendibile.");
            int mask=0;
            foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier))) {
                if(rule.AccessControlType!=AccessControlType.Allow) continue;
                Check.Require(Trusted(rule.IdentityReference),"Accesso alla cartella di ripristino troppo esteso.");
                if((rule.FileSystemRights&FileSystemRights.FullControl)==FileSystemRights.FullControl)
                    mask |= Admin.Equals(rule.IdentityReference)?1:2;
            }
            Check.Require(mask==3,"Permessi del backup incompleti.");
        }
        public static void Create(string path)
        {
            var acl=new DirectorySecurity();
            acl.SetAccessRuleProtection(true,false);
            acl.SetOwner(Admin);
            foreach(var sid in new[]{Admin,SystemUser})
                acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
            Directory.CreateDirectory(path,acl);
            Private(path);
        }
        public static FileStream Lock()
        {
            Check.Require(Environment.Is64BitProcess && new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator),
                "Serve l’autorizzazione amministratore di Windows.");
            string pf=Path.GetDirectoryName(Home);
            Check.Require(Path.IsPathRooted(pf) && Path.GetPathRoot(pf).Equals(Path.GetPathRoot(Environment.SystemDirectory),
                StringComparison.OrdinalIgnoreCase) && new DriveInfo(pf).DriveFormat=="NTFS","Serve un disco di sistema NTFS.");
            Plain(pf);
            Create(Home); Create(Root); Create(Checkpoints);
            string file=Path.Combine(Home,"operation.lock");
            if(File.Exists(file)) Private(file);
            var descriptor=new FileSecurity();
            descriptor.SetOwner(Admin);
            return new FileStream(file,FileMode.OpenOrCreate,FileSystemRights.FullControl,FileShare.None,4096,
                FileOptions.None,descriptor);
        }

        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool MoveFileEx(string from,string to,int flags);
        [StructLayout(LayoutKind.Sequential)]
        struct NativeInfo
        {
            public uint Attributes,C1,C2,A1,A2,W1,W2,Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
        }
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h,out NativeInfo info);
        public static void SingleLink(FileStream f)
        {
            NativeInfo info;
            Check.Require(GetFileInformationByHandle(f.SafeFileHandle,out info) && info.Links==1 &&
                (info.Attributes & (uint)FileAttributes.ReparsePoint)==0, "Il pacchetto contiene un file collegato.");
        }
        public static void Durable(string path,byte[] content)
        {
            string temp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
            using(var f=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough)){
                f.Write(content,0,content.Length); f.Flush(true);
            }
            // MOVEFILE_WRITE_THROUGH only. Existing records are never replaced.
            Check.Require(MoveFileEx(temp,path,8),"Impossibile rendere persistente il backup.");
        }
        public static byte[] Read(string path)
        {
            Plain(path);
            using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                SingleLink(f);
                Check.Require(f.Length>0 && f.Length<=131072,"Registro troppo grande o vuoto.");
                using(var b=new BinaryReader(f)) return b.ReadBytes((int)f.Length);
            }
        }
        public static string[] Folders()
        {
            var dirs=Directory.GetDirectories(Root);
            Check.Require(dirs.Length<5000,"Troppi interventi da esaminare.");
            foreach(var dir in dirs) {
                Check.Require(Regex.IsMatch(Path.GetFileName(dir),@"\A[a-f0-9]{32}\z"),"Nome transazione inatteso.");
                Private(dir);
            }
            return dirs;
        }
    }

    internal sealed class Journal
    {
        internal sealed class Record
        {
            public string Previous,Stage,PlanHash,Token,Id,Boot;
            public long Time;
        }
        static readonly byte[] Entropy=Encoding.ASCII.GetBytes("KernAid.Windows.Maintenance.v1");
        static JavaScriptSerializer Json(){return new JavaScriptSerializer {MaxJsonLength=65536,RecursionLimit=6};}
        static byte[] Seal(object o) {
            return ProtectedData.Protect(Encoding.UTF8.GetBytes(Json().Serialize(o)),Entropy,DataProtectionScope.LocalMachine);
        }
        static T Open<T>(string file)
        {
            byte[] data=ProtectedData.Unprotect(Store.Read(file),Entropy,DataProtectionScope.LocalMachine);
            return Json().Deserialize<T>(new UTF8Encoding(false,true).GetString(data));
        }
        public string Folder {get;private set;}
        public Plan Item {get;private set;}
        public string Last {get;private set;}
        public string Token {get;private set;}
        public string LastHash {get;private set;}
        public string BootStamp {get; private set;}
        string planHash;
        int count;
        static string PathToPlan(string folder){return Path.Combine(folder,"Plan.bin");}
        static string Entry(string folder,int i){return Path.Combine(folder,i.ToString("D3",System.Globalization.CultureInfo.InvariantCulture)+".event");}
        static string Anchors(string folder)
        {
            if(String.Equals(Path.GetDirectoryName(folder),Store.Root,StringComparison.OrdinalIgnoreCase))
                return Path.Combine(Store.Checkpoints,Path.GetFileName(folder));
            // Disposable in-process journal tests have no access to the machine store.
            return folder;
        }
        static string SealFile(string folder,int i)
        {
            return Path.Combine(Anchors(folder),i.ToString("D3",System.Globalization.CultureInfo.InvariantCulture)+".seal");
        }
        private Journal(string folder,Plan plan)
        {
            Item=plan; Folder=folder; Last=""; Token="";
            planHash=plan.Digest();LastHash=planHash;
        }
        public static Journal Prepare(string folder,Plan item)
        {
            item.Host=Store.Host();
            item.Created=DateTime.UtcNow.Ticks;
            item.Validate();
            Check.Require(Path.GetFileName(folder)==item.Id && !File.Exists(PathToPlan(folder)), "Cartella già in uso.");
            if(Anchors(folder)!=folder) Store.Create(Anchors(folder));
            Store.Durable(PathToPlan(folder),Seal(item));
            var j=new Journal(folder,item);
            j.Append(Stage.Ready,"");
            return Load(folder);
        }
        public static Journal Load(string folder)
        {
            var item=Open<Plan>(PathToPlan(folder));
            item.Validate();
            Check.Require(Path.GetFileName(folder)==item.Id && item.Host==Store.Host(),"Backup estraneo al sistema.");
            var j=new Journal(folder,item);
            int n=Directory.GetFiles(folder,"*.event").Length;
            if(Anchors(folder)!=folder) Store.Private(Anchors(folder));
            Check.Require(n>0 && n<=32 && n==Directory.GetFiles(Anchors(folder),"*.seal").Length,"Registro incompleto. Mantieni i backup e verifica i punti di controllo.");
            for(int i=0;i<n;i++) j.Absorb(Entry(folder,i));
            return j;
        }
        static string ConflictMessage="Stato del registro cambiato o danneggiato. Intervento bloccato.";
        void Absorb(string file)
        {
            Record r=Open<Record>(file);
            Check.Require(r.Id==Item.Id && r.PlanHash==planHash && r.Previous==LastHash && Stage.Allows(Last,r.Stage)
                && r.Token!=null && r.Token.Length<=256,ConflictMessage);
            byte[] written=Store.Read(file);
            Check.Require(Store.Read(SealFile(Folder,count)).SequenceEqual(written),ConflictMessage);
            LastHash=Check.Digest(written); Last=r.Stage; Token=r.Token; BootStamp=r.Boot; count++;
        }
        public void Fresh()
        {
            var disk=Load(Folder);
            Check.Require(Item.Digest()==planHash && disk.LastHash==LastHash && disk.count==count && disk.Token==Token,ConflictMessage);
        }
        public void Append(string stage,string token,string boot=null)
        {
            Check.Require(count<32 && (stage!=Stage.Restoring || count<=29) && (token??"").Length<=256,ConflictMessage);
            if(count>0) Fresh();
            Check.Require(Item.Digest()==planHash && Stage.Allows(Last,stage),ConflictMessage);
            string file=Entry(Folder,count);
            var row=new Record {Id=Item.Id,PlanHash=planHash,Boot=boot??BootStamp,Token=token??"",Stage=stage,Previous=LastHash,Time=DateTime.UtcNow.Ticks};
            byte[] payload=Seal(row);
            Store.Durable(file,payload);
            Store.Durable(SealFile(Folder,count),payload);
            Absorb(file);
        }
        public static List<Journal> History()
        {
            var items=new List<Journal>();
            string[] directories=Store.Folders();
            foreach(string mirror in Directory.GetDirectories(Store.Checkpoints)) {
                Store.Private(mirror);
                Check.Require(directories.Any(d=>Path.GetFileName(d)==Path.GetFileName(mirror)),"Cartella di ripristino mancante.");
            }
            foreach(string dir in directories) {
                // A failed download/export never reached the durable intent.
                if(Directory.GetFiles(dir,"*.event").Length==0) {
                    Check.Require(!Directory.Exists(Anchors(dir)) || Directory.GetFiles(Anchors(dir),"*.seal").Length==0,"Registro rimosso o incompleto.");
                    continue;
                }
                items.Add(Load(dir));
            }
            return items.OrderByDescending(j=>j.Item.Created).ToList();
        }
    }
}
