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
#if KERNAID_SCM_TRIAL
        // The trial publisher separately verifies removal of the preceding
        // disposable service. Its journal remains available for inspection.
        public static string Home {get {return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "KernAid Maintenance LAB "+TrialBuild.Session);}}
#else
        public static string Home {get {return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"KernAid Maintenance");}}
#endif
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
        internal static FileSecurity PrivateFileDescriptor()
        {
            // Install both grants at creation, including on unpublished temporary files.
            var acl=new FileSecurity();
            acl.SetAccessRuleProtection(true,false);
            acl.SetOwner(Admin);
            foreach(var sid in new[]{Admin,SystemUser})
                acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,AccessControlType.Allow));
            return acl;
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
            return new FileStream(file,FileMode.OpenOrCreate,FileSystemRights.FullControl,FileShare.None,4096,
                FileOptions.None,PrivateFileDescriptor());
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
        static NativeInfo Info(FileStream f)
        {
            NativeInfo info;
            Check.Require(GetFileInformationByHandle(f.SafeFileHandle,out info) && info.Links==1 &&
                (info.Attributes & (uint)FileAttributes.ReparsePoint)==0, "Il pacchetto contiene un file collegato.");
            return info;
        }
        public static void SingleLink(FileStream f) { Info(f); }
        public static string Identity(FileStream f)
        {
            NativeInfo info=Info(f);
            Check.Require(info.IndexLow!=0 || info.IndexHigh!=0,"Identità NTFS non disponibile.");
            return info.Volume.ToString("x8")+info.IndexHigh.ToString("x8")+info.IndexLow.ToString("x8");
        }
        public static void Publish(string temp,string path)
        {
            // Same-directory rename, WRITE_THROUGH, no copy or replacement.
            Check.Require(Path.GetDirectoryName(temp)==Path.GetDirectoryName(path) && MoveFileEx(temp,path,8),
                "Impossibile rendere persistente il backup.");
        }
        public static FileStream CreateRecord(string path,bool protectedFolder)
        {
            if(!protectedFolder)
                return new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None,4096,FileOptions.WriteThrough);
            return new FileStream(path,FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,
                FileOptions.WriteThrough,PrivateFileDescriptor());
        }
        public static void Durable(string path,byte[] content,bool protectedFolder=false)
        {
            string temp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
            using(var f=CreateRecord(temp,protectedFolder)){
                f.Write(content,0,content.Length); f.Flush(true);
            }
            if(protectedFolder) Private(temp);
            Publish(temp,path);
        }
        public static byte[] Read(string path)
        {
            string unused;
            return Read(path,out unused,false);
        }
        public static byte[] Read(string path,out string identity,bool identify=true)
        {
            Plain(path);
            using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                identity=identify?Identity(f):null;
                if(!identify)SingleLink(f);
                Check.Require(f.Length>0 && f.Length<=131072,"Registro troppo grande o vuoto.");
                using(var b=new BinaryReader(f)) {
                    var bytes=b.ReadBytes((int)f.Length);
                    Check.Require(bytes.Length==f.Length,"Lettura incompleta del registro.");
                    return bytes;
                }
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
            // Evidence only. No ownership of a process or network configuration.
            public string RetainedInstance;
            // Absent on legacy, already published pairs. Never synthesize a ticket.
            public string Ticket,EventIdentity,SealIdentity;
            public long Time;
        }
        internal sealed class InterruptedSeal
        {
            internal readonly string Id,Title,Stage,Ticket,Digest,PlanHash;
            internal readonly int Index;
            readonly long at=DateTime.UtcNow.Ticks;
            int used;
            internal InterruptedSeal(Record row,string digest,string title,int index)
            {
                Id=row.Id; Title=title; Stage=row.Stage; Ticket=row.Ticket;
                PlanHash=row.PlanHash; Digest=digest; Index=index;
            }
            internal void Consume()
            {
                long now=DateTime.UtcNow.Ticks;
                Check.Require(System.Threading.Interlocked.Exchange(ref used,1)==0 && now>=at &&
                    now-at<=TimeSpan.FromMinutes(2).Ticks,"Anteprima del registro scaduta. Riapri Ripristino.");
            }
        }
        static readonly byte[] Entropy=Encoding.ASCII.GetBytes("KernAid.Windows.Maintenance.v1");
        static JavaScriptSerializer Json(){return new JavaScriptSerializer {MaxJsonLength=65536,RecursionLimit=6};}
        static byte[] Seal(object o) {
            return ProtectedData.Protect(Encoding.UTF8.GetBytes(Json().Serialize(o)),Entropy,DataProtectionScope.LocalMachine);
        }
        static T Open<T>(byte[] bytes)
        {
            byte[] data=ProtectedData.Unprotect(bytes,Entropy,DataProtectionScope.LocalMachine);
            return Json().Deserialize<T>(new UTF8Encoding(false,true).GetString(data));
        }
        public string Folder {get;private set;}
        public Plan Item {get;private set;}
        public string Last {get;private set;}
        public string Token {get;private set;}
        public string LastHash {get;private set;}
        public string BootStamp {get; private set;}
        public string RetainedInstance {get; private set;}
        bool unclaimedStart,everOwned;
        internal bool CanArchiveResume {
            get {
                return unclaimedStart && Last==Stage.Conflict && Token=="" && Item.IsExplicitResume();
            }
        }
        internal bool CanArchiveConnection {
            get {
                // Exactly Ready -> Pending -> Conflict. A revoked token or
                // interrupted restore can never be closed through this path.
                return unclaimedStart && !everOwned && Last==Stage.Conflict && Token=="" && Item.IsConnection;
            }
        }
        string ConnectionStage { get {return Item.Kind==Plan.Link?Stage.LinkRetained:Stage.ProxyRetained;} }
        string RetainedStage { get {return Item.Target=="Audiosrv"?Stage.AudioRetained:
            Item.Target=="Spooler"?Stage.SpoolerRetained:Stage.Retained;} }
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
            return PublishPlan(folder,item);
        }
        // A service plan reviewed in RAM already has its exact identity,
        // creation time and digest. Never replace those fields after consent.
        internal static Journal PrepareReviewedService(string folder,Plan item,string reviewed)
        {
            long age=DateTime.UtcNow.Ticks-item.Created;
            Check.Require(item.Kind==Plan.Service && item.Host==Store.Host() && age>=0 &&
                age<TimeSpan.FromMinutes(15).Ticks && item.Digest()==reviewed,
                "Il piano del servizio è cambiato o è scaduto.");
            var journal=PublishPlan(folder,item);
            Check.Require(journal.Last==Stage.Ready && journal.Item.Digest()==reviewed,
                "Il backup verificato non corrisponde al piano approvato.");
            return journal;
        }
        static Journal PublishPlan(string folder,Plan item)
        {
            item.Validate();
            Check.Require(Path.GetFileName(folder)==item.Id && !File.Exists(PathToPlan(folder)), "Cartella già in uso.");
            string anchors=Anchors(folder);
            if(anchors!=folder) Store.Create(anchors);
            Store.Durable(PathToPlan(folder),Seal(item),anchors!=folder);
            var j=new Journal(folder,item);
            j.Append(Stage.Ready,"");
            return Load(folder);
        }
        internal static Journal PrepareConnection(Plan item,string reviewed)
        {
            long age=DateTime.UtcNow.Ticks-item.Created;
            item.Validate();
            Check.Require(item.IsConnection && item.Host==Store.Host() && age>=0 &&
                age<TimeSpan.FromMinutes(15).Ticks && item.Digest()==reviewed,"Configurazione o piano cambiati.");
            var result=PublishPlan(Operations.NewFolder(item.Id),item);
            Check.Require(result.Item.Digest()==reviewed && result.Last==Stage.Ready,"Backup di rete non convalidato.");
            return result;
        }
        public static Journal Load(string folder)
        {
            InterruptedSeal pending;
            var result=Inspect(folder,out pending);
            Check.Require(pending==null,InterruptedMessage);
            return result;
        }
        const string InterruptedMessage="Pubblicazione del registro interrotta. Apri Ripristino e verifica il punto di controllo prima di continuare.";
        const string MissingMessage="Registro incompleto. Mantieni intatti registro, backup e punti di controllo. Non ricreare i file mancanti. Serve una verifica manuale.";
        static Journal Inspect(string folder,out InterruptedSeal pending)
        {
            pending=null;
            var item=Open<Plan>(Store.Read(PathToPlan(folder)));
            item.Validate();
            Check.Require(Path.GetFileName(folder)==item.Id && item.Host==Store.Host(),"Backup estraneo al sistema.");
            var j=new Journal(folder,item);
            string anchors=Anchors(folder);
            if(anchors!=folder) Store.Private(anchors);
            var events=Directory.GetFiles(folder,"*.event");
            var seals=Directory.GetFiles(anchors,"*.seal");
            int n=events.Length;
            Check.Require(n>0 && n<=32 && (n==seals.Length || n==seals.Length+1),MissingMessage);
            for(int i=0;i<n;i++) {
                string path=Entry(folder,i);
                Check.Require(events.Contains(path),MissingMessage);
                if(i==seals.Length) {
                    // This is the only recoverable split. All preceding pairs
                    // have already passed the normal chain and mirror checks.
                    string identity;
                    byte[] bytes=Store.Read(path,out identity);
                    Record row=j.ValidateRow(bytes,identity);
                    Check.Require(row.Ticket!=null,MissingMessage);
                    string final=SealFile(folder,i),temp=Staged(final,row.Ticket);
                    Check.Require(!File.Exists(final) && !Directory.Exists(final) && File.Exists(temp),MissingMessage);
                    if(anchors!=folder) {Store.Private(path);Store.Private(temp);}
                    VerifyMirror(temp,bytes,row);
                    pending=new InterruptedSeal(row,Check.Digest(bytes),item.Title,i);
                } else {
                    Check.Require(seals.Contains(SealFile(folder,i)),MissingMessage);
                    j.Absorb(path);
                }
            }
            return j;
        }
        static string ConflictMessage="Stato del registro cambiato o danneggiato. Intervento bloccato.";
        bool ArchiveValid(string stage,string instance)
        {
            if(Stage.IsConnectionRetained(stage))
                return CanArchiveConnection && stage==ConnectionStage && instance!=Item.BackupTree &&
                    Regex.IsMatch(instance??"",@"\A[a-f0-9]{64}\z");
            return Stage.IsRetained(stage) ? CanArchiveResume && stage==RetainedStage && instance!=Item.Before &&
                Regex.IsMatch(instance??"",@"\A[a-f0-9]{64}\z") : instance==null;
        }
        static string Staged(string file,string ticket) { return file+"."+ticket+".tmp"; }
        Record ValidateRow(byte[] written,string identity)
        {
            Record r=Open<Record>(written);
            Check.Require(r!=null && r.Id==Item.Id && r.PlanHash==planHash && r.Previous==LastHash && Stage.Allows(Last,r.Stage,Token,r.Token)
                && (r.Stage!=Stage.StopObserved || Item.Kind==Plan.Service)
                && ArchiveValid(r.Stage,r.RetainedInstance)
                && r.Token!=null && r.Token.Length<=256,ConflictMessage);
            if(r.Ticket==null) Check.Require(r.EventIdentity==null && r.SealIdentity==null,ConflictMessage);
            else Check.Require(Regex.IsMatch(r.Ticket,@"\A[a-f0-9]{32}\z") && r.EventIdentity==identity &&
                r.SealIdentity!=identity && Regex.IsMatch(r.SealIdentity??"",@"\A[a-f0-9]{24}\z"),ConflictMessage);
            return r;
        }
        static void VerifyMirror(string path,byte[] written,Record r)
        {
            string identity;
            Check.Require(Store.Read(path,out identity).SequenceEqual(written) &&
                (r.Ticket==null || r.SealIdentity==identity),ConflictMessage);
        }
        void Absorb(string file)
        {
            string identity;
            byte[] written=Store.Read(file,out identity);
            Record r=ValidateRow(written,identity);
            VerifyMirror(SealFile(Folder,count),written,r);
            unclaimedStart=count==2 && Last==Stage.Pending && Token=="" && r.Stage==Stage.Conflict;
            everOwned|=r.Token!="";
            RetainedInstance=r.RetainedInstance;
            LastHash=Check.Digest(written); Last=r.Stage; Token=r.Token; BootStamp=r.Boot; count++;
        }
        public void Fresh()
        {
            var disk=Load(Folder);
            Check.Require(Item.Digest()==planHash && disk.LastHash==LastHash && disk.count==count && disk.Token==Token,ConflictMessage);
        }
        public void Append(string stage,string token,string boot=null)
        {
            var row=WriteEvent(stage,token,boot);
#if KERNAID_SCM_TRIAL && KERNAID_INTERRUPT
            InterruptionController.BeforeSeal(this,stage);
#endif
            PublishRow(row);
        }
        internal void ArchiveResume(string instance)
        {
            PublishRow(WriteRecord(RetainedStage,"",null,instance));
            Fresh();
        }
        // The only write here appends the local decision to the journal. Both
        // observations must still match the desired state of the exact plan.
        // An observation is never promoted to an undo token.
        internal sealed class ConnectionReview
        {
            readonly Journal journal;
            readonly Func<Observation> observe;
            readonly long issued;
            int used;
            internal readonly string Id,Head,PlanHash,Witness;
            internal ConnectionReview(Journal j) : this(j,new LinkOperation(j).Observe,DateTime.UtcNow.Ticks) {}
            private ConnectionReview(Journal j,Func<Observation> read,long issuedAt)
            {
                journal=j;observe=read;issued=issuedAt;
                Witness=ReadCurrent();
                Id=j.Item.Id;Head=j.LastHash;PlanHash=j.Item.Digest();
            }
            string ReadCurrent()
            {
                Check.Require(journal.CanArchiveConnection,"Il registro non ammette questa chiusura.");
                new LinkOperation(journal).CheckBackup();
                var current=observe();
                Check.Require(current!=null && current.Position==Position.Candidate && current.Healthy &&
                    journal.ArchiveValid(journal.ConnectionStage,current.Token),
                    "Configurazione diversa o non verificabile. Mantieni il piano in sospeso.");
                return current.Token;
            }
            internal void Accept()
            {
                Check.Require(System.Threading.Interlocked.Exchange(ref used,1)==0,"Anteprima già usata.");
                string fresh=ReadCurrent();
                long age=DateTime.UtcNow.Ticks-issued;
                Check.Require(age>=0 && age<=TimeSpan.FromMinutes(2).Ticks && Witness==fresh &&
                    Id==journal.Item.Id && Head==journal.LastHash && PlanHash==journal.Item.Digest(),
                    "Anteprima scaduta, configurazione o registro cambiati. Riapri Ripristino.");
                journal.PublishRow(journal.WriteRecord(journal.ConnectionStage,"",null,Witness));
                journal.Fresh();
            }
        }
        void PublishRow(Record row)
        {
            string mirror=SealFile(Folder,count);
            Store.Publish(Staged(mirror,row.Ticket),mirror);
            Absorb(Entry(Folder,count));
        }
        // Both temp files are durable before the first public rename. The
        // protected row binds their exact NTFS identities and random ticket.
        // No recovery path ever generates new bytes for an existing event.
        Record WriteEvent(string stage,string token,string boot)
        {
            return WriteRecord(stage,token,boot,null);
        }
        Record WriteRecord(string stage,string token,string boot,string instance)
        {
            Check.Require(count<32 && (stage!=Stage.Restoring || count<=29) && (token??"").Length<=256,ConflictMessage);
            if(count>0) Fresh();
            Check.Require(Item.Digest()==planHash && Stage.Allows(Last,stage,Token,token) && ArchiveValid(stage,instance) &&
                (stage!=Stage.StopObserved || Item.Kind==Plan.Service),ConflictMessage);
            string file=Entry(Folder,count);
            var row=new Record {Id=Item.Id,PlanHash=planHash,Boot=boot??BootStamp,Token=token??"",Stage=stage,
                Previous=LastHash,RetainedInstance=instance,Time=DateTime.UtcNow.Ticks,Ticket=Guid.NewGuid().ToString("N")};
            string temp=Staged(file,row.Ticket),mirror=Staged(SealFile(Folder,count),row.Ticket);
            byte[] payload;
            bool protectedFolder=Anchors(Folder)!=Folder;
            using(var first=Store.CreateRecord(temp,protectedFolder))
            using(var second=Store.CreateRecord(mirror,protectedFolder)) {
                row.EventIdentity=Store.Identity(first);
                row.SealIdentity=Store.Identity(second);
                Check.Require(row.EventIdentity!=row.SealIdentity,ConflictMessage);
                payload=Seal(row);
                first.Write(payload,0,payload.Length);first.Flush(true);
                second.Write(payload,0,payload.Length);second.Flush(true);
            }
            if(protectedFolder) {Store.Private(temp);Store.Private(mirror);}
            string identity;
            Check.Require(Store.Read(temp,out identity).SequenceEqual(payload) && identity==row.EventIdentity,ConflictMessage);
            VerifyMirror(mirror,payload,row);
            Store.Publish(temp,file);
            return row;
        }
        public static List<Journal> History()
        {
            List<Journal> items;
            Check.Require(Interrupted(out items).Count==0,InterruptedMessage);
            return items;
        }
        public static List<InterruptedSeal> Interrupted(out List<Journal> complete)
        {
            var items=new List<Journal>();
            var interrupted=new List<InterruptedSeal>();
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
                InterruptedSeal pending;
                var journal=Inspect(dir,out pending);
                if(pending==null) items.Add(journal);
                else interrupted.Add(pending);
            }
            complete=items.OrderByDescending(j=>j.Item.Created).ToList();
            return interrupted;
        }
        // The maintenance UI holds Store.Lock throughout preview, explicit
        // confirmation and commit. No device operation or approval is resumed.
        public static void CompleteInterrupted(InterruptedSeal preview)
        {
            Check.Require(preview!=null && Regex.IsMatch(preview.Id??"",@"\A[a-f0-9]{32}\z"),ConflictMessage);
            List<Journal> ready;
            Check.Require(Interrupted(out ready).Any(p=>p.Id==preview.Id),ConflictMessage);
            PublishInterrupted(Path.Combine(Store.Root,preview.Id),preview);
        }
        static void PublishInterrupted(string folder,InterruptedSeal preview)
        {
            preview.Consume();
            InterruptedSeal current;
            Inspect(folder,out current);
            Check.Require(current!=null && current.Id==preview.Id && current.Title==preview.Title && current.PlanHash==preview.PlanHash &&
                current.Index==preview.Index && current.Digest==preview.Digest && current.Ticket==preview.Ticket &&
                current.Stage==preview.Stage,ConflictMessage);
            string final=SealFile(folder,current.Index);
            Store.Publish(Staged(final,current.Ticket),final);
            var disk=Load(folder);
            Check.Require(disk.LastHash==current.Digest && disk.count==current.Index+1,ConflictMessage);
        }
    }
}
