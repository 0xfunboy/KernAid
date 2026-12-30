#if !KERNAID_DIAGNOSIS_ONLY
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Portable
{
    // Private to the local UI and scanner. No broker, command line, provider
    // API, path supplied by a model or replay from an archived work order.
    internal static class ClamQuarantine
    {
        const int Limit=64*1024*1024;
        const string Area="KernAid-Quarantine-v1";
        const string Guard="KernAid.Windows.LocalQuarantine.v1";
        static readonly byte[] Entropy=Encoding.UTF8.GetBytes(Guard);
        const AccessControlSections Sections=AccessControlSections.Access|AccessControlSections.Owner|AccessControlSections.Group;
        const uint MoveAccess=0x80050000; // GENERIC_READ, WRITE_DAC, DELETE for rename only
        static void Check(bool value){if(!value)throw new InvalidDataException();}
        static string NewId(){return Guid.NewGuid().ToString("N");}
        static bool ValidId(string id){return id!=null && Regex.IsMatch(id,@"\A[0-9a-f]{32}\z");}
        static SecurityIdentifier User()
        {
            using(var who=WindowsIdentity.GetCurrent()){
                Check(Environment.Is64BitProcess && !new WindowsPrincipal(who).IsInRole(WindowsBuiltInRole.Administrator));
                return who.User;
            }
        }

#if QUARANTINE_TESTS
        // Only a separate, keyless lab executable may use this location.
        internal static int Interrupt,Fail;
        internal static string TestRoot {
            get {
                var dir=Path.GetDirectoryName(Path.GetDirectoryName(typeof(ClamQuarantine).Assembly.Location));
                Check(Regex.IsMatch(dir,@"\AD:\\ailab\\TestData\\KernAid-0\.2\.0\\Roadmap\\Quarantine-[0-9a-f]{32}\z"));
                return dir;
            }
        }
        static string Profile {get{return Path.Combine(TestRoot,"User");}}
        static string LocalData {get{return Path.Combine(Profile,"AppData","Local");}}
        static void Boundary(int step)
        {
            if(step==Interrupt)Environment.Exit(81);
            if(step==Fail)throw new IOException();
        }
#else
        static string Profile {get{return Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);}}
        static string LocalData {get{return Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);}}
        static void Boundary(int step){}
#endif
        static string Vault {get{return Path.Combine(LocalData,Area);}}
        internal sealed class Ticket
        {
            internal readonly string OriginalPath;
            internal readonly Record Snapshot;
            internal readonly long Began=Stopwatch.GetTimestamp();
            internal int Phase;
            internal Ticket(Record snapshot){Snapshot=snapshot;OriginalPath=snapshot.Path;}
        }
        internal sealed class Receipt
        {
            internal string Id,State,Summary,OriginalPath;
            internal bool CanRestore;
        }
        static Receipt Answer(string id,string state,string summary,Record item=null)
        {
            return new Receipt {Id=id??"",State=state,Summary=summary,OriginalPath=item==null?"":item.Path,
                CanRestore=item!=null && (state=="Isolated" || state=="Pending")};
        }
        static Receipt Conflict(string id)
        {
            return Answer(id,"Conflict","File, copia o cartella non corrispondenti. Nessuna sovrascrittura. Verifica manuale necessaria.");
        }
        static Receipt Cancelled(string id){return Answer(id,"Cancelled","Operazione interrotta prima della modifica.");}
        static Receipt Isolated(Record item)
        {
            return Answer(item.Id,"Isolated","File isolato con esecuzione negata. Copia cifrata e identità verificate.",item);
        }

        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFileW(string path,uint access,uint sharing,IntPtr security,uint mode,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h,out ClamScanner.Info info);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int category,[Out] byte[] data,int length);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder name,int size,uint flags);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool SetFileInformationByHandle(SafeFileHandle h,int category,byte[] data,int length);

        // Only direct, non-redirected subtrees. In particular no application
        // state, profile roots, cloud mounts, command scripts or boot files.
        internal static bool Eligible(string profile,string root,string path)
        {
            if(String.IsNullOrEmpty(profile) || String.IsNullOrEmpty(root) || String.IsNullOrEmpty(path) ||
                path.Length>226 || !path.StartsWith(root+"\\",StringComparison.Ordinal) ||
                !path.StartsWith(profile+"\\",StringComparison.Ordinal) || path.IndexOf(':',2)>=0 ||
                !ClamScanner.AllowedSelection(path) || path!=Path.GetFullPath(path) ||
                !Regex.IsMatch(path,@"(?i)\.(?:exe|dll|scr|com|txt|bin|zip|pdf)\z"))return false;
            if(!new[]{"Downloads","Documents","Desktop"}.Any(s=>root==Path.Combine(profile,s) ||
                root.StartsWith(Path.Combine(profile,s)+"\\",StringComparison.Ordinal)))return false;
            return !Regex.IsMatch(path.Substring(profile.Length),
                @"(?i)\\(?:\.|appdata\\|windows\\|system32\\|system volume information\\|startup\\|onedrive[^\\]*\\|antivirus\\|kernaid\.exe\z|ntldr\z|bootmgr\z)");
        }
        static void Scope(string root,string path)
        {
            Check(Eligible(Profile,root,path) && LocalData==Path.Combine(Profile,"AppData","Local") &&
                ClamScanner.Local(path) && ClamScanner.Local(root) && ClamScanner.Local(Vault) &&
                !ClamScanner.Inside(path,AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\')));
            var drive=new DriveInfo(Path.GetPathRoot(path));
            Check(drive.DriveType==DriveType.Fixed && drive.DriveFormat=="NTFS");
        }

        static string Key(ClamScanner.Info i)
        {
            return i.Volume.ToString("x8")+i.IdHi.ToString("x8")+i.IdLo.ToString("x8");
        }
        static ClamScanner.Info Inspect(SafeFileHandle h,string path,bool dir,int limit=Limit)
        {
            ClamScanner.Info i;
            var exact=new StringBuilder(512);
            uint n=GetFinalPathNameByHandleW(h,exact,exact.Capacity,0);
            Check(GetFileInformationByHandle(h,out i) && n>0 && n<exact.Capacity &&
                exact.ToString()==@"\\?\"+path && i.Volume!=0 && (i.IdHi|i.IdLo)!=0 &&
                !ClamScanner.ExcludedAttributes(i.Attributes).HasValue);
            if(dir){Check((i.Attributes&16)!=0);return i;}
            Check(i.Links==1 && (i.Attributes==32 || i.Attributes==128) && i.SizeHi==0 && i.SizeLo>0 && i.SizeLo<=limit);
            var streams=new byte[128];
            Check(GetFileInformationByHandleEx(h,7,streams,streams.Length) && BitConverter.ToUInt32(streams,0)==0 &&
                BitConverter.ToInt32(streams,4)==14 && BitConverter.ToInt64(streams,8)==i.SizeLo &&
                Encoding.Unicode.GetString(streams,24,14)=="::$DATA");
            return i;
        }
        static long Change(SafeFileHandle h)
        {
            byte[] data=new byte[40];
            Check(GetFileInformationByHandleEx(h,0,data,data.Length) && BitConverter.ToInt64(data,24)>0);
            return BitConverter.ToInt64(data,24);
        }
        sealed class Parents : IDisposable
        {
            readonly List<SafeFileHandle> holds=new List<SafeFileHandle>();
            internal string Pin(string path)
            {
                Check(ClamScanner.Local(path));
                string dir=path.Substring(0,3),id="";
                foreach(string part in path.Substring(3).Split('\\')) {
                    dir=Path.Combine(dir,part);
                    var h=CreateFileW(@"\\?\"+dir,0x80,3,IntPtr.Zero,3,0x02300000,IntPtr.Zero);
                    holds.Add(h);
                    Check(!h.IsInvalid);
                    id=Key(Inspect(h,dir,true));
                }
                return id;
            }
            public void Dispose(){foreach(var h in holds)h.Dispose();}
        }
        static FileStream Open(string path,bool moving,bool readShared=false,int limit=Limit)
        {
            var h=CreateFileW(@"\\?\"+path,moving?MoveAccess:0x80000000u,readShared?1u:0u,
                IntPtr.Zero,3,0x00300000,IntPtr.Zero);
            if(h.IsInvalid){
                int code=Marshal.GetLastWin32Error();
                h.Dispose();
                if(code==2)return null; // Only FILE_NOT_FOUND means absent.
                throw new IOException();
            }
            try {Inspect(h,path,false,limit);return new FileStream(h,FileAccess.Read,65536,false);}
            catch{h.Dispose();throw;}
        }
        static void Absent(string path)
        {
            using(var other=Open(path,false))Check(other==null);
        }
        static void Rename(FileStream file,string to)
        {
            Check(ClamScanner.Local(to));
            byte[] name=Encoding.Unicode.GetBytes(to);
            byte[] data=new byte[20+name.Length+2]; // x64, flags=0. Never replace.
            Buffer.BlockCopy(BitConverter.GetBytes(name.Length),0,data,16,4);
            Buffer.BlockCopy(name,0,data,20,name.Length);
            Check(SetFileInformationByHandle(file.SafeFileHandle,3,data,data.Length));
        }
        static string Digest(byte[] bytes)
        {
            using(var sha=SHA256.Create())return Convert.ToBase64String(sha.ComputeHash(bytes));
        }
        static byte[] Read(FileStream file)
        {
            file.Position=0;
            using(var reader=new BinaryReader(file,Encoding.UTF8,true)){
                byte[] bytes=reader.ReadBytes(checked((int)file.Length));
                Check(bytes.Length==file.Length);
                return bytes;
            }
        }
        static FileSecurity Restricted()
        {
            var security=new FileSecurity();
            security.SetAccessRuleProtection(true,false);
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid,null),
                FileSystemRights.ExecuteFile|FileSystemRights.WriteData|FileSystemRights.AppendData,AccessControlType.Deny));
            security.AddAccessRule(new FileSystemAccessRule(User(),FileSystemRights.Read|FileSystemRights.Delete|
                FileSystemRights.ChangePermissions|FileSystemRights.Synchronize,AccessControlType.Allow));
            return security;
        }
        static string Dacl(FileSecurity security)
        {
            // Windows retains its auto-inherited bookkeeping flag when an
            // explicit protected DACL replaces inherited access rules.
            Check(security.AreAccessRulesProtected && security.AreAccessRulesCanonical);
            return Canonical(security.GetSecurityDescriptorSddlForm(AccessControlSections.Access));
        }
        static string Canonical(string sddl)
        {
            var sd=new RawSecurityDescriptor(sddl);
            sd.SetFlags(sd.ControlFlags & ~ControlFlags.DiscretionaryAclAutoInherited);
            return sd.GetSddlForm(Sections);
        }
        static string Security(FileStream file)
        {
            var security=file.GetAccessControl();
            Check(User().Equals(security.GetOwner(typeof(SecurityIdentifier))));
            return security.GetSecurityDescriptorSddlForm(Sections);
        }
        static bool IsRestricted(FileStream file)
        {
            var actual=file.GetAccessControl();
            return actual.AreAccessRulesProtected && Dacl(actual)==Dacl(Restricted());
        }
        static void UndoAcl(FileStream file,Record record)
        {
            var restored=new FileSecurity();
            restored.SetSecurityDescriptorSddlForm(record.Acl,AccessControlSections.Access);
            file.SetAccessControl(restored);
            Check(Canonical(Security(file))==Canonical(record.Acl));
        }

        internal sealed class Record
        {
            internal string Id,Root,Path,Parent,Identity,Acl,Hash;
            internal long Created,Written,Changed;
            internal uint Attributes,Size;
            internal string Held {get{return System.IO.Path.Combine(Vault,Id+".isolated");}}
            internal string Journal {get{return System.IO.Path.Combine(Vault,Id+".seal");}}
            internal string Archive {get{return System.IO.Path.Combine(Vault,Id+".released");}}
            internal void Validate(FileStream file,string path,bool restricted,bool fresh=false)
            {
                Check(file!=null);
                var info=Inspect(file.SafeFileHandle,path,false);
                Check(Key(info)==Identity && Size==info.SizeLo && info.Attributes==Attributes &&
                    Created==(((long)info.CreatedHi<<32)|info.CreatedLo) && Written==(((long)info.WriteHi<<32)|info.WriteLo));
                string security=Security(file);
                if(restricted){
                    var now=new RawSecurityDescriptor(security);
                    var prior=new RawSecurityDescriptor(Acl);
                    Check(IsRestricted(file) && now.Owner==prior.Owner && now.Group==prior.Group);
                }else Check(Canonical(security)==Canonical(Acl));
                if(fresh)Check(Change(file.SafeFileHandle)==Changed);
                file.Position=0;
                using(var sha=SHA256.Create())Check(Convert.ToBase64String(sha.ComputeHash(file))==Hash);
            }
            internal byte[] Encode(FileStream original)
            {
                var bytes=Read(original);
                try {
                    Check(Digest(bytes)==Hash && Size==bytes.Length);
                    using(var buffer=new MemoryStream())
                    using(var writer=new BinaryWriter(buffer,Encoding.UTF8,true)){
                        writer.Write(Guard);
                        foreach(var text in new[]{Id,Root,Path,Parent,Identity,Acl,Hash})writer.Write(text);
                        writer.Write(Created);writer.Write(Written);writer.Write(Changed);
                        writer.Write(Attributes);writer.Write(Size);writer.Write(bytes);
                        writer.Flush();
                        byte[] plain=buffer.ToArray();
                        try{return ProtectedData.Protect(plain,Entropy,DataProtectionScope.CurrentUser);}
                        finally{Array.Clear(plain,0,plain.Length);Array.Clear(buffer.GetBuffer(),0,(int)buffer.Length);}
                    }
                }finally{Array.Clear(bytes,0,bytes.Length);}
            }
            internal static Record Load(FileStream seal,string id)
            {
                Check(seal!=null && ValidId(id));
                var plain=ProtectedData.Unprotect(Read(seal),Entropy,DataProtectionScope.CurrentUser);
                try {
                    using(var reader=new BinaryReader(new MemoryStream(plain,false),Encoding.UTF8)){
                        Check(reader.ReadString()==Guard);
                        var r=new Record {Id=reader.ReadString(),Root=reader.ReadString(),Path=reader.ReadString(),
                            Parent=reader.ReadString(),Identity=reader.ReadString(),Acl=reader.ReadString(),Hash=reader.ReadString(),
                            Created=reader.ReadInt64(),Written=reader.ReadInt64(),Changed=reader.ReadInt64(),
                            Attributes=reader.ReadUInt32(),Size=reader.ReadUInt32()};
                        Check(r.Id==id && r.Size>0 && r.Size<=Limit && reader.BaseStream.Position+r.Size==plain.Length);
                        using(var hash=SHA256.Create())Check(Convert.ToBase64String(hash.ComputeHash(reader.BaseStream))==r.Hash);
                        Scope(r.Root,r.Path);
                        return r;
                    }
                } finally{Array.Clear(plain,0,plain.Length);}
            }
        }

        // Snapshot taken only while the scanner still pins the actual input.
        internal static Ticket Observe(string root,string path,SafeFileHandle pin)
        {
            try {
                Scope(root,path);
                using(var dirs=new Parents()){
                    string parent=dirs.Pin(Path.GetDirectoryName(path));
                    var info=Inspect(pin,path,false);
                    using(var file=Open(path,false,true)){
                        Check(file!=null && Key(Inspect(file.SafeFileHandle,path,false))==Key(info));
                        var record=new Record {Id=NewId(),Root=root,Path=path,Parent=parent,Identity=Key(info),
                            Acl=Security(file),Changed=Change(pin),Created=((long)info.CreatedHi<<32)|info.CreatedLo,
                            Written=((long)info.WriteHi<<32)|info.WriteLo,Size=info.SizeLo,Attributes=info.Attributes};
                        Check(!IsRestricted(file));
                        using(var hash=SHA256.Create())record.Hash=Convert.ToBase64String(hash.ComputeHash(file));
                        Check(Change(pin)==record.Changed);
                        return new Ticket(record);
                    }
                }
            }catch{return null;}
        }
        // Only the scanner calls Confirm after the matching worker exits
        // normally and global totals agree with its validated verdicts.
        internal static void Confirm(Ticket ticket)
        {
            if(ticket!=null)Interlocked.CompareExchange(ref ticket.Phase,1,0);
        }

        static SafeFileHandle Acquire(Parents dirs,bool create)
        {
            var owner=User();
            Check(LocalData==Path.Combine(Profile,"AppData","Local") && ClamScanner.Local(Vault));
            dirs.Pin(LocalData);
            if(create && !Directory.Exists(Vault)){
                var fresh=new DirectorySecurity();
                fresh.SetAccessRuleProtection(true,false);
                fresh.AddAccessRule(new FileSystemAccessRule(owner,FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
                Directory.CreateDirectory(Vault,fresh);
            }
            dirs.Pin(Vault);
            var acl=Directory.GetAccessControl(Vault);
            Check(acl.AreAccessRulesProtected && owner.Equals(acl.GetOwner(typeof(SecurityIdentifier))));
            var rules=acl.GetAccessRules(true,true,typeof(SecurityIdentifier));
            Check(rules.Count==1);
            var rule=(FileSystemAccessRule)rules[0];
            Check(rule.IdentityReference.Equals(owner) && rule.FileSystemRights==FileSystemRights.FullControl &&
                rule.AccessControlType==AccessControlType.Allow && rule.PropagationFlags==PropagationFlags.None &&
                rule.InheritanceFlags==(InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit));
            string path=Path.Combine(Vault,"operation.lock");
            var gate=CreateFileW(@"\\?\"+path,0x80000000u,0,IntPtr.Zero,create?4u:3u,0x00300000,IntPtr.Zero);
            try {
                ClamScanner.Info i;
                Check(!gate.IsInvalid && GetFileInformationByHandle(gate,out i) && i.Links==1 &&
                    (i.Attributes==32 || i.Attributes==128) && i.SizeLo==0 && i.SizeHi==0);
                return gate;
            }catch{gate.Dispose();throw;}
        }
        const int SealLimit=Limit+1024*1024;
        static FileStream Journal(Record item,FileStream input)
        {
            string pending=Path.Combine(Vault,item.Id+".staging");
            byte[] data=item.Encode(input);
            using(var output=new FileStream(pending,FileMode.CreateNew,FileAccess.Write,FileShare.None,65536,FileOptions.WriteThrough)){
                output.Write(data,0,data.Length);
                output.Flush(true);
            }
            var seal=Open(pending,true,false,SealLimit);
            try {
                Check(seal!=null && Read(seal).SequenceEqual(data));
                var check=Record.Load(seal,item.Id);
                Check(check.Hash==item.Hash && check.Identity==item.Identity && check.Acl==item.Acl && check.Path==item.Path);
                Rename(seal,item.Journal);
                Inspect(seal.SafeFileHandle,item.Journal,false,SealLimit);
                return seal;
            }catch{if(seal!=null)seal.Dispose();throw;}
        }

        internal static Receipt Isolate(Ticket ticket,CancellationToken cancel)
        {
            const string blocked="Isolamento non eseguito. Seleziona di nuovo la cartella e controlla i requisiti del file.";
            if(ticket==null || Interlocked.CompareExchange(ref ticket.Phase,2,1)!=1)return Answer("","Blocked",blocked);
            var item=ticket.Snapshot;
            bool pending=false;
            try {
                cancel.ThrowIfCancellationRequested();
                Check(Stopwatch.GetTimestamp()-ticket.Began<=Stopwatch.Frequency*1800L);
                Scope(item.Root,item.Path);
                using(var dirs=new Parents()){
                    Check(dirs.Pin(Path.GetDirectoryName(item.Path))==item.Parent);
                    using(var gate=Acquire(dirs,true))
                    using(var file=Open(item.Path,true)){
                        item.Validate(file,item.Path,false,true);
                        Absent(item.Held);
                        cancel.ThrowIfCancellationRequested();
                        using(var seal=Journal(item,file)){
                            pending=true;
                            bool moved=false;
                            try {
                                Boundary(1);
                                cancel.ThrowIfCancellationRequested();
                                item.Validate(file,item.Path,false,true);
                                file.SetAccessControl(Restricted());
                                item.Validate(file,item.Path,true);
                                Boundary(2);
                                Rename(file,item.Held);
                                moved=true;
                                Boundary(3);
                                item.Validate(file,item.Held,true);
                                Absent(item.Path);
                                return Isolated(item);
                            }catch{
                                // Auto-undo only while the exact owned state
                                // remains locked. A new path is never replaced.
                                if(moved){
                                    item.Validate(file,item.Held,true);
                                    Absent(item.Path);
                                    Rename(file,item.Path);
                                }
                                if(IsRestricted(file)){
                                    item.Validate(file,item.Path,true);
                                    UndoAcl(file,item);
                                }
                                item.Validate(file,item.Path,false);
                                Rename(seal,item.Archive);
                                pending=false;
                                if(cancel.IsCancellationRequested)return Cancelled(item.Id);
                                return Answer(item.Id,"Blocked","Isolamento interrotto. Stato originale verificato.");
                            }
                        }
                    }
                }
            }catch{
                if(pending)return Conflict(item.Id);
                if(cancel.IsCancellationRequested)return Cancelled(item.Id);
                return Answer(item.Id,"Blocked",blocked);
            }
        }

        static Receipt Reconcile(string id,bool restore,CancellationToken cancel)
        {
            try {
                Check(ValidId(id));
                using(var seal=Open(Path.Combine(Vault,id+".seal"),restore,false,SealLimit)){
                    var item=Record.Load(seal,id);
                    using(var dirs=new Parents()){
                        Check(dirs.Pin(Path.GetDirectoryName(item.Path))==item.Parent);
                        using(var held=Open(item.Held,restore))
                        using(var original=Open(item.Path,restore)){
                            Check((held==null)!=(original==null));
                            var target=held??original;
                            bool restricted=IsRestricted(target);
                            Check(held==null || restricted);
                            item.Validate(target,held==null?item.Path:item.Held,restricted);
                            if(!restore)return held!=null?Isolated(item):Answer(id,"Pending",
                                "Operazione interrotta. Verifica e completa il ripristino del file.",item);
                            cancel.ThrowIfCancellationRequested();
                            bool changed=false;
                            try {
                                if(held!=null){
                                    Rename(held,item.Path);
                                    changed=true;
                                    Boundary(4);
                                }
                                if(restricted){
                                    item.Validate(target,item.Path,true);
                                    changed=true;
                                    UndoAcl(target,item);
                                }
                                item.Validate(target,item.Path,false);
                                Absent(item.Held);
                                Boundary(5);
                                Rename(seal,item.Archive);
                                return Answer(id,"Restored","File ripristinato. Identità, contenuto e permessi verificati.");
                            }catch{
                                if(!changed)throw;
                                // Keep the handle exclusive across re-isolation.
                                // Never replace a new occupant at either name.
                                bool guarded=IsRestricted(target);
                                item.Validate(target,item.Path,guarded);
                                if(!guarded)target.SetAccessControl(Restricted());
                                item.Validate(target,item.Path,true);
                                if(held==null)throw;
                                Absent(item.Held);
                                Rename(target,item.Held);
                                item.Validate(target,item.Held,true);
                                return Answer(id,"Isolated","Ripristino interrotto. File nuovamente isolato e verificato.",item);
                            }
                        }
                    }
                }
            }catch(OperationCanceledException){return Cancelled(id);}
             catch{return Conflict(id);}
        }

        internal static Receipt Restore(string id,CancellationToken cancel)
        {
            if(!ValidId(id))return Conflict("");
            try {
                cancel.ThrowIfCancellationRequested();
                using(var dirs=new Parents())
                using(var gate=Acquire(dirs,false))return Reconcile(id,true,cancel);
            }catch(OperationCanceledException){return Cancelled(id);}
             catch{return Conflict(id);}
        }

        internal static Receipt[] Pending()
        {
            if(!Directory.Exists(Vault))return new Receipt[0];
            try {
                using(var dirs=new Parents())
                using(var gate=Acquire(dirs,false)){
                    var items=new List<Receipt>();
                    foreach(string path in Directory.EnumerateFiles(Vault,"*.seal",SearchOption.TopDirectoryOnly)){
                        string id=Path.GetFileNameWithoutExtension(path);
                        if(ValidId(id) && Path.GetFileName(path)==id+".seal")items.Add(Reconcile(id,false,CancellationToken.None));
                        if(items.Count>=128)break;
                    }
                    return items.ToArray();
                }
            }catch{return new[]{Answer("","Blocked","Area privata non disponibile. Riprova dopo la scansione.")};}
        }
    }
}
#endif
