using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Vault=KernAid.Maintenance.SystemFileProtection;

namespace KernAid.Maintenance
{
    // Test assembly only. No path, command or content from the application.
    // The test executable, fixture root and synthetic data have to agree.
    internal sealed class SystemFileBench : Vault.ILease, IDisposable
    {
        internal static readonly byte[] Old=Encoding.UTF8.GetBytes("KernAid synthetic preimage\r\n");
        internal static readonly byte[] New=Encoding.UTF8.GetBytes("KernAid synthetic candidate\r\n");
        const string Invalid="Non è una cartella di prova NTFS privata.";
        const string Mismatch="File di prova mancante o cambiato.";
        readonly List<SafeFileHandle> parents=new List<SafeFileHandle>();
        readonly string folder;
        FileStream writer;
        internal int StopAt;
        internal bool Unhealthy;
        int step;
        public string Binding{get;private set;}

        [StructLayout(LayoutKind.Sequential)]
        struct Info
        {
            public uint Attributes,C1,C2,A1,A2,W1,W2,Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
            public string Id {get{return Volume.ToString("x8")+IndexHigh.ToString("x8")+IndexLow.ToString("x8");}}
        }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFileW(string path,uint access,uint sharing,IntPtr security,uint mode,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info info);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int category,[Out] byte[] data,int length);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder name,int size,uint flags);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool SetFileInformationByHandle(SafeFileHandle h,int category,byte[] data,int length);

        static Info Verify(SafeFileHandle h,string path,bool directory)
        {
            var actual=new StringBuilder(512);
            uint size=GetFinalPathNameByHandleW(h,actual,actual.Capacity,0);
            Info n;
            Check.Require(GetFileInformationByHandle(h,out n) && size>0 && size<actual.Capacity &&
                String.Equals(actual.ToString(),@"\\?\"+path,StringComparison.OrdinalIgnoreCase) &&
                (n.IndexHigh!=0 || n.IndexLow!=0) && (n.Attributes&0x400)==0 &&
                (directory ? (n.Attributes&16)!=0 : n.Links==1 && (n.Attributes==32 || n.Attributes==128)),Invalid);
            return n;
        }
        static FileStream Open(string path,bool moving=false)
        {
            // OPEN_EXISTING, OPEN_REPARSE_POINT, exclusive, DELETE only to rename.
            var h=CreateFileW(path,moving?0x80010000u:0x80000000u,0,IntPtr.Zero,3,0x200000,IntPtr.Zero);
            if(h.IsInvalid) {
                int error=Marshal.GetLastWin32Error();
                h.Dispose();
                if(error==2)return null; // Only FILE_NOT_FOUND means absent.
                throw new IOException("Impossibile acquisire il file di prova. Windows "+error);
            }
            try {
                var n=Verify(h,path,false);
                var stream=new byte[128];
                Check.Require(n.SizeHigh==0 && n.SizeLow>0 && n.SizeLow<=Vault.Limit+131072 &&
                    GetFileInformationByHandleEx(h,7,stream,stream.Length) &&
                    BitConverter.ToUInt32(stream,0)==0 && BitConverter.ToInt32(stream,4)==14 &&
                    BitConverter.ToInt64(stream,8)==n.SizeLow && Encoding.Unicode.GetString(stream,24,14)=="::$DATA",Invalid);
                return new FileStream(h,FileAccess.Read);
            } catch {h.Dispose();throw;}
        }
        static byte[] Bytes(FileStream file)
        {
            using(var r=new BinaryReader(file,Encoding.UTF8,true)) {
                byte[] result=r.ReadBytes(checked((int)file.Length));
                Check.Require(result.Length==file.Length,Mismatch);
                return result;
            }
        }
        static Vault.Image Capture(FileStream file,string path)
        {
            var n=Verify(file.SafeFileHandle,path,false);
            var security=file.GetAccessControl().GetSecurityDescriptorBinaryForm();
            return new Vault.Image(n.Id,Bytes(file),security,((long)n.C2<<32)|n.C1,((long)n.W2<<32)|n.W1,n.Attributes);
        }

        internal static string Location(string token)
        {
            Guid id;
            string dir=Path.GetDirectoryName(typeof(SystemFileBench).Assembly.Location);
            Check.Require(Guid.TryParseExact(token,"N",out id) && id.ToString("N")==token &&
                Environment.Is64BitProcess && dir.StartsWith(@"D:\ailab\",StringComparison.OrdinalIgnoreCase) &&
                Path.GetFullPath(dir)==dir && new DriveInfo(@"D:\").DriveFormat=="NTFS",Invalid);
            return Path.Combine(dir,"FileTrial-"+token);
        }
        static SecurityIdentifier Owner()
        {
            using(var user=WindowsIdentity.GetCurrent())return user.User;
        }
        Info Pin(string path)
        {
            // Keep each parent open without delete sharing for the full lease.
            var h=CreateFileW(path,128,3,IntPtr.Zero,3,0x2200000,IntPtr.Zero);
            parents.Add(h);
            Check.Require(!h.IsInvalid,Invalid);
            return Verify(h,path,true);
        }
        internal SystemFileBench(string token,bool create=false)
        {
            folder=Location(token);
            try {
                for(var p=Directory.GetParent(folder);p!=null;p=p.Parent)Pin(p.FullName);
                var owner=Owner();
                if(create) {
                    Check.Require(!Directory.Exists(folder) && !File.Exists(folder),Invalid);
                    var acl=new DirectorySecurity();
                    acl.SetAccessRuleProtection(true,false);
                    acl.SetOwner(owner);
                    acl.AddAccessRule(new FileSystemAccessRule(owner,FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
                    Directory.CreateDirectory(folder,acl);
                }
                var info=Pin(folder);
                var check=Directory.GetAccessControl(folder);
                var rules=check.GetAccessRules(true,true,typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
                Check.Require(check.AreAccessRulesProtected && owner.Equals(check.GetOwner(typeof(SecurityIdentifier))) &&
                    rules.Length==1 && owner.Equals(rules[0].IdentityReference) &&
                    rules[0].AccessControlType==AccessControlType.Allow && (rules[0].FileSystemRights&FileSystemRights.FullControl)==FileSystemRights.FullControl,Invalid);
                string path=Path.Combine(folder,"lease.bin");
                if(create)Store.Durable(path,new byte[]{1});
                writer=Open(path);
                Check.Require(writer!=null,Invalid);
                Binding=Check.Join(folder,info.Id,Store.Identity(writer),owner.Value);
                if(create) {
                    Store.Durable(PathOf(Vault.Slot.Target),Old);
                    Store.Durable(PathOf(Vault.Slot.Candidate),New);
                }
            } catch { Dispose();throw; }
        }
        public void Dispose()
        {
            if(writer!=null)writer.Dispose();
            foreach(var h in parents)h.Dispose();
            parents.Clear();Binding=null;
        }
        internal string PathOf(Vault.Slot slot){return Path.Combine(folder,slot+".bin");}
        internal string PathOf(Vault.Record record){return Path.Combine(folder,record+".record");}
        internal string SealOf(Vault.Record record){return Path.Combine(folder,record+".seal");}
        public Vault.Image Capture(Vault.Slot slot)
        {
            string path=PathOf(slot);
            using(var file=Open(path))return file==null?null:Capture(file,path);
        }
        void Boundary()
        {
            // The test child exits without running any transaction cleanup.
            if(++step==StopAt)Environment.Exit(81);
        }
        public void Move(Vault.Slot from,Vault.Slot to,string expected)
        {
            string path=PathOf(from);
            using(var file=Open(path,true)) {
                Check.Require(file!=null && Capture(file,path).Hash==expected,Mismatch);
                byte[] name=Encoding.Unicode.GetBytes(PathOf(to));
                // FILE_RENAME_INFO on x64. No replacement flag, no root
                // override. Never close the inspected source before renaming.
                byte[] request=new byte[20+name.Length+2];
                Buffer.BlockCopy(BitConverter.GetBytes(name.Length),0,request,16,4);
                Buffer.BlockCopy(name,0,request,20,name.Length);
                if(!SetFileInformationByHandle(file.SafeFileHandle,3,request,request.Length))
                    throw new IOException("Rinomina non confermata. Windows "+Marshal.GetLastWin32Error());
            }
            Boundary();
        }
        public bool Functional()
        {
            return !Unhealthy && Capture(Vault.Slot.Target).Contents.SequenceEqual(New);
        }
        public byte[] Read(Vault.Record record)
        {
            // A missing success marker must not silently downgrade Verified
            // into Pending. A partial pair always requires manual review.
            using(var file=Open(PathOf(record)))
            using(var seal=Open(SealOf(record))) {
                if(file==null && seal==null)return null;
                Check.Require(file!=null && seal!=null,Mismatch);
                var payload=Bytes(file);
                Check.Require(Bytes(seal).SequenceEqual(Encoding.ASCII.GetBytes(Check.Digest(payload))),Mismatch);
                return payload;
            }
        }
        public void Append(Vault.Record record,byte[] payload)
        {
            Store.Durable(PathOf(record),payload);
            Store.Durable(SealOf(record),Encoding.ASCII.GetBytes(Check.Digest(payload)));
            Boundary();
        }
    }
}
