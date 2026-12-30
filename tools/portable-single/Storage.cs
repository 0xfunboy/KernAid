using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Single
{
    // All paths here are local to the launching user or the application USB.
    // No target path, device name or process argument comes from the model.
    internal sealed class Storage : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        struct Info {
            internal uint Attributes,CreatedLow,CreatedHigh,AccessLow,AccessHigh,WriteLow,WriteHigh,Volume,SizeHigh,SizeLow,Links,High,Low;
        }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr acl,uint disposition,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info info);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandle(SafeFileHandle h,StringBuilder name,int size,uint flags);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool DeviceIoControl(SafeFileHandle h,uint control,byte[] input,int insize,byte[] output,int outsize,out uint used,IntPtr overlap);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool CreateDirectory(string path,IntPtr acl);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool SetFileInformationByHandle(SafeFileHandle h,int kind,ref byte value,uint length);

        readonly List<IDisposable> held=new List<IDisposable>();
        readonly Dictionary<string,Info> temporary=new Dictionary<string,Info>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> directories=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        internal readonly string Root;
        internal readonly bool Persistent;

        internal static void Require(bool ok) { if(!ok)throw new InvalidDataException(); }
        internal static string Hash(Stream stream)
        {
            using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(stream)).Replace("-","");
        }

        static bool Usb(string root)
        {
            if(root.Equals(Path.GetPathRoot(Environment.SystemDirectory),StringComparison.OrdinalIgnoreCase))return false;
            using(var h=CreateFile(@"\\.\"+root.Substring(0,2),0,7,IntPtr.Zero,3,0,IntPtr.Zero)){
                var data=new byte[4096]; uint used;
                if(h.IsInvalid || !DeviceIoControl(h,0x002D1400,new byte[12],12,data,data.Length,out used,IntPtr.Zero) ||
                    used<36 || used>data.Length)return false;
                uint size=BitConverter.ToUInt32(data,4);
                return size>=36 && size<=used && BitConverter.ToUInt32(data,28)==7;
            }
        }

        static Info Identity(SafeFileHandle handle,string path,bool folder)
        {
            Info i;
            if(handle.IsInvalid || !GetFileInformationByHandle(handle,out i))throw new IOException();
            Require((i.Attributes&0x400)==0 && ((i.Attributes&16)!=0)==folder && (folder || i.Links==1));
            var final=new StringBuilder(512);
            uint n=GetFinalPathNameByHandle(handle,final,final.Capacity,0);
            Require(n>0 && n<final.Capacity && final.ToString().Equals(@"\\?\"+path,StringComparison.OrdinalIgnoreCase));
            return i;
        }
        void Retain(string path,bool create)
        {
            if(directories.Contains(path))return;
            if(path.Length==3)return;
            Require(path.Length<=222 && Path.GetFullPath(path)==path && path[1]==':' && path[2]=='\\');
            if(create)Require(CreateDirectory(path,IntPtr.Zero));
            var h=CreateFile(path,128,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            held.Add(h);
            var id=Identity(h,path,true);
            directories.Add(path);
            if(!Persistent && (create || path==Root))temporary.Add(path,id);
        }
        internal void Subdirectory(string path,bool create)
        {
            if(path==Root || directories.Contains(path))return;
            Require(path.StartsWith(Root+"\\",StringComparison.Ordinal));
            Subdirectory(Path.GetDirectoryName(path),create);
            Retain(path,create);
        }
        // Create the session with a protected ACL in one operation. Even if a
        // customer uses a shared temp directory, no other ordinary user gets access.
        static void NewSession(string path)
        {
            var security=new DirectorySecurity();
            security.SetAccessRuleProtection(true,false);
            using(var user=WindowsIdentity.GetCurrent())
            foreach(var sid in new[]{user.User,new SecurityIdentifier("S-1-5-18"),new SecurityIdentifier("S-1-5-32-544")})
                security.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
            if(Directory.Exists(path) || File.Exists(path))throw new IOException();
            Directory.CreateDirectory(path,security);
            var acl=Directory.GetAccessControl(path);
            Require(acl.AreAccessRulesProtected && acl.GetSecurityDescriptorSddlForm(AccessControlSections.Access)==
                security.GetSecurityDescriptorSddlForm(AccessControlSections.Access));
        }
        internal Storage(string root,bool persistent,bool create)
        {
            Root=root;
            Persistent=persistent;
            try {
                Require(root.Length<=160 && root.Length>3 && root[1]==':' && root[2]=='\\' &&
                    Path.GetFullPath(root)==root && root.IndexOf(':',2)<0);
                var parents=new Stack<string>();
                for(string p=Path.GetDirectoryName(root);p!=null;p=Path.GetDirectoryName(p))parents.Push(p);
                while(parents.Count>0)Retain(parents.Pop(),false);
                if(!persistent)NewSession(root);
                Retain(root,persistent && create);
                if(persistent && create)File.SetAttributes(root,File.GetAttributes(root)|FileAttributes.Hidden);
            } catch {Dispose();throw;}
        }
        internal static string UsbCache(string origin)
        {
            string root=Path.GetPathRoot(origin);
            Require(root.Length==3 && root[1]==':' && root[2]=='\\');
            var drive=new DriveInfo(root);
            Require(drive.DriveType==DriveType.Fixed || drive.DriveType==DriveType.Removable || drive.DriveType==DriveType.CDRom);
            if(drive.DriveType==DriveType.CDRom || !Usb(root))return null;
            return Path.Combine(Path.GetDirectoryName(origin),".KernAid-"+Bundle.Digest.Substring(0,16));
        }
        internal static Storage LocalSession()
        {
            string parent=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            Require(!String.IsNullOrEmpty(parent) && Path.GetPathRoot(parent).Length==3);
            var drive=new DriveInfo(parent.Substring(0,3));
            Require(drive.DriveType==DriveType.Fixed && drive.DriveFormat=="NTFS");
            return new Storage(Path.Combine(parent,"KernAid-"+Guid.NewGuid().ToString("N")),false,true);
        }
        internal void Write(string path,Stream data,long expected)
        {
            Require(directories.Contains(Path.GetDirectoryName(path)) && path.Length<248);
            using(var output=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None,131072)){
                var id=Identity(output.SafeFileHandle,path,false);
                if(!Persistent)temporary.Add(path,id);
                data.CopyTo(output,131072);
                Require(output.Length==expected);
                output.Flush(true);
            }
        }
        internal void Check(string path,string digest,long length)
        {
            Require(directories.Contains(Path.GetDirectoryName(path)));
            var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,131072,FileOptions.SequentialScan);
            held.Add(f);
            Identity(f.SafeFileHandle,path,false);
            Require(f.Length==length && Hash(f)==digest);
        }

        // Only reclaim our private, newly created session objects, by handle,
        // never a tree or an existing file. Preserve changed and unknown data.
        void Reclaim(string path,Info old)
        {
            bool folder=(old.Attributes&16)!=0;
            using(var h=CreateFile(path,0x10000u | (folder ? 128u : 0x80000000u),0,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
                if(h.IsInvalid)return;
                Info now=Identity(h,path,folder);
                if(now.Volume!=old.Volume || now.High!=old.High || now.Low!=old.Low ||
                    now.CreatedHigh!=old.CreatedHigh || now.CreatedLow!=old.CreatedLow)return;
                byte discard=1;
                if(folder)SetFileInformationByHandle(h,4,ref discard,1);
                else using(var f=new FileStream(h,FileAccess.Read)){
                    string entry=path.Substring(Root.Length+1).Replace('\\','/');
                    string digest;
                    if(Bundle.Files.TryGetValue(entry,out digest) && Hash(f)==digest)
                        SetFileInformationByHandle(h,4,ref discard,1);
                }
            }
        }
        public void Dispose()
        {
            for(int i=held.Count-1;i>=0;i--)held[i].Dispose();
            held.Clear();
            if(!Persistent)foreach(var pair in temporary.OrderByDescending(p=>p.Key.Length)){
                try{Reclaim(pair.Key,pair.Value);}catch(IOException){}catch(UnauthorizedAccessException){}catch(InvalidDataException){}
            }
            temporary.Clear();
        }
    }
}
