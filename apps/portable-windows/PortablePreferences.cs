using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Portable
{
    // No strings, job data, provider material, target identities or action
    // authorizations belong in this document. It has no execution semantics.
    internal sealed class PreferenceValues
    {
        internal Appearance Style;
        internal Sharing Privacy;
        internal WorkMode Mode;
        internal bool Confirm,Provider,Web,Deep;

        internal byte[] Encode()
        {
            return new byte[]{(byte)Style,(byte)Privacy,(byte)Mode,(byte)(Confirm?1:0),
                (byte)(Provider?1:0),(byte)(Web?1:0),(byte)(Deep?1:0)};
        }

        internal static PreferenceValues Decode(byte[] bytes)
        {
            if(bytes.Length!=7 || bytes.Take(3).Any(b=>b>2) || bytes.Skip(3).Any(b=>b>1))
                throw new InvalidDataException();
            return new PreferenceValues {Style=(Appearance)bytes[0],Privacy=(Sharing)bytes[1],
                Mode=(WorkMode)bytes[2],Confirm=bytes[3]!=0,Provider=bytes[4]!=0,
                Web=bytes[5]!=0,Deep=bytes[6]!=0};
        }
    }

    // USB settings use two independent, bounded slots in one file. Only the
    // older slot is updated under an exclusive handle. Flush and reread it.
    // A torn or malformed slot must not silently restore a less private mode.
    // SHA-256 detects corruption, not authorship. Never trust it as approval.
    internal sealed class PreferenceFile
    {
        internal const string Name="KernAid.preferenze.v1";
        const int Block=4096,Header=32;
        static readonly byte[] Magic=Encoding.ASCII.GetBytes("KernAid1");
        readonly string mount,volume;
        readonly string[] components;
        readonly uint serial;
        byte[] snapshot;
        long sequence;
        bool loaded;

        static void Require(bool ok) {if(!ok)throw new InvalidDataException();}

        internal static bool IsUsb(uint driveType,byte[] descriptor,uint used)
        {
            if(driveType!=2 && driveType!=3)return false;
            if(descriptor==null || used<36 || used>descriptor.Length)return false;
            uint size=BitConverter.ToUInt32(descriptor,4);
            return size>=36 && size<=used && BitConverter.ToUInt32(descriptor,28)==7;
        }

        internal static PreferenceFile Application()
        {
            // Only the packaged application accesses the deployment medium.
            if(!String.Equals(typeof(Desktop).Assembly.GetName().Name,"KernAid",StringComparison.OrdinalIgnoreCase))return null;
            var app=new DirectoryInfo(Path.GetDirectoryName(typeof(Desktop).Assembly.Location));
            string root=app.Root.FullName;
            if(!Local(root) || root.Equals(Path.GetPathRoot(Environment.SystemDirectory),StringComparison.OrdinalIgnoreCase))return null;
            uint type=GetDriveType(root);
            if(type!=2 && type!=3)return null; // No optical, network or RAM drives.
            var file=new PreferenceFile(app.FullName);
            using(var h=CreateFile(file.volume.TrimEnd('\\'),0,7,IntPtr.Zero,3,0,IntPtr.Zero)) {
                var descriptor=new byte[4096];
                uint used;
                if(h.IsInvalid || !DeviceIoControl(h,0x002D1400,new byte[12],12,descriptor,descriptor.Length,out used,IntPtr.Zero))
                    throw new IOException();
                if(!IsUsb(type,descriptor,used)) {
                    if(type==2)throw new InvalidDataException();
                    return null;
                }
            }
            return file;
        }

        static bool Local(string root)
        {
            return root.Length==3 && root[1]==':' && root[2]=='\\' &&
                ((root[0]>='A' && root[0]<='Z') || (root[0]>='a' && root[0]<='z'));
        }

        // The only product caller passes the running executable's directory.
        // The lower-level file primitive is also tested in disposable
        // directories without granting it any path other than its fixed leaf.
        internal PreferenceFile(string folder)
        {
            mount=Path.GetPathRoot(folder);
            Require(Local(mount) && Path.GetFullPath(folder)==folder);
            components=folder.Substring(3).Split(new[]{'\\'},StringSplitOptions.RemoveEmptyEntries);
            volume=MountIdentity(out serial);
        }

        string MountIdentity(out uint id)
        {
            var guid=new StringBuilder(128);
            var fs=new StringBuilder(64);
            uint max,flags;
            Require(GetVolumeNameForVolumeMountPoint(mount,guid,guid.Capacity));
            Require(GetVolumeInformation(guid.ToString(),null,0,out id,out max,out flags,fs,fs.Capacity));
            Require(new[]{"NTFS","FAT","FAT32","exFAT"}.Contains(fs.ToString(),StringComparer.OrdinalIgnoreCase));
            return guid.ToString();
        }

        static byte[] Slot(long generation,PreferenceValues values)
        {
            var bytes=new byte[Block];
            Magic.CopyTo(bytes,0);
            BitConverter.GetBytes(generation).CopyTo(bytes,8);
            values.Encode().CopyTo(bytes,16);
            using(var hash=SHA256.Create())hash.ComputeHash(bytes,0,Header).CopyTo(bytes,Header);
            return bytes;
        }

        static PreferenceValues Parse(byte[] bytes,out long generation)
        {
            Require(bytes.Length==Block || bytes.Length==2*Block);
            generation=0;
            PreferenceValues current=null;
            long first=0;
            for(int offset=0;offset<bytes.Length;offset+=Block) {
                long version=BitConverter.ToInt64(bytes,offset+8);
                Require(version>0 && (version-1)%2==offset/Block);
                if(offset==0)first=version;
                else Require(Math.Abs(version-first)==1);
                var values=PreferenceValues.Decode(bytes.Skip(offset+16).Take(7).ToArray());
                Require(bytes.Skip(offset).Take(Block).SequenceEqual(Slot(version,values)));
                if(version>generation) {generation=version;current=values;}
            }
            Require(bytes.Length==2*Block || generation==1);
            return current;
        }

        static byte[] Read(FileStream stream)
        {
            Require(stream.Length==Block || stream.Length==2*Block);
            stream.Position=0;
            var bytes=new byte[(int)stream.Length];
            for(int at=0;at<bytes.Length;) {
                int n=stream.Read(bytes,at,bytes.Length-at);
                if(n<=0)throw new EndOfStreamException();
                at+=n;
            }
            return bytes;
        }

        internal PreferenceValues Load()
        {
            loaded=false;
            using(var stream=Open(false)) {
                sequence=0;
                snapshot=stream==null?null:Read(stream);
                var result=snapshot==null?null:Parse(snapshot,out sequence);
                loaded=true;
                return result;
            }
        }

        internal void Save(PreferenceValues values)
        {
            Require(loaded);
            var next=checked(sequence+1);
            var slot=Slot(next,values);
            using(var stream=Open(true)) {
                if(snapshot!=null) {
                    var disk=Read(stream);
                    Require(disk.SequenceEqual(snapshot));
                    long prior;
                    if(Parse(disk,out prior).Encode().SequenceEqual(values.Encode()))return;
                }
                stream.Position=((next-1)%2)*Block;
                stream.Write(slot,0,slot.Length);
                stream.Flush(true);
                var actual=Read(stream);
                long verified;
                Require(Parse(actual,out verified).Encode().SequenceEqual(values.Encode()) && verified==next);
                snapshot=actual;sequence=verified;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        struct Info
        {
            internal uint Attributes,CreatedLo,CreatedHi,AccessLo,AccessHi,WriteLo,WriteHi,
                VolumeSerial,SizeHi,SizeLo,Links,IndexHi,IndexLo;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Unicode {internal ushort Length,Maximum;internal IntPtr Buffer;}
        [StructLayout(LayoutKind.Sequential)]
        struct ObjectAttributes {internal int Length;internal IntPtr Root,Name;internal uint Attributes;internal IntPtr Security,Quality;}
        [StructLayout(LayoutKind.Sequential)]
        struct IoStatus {internal IntPtr Status,Information;}
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
        static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint mode,uint flags,IntPtr template);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
        static extern uint GetDriveType(string root);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
        static extern bool GetVolumeNameForVolumeMountPoint(string mount,StringBuilder name,int capacity);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
        static extern bool GetVolumeInformation(string mount,StringBuilder label,int size,out uint serial,
            out uint max,out uint flags,StringBuilder fs,int capacity);
        [DllImport("kernel32.dll")]
        static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info info);
        [DllImport("kernel32.dll")]
        static extern bool DeviceIoControl(SafeFileHandle h,uint code,byte[] input,int size,[Out] byte[] output,
            int capacity,out uint used,IntPtr overlap);
        [DllImport("ntdll.dll")]
        static extern uint NtCreateFile(out SafeFileHandle file,uint access,ref ObjectAttributes attrs,out IoStatus status,
            IntPtr size,uint attributes,uint share,uint disposition,uint options,IntPtr extended,uint extendedLength);

        // Resolve exactly one component relative to a retained directory.
        // Reject links before opening the next one. Never truncate a name.
        static SafeFileHandle Child(SafeFileHandle parent,string leaf,bool folder,bool write,bool create)
        {
            Require(leaf.Length>0 && leaf.Length<=255 && !leaf.EndsWith(".") && !leaf.EndsWith(" ") &&
                leaf.IndexOfAny(Path.GetInvalidFileNameChars())<0);
            var name=new Unicode {Length=(ushort)(leaf.Length*2),Maximum=(ushort)(leaf.Length*2+2)};
            var attr=new ObjectAttributes {Length=Marshal.SizeOf(typeof(ObjectAttributes)),
                Root=parent.DangerousGetHandle(),Attributes=0x1040};
            try {
                name.Buffer=Marshal.StringToHGlobalUni(leaf);
                attr.Name=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Unicode)));
                Marshal.StructureToPtr(name,attr.Name,false);
                IoStatus ios;
                SafeFileHandle handle;
                uint status=NtCreateFile(out handle,folder?0x00100080u:write?0xC0100000u:0x80100000u,
                    ref attr,out ios,IntPtr.Zero,0,folder?3u:0u,create?2u:1u,
                    0x00200020u|(folder?1u:0x40u),IntPtr.Zero,0);
                if(status==0 && handle!=null && !handle.IsInvalid)return handle;
                if(handle!=null)handle.Dispose();
                if(status==0xC0000034 && !folder && !write)return null;
                throw new IOException();
            } finally {
                Marshal.FreeHGlobal(name.Buffer);Marshal.FreeHGlobal(attr.Name);
                GC.KeepAlive(parent);
            }
        }
        void Check(SafeFileHandle h,bool folder)
        {
            Info i;
            Require(!h.IsInvalid && GetFileInformationByHandle(h,out i) && i.VolumeSerial==serial &&
                ((i.Attributes&0x10)!=0)==folder && (i.Attributes&(0x400|0x1000|0x4000|0x40000|0x400000))==0 &&
                (folder || i.Links==1));
        }
        FileStream Open(bool write)
        {
            uint id;
            Require(MountIdentity(out id)==volume && id==serial);
            var parent=CreateFile(volume,0x80,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            try {
                Check(parent,true);
                foreach(string part in components) {
                    var child=Child(parent,part,true,false,false);
                    parent.Dispose();parent=child;
                    Check(parent,true);
                }
                var file=Child(parent,Name,false,write,write && snapshot==null);
                if(file==null)return null;
                try {
                    Check(file,false);
                    return new FileStream(file,write?FileAccess.ReadWrite:FileAccess.Read,Block,false);
                } catch {file.Dispose();throw;}
            } finally {parent.Dispose();}
        }
    }
}
