using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Maintenance
{
    // The local name and PID are rendezvous hints, not authority. There is no
    // operation, plan, executable path, target or approval on the command line.
    // The signed GUI checks the launched broker PID and its embedded broker
    // hash. This end holds both images and the server process open throughout.
    internal sealed class AutomaticPipe : IDisposable
    {
        const string Denied="Impossibile verificare il canale Full Auto.";
        internal const int Untrusted=79005;
        readonly Stopwatch elapsed=Stopwatch.StartNew();
        NamedPipeClientStream pipe;
        SafeProcessHandle peer;
        FileStream own,caller;
        int used;
        byte operation;

        static void Require(bool ok) {Check.Require(ok,Denied);}
        internal static bool Launch(string[] args,out uint id)
        {
            Guid name;
            id=0;
            return args!=null && args.Length==3 && args[0]=="--auto" &&
                Guid.TryParseExact(args[1],"N",out name) && name!=Guid.Empty && name.ToString("N")==args[1] &&
                UInt32.TryParse(args[2],NumberStyles.None,CultureInfo.InvariantCulture,out id) &&
                id>0 && id<=Int32.MaxValue && id.ToString(CultureInfo.InvariantCulture)==args[2];
        }

        internal static byte[] Frame(byte scope,string digest)
        {
            Require(Supported(scope) && digest!=null && digest.Length==64 &&
                digest.All(c=>(c>='0' && c<='9') || (c>='a' && c<='f')));
            var data=new byte[33];
            data[0]=scope;
            for(int i=1;i<data.Length;i++)
                data[i]=Byte.Parse(digest.Substring((i-1)*2,2),NumberStyles.AllowHexSpecifier,CultureInfo.InvariantCulture);
            return data;
        }
        internal static void VerifyReply(byte scope,string digest,byte[] ack)
        {
            Require(ack!=null && ack.SequenceEqual(Frame(scope,digest)));
        }

        void Wait(Task pending,long deadline)
        {
            long ms=deadline-elapsed.ElapsedMilliseconds;
            Require(ms>0 && pending.Wait((int)ms) && elapsed.ElapsedMilliseconds<=deadline);
        }
        byte[] Read(int count,long deadline)
        {
            var result=new byte[count];
            for(int offset=0;offset<count;) {
                var part=pipe.ReadAsync(result,offset,count-offset);
                Wait(part,deadline);
                Require(part.Result>0);
                offset+=part.Result;
            }
            Live();
            return result;
        }
        void Live()
        {
            uint id;
            Require(peer!=null && !peer.IsInvalid && WaitForSingleObject(peer,0)==0x102 &&
                GetNamedPipeServerProcessId(pipe.SafePipeHandle,out id) && id==GetProcessId(peer));
        }
        static FileStream LockImage(string path)
        {
            Store.Plain(path);
            foreach(var sidecar in new[]{path+".config",path+".local"}) {
                // A failed access check is not evidence that the file is absent.
                try { File.GetAttributes(sidecar); throw new Refusal(Denied); }
                catch(FileNotFoundException) {}
            }
            return new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        }
        internal byte Connect(string[] args)
        {
            uint id,actual,session;
            Require(Launch(args,out id) && pipe==null);
            // Ask only for the rights granted to an administrator other
            // than the GUI user. GENERIC_WRITE includes pipe creation.
            pipe=new NamedPipeClientStream(".","KernAid.FullAuto."+args[1],PipeAccessRights.ReadWrite,
                PipeOptions.Asynchronous,TokenImpersonationLevel.Identification,HandleInheritability.None);
            pipe.Connect(9000);
            Require(GetNamedPipeServerProcessId(pipe.SafePipeHandle,out actual) && actual==id);
            peer=OpenProcess(0x101000,false,id); // SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
            Live();
            using(var self=Process.GetCurrentProcess()) {
                Require(id!=self.Id && ProcessIdToSessionId(id,out session) && session>0 && session==self.SessionId);
                long creation,exit,kernel,user;
                Require(GetProcessTimes(peer,out creation,out exit,out kernel,out user) &&
                    creation>0 && creation<=self.StartTime.ToUniversalTime().ToFileTimeUtc());
                string path=self.MainModule.FileName;
                string folder=Path.GetDirectoryName(path);
                Require(Path.IsPathRooted(path) && !path.StartsWith(@"\\",StringComparison.Ordinal) &&
                    String.Equals(path,Path.Combine(folder,"KernAid.Maintenance.exe"),StringComparison.OrdinalIgnoreCase) &&
                    String.Equals(path,typeof(AutomaticPipe).Assembly.Location,StringComparison.OrdinalIgnoreCase));
                var drive=new DriveInfo(Path.GetPathRoot(path));
                Require(drive.DriveType==DriveType.Fixed || drive.DriveType==DriveType.CDRom || drive.DriveType==DriveType.Removable);
                for(string p=folder;!String.IsNullOrEmpty(p);p=Path.GetDirectoryName(p))Store.Plain(p);
                var name=new StringBuilder(1024);
                int length=name.Capacity;
                string expected=Path.Combine(folder,"KernAid.exe");
                Require(QueryFullProcessImageNameW(peer,0,name,ref length) &&
                    String.Equals(name.ToString(),expected,StringComparison.OrdinalIgnoreCase));
                own=LockImage(path);
                caller=LockImage(expected);
                Require(VerifiedSigner(own).SequenceEqual(VerifiedSigner(caller)));
            }
            operation=Read(1,Math.Min(150000,elapsed.ElapsedMilliseconds+10000))[0];
            Require(Supported(operation));
            return operation;
        }

        internal static bool Integrity(byte scope) {return scope>=91 && scope<=93;}
        static bool Supported(byte scope) {return (scope>=81 && scope<=88) || Integrity(scope);}
        internal void CheckLive()
        {
            Require(used==1 && Integrity(operation));
            Live();
        }
        internal long Authorize(byte scope,string digest)
        {
            long limit=Integrity(scope)?600000:150000;
            Require(Interlocked.Exchange(ref used,1)==0 && scope==operation && elapsed.ElapsedMilliseconds<limit);
            Live();
            var frame=Frame(scope,digest);
            long deadline=Math.Min(limit,elapsed.ElapsedMilliseconds+10000);
            Wait(pipe.WriteAsync(frame,0,frame.Length),deadline);
            VerifyReply(scope,digest,Read(frame.Length,deadline));
            return DateTime.UtcNow.Ticks;
        }
        public void Dispose()
        {
            if(pipe!=null)pipe.Dispose();
            if(caller!=null)caller.Dispose();
            if(own!=null)own.Dispose();
            if(peer!=null)peer.Dispose();
        }

        // Inspect the signer that Windows actually verified, not a certificate
        // separately parsed from a potentially multi-signed executable. Never
        // load a caller assembly or follow a network URL during this check.
        [StructLayout(LayoutKind.Sequential)]
        struct TrustFile
        {
            internal uint Size;
            internal IntPtr Name,Handle,Subject;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct TrustData
        {
            internal uint Size;
            internal IntPtr Policy,Sip;
            internal uint UI,Revocation,Choice;
            internal IntPtr File;
            internal uint Action;
            internal IntPtr State,Url;
            internal uint Flags,Context;
            internal IntPtr Signature;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct ProviderCertificate
        {
            internal uint Size;
            internal IntPtr Context;
        }
        static byte[] VerifiedSigner(FileStream image)
        {
            var action=new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
            var file=new TrustFile {Size=(uint)Marshal.SizeOf(typeof(TrustFile)),Handle=image.SafeFileHandle.DangerousGetHandle()};
            var data=new TrustData { Size=(uint)Marshal.SizeOf(typeof(TrustData)),
                UI=2, Choice=1, Action=1, Flags=0x1000 }; // none, file, verify, cache only
            try {
                file.Name=Marshal.StringToCoTaskMemUni(image.Name);
                data.File=Marshal.AllocCoTaskMem((int)file.Size);
                Marshal.StructureToPtr(file,data.File,false);
                Require(WinVerifyTrust(new IntPtr(-1),ref action,ref data)==0 && data.State!=IntPtr.Zero);
                IntPtr provider=WTHelperProvDataFromStateData(data.State);
                Require(provider!=IntPtr.Zero);
                IntPtr signer=WTHelperGetProvSignerFromChain(provider,0,false,0);
                Require(signer!=IntPtr.Zero);
                IntPtr raw=WTHelperGetProvCertFromChain(signer,0);
                Require(raw!=IntPtr.Zero && Marshal.ReadInt32(raw)>=Marshal.SizeOf(typeof(ProviderCertificate)));
                var verified=(ProviderCertificate)Marshal.PtrToStructure(raw,typeof(ProviderCertificate));
                Require(verified.Context!=IntPtr.Zero);
                using(var leaf=new X509Certificate2(verified.Context))return leaf.RawData;
            } finally {
                if(data.State!=IntPtr.Zero) {
                    data.Action=2; // WTD_STATEACTION_CLOSE
                    WinVerifyTrust(new IntPtr(-1),ref action,ref data);
                }
                Marshal.FreeCoTaskMem(data.File);
                Marshal.FreeCoTaskMem(file.Name);
                GC.KeepAlive(image);
            }
        }
        [DllImport("wintrust.dll",ExactSpelling=true)] static extern int WinVerifyTrust(IntPtr window,ref Guid action,ref TrustData data);
        [DllImport("wintrust.dll",ExactSpelling=true)] static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll",ExactSpelling=true)] static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider,uint index,bool counter,uint counterIndex);
        [DllImport("wintrust.dll",ExactSpelling=true)] static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer,uint index);
        [DllImport("kernel32.dll")] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint id);
        [DllImport("kernel32.dll")] static extern SafeProcessHandle OpenProcess(uint rights,bool inherit,uint pid);
        [DllImport("kernel32.dll")] static extern bool ProcessIdToSessionId(uint id,out uint session);
        [DllImport("kernel32.dll")] static extern uint GetProcessId(SafeProcessHandle process);
        [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(SafeProcessHandle process,uint milliseconds);
        [DllImport("kernel32.dll")] static extern bool GetProcessTimes(SafeProcessHandle process,out long created,out long exit,out long kernel,out long user);
        [DllImport("kernel32.dll",ExactSpelling=true,CharSet=CharSet.Unicode)]
        static extern bool QueryFullProcessImageNameW(SafeProcessHandle process,uint flags,StringBuilder name,ref int length);
    }
}
