#if KERNAID_CHAT_TRIAL
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Maintenance
{
    // One exchange for one fault, exclusively on the isolated read-only DVD.
    // No target, plan, approval, prompt or command travels on this connection.
    // The local review, transaction and cleanup belong to TrialController.
    internal sealed class TrialChatPipe : IDisposable
    {
        const string Channel="KernAid.Trial.Chat."+TrialBuild.Session;
        const byte First=1, Second=2, Challenge=10, RequestReview=20, Result=30, Remeasured=40;
        readonly PipeStream pipe;
        readonly byte[] frame=new byte[17];
        SafeProcessHandle peer;
        byte pass;
        int phase;

        TrialChatPipe(PipeStream stream) {pipe=stream;}
        public void Dispose()
        {
            phase=-1;
            pipe.Dispose();
            if(peer!=null)peer.Dispose();
        }

        static void Require(bool condition)
        {
            if(!condition)throw new InvalidDataException("Canale di verifica della chat non valido.");
        }
        static int Remaining(long deadline)
        {
            long ms=(deadline-Stopwatch.GetTimestamp())*1000/Stopwatch.Frequency;
            if(ms<=0)throw new TimeoutException("Tempo della verifica in chat esaurito.");
            return (int)ms;
        }
        static long Until(int seconds) {return Stopwatch.GetTimestamp()+seconds*Stopwatch.Frequency;}
        static void Wait(Task task,long deadline)
        {
            if(!task.Wait(Remaining(deadline)))throw new TimeoutException("Chat di prova senza risposta.");
        }
        void Send(byte tag,long deadline)
        {
            Live();
            frame[0]=(byte)(tag+pass);
            Wait(pipe.WriteAsync(frame,0,frame.Length),deadline);
        }
        void Read(byte tag,long deadline,bool echo)
        {
            byte[] data=new byte[frame.Length];
            for(int offset=0;offset<data.Length;) {
                var read=pipe.ReadAsync(data,offset,data.Length-offset);
                Wait(read,deadline);
                if(read.Result==0)throw new EndOfStreamException();
                offset+=read.Result;
            }
            Live();
            if(pass==0 && tag==Challenge)pass=(byte)(data[0]-tag);
            Require((pass==First || pass==Second) && data[0]==tag+pass);
            for(int i=1;i<data.Length;++i) {
                if(echo)Require(data[i]==frame[i]);
                else frame[i]=data[i];
            }
        }

        // PROCESS_QUERY_LIMITED_INFORMATION suffices even for looking up the
        // elevated reviewer's image. Keep the handle across both exchanges.
        void Identify()
        {
            uint id,session;
#if KERNAID_SCM_TRIAL
            const string own="AvviaProva.exe",other="KernAid.exe";
            Require(GetNamedPipeClientProcessId(pipe.SafePipeHandle,out id));
#else
            const string own="KernAid.exe",other="AvviaProva.exe";
            Require(GetNamedPipeServerProcessId(pipe.SafePipeHandle,out id));
#endif
            peer=OpenProcess(0x1000,false,id);
            if(peer.IsInvalid)throw new Win32Exception();
            var path=new StringBuilder(512);
            int length=path.Capacity;
            string root=Path.GetPathRoot(typeof(TrialChatPipe).Assembly.Location);
            var dvd=new DriveInfo(root);
            using(var self=Process.GetCurrentProcess()) {
                Require(ProcessIdToSessionId(id,out session) && session>0 && session==self.SessionId &&
                    dvd.DriveType==DriveType.CDRom && dvd.VolumeLabel=="KERNAID_FIX" &&
                    String.Equals(self.MainModule.FileName,Path.Combine(root,own),StringComparison.OrdinalIgnoreCase) &&
                    QueryFullProcessImageNameW(peer,0,path,ref length) &&
                    String.Equals(path.ToString(),Path.Combine(root,other),StringComparison.OrdinalIgnoreCase));
            }
            Live();
#if !KERNAID_SCM_TRIAL
            using(var user=WindowsIdentity.GetCurrent())
                Require(!new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator));
            // Only the verified reviewer may bring its local plan to the front.
            AllowSetForegroundWindow(id);
#endif
        }
        void Live()
        {
            uint status;
            Require(GetExitCodeProcess(peer,out status) && status==259);
        }

#if KERNAID_SCM_TRIAL
        // Local only, first instance, non-inheritable. The split-token user
        // gets data access on this medium-integrity pipe, never create-instance.
        static NamedPipeServerStream Server()
        {
            var security=new SecurityAttributes();
            security.Size=Marshal.SizeOf(security);
            using(var user=WindowsIdentity.GetCurrent()) {
                string sddl="D:P(D;;GA;;;NU)(A;;0x12019B;;;"+user.User.Value+")S:(ML;;NW;;;ME)";
                if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,1,out security.Descriptor,IntPtr.Zero))
                    throw new Win32Exception();
            }
            try {
                const uint duplex=3,firstInstance=0x80000,overlapped=0x40000000,rejectRemoteClients=8;
                var h=CreateNamedPipeW(@"\\.\pipe\"+Channel,duplex|firstInstance|overlapped,
                    rejectRemoteClients,1,512,512,1000,ref security);
                try {
                    if(h.IsInvalid)throw new Win32Exception();
                    return new NamedPipeServerStream(PipeDirection.InOut,true,false,h);
                } catch {h.Dispose();throw;}
            } finally { LocalFree(security.Descriptor); }
        }
        internal static TrialChatPipe Accept(bool inject)
        {
            long deadline=Until(240);
            var server=Server();
            var link=new TrialChatPipe(server);
            try {
                Wait(server.WaitForConnectionAsync(),deadline);
                link.Identify();
                link.pass=inject?Second:First;
                link.Exchange(Challenge,RequestReview,Math.Min(deadline,Until(5)));
                link.phase=1;
                return link;
            } catch {link.Dispose();throw;}
        }
        void Exchange(byte outgoing,byte expected,long deadline)
        {
            // A new nonce after the intervention prevents a queued early ack.
            using(var random=RandomNumberGenerator.Create())random.GetBytes(frame);
            Send(outgoing,deadline);
            Read(expected,deadline,true);
        }
        internal void Publish(bool inject)
        {
            Require(phase==1 && pass==(inject?Second:First));
            phase=2;
            Exchange(Result,Remeasured,Until(35));
        }

        [StructLayout(LayoutKind.Sequential)]
        struct SecurityAttributes {internal int Size;internal IntPtr Descriptor;internal int Inherit;}
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
        static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text,int revision,out IntPtr descriptor,IntPtr size);
        [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr pointer);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
        static extern SafePipeHandle CreateNamedPipeW(string name,uint flags,uint mode,uint max,uint output,uint input,uint timeout,ref SecurityAttributes security);
        [DllImport("kernel32.dll")]static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out uint id);
#else
        internal static TrialChatPipe Connect()
        {
            long deadline=Until(5);
            var client=new NamedPipeClientStream(".",Channel,PipeAccessRights.ReadWrite|PipeAccessRights.Synchronize,
                PipeOptions.Asynchronous,TokenImpersonationLevel.Anonymous,HandleInheritability.None);
            var link=new TrialChatPipe(client);
            try {
                client.Connect(Remaining(deadline));
                link.Identify();
                link.Read(Challenge,deadline,false);
                link.Send(RequestReview,deadline);
                link.phase=1;
                return link;
            } catch {link.Dispose();throw;}
        }
        internal string Receive()
        {
            Require(phase==1);
            phase=2;
            Read(Result,Until(180),false);
            phase=3;
            return pass==First?"Applied":"Restored";
        }
        internal void Confirm(bool verified)
        {
            Require(phase==3);
            phase=4;
            if(!verified) {Dispose();return;}
            Send(Remeasured,Until(3));
        }
        [DllImport("kernel32.dll")]static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint id);
        [DllImport("user32.dll")]static extern bool AllowSetForegroundWindow(uint id);
#endif
        [DllImport("kernel32.dll",SetLastError=true)]static extern SafeProcessHandle OpenProcess(uint rights,bool inherit,uint pid);
        [DllImport("kernel32.dll")]static extern bool ProcessIdToSessionId(uint pid,out uint session);
        [DllImport("kernel32.dll",ExactSpelling=true,CharSet=CharSet.Unicode)]
        static extern bool QueryFullProcessImageNameW(SafeProcessHandle process,uint flags,StringBuilder name,ref int length);
        [DllImport("kernel32.dll")]static extern bool GetExitCodeProcess(SafeProcessHandle process,out uint exit);
    }
}
#endif
