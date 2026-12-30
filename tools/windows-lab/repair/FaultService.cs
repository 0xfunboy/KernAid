using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;

namespace KernAid.Maintenance
{
    // One finite LocalService test process with no network, files, shell,
    // input channel or business logic. Only SCM in the disposable VM starts it.
    internal static class FaultService
    {
        delegate void Entry(uint argc,IntPtr argv);
        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        delegate uint Handler(uint control,uint eventType,IntPtr data,IntPtr context);
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
        struct ServiceTable { public string Name; public Entry Main; }
        [StructLayout(LayoutKind.Sequential)]
        struct Status { public uint Type,State,Controls,Error,Detail,Checkpoint,Wait; }
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern bool StartServiceCtrlDispatcherW([In] ServiceTable[] table);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern IntPtr RegisterServiceCtrlHandlerExW(string name,Handler callback,IntPtr context);
        [DllImport("advapi32.dll",ExactSpelling=true)]
        static extern bool SetServiceStatus(IntPtr handle,ref Status status);

        static readonly ManualResetEvent End=new ManualResetEvent(false);
        static readonly Handler Control=Receive;
        static readonly Entry Dispatch=Serve;
        static readonly object Gate=new object();
        static IntPtr active;
        static uint Receive(uint op,uint eventType,IntPtr data,IntPtr context)
        {
            if(op==4)return 0; // INTERROGATE
            if(op!=1)return 120; // ERROR_CALL_NOT_IMPLEMENTED
            lock(Gate) {
                if(active==IntPtr.Zero || End.WaitOne(0))return 1061;
                if(!Report(active,3,0,0))return 31;
                End.Set();
                return 0;
            }
        }
        static bool Report(IntPtr h,uint state,uint error,uint detail)
        {
            var s=new Status{Type=16,State=state,Controls=state==4 ? 1u : 0u,Error=error,Detail=detail};
            if(state==3){s.Checkpoint=1;s.Wait=2000;}
            return SetServiceStatus(h,ref s);
        }
        static void Serve(uint count,IntPtr args)
        {
            IntPtr h=RegisterServiceCtrlHandlerExW(TrialBuild.Name,Control,IntPtr.Zero);
            if(h==IntPtr.Zero)return;
            if(count==2 && args!=IntPtr.Zero &&
                Marshal.PtrToStringUni(Marshal.ReadIntPtr(args,IntPtr.Size))=="LabFault") {
                Report(h,1,1066,7101);
                return;
            }
            if(count!=1){Report(h,1,87,0);return;}
            lock(Gate) {
                active=h;
                if(!Report(h,4,0,0)){active=IntPtr.Zero;return;}
            }
            // Lose the controller or leave the machine unattended and this
            // process exits by itself. A timeout is never a successful undo.
#if KERNAID_INTERRUPT
            bool requested=End.WaitOne(60000);
#else
            bool requested=End.WaitOne(120000);
#endif
            // Exercise a real pending shutdown. Keep the dispatcher alive
            // while SCM completes delivery, as during asynchronous cleanup.
            if(requested)Thread.Sleep(800);
            lock(Gate) {
                active=IntPtr.Zero;
                Report(h,1,requested?0u:1066u,requested?0u:7102u);
            }
        }

        public static int Main(string[] args)
        {
            try {
                using(var id=WindowsIdentity.GetCurrent())
                    if(!id.User.IsWellKnown(WellKnownSidType.LocalServiceSid))return 2;
                string exe=typeof(FaultService).Assembly.Location;
                var disc=new DriveInfo(Path.GetPathRoot(exe));
                if(args.Length!=0 || Environment.UserInteractive || !Environment.Is64BitProcess ||
                   disc.DriveType!=DriveType.CDRom || disc.VolumeLabel!="KERNAID_FIX" ||
                   !String.Equals(exe,Path.Combine(disc.Name,TrialBuild.Exe),StringComparison.OrdinalIgnoreCase))return 3;
                return StartServiceCtrlDispatcherW(new[]{
                    new ServiceTable{Name=TrialBuild.Name,Main=Dispatch},new ServiceTable()}) ? 0 : 4;
            } catch(Exception){return 5;}
        }
    }
}
