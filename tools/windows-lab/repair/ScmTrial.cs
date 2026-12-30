using System;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Threading;

namespace KernAid.Maintenance
{
    // This file is linked only to the trial launcher, never to the product.
    internal sealed partial class ServiceRepair
    {
        [DllImport(Adv,ExactSpelling=true,SetLastError=true,CharSet=CharSet.Unicode)]
        static extern ScHandle CreateServiceW(ScHandle manager,string name,string display,uint rights,uint type,
            uint start,uint error,string binary,IntPtr group,IntPtr tag,IntPtr dependencies,string account,string password);
        [DllImport(Adv,ExactSpelling=true,SetLastError=true)]
        static extern bool DeleteService(ScHandle handle);
        [DllImport(Adv,ExactSpelling=true,SetLastError=true,EntryPoint="StartServiceW")]
        static extern bool StartFault(ScHandle handle,uint count,IntPtr values);

        internal sealed class TrialService : IDisposable
        {
            readonly Profile profile=Find(TrialMedia.ServiceName);
            ScHandle handle;
            string config;
            internal bool Created {get {return handle!=null && !handle.IsInvalid && !handle.IsClosed;}}
            internal static bool PriorAbsent(string session)
            {
                Guid id;
                Check.Require(Guid.TryParseExact(session,"N",out id) && id.ToString("N")==session,"Sessione non valida.");
                return Absent("KernAidLabT"+session.Substring(0,12));
            }
            internal bool Absent(){return Absent(profile.Name);}
            static bool Absent(string name)
            {
                using(var scm=Connect())
                using(var existing=OpenServiceW(scm,name,4)) {
                    int error=Marshal.GetLastWin32Error();
                    if(!existing.IsInvalid)return false;
                    Check.Require(error==1060,"Assenza non verificabile. Errore SCM "+error+".");
                    return true;
                }
            }

            internal void Install()
            {
                Check.Require(!Created && Absent(),"Servizio già presente o stato non leggibile.");
                TrialMedia.Verify();
                using(var manager=OpenSCManagerW(IntPtr.Zero,IntPtr.Zero,3)) {
                    Native(!manager.IsInvalid,"SCM non accessibile");
                    IntPtr deps=Marshal.StringToHGlobalUni("RpcSs\0");
                    try {
                        handle=CreateServiceW(manager,profile.Name,profile.Title+" "+TrialBuild.Session.Substring(0,8),
                            QueryRights|StartRight|0x10000,OwnProcess,3,1,TrialMedia.Binary,
                            IntPtr.Zero,IntPtr.Zero,deps,profile.Account,null);
                        Native(!handle.IsInvalid,"Registrazione non riuscita");
                    } finally { Marshal.FreeHGlobal(deps); }
                }
                var first=Read(profile.Name);
                Check.Require(first.Stopped && !first.CanStart && !first.Running,"Stato iniziale inatteso.");
                config=first.ConfigId;
            }

            internal ServiceRepair FailOnce()
            {
                TrialMedia.Verify();
                var check=Read(profile.Name);
                Check.Require(Created && check.ConfigId==config && check.Stopped && !check.CanStart,
                    "Servizio temporaneo cambiato.");
                IntPtr value=Marshal.StringToHGlobalUni("LabFault");
                IntPtr values=Marshal.AllocHGlobal(IntPtr.Size);
                try {
                    Marshal.WriteIntPtr(values,value);
                    bool started=StartFault(handle,1,values);
                    int error=Marshal.GetLastWin32Error();
                    if(!started && error!=1066)throw new TrialException(20000+Math.Min(error,9999));
                } finally { Marshal.FreeHGlobal(values);Marshal.FreeHGlobal(value); }
                var elapsed=Stopwatch.StartNew();
                while(elapsed.ElapsedMilliseconds<12000) {
                    var status=StatusOf(handle);
                    if(status.Basic.State==StateStopped && status.Basic.Exit==1066 && status.Basic.Detail==7101) {
                        var fault=Read(profile.Name);
                        Check.Require(fault.CanStart && fault.ConfigId==config,"Il guasto non è riconosciuto.");
                        Confirm(false,1066);
                        return fault;
                    }
                    if(status.Basic.State==StateStopped && status.Basic.Exit!=0 && status.Basic.Exit!=1077)
                        throw new TrialException(30000+(int)Math.Min(status.Basic.Exit,9999u));
                    Thread.Sleep(125);
                }
                throw new TrialException(31200);
            }

            // An independent service view checks state, process and exit code.
            internal void Confirm(bool running,uint error)
            {
                var st=StatusOf(handle);
                Check.Require(st.Basic.State==(running ? StateRunning : StateStopped) && st.Basic.Exit==error &&
                    (running ? st.Pid!=0 : st.Pid==0),"Stato SCM inatteso.");
                using(var q=new ManagementObjectSearcher("SELECT State, ProcessId, ExitCode FROM Win32_Service WHERE Name='"+
                    TrialMedia.ServiceName+"'")) {
                    q.Options.Timeout=TimeSpan.FromSeconds(6);
                    using(var rows=q.Get()) {
                        int n=0;
                        foreach(ManagementObject row in rows)using(row) {
                            Check.Require((string)row["State"]==(running?"Running":"Stopped") &&
                                row["ProcessId"] is uint && (uint)row["ProcessId"]==st.Pid &&
                                row["ExitCode"] is uint && (uint)row["ExitCode"]==error,"Riscontro WMI del servizio non riuscito.");
                            ++n;
                        }
                        Check.Require(n==1,"Servizio non univoco.");
                    }
                }
                Check.Require(st.Equals(StatusOf(handle)),"Il servizio è cambiato durante il riscontro WMI.");
            }

#if KERNAID_INTERRUPT
            internal bool WaitingForExpiry()
            {
                var st=StatusOf(handle);
                Check.Require(st.Basic.State==StateStopped || st.Basic.State==StateRunning,
                    "Transizione inattesa del servizio temporaneo.");
                return st.Basic.State==StateRunning;
            }
            internal void ConfirmExpiry()
            {
                var st=StatusOf(handle);
                Check.Require(st.Basic.State==StateStopped && st.Basic.Exit==1066 &&
                    st.Basic.Detail==7102 && st.Pid==0,"Uscita autonoma non confermata.");
            }
#endif
            internal void Remove()
            {
                Check.Require(Created,"Manca la registrazione di questo collaudo.");
                TrialMedia.Verify();
                var elapsed=Stopwatch.StartNew();
                while(StatusOf(handle).Basic.State==Stopping && elapsed.ElapsedMilliseconds<10000)
                    Thread.Sleep(125);
                var last=Read(profile.Name);
                Check.Require(last.ConfigId==config && last.Stopped && !last.Running &&
                    StatusOf(handle).Basic.State==StateStopped,"Stato incerto. Servizio conservato.");
                Native(DeleteService(handle),"Rimozione del servizio di prova rifiutata");
                Dispose();
                var clock=Stopwatch.StartNew();
                while(clock.ElapsedMilliseconds<10000) {
                    if(Absent())return;
                    Thread.Sleep(125);
                }
                throw new TrialException(40600);
            }

            public void Dispose()
            {
                if(handle!=null)handle.Dispose();
            }
        }
    }
}
