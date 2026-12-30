using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Security.Principal;
using System.Threading;

namespace KernAid.Portable
{
    // Compile separately for the disposable KernAid-LAB guest. No load or
    // diagnostic worker is permitted on the development machine.
    internal static class GuestFaultTests
    {
        const string ExpectedBios="06946421-77db-4b33-9942-639e7ffd9aeb";
        const int MaxLoadMs=20000;
        static int code=10, hot=-1, cool=-1, high=-1, own=-1, firstMs=-1, lastMs=-1, ram=-1, peak=-1;

        internal static bool IsLab()
        {
            if(!Environment.UserInteractive) return false;
            using(var process=Process.GetCurrentProcess()) if(process.SessionId==0) return false;
            var drive=new DriveInfo(Path.GetPathRoot(typeof(GuestFaultTests).Assembly.Location));
            if(drive.DriveType!=DriveType.CDRom || drive.VolumeLabel!="KERNAID_QA") return false;
            using(var user=WindowsIdentity.GetCurrent())
                if(new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator)) return false;
            using(var search=new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct"))
            using(var rows=search.Get()) {
                int count=0;
                foreach(ManagementObject row in rows) using(row) {
                    if(!String.Equals(ExpectedBios,row["UUID"] as string,StringComparison.OrdinalIgnoreCase)) return false;
                    ++count;
                }
                return count==1;
            }
        }

        static Evidence Measure(string id,bool approved,CancellationToken stop)
        {
            if(id!="performance" || approved)
                return Evidence.Missing(id,"Controllo escluso dalla prova CPU.");
            return Workers.Run(id,false,stop);
        }

        static CaseFile UnderLoad(Agent agent,CancellationToken stop)
        {
            int cpus=Environment.ProcessorCount;
            if(cpus<1 || cpus>64) return null;
            var threads=new Thread[2*cpus];
            int started=0;
            using(var process=Process.GetCurrentProcess())
            using(var load=new CancellationTokenSource()) {
                var token=load.Token;
                var timer=Stopwatch.StartNew();
                try {
                    for(int i=0;i<threads.Length;i++) {
                        threads[i]=new Thread(()=>{
                            // Independent ceiling even if the agent or cleanup stalls.
                            while(!token.IsCancellationRequested && timer.ElapsedMilliseconds<MaxLoadMs)
                                Thread.SpinWait(20000);
                        }) { IsBackground=true, Priority=ThreadPriority.BelowNormal };
                        threads[i].Start();
                        started++;
                    }
                    Thread.Sleep(1500);
                    TimeSpan cpu=process.TotalProcessorTime;
                    var window=Stopwatch.StartNew();
                    var result=agent.Run("PC lento",null,stop);
                    process.Refresh();
                    var consumed=process.TotalProcessorTime-cpu;
                    own=(int)(100*consumed.TotalMilliseconds/(cpus*window.Elapsed.TotalMilliseconds));
                    if(timer.ElapsedMilliseconds>=MaxLoadMs) return null;
                    return result;
                } finally {
                    load.Cancel();
                    var cleanup=Stopwatch.StartNew();
                    for(int i=0;i<started;i++) {
                        int left=2500-(int)cleanup.ElapsedMilliseconds;
                        if(left<=0 || !threads[i].Join(left)) throw new TimeoutException();
                    }
                }
            }
        }

        internal static CaseFile Resume(CaseFile before)
        {
            string temp=Path.GetTempPath();
            if(new DriveInfo(Path.GetPathRoot(temp)).DriveType!=DriveType.Fixed) return null;
            string path=Path.Combine(temp,"KernAid-"+Guid.NewGuid().ToString("N")+".kac");
            CaseArchive.Save(path,new[]{before});
            try {
                var saved=CaseArchive.Load(path);
                return saved.Count==1 ? saved[0] : null;
            } finally { File.Delete(path); }
        }

        static void Check()
        {
            try {
                if(!IsLab()) return;
                code=20;
                var agent=new Agent { Collect=Measure };
                using(var limit=new CancellationTokenSource(45000)) {
                    var before=UnderLoad(agent,limit.Token);
                    if(before==null) return;
                    code=21;
                    hot=before.Count("performance","cpu_pct");
                    high=before.Count("performance","cpu_high_samples");
                    firstMs=before.Count("performance","sample_ms");
                    var first=before.Find("performance");
                    if(before.Topic!="performance" || before.Verified || high<4 || own<50 ||
                       !PerformanceDiagnosis.Sustained(first)) return;

                    code=30;
                    var previous=Resume(before);
                    code=31;
                    if(previous==null || !previous.Archived || previous.CaseId!=before.CaseId ||
                       previous.Topic!=before.Topic || previous.Find("performance")==null ||
                       previous.Find("performance").SafeFacts!=first.SafeFacts) return;

                    code=40;
                    var after=Execution.SampleAgain(previous,"PC lento",agent,limit.Token);
                    cool=after.Count("performance","cpu_pct");
                    peak=after.Count("performance","cpu_peak_pct");
                    ram=after.Count("performance","ram_peak_pct");
                    lastMs=after.Count("performance","sample_ms");
                    var last=after.Find("performance");
                    if(!PerformanceDiagnosis.Recovered(first,last)) return;
                    code=41;
                    string comparison=PerformanceDiagnosis.Compare(first,last);
                    if(String.IsNullOrEmpty(comparison) || !after.Difference.Contains(comparison)) return;
                    code=42;
                    if(after.Topic!=previous.Topic || after.CaseId!=previous.CaseId ||
                       !after.Verified || after.Functional || after.Consulted) return;
                }
                code=0;
            } catch(Exception) { /* Only emit the numeric stage and diagnostic counters. */ }
        }

        public static int Main(string[] args)
        {
            if(args.Length==2 && args[0]=="--collect" && args[1]=="performance") {
                try { return IsLab() ? Workers.Child(args) : 10; }
                catch(Exception) { return 10; }
            }
            if(args.Length==0) {
                var test=new Thread(Check) { IsBackground=true };
                test.Start();
                if(!test.Join(60000)) {
                    Console.WriteLine("FAIL CPU code=60");
                    return 60;
                }
            }
            string line=String.Format(CultureInfo.InvariantCulture,
                "{0} CPU code={1} avg={2}/{3} high={4} own={5} ms={6}/{7} peak={8} ram={9}",
                code==0 ? "PASS" : "FAIL",code,hot,cool,high,own,firstMs,lastMs,peak,ram);
            Console.WriteLine(Wire.Text(line,120));
            return code;
        }
    }
}
