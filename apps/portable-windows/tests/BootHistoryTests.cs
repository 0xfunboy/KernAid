using System;

namespace KernAid.Portable
{
    // No native event log calls. Feed the same record reducer used by Collect.
    internal static class BootHistoryTests
    {
        static readonly DateTime Now=new DateTime(2026,12,21,12,0,0,DateTimeKind.Utc);
        const string Boot="Microsoft-Windows-Diagnostics-Performance";
        const string Wer="Microsoft-Windows-WER-SystemErrorReporting";

        static void Check(bool success,string label)
        {
            if(!success) throw new InvalidOperationException("Boot history test failed: "+label);
        }

        static void Startup(BootHistory.Window log,long index,DateTime time,object ms)
        {
            log.Add(Boot+"/Operational",Boot,100,index,time,ms);
        }

        static void EmptyOrUnavailable()
        {
            var boot=new BootHistory.Window(true,Now);
            var crash=new BootHistory.Window(false,Now);
            var result=BootHistory.Summarize(boot,crash);
            Check(result.Id=="boot_history" && result.Status=="unknown" && !result.Comparable &&
                result.SafeFacts=="days=7 boots=nd boot_last_ms=nd boot_median_ms=nd boot_peak_ms=nd boot_complete=0 bugchecks=nd crash_complete=0 complete=0",
                "unreadable channels");
            crash.End();
            result=BootHistory.Summarize(boot,crash);
            Check(!result.Comparable && result.SafeFacts.Contains("boots=nd ") &&
                result.SafeFacts.Contains("bugchecks=0 crash_complete=1"),"independent crash history");
            boot.End();
            result=BootHistory.Summarize(boot,crash);
            Check(result.Comparable && result.Status=="info" &&
                result.SafeFacts=="days=7 boots=0 boot_last_ms=nd boot_median_ms=nd boot_peak_ms=nd boot_complete=1 bugchecks=0 crash_complete=1 complete=1",
                "empty logs have zero records and no duration");
        }

        static void TimingAndCrashes()
        {
            var boot=new BootHistory.Window(true,Now);
            var crash=new BootHistory.Window(false,Now);
            Startup(boot,3,Now,15101U);
            Startup(boot,1,Now.AddDays(-7),"10200");
            Startup(boot,2,Now.AddHours(-2),30400L);
            Startup(boot,4,Now,20701);
            boot.End();
            crash.Add("System",Wer,1001,8,Now.AddMinutes(-42),null);
            crash.Add("System",Wer,1001,5,Now.AddDays(-7),null);
            var partial=BootHistory.Summarize(boot,crash);
            Check(partial.Status=="warning" && !partial.Comparable &&
                partial.SafeFacts.Contains("boot_complete=1 bugchecks=2 crash_complete=0 complete=0") &&
                partial.Summary.Contains("almeno 2"),"interrupted query retains positive lower bound");
            crash.End();
            var result=BootHistory.Summarize(boot,crash);
            Check(result.Comparable && result.Status=="warning" &&
                result.SafeFacts=="days=7 boots=4 boot_last_ms=20701 boot_median_ms=17901 boot_peak_ms=30400 boot_complete=1 bugchecks=2 crash_complete=1 complete=1",
                "record times, tie-break, median and bugchecks");
            Check(result.Details.Contains("11:18:00 UTC") && !result.SafeFacts.Contains("UTC"),
                "last report time stays local");
        }

        static void Invalid()
        {
            var empty=new BootHistory.Window(false,Now);
            empty.End();
            foreach(var bad in new object[]{null,0,-1,UInt32.MaxValue,"+123","123.5","PRIVATE_EVENT_TEXT"}) {
                var boot=new BootHistory.Window(true,Now);
                Startup(boot,1,Now.AddDays(-1),23000);
                Startup(boot,2,Now,bad);
                boot.End();
                var result=BootHistory.Summarize(boot,empty);
                Check(!result.Comparable && result.SafeFacts.Contains("boot_last_ms=nd boot_median_ms=nd boot_peak_ms=nd boot_complete=0") &&
                    !(result.SafeFacts+result.Summary+result.Details).Contains("PRIVATE_EVENT_TEXT"),"invalid duration");
            }
            var unavailable=new BootHistory.Window(true,Now);
            var crash=new BootHistory.Window(false,Now);
            crash.Add("System","Microsoft-Windows-Kernel-Power",41,1,Now,null);
            crash.Add("Application",Wer,1001,2,Now,null);
            crash.Add("System","PRIVATE_PROVIDER",1001,3,Now,null);
            crash.Add("System",Wer,1001,4,Now.AddDays(-7).AddTicks(-1),null);
            crash.Add("System",Wer,1001,5,Now.AddTicks(1),null);
            crash.Add("System",Wer,1001,6,null,null);
            crash.End();
            var rejected=BootHistory.Summarize(unavailable,crash);
            Check(!rejected.Comparable && rejected.SafeFacts.Contains("bugchecks=nd crash_complete=0") &&
                !rejected.Details.Contains("PRIVATE_PROVIDER"),"wrong sources or outside observation window");
            var duplicate=new BootHistory.Window(false,Now);
            duplicate.Add("System",Wer,1001,2,Now,null);
            duplicate.Add("System",Wer,1001,2,Now,null);
            duplicate.End();
            Check(BootHistory.Summarize(unavailable,duplicate).SafeFacts.Contains("bugchecks=1 crash_complete=0"),
                "duplicate identifiers");
            var full=new BootHistory.Window(false,Now);
            for(int i=1;i<=129;i++) full.Add("System",Wer,1001,i,Now,null);
            full.End();
            Check(BootHistory.Summarize(unavailable,full).SafeFacts.Contains("bugchecks=128 crash_complete=0"),
                "truncated query");
        }

        public static void Run()
        {
            EmptyOrUnavailable();
            TimingAndCrashes();
            Invalid();
            Console.WriteLine("PASS boot duration history, bugcheck sources and incomplete event channels");
        }
    }
}
