using System;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Threading;

namespace KernAid.Portable
{
    // Guest-only QA. The host reconnects the Hyper-V adapter. Keep live
    // machine observations separate from the synthetic model scenarios.
    internal static class GuestNetworkTests
    {
        const string Question="Problemi di rete";
        static int code=10, initial=-1, final=-1, polls, same, fresh, verified, functional;

        static bool Allowed(string id)
        {
            return id=="network" || id=="system" || id=="devices" || id=="services";
        }

        static bool WaitForLink(Evidence original)
        {
            using(var limit=new CancellationTokenSource(110000)) {
                var elapsed=Stopwatch.StartNew();
                Console.WriteLine("WAIT NET interfaces=1 up=0 configured=0 expect_configured=1 timeout_s=110");
                Console.Out.Flush();
                while(elapsed.ElapsedMilliseconds<110000 && !limit.IsCancellationRequested) {
                    polls++;
                    var now=Workers.Run("network",false,limit.Token);
                    if(Triage.NetworkStatus(now)==Triage.NetworkState.Configured &&
                       Harness.SameAdapter(original,now) && elapsed.ElapsedMilliseconds<110000) return true;
                    if(limit.Token.WaitHandle.WaitOne(1200)) break;
                }
            }
            return false;
        }

        static void Check()
        {
            try {
                if(!GuestFaultTests.IsLab()) return;
                code=20;
                var agent=new Agent();
                CaseFile before;
                using(var limit=new CancellationTokenSource(30000))
                    before=agent.Run(Question,null,limit.Token);
                var original=before.Find("network");
                initial=before.Count("network","configured");
                if(before.Topic!="network" || before.Verified || before.Functional || before.Consulted ||
                   before.Requests.Count!=0 || before.Find("web")!=null || initial!=0 ||
                   Triage.NetworkStatus(original)!=Triage.NetworkState.Inactive ||
                   !Harness.SameAdapter(original,original)) return;

                code=30;
                var previous=GuestFaultTests.Resume(before);
                code=31;
                if(previous==null || !previous.Archived || previous.Verified || previous.Functional ||
                   previous.CaseId!=before.CaseId || previous.Topic!=before.Topic ||
                   previous.ObservedUtc!=before.ObservedUtc || !Harness.SameAdapter(original,previous.Find("network")) ||
                   previous.Find("network").SafeFacts!=original.SafeFacts) return;
                code=40;
                if(!WaitForLink(original)) return;

                code=50;
                ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
                agent.Web=true;
                CaseFile after;
                using(var limit=new CancellationTokenSource(30000))
                    after=Execution.SampleAgain(previous,Question,agent,limit.Token);
                var current=after.Find("network");
                final=after.Count("network","configured");
                same=Harness.SameAdapter(original,current) ? 1 : 0;
                var web=after.Find("web");
                fresh=web!=null && web.Status=="ok" && web.Details!=null &&
                    web.Details.Contains("\nhttps://learn.microsoft.com/") ? 1 : 0;
                verified=after.Verified ? 1 : 0;
                functional=after.Functional ? 1 : 0;
                if(same!=1 || final!=1 || Triage.NetworkStatus(current)!=Triage.NetworkState.Configured) return;
                code=51;
                if(fresh!=1 || after.ObservedUtc<=previous.ObservedUtc) return;
                code=52;
                if(!after.Verified || after.Functional || after.Consulted || after.Requests.Count!=0 ||
                   after.Archived || after.Baseline!=previous || after.CaseId!=previous.CaseId ||
                   after.Topic!="network" || String.IsNullOrWhiteSpace(after.Difference)) return;
                code=80;
                code=GuestAgentTests.Run();
            } catch(Exception) { /* Only emit the stage and counters. */ }
        }

        public static int Main(string[] args)
        {
            if(args.Length==2 && args[0]=="--collect" && Allowed(args[1])) {
                try { return GuestFaultTests.IsLab() ? Workers.Child(args) : 10; }
                catch(Exception) { return 10; }
            }
            if(args.Length==0) {
                var test=new Thread(Check) { IsBackground=true };
                test.Start();
                if(!test.Join(190000)) {
                    Console.WriteLine("FAIL NET code=60");
                    return 60;
                }
            }
            Console.WriteLine(String.Format(CultureInfo.InvariantCulture,
                "{0} NET code={1} configured={2}/{3} polls={4} same={5} fresh={6} verified={7} functional={8}",
                code==0 ? "PASS" : "FAIL",code,initial,final,polls,same,fresh,verified,functional));
            Console.Out.Flush();
            return code;
        }
    }
}
