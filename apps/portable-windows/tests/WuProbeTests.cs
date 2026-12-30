using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace KernAid.Portable
{
    // Deliberately never invokes WUA or starts a host probe.
    internal static class WuProbeTests
    {
        static void Require(bool ok,string what)
        {
            if(!ok)throw new Exception("WUA probe: "+what);
        }
        sealed class CountOnly
        {
            public int Count { get; set; }
        }
        sealed class Result
        {
            public int ResultCode { get; set; }
            public CountOnly Warnings { get; set; }
            public CountOnly Updates { get; set; }
        }
        sealed class Searcher
        {
            bool online,automatic=true;
            public bool ForceOffline,ForceUpgrade,Fail;
            public int Calls;
            public string Criteria;
            public bool Online { get{return online && !ForceOffline;} set{online=value;} }
            public bool CanAutomaticallyUpgradeService { get{return automatic || ForceUpgrade;} set{automatic=value;} }
            public Result Answer=new Result { ResultCode=2,Warnings=new CountOnly(),Updates=new CountOnly() };
            public Result Search(string criteria)
            {
                ++Calls;
                Criteria=criteria;
                if(Fail)throw new COMException(@"C:\private\site\name",unchecked((int)0x8024402C));
                return Answer;
            }
        }
        static bool Accepts(string ticket)
        {
            using(var input=new MemoryStream(Encoding.ASCII.GetBytes(ticket)))return Workers.VerifyProbeTicket(input);
        }
        static Evidence Failed(Searcher s)
        {
            var result=DriverOffers.Probe(s);
            Require(result.Id=="wu_probe" && !result.Usable && !result.Comparable &&
                result.SafeFacts=="source=online result=unavailable","untrusted failure reported as success");
            return result;
        }
        public static void Run()
        {
            Require(!Workers.HostTool("wu_probe") && !Workers.Titles.ContainsKey("wu_probe") &&
                Workers.TimeoutFor("wu_probe")==60000,"must remain a bounded local action");
            Require(Workers.Child(new[]{"--collect","wu_probe","approved"})==2 &&
                Workers.Child(new[]{"--collect","wu_probe "})==2,"no argument injection");
            bool refused=false;
            try { Workers.Run("wu_probe",false,CancellationToken.None); }
            catch(InvalidOperationException) { refused=true; }
            Require(refused,"separate approval required");
            bool cancelled=false;
            try { Workers.Run("wu_probe",true,new CancellationToken(true)); }
            catch(OperationCanceledException) { cancelled=true; }
            Require(cancelled,"cancellation before worker start");
            const string ticket="KERNAID_WUA_SOFTWARE_SEARCH_APPROVED_V1";
            Require(Accepts(ticket),"software search ticket");
            foreach(var bad in new[]{"","WINDOWS_UPDATE_SEARCH_APPROVED","true",ticket+" ",ticket+"\n",ticket+ticket,
                ticket.Substring(1),ticket+"\0",ticket.ToLowerInvariant()})Require(!Accepts(bad),"invalid ticket");
            foreach(int count in new[]{0,1,478}) {
                var s=new Searcher();
                s.Answer.Updates.Count=count;
                var e=DriverOffers.Probe(s);
                Require(e.Id=="wu_probe" && e.Status=="ok" && e.Comparable &&
                    e.SafeFacts=="source=online result=complete offers="+count && e.Summary.Contains(count.ToString()),
                    "complete online count");
                Require(s.Calls==1 && s.Online && !s.CanAutomaticallyUpgradeService &&
                    s.Criteria=="Type='Software' AND IsInstalled=0 AND IsHidden=0","fixed software-only query");
            }
            foreach(var denied in new[]{new Searcher{ForceOffline=true},new Searcher{ForceUpgrade=true}}) {
                Failed(denied);
                Require(denied.Calls==0,"unchecked search mode");
            }
            foreach(int code in new[]{-1,0,1,3,4,5,6}) {
                var s=new Searcher();s.Answer.ResultCode=code;
                Failed(s);
            }
            var warnings=new Searcher();warnings.Answer.Warnings.Count=1;Failed(warnings);
            warnings.Answer.Warnings=null;Failed(warnings);
            var countError=new Searcher();countError.Answer.Updates.Count=-1;Failed(countError);
            countError.Answer.Updates=null;Failed(countError);
            var failed=Failed(new Searcher{Fail=true});
            Require(failed.Summary.Contains("0x8024402C") && !Wire.Json().Serialize(failed).Contains("private"),
                "safe COM HRESULT");
            Console.WriteLine("PASS separately approved online Windows Update probe, fake COM failures and count-only result");
        }
    }
}
