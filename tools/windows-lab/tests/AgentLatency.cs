using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;

namespace KernAid.Portable
{
    // One fixed work order. Exercise real topic merging, disclosure, routing,
    // specialists, ledger, response validation and review. No UI, provider,
    // host collectors, web lookups or maintenance operations are invoked.
    internal static class AgentLatency
    {
        const string Question="La stampante non stampa e la ricerca di Windows non funziona. Controlla entrambi i problemi.";
        static readonly string[] Topics={"print","performance"};

        static void Require(bool ok,string reason)
        {
            if(!ok)throw new InvalidOperationException(reason);
        }

        static void Wait(int delay,CancellationToken cancel)
        {
            if(cancel.WaitHandle.WaitOne(delay))cancel.ThrowIfCancellationRequested();
        }

        sealed class TopicProbe
        {
            readonly int delay;
            readonly string topic, citation, services;
            int specialists, plans, answers, immediate, selected, unexpected;

            internal TopicProbe(string name,string facts,int milliseconds)
            {
                topic=name;services=facts;delay=milliseconds;
                citation=name=="print" ? "services.spooler_running=0" : "services.wsearch_running=0";
            }

            Evidence Collect(string id,bool online,CancellationToken cancel)
            {
                cancel.ThrowIfCancellationRequested();
                if(online)Interlocked.Increment(ref unexpected);
                string facts;
                switch(id) {
                    case "services": facts=services;break;
                    case "system": facts="os=windows build=26100 os64=1 logical_cpu=8 ram_mib=8192 uptime_h=24";break;
                    case "physical": facts="disks=1 health_warning=0 unhealthy=0 health_unknown=0 counters=1 uncorrected_disks=0 complete=1";break;
                    case "printing": facts="complete=1 jobs=0";break;
                    case "network": facts="interfaces=2 up=1 addressed=1 gateway=1 dns=1 configured=1 unknown=0";break;
                    case "devices": facts="present=150 faults=0 missing_drivers=0 disabled=0 complete=1 unknown=0";break;
                    case "storage": facts="volumes=1 low=0 unknown=0 system_free_mib=51200 system_free_pct=25";break;
                    case "events": facts="days=7 logs=2 complete=1 critical=0 errors=0 unexpected_power=0 whea=0 app_errors=0";break;
                    case "performance": facts="cpu_pct=5 ram_used_pct=30";break;
                    case "reliability": facts="days=7 records=0";break;
                    case "boot_history": facts="boots=2";break;
                    default: Interlocked.Increment(ref unexpected);return Evidence.Missing(id,"Dato sintetico assente");
                }
                return new Evidence(id,"info","Misura sintetica","LOCAL_ONLY",facts);
            }

            string Ask(string payload,CancellationToken cancel)
            {
                var json=Wire.Json();
                var doc=(Dictionary<string,object>)json.DeserializeObject(payload);
                Require(!payload.Contains("LOCAL_ONLY") && (string)doc["topic"]==topic,"Invalid projection");
                Wait(delay,cancel);
                if(doc.ContainsKey("specialist")) {
                    Interlocked.Increment(ref specialists);
                    return "{\"tools\":[]}";
                }
                if(((object[])doc["available"]).Length>0 && !(bool)doc["can_conclude"]) {
                    plans++;
                    return "{\"tools\":[]}";
                }
                answers++;
                if((bool)doc["can_conclude"])immediate++;
                var menu=((object[])doc["checks"]).Cast<Dictionary<string,object>>().ToArray();
                if(menu.Length>0) {
                    var item=menu.FirstOrDefault(x=>(string)x["fact"]==citation) ?? menu[0];
                    selected++;
                    return json.Serialize(new { checks=new[]{(string)item["id"]} });
                }
                // P80 needs a baseline performance observation in addition to
                // the Search service citation when the menu is unavailable.
                var proof=new List<string>{citation};
                if(!((object[])doc["primary"]).Contains("services"))proof.Add("storage.system_free_pct=25");
                return json.Serialize(new {proof=proof.ToArray(),hypothesis="Servizio fermo, causa da verificare.",
                    next="Controlla lo stato del servizio.",verify="Ripeti la misura e la prova funzionale."});
            }

            internal int Calls { get {return specialists+plans+answers;} }

            internal object Run(WorkOrder order,CancellationToken cancel)
            {
                var agent=new Agent { Web=false,Online=false,RepeatTopic=topic,Team=true,CurrentQuestionOnly=true,
                    Investigation=true,Collect=Collect,Ask=Ask,Approve=s=>order.Review(s,null,Sharing.Automatic) };
                var result=agent.Run(order.Question,null,cancel);
                Require(unexpected==0 && result.Topic==topic,topic+" unexpected collector or scope");
                Require(result.Consulted && result.Validation.Count==0 && answers==1,topic+" invalid model round");
                Require(result.Citations.Contains(citation),topic+" missing direct service citation");
                Require(!result.Verified && !result.Functional && result.Receipt=="" && result.ExecutionLog=="",
                    topic+" diagnosis incorrectly reported a repair");
                return new {topic=topic,specialists=specialists,plans=plans,answers=answers,
                    immediate=immediate,menu=selected,citation=citation,calls=Calls};
            }
        }

        static object Measure(bool printClean,bool searchClean,int delay)
        {
            using(var limit=new CancellationTokenSource(10000)) {
                var timer=Stopwatch.StartNew();
                var order=new WorkOrder(Question,WorkMode.Automatic,"",false);
                Require(order.Topics.SequenceEqual(Topics),"Unexpected local scopes");
                Require(order.Review(order.Question,null,Sharing.Automatic),"Routing unavailable");
                // Single stubbed PlanWork request, separate from Agent.Ask.
                Wait(delay,limit.Token);
                order.Adopt(WorkProposal.Parse(Wire.Json().Serialize(new {topics=Topics,copy="none",
                    extensions=new string[0],application="",clarification=""})));
                Require(order.Topics.SequenceEqual(Topics),"Unexpected adopted scopes");
                string facts="spooler_running=0"+(printClean?" spooler_clean=1":"")+" spooler_failed=0"+
                    " wsearch_running=0"+(searchClean?" wsearch_clean=1":"")+" wsearch_failed=0";
                var probes=order.Topics.Select(t=>new TopicProbe(t,facts,delay)).ToArray();
                var rounds=probes.Select(p=>p.Run(order,limit.Token)).ToArray();
                timer.Stop();
                return new {elapsedMs=timer.ElapsedMilliseconds,planner=1,calls=1+probes.Sum(p=>p.Calls),rounds=rounds};
            }
        }

        static int Main(string[] args)
        {
            try { return Benchmark(args); }
            catch(Exception e) {
                Console.Error.WriteLine(e);
                return 1;
            }
        }

        static int Benchmark(string[] args)
        {
            int iterations=Int32.Parse(args[0]),delay=Int32.Parse(args[1]);
            Require(iterations>=1 && iterations<=9 && delay>=10 && delay<=500,"Invalid benchmark settings");
            var cases=new[]{new {name="complete",print=true,search=true},new {name="mixed",print=true,search=false},
                new {name="incomplete",print=false,search=false}};
            foreach(var item in cases)Measure(item.print,item.search,0);
            for(int i=1;i<=iterations;i++)
                foreach(var item in cases)Console.WriteLine(Wire.Json().Serialize(new {
                    scenario=item.name,iteration=i,delayMs=delay,result=Measure(item.print,item.search,delay)}));
            return 0;
        }
    }
}
