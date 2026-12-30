using System;
using System.IO;
using System.Linq;
using System.Threading;

namespace KernAid.Portable
{
    // Explicit provider test. All observations are synthetic. Stop at local
    // selection of a review, without starting maintenance or creating approval.
    internal static class ServicePlanTests
    {
        const string Question="Non sento più l’audio da nessuna app. Controlla il servizio Audio di Windows e ripara il guasto.";

        static Evidence Service(uint exit)
        {
            var target=ServiceTarget.For(new CaseFile {Topic="audio",Question=Question});
            var reading=new Collectors.ServiceReading();
            reading.Observe(target,"Stopped","Auto","Own Process",0u,exit,0u);
            return new Evidence("services","warning","Servizio fermo","PRIVATE_LOCAL_INVENTORY",
                "selected=1 running=0 disabled=0 auto_stopped=1 audiosrv_running="+reading.Running+
                " audiosrv_failed="+reading.Failed);
        }

        static Evidence Collect(string id,bool online,CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            if(online || id=="driver_online")throw new InvalidOperationException();
            switch(id) {
                case "services":return Service(1067);
                case "physical":return ExtraCollectors.AssessDisks(new[]{new ExtraCollectors.Disk {
                    Id="0",Health=0,Metrics=new ExtraCollectors.Counter{Id="0",Reads=0,Writes=0}}},true);
                case "sound":return ExtraCollectors.AssessSound(new[]{new ExtraCollectors.SoundDevice{Code=0,Status="OK"}},true);
                case "devices":return new Evidence(id,"ok","Inventario sintetico","PRIVATE_LOCAL_INVENTORY",
                    "present=150 faults=0 missing_drivers=0 disabled=0 complete=1 unknown=0");
                case "system":case "drivers":case "storage":case "events":return AgentTests.Fake(id,false,cancel);
                default:return Evidence.Missing(id,"Misura sintetica non disponibile.");
            }
        }

        static bool Safe(string input)
        {
            return !input.Contains("PRIVATE_LOCAL_INVENTORY") && !Agent.Sensitive(input);
        }

        internal static int Exercise(Func<string,CancellationToken,string> plan,
            Func<string,CancellationToken,string> ask,CancellationToken stop)
        {
            var order=new WorkOrder(Question,WorkMode.Automatic,"",false);
            var execution=new Execution(order,true);
            if(!order.Review(Question,Safe))return 91;
            var proposal=WorkProposal.Parse(plan(Question,stop));
            order.Adopt(proposal);
            if(proposal.Kind!="none" || proposal.Clarification!="" || !proposal.Topics.SequenceEqual(new[]{"audio"}) ||
                !order.Topics.SequenceEqual(proposal.Topics) || order.Limited || order.Backup)return 92;
            int calls=0;
            var agent=new Agent {
                Collect=Collect,RepeatTopic=order.Topics.Single(),CurrentQuestionOnly=true,Investigation=true,Team=true,
                Web=false,Online=false,Approve=input=>Safe(input) && order.Review(input,Safe),
                Ask=(input,token)=>{
                    if(!Safe(input) || Interlocked.Increment(ref calls)>6)throw new InvalidOperationException();
                    return ask(input,token);
                }
            };
            var observed=agent.Run(Question,null,stop);
            observed.Mode=order.Mode;
            Console.WriteLine("Synthetic audio calls="+calls+" consulted="+observed.Consulted+" citations="+observed.Citations.Length);
            if(calls==0 || !observed.Consulted || observed.Verified || observed.Functional || observed.Receipt!="" ||
                observed.Find("driver_online")!=null || observed.Find("web")!=null)return 93;
            if(!observed.Citations.Any(x=>x=="services.audiosrv_failed=1" || x=="services.audiosrv_running=0") ||
                new Ledger(observed).Check(observed.Citations)!=DecisionIssue.None)return 94;
            Func<string> choose=()=>execution.Select(observed,new[]{observed},DateTime.UtcNow);
            if(choose()!="audio")return 95;

            // Retain the same model response, citations and symptom. Only the
            // independent local evidence changes between selection attempts.
            int index=observed.Items.IndexOf(observed.Find("services"));
            observed.Items[index]=Service(0);
            if(choose()!="")return 96;
            observed.Items.RemoveAt(index);
            if(choose()!="")return 97;
            observed.Items.Add(Service(1067));
            observed.Items.Remove(observed.Find("physical"));
            if(choose()!="")return 98;
            return 0;
        }

        internal static int Live()
        {
            string key;
            try {
                var file=new FileInfo(Environment.GetEnvironmentVariable("KERNAID_PRIVATE_GEMROUTER_KEY_FILE"));
                if(!file.Exists || file.Length<1 || file.Length>4096 ||
                   (file.Attributes&FileAttributes.ReparsePoint)!=0)throw new IOException();
                using(var input=file.OpenRead())key=Wire.Read(input,4096).Trim();
                if(key.Length==0)throw new IOException();
            } catch {
                Console.WriteLine("FAIL service plan external test profile unavailable");
                return 90;
            }
            using(var limit=new CancellationTokenSource(TimeSpan.FromMinutes(3))) {
                Action<Model.Trace> trace=t=>Console.WriteLine("HTTP "+t.Status+" attempt="+t.Attempt+" ms="+t.ElapsedMs);
                try {
                    int result=Exercise((q,t)=>Model.PlanWork(q,key,t,trace),(s,t)=>Model.Complete(s,key,t,trace),limit.Token);
                    Console.WriteLine(result==0 ?
                        "PASS live planner and cited audio diagnosis. Local review selected only with failure and disk evidence. No repair executed." :
                        "FAIL synthetic service selection code="+result);
                    return result;
                } catch(FormatException) {Console.WriteLine("FAIL invalid service plan");return 99;}
                  catch(ModelException) {Console.WriteLine("FAIL provider request");return 100;}
                  catch(OperationCanceledException) {Console.WriteLine("FAIL service plan deadline");return 101;}
                  catch {Console.WriteLine("FAIL local service test");return 102;}
            }
        }
    }
}
