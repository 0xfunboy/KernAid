using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading;

namespace KernAid.Portable
{
    internal static class HarnessTests
    {
        static void Test(bool ok,string name)
        {
            if(!ok)throw new Exception("Harness · "+name);
        }
        static Evidence Net(bool up,char id)
        {
            return new Evidence("network",up?"info":"warning","rete","RIGHE_PRIVATE",
                "interfaces=1 "+(up?"up=1 addressed=1 gateway=1 dns=1 configured=1":"up=0 addressed=0 gateway=0 dns=0 configured=0")+" unknown=0")
                {LocalState=new string(id,64)};
        }
        static CaseFile Pnp(CaseFile prior,int code,string instance)
        {
            var c=new CaseFile { Topic="drivers",Scope="",ObservedUtc=DateTime.UtcNow.AddSeconds(prior==null?-2:-1) };
            if(prior!=null)c.CaseId=prior.CaseId;
            int faults=code==0?0:1;
            c.Items.Add(new Evidence("devices","info","","","complete=1 present=1 disabled=0 unknown=0 faults="+faults));
            c.Items.Add(new Evidence("drivers","info","","","complete=1 drivers=1"));
            c.Items.Add(new Evidence("driver_cache","info","","","source=cache result=complete offers=0 pnp_complete=1 pnp_present=1 pnp_disabled=0 pnp_faults="+faults) {
                LocalState=DriverDiagnosis.Encode(new[]{new DriverDiagnosis.Row(instance,new[]{"TEST"},code,true)}) });
            Harness.Review(c,prior);
            return c;
        }
        static CaseFile DriverScan(CaseFile prior,int network,int display,bool consult=false)
        {
            int faults=network+display;
            var agent=new Agent { Collect=(id,online,cancel)=>{
                if(id=="devices")return new Evidence(id,faults>0?"warning":"ok","","",
                    "complete=1 present=2 disabled=0 unknown=0 faults="+faults+
                    " class_network=1 class_display=1 fault_network="+network+" fault_display="+display+
                    (network==1?" cm10=1":"")+(display==1?" cm43=1":""));
                if(id=="drivers")return new Evidence(id,"info","","","complete=1 drivers=2 class_network=1 class_display=1");
                if(id=="driver_cache" || id=="pnp")return new Evidence(id,"info","","",
                    (id=="driver_cache"?"source=cache result=complete offers=0 ":"")+"pnp_complete=1 pnp_present=2 pnp_disabled=0 pnp_faults="+faults) {
                    LocalState=DriverDiagnosis.Encode(new[] {
                        new DriverDiagnosis.Row("NIC",new[]{"TEST_NET"},network*10,true),
                        new DriverDiagnosis.Row("GPU",new[]{"TEST_VIDEO"},display*43,true)}) };
                return Evidence.Missing(id,"Assente");
            }};
            if(consult) {
                int calls=0;
                agent.Approve=s=>true;
                agent.Ask=(s,ct)=>++calls==1 ? "{\"tools\":[]}" : "{\"checks\":[\"hardware\"]}";
            }
            if(prior!=null)prior.ObservedUtc=DateTime.UtcNow.AddSeconds(-10);
            return agent.Run(prior==null?"Controlla i driver della scheda di rete":"Ricontrolla",prior,CancellationToken.None);
        }
        static void DriverScope()
        {
            var video=DriverScan(null,0,1);
            var unrelated=DriverScan(video,0,0);
            Test(video.Scope=="network" && unrelated.Scope=="network" && unrelated.Baseline==null &&
                !unrelated.Verified && !Harness.Confirm(unrelated,unrelated,DateTime.UtcNow),
                "display recovery cannot confirm a network driver repair");
            var assisted=DriverScan(null,0,1,true);
            Test(assisted.Consulted && assisted.Citations.Contains("devices.cm43=1") &&
                assisted.Reply.StartsWith(Triage.DriverClassAdvice(video),StringComparison.Ordinal) &&
                Harness.TargetFaults(assisted)==0 && !DriverScan(assisted,0,0).Verified,
                "assisted and local diagnosis retain the requested class despite an unrelated device error");
            var broken=DriverScan(null,1,0);
            var good=DriverScan(broken,0,0);
            Test(good.Baseline==broken && good.Verified && !good.Functional,"same requested class and PnP identity");
            var incompleteStart=DriverScan(null,1,0);
            incompleteStart.Find("devices").SafeFacts=incompleteStart.Find("devices").SafeFacts.Replace("fault_network=1","");
            Test(DriverScan(incompleteStart,0,0).Baseline==null,"missing target evidence cannot establish a fault");
            var devices=good.Find("devices");
            string facts=devices.SafeFacts;
            foreach(string incomplete in new[]{facts.Replace("fault_network=0",""), facts.Replace("fault_network=0","fault_network=1"),
                facts.Replace("class_network=1","class_network=0"),facts.Replace("class_network=1","class_network=2")}) {
                devices.SafeFacts=incomplete;
                Harness.Review(good,broken);
                Test(!good.Verified && !Harness.Confirm(good,good,DateTime.UtcNow),"missing or inconsistent target class");
            }
            devices.SafeFacts=facts;
            good.Find("drivers").SafeFacts="complete=1 drivers=1 class_display=1 class_network=0";
            Harness.Review(good,broken);
            Test(!good.Verified,"target class missing from final driver inventory");
            Console.WriteLine("PASS harness · driver verification requires a measured fault and recovery in the requested class");
        }
        static void Teams()
        {
            int calls=0,approvals=0,reads=0;
            using(var barrier=new CountdownEvent(2)) {
                var agent=new Agent { Investigation=true,Team=true,
                    Collect=(id,online,cancel)=>{
                        if(id=="network")return Net(false,'e');
                        if(id=="events") {
                            Interlocked.Increment(ref reads);
                            return new Evidence(id,"info","Test","PRIVATE_LOCAL","complete=1 critical=0");
                        }
                        if(id=="driver_online" || id=="drivers")throw new InvalidOperationException();
                        return Evidence.Missing(id,"Assente");
                    },
                    Approve=s=>{
                        Test(!s.Contains(new string('e',64)) && !s.Contains("PRIVATE_LOCAL"),"pseudonym under consent");
                        approvals++;
                        if(approvals==1)Test(s.Contains("Specialista · network") && s.Contains("Specialista · drivers"),"preview roles");
                        return true;
                    },
                    Ask=(s,ct)=>{
                        Interlocked.Increment(ref calls);
                        var doc=(System.Collections.Generic.Dictionary<string,object>)Wire.Json().DeserializeObject(s);
                        if(doc.ContainsKey("specialist")) {
                            barrier.Signal();
                            if(!barrier.Wait(5000,ct))throw new Exception("specialists were not parallel");
                            if((string)doc["specialist"]=="network")return "{\"tools\":[\"events\"]}";
                            return "{\"tools\":[\"driver_online\"]}";
                        }
                        Test(s.Contains("events.critical=0") && !s.Contains("PRIVATE_LOCAL"),"coordinator sees validated results");
                        if(((object[])doc["available"]).Length>0)return "{\"tools\":[]}";
                        return "{\"proof\":[\"network.up=0\"],\"hypothesis\":\"Test\",\"next\":\"Test\",\"verify\":\"Test\"}";
                    }};
                var report=agent.Run("Rete",null,CancellationToken.None);
                Test(calls==4 && reads==1 && approvals==2 && report.Find("driver_online")==null && report.Consulted &&
                    report.Validation.Count==1 && report.Activity.Count(x=>x.StartsWith("Specialista"))==2,"parallel planning, independent permissions");
                agent.Approve=s=>false;
                Test(!agent.Run("Rete",report,CancellationToken.None).Consulted && calls==4,"no team without consent");
            }
            Test(MaintenanceLink.Result(0)=="" && MaintenanceLink.Result(1)=="" && MaintenanceLink.Result(-1)=="" &&
                MaintenanceLink.Result(71)=="Applied" && MaintenanceLink.Result(72)=="Restored" && MaintenanceLink.Result(73)=="Conflict" &&
                MaintenanceLink.Result(74)=="Pending" && MaintenanceLink.Result(75)=="Failed" &&
                MaintenanceLink.Result(76)=="StopObserved1061" && MaintenanceLink.Result(77)=="","maintenance status only");
            Console.WriteLine("PASS specialists · simultaneous read-only plans, separate scopes, explicit disclosure and one local decision");
        }
        static Dictionary<string,object> Request(string text)
        {
            return (Dictionary<string,object>)Wire.Json().DeserializeObject(text);
        }

        static void Coordinator()
        {
            const string ranked="{\"checks\":[\"hardware\"]}";
            const string linked="{\"proof\":[\"network.configured=1\"],\"hypothesis\":\"Configurazione locale\",\"next\":\"Prova il servizio\",\"verify\":\"Ripeti\"}";
            int calls=0;
            int result=GuestAgentTests.Cases((s,ct)=>{
                var doc=Request(s);
                Test(!doc.ContainsKey("specialist") && (bool)doc["can_conclude"] &&
                    ((object[])doc["available"]).Length>0 && !s.Contains("PRIVATE_LOCAL_INVENTORY"),"coordinator projection");
                var body=Request(Encoding.UTF8.GetString(Model.Body(s)));
                var system=(Dictionary<string,object>)((object[])body["messages"])[0];
                string instruction=(string)system["content"];
                Test(instruction.Contains("tools") && !instruction.Contains((string)doc["question"]) &&
                    instruction.Contains(((object[])doc["checks"]).Length>0 ? "menu checks" : "network.configured"),
                    "strict final response or another observation, question stays in user data");
                Interlocked.Increment(ref calls);
                if((string)doc["topic"]=="performance")return "{\"checks\":[\"cpu_processes\"]}";
                return (string)doc["topic"]=="drivers" ? ranked : linked;
            },CancellationToken.None);
            Test(result==0 && calls==3,"three complete cited cases in three turns");

            var sample=new Agent {Collect=AgentTests.Fake}.Run("Verifica le periferiche.",null,CancellationToken.None);
            var ledger=new Ledger(sample);
            foreach(var bad in new[]{"{\"tools\":[\"driver_online\"]}","{\"tools\":[\"devices\"]}",
                "{\"tools\":[\"updates\"],\"checks\":[\"hardware\"]}","{\"checks\":[\"other\"]}",linked}) {
                bool refused=false;
                try {Decision.Parse(bad,Triage.Remaining(sample),ledger,true);}catch(ModelException){refused=true;}
                Test(refused,"combined response cannot broaden the tool list or bypass menu citations");
            }
            int reviews=0;
            calls=0;
            var agent=new Agent {Investigation=true,Team=true,Collect=AgentTests.Fake,
                Approve=s=>{reviews++;return true;},Ask=(s,ct)=>{
                    var doc=Request(s);
                    Test((bool)doc["can_conclude"] && !s.Contains("PRIVATE_LOCAL_INVENTORY"),"current sanitized observations");
                    if(++calls==1)return "{\"tools\":[\"updates\"]}";
                    Test(s.Contains("updates.failed=1") && !((object[])doc["available"]).Contains("updates"),
                        "fresh evidence removes completed reader");
                    return "{\"checks\":[\"timeline\"]}";
                }};
            const string device="Risulta un errore tra le periferiche collegate.";
            var report=agent.Run(device,null,CancellationToken.None);
            Test(calls==2 && reviews==2 && report.Consulted && report.Citations.Contains("updates.failed=1") &&
                report.Citations.Contains("devices.faults=1"),"additional local check can change the ranking with renewed review");
            calls=reviews=0;
            agent.Approve=s=>++reviews==1;
            report=agent.Run(device,null,CancellationToken.None);
            Test(calls==1 && reviews==2 && !report.Consulted && report.Find("updates")!=null &&
                report.Citations.Length==0,"new reading stays local on declined review");

            calls=reviews=0;
            agent.Approve=s=>{reviews++;return true;};
            agent.Ask=(s,ct)=>{
                if(++calls==1)return linked.Replace("network.configured=1","network.configured=99");
                var doc=Request(s);
                Test(!(bool)doc["can_conclude"] && ((object[])doc["available"]).Length==0 &&
                    (string)doc["retry_reason"]=="UnknownFact" && !s.Contains("network.configured=99"),
                    "invalid citation correction cannot solicit another tool or echo the reply");
                return linked;
            };
            report=agent.Run("Controlla il collegamento Wi-Fi.",null,CancellationToken.None);
            Test(calls==2 && reviews==1 && report.Validation.Count==1 && report.Consulted &&
                report.Citations.SequenceEqual(new[]{"network.configured=1"}) && !report.Verified,
                "configured link still requires an exact local citation and an independent functional check");
            calls=0;
            agent.Ask=(s,ct)=>{calls++;throw new ModelException("Offline");};
            report=agent.Run(device,null,CancellationToken.None);
            Test(calls==1 && !report.Consulted && report.Citations.Length==0 && report.Reply==Triage.Local(report),
                "failed transport retains the local assessment without another logical request");
            using(var cancel=new CancellationTokenSource()) {
                bool stopped=false;
                calls=0;
                agent.Ask=(s,ct)=>{calls++;cancel.Cancel();return ranked;};
                try {agent.Run(device,null,cancel.Token);}catch(OperationCanceledException){stopped=true;}
                Test(stopped && calls==1,"discard a late ranked result on operator cancellation");
            }
            Console.WriteLine("PASS coordinator · immediate cited diagnoses, optional reads, renewed disclosure, strict retries and cancellation");
        }

        static void Deadlines()
        {
            long time=0;
            var budget=new ProviderBudget(90000,20000,()=>time);
            var none=CancellationToken.None;
            bool expired=false;
            try {
                budget.Call((s,t)=>{time+=20001;return "late";},"",none,true);
            } catch(ModelException) {expired=true;}
            Test(expired,"late specialist answer discarded");
            time+=200000; // operator reviews local evidence
            string value=budget.Call((s,t)=>{
                time+=3000;
                var inner=budget.Call((q,c)=>{time+=12000;return "parallel";},"",none,true);
                time+=2000;
                return inner;
            },"",none,true);
            Test(value=="parallel" && budget.Call((s,t)=>{time+=52998;return "accepted";},"",none,false)=="accepted",
                "overlap counted once, operator delay excluded");
            expired=false;
            try {budget.Call((s,t)=>{time++;return "late";},"",none,false);}
            catch(ModelException) {expired=true;}
            Test(expired,"total deadline at exactly 90 seconds");
            expired=false;
            try {budget.Call((s,t)=>{throw new InvalidOperationException("request after expiration");},"",none,false);}
            catch(ModelException) {expired=true;}
            Test(expired,"expired budget prevents a fresh request");
            expired=false;
            try {
                new ProviderBudget(150,80).Call((s,t)=>{
                    Test(t.WaitHandle.WaitOne(3000),"transport receives cancellation");
                    t.ThrowIfCancellationRequested(); return "";
                },"",none,true);
            } catch(ModelException){expired=true;}
            Test(expired,"deadline distinguished from operator cancellation");
            Console.WriteLine("PASS provider time budget, parallel overlap, transport cancellation and refused late responses");
        }
        public static void Run()
        {
            Deadlines();
            Teams();
            Coordinator();
            DriverScope();
            var failing=new Agent { Investigation=true, Team=true, Ask=(input,ct)=>{throw new InvalidOperationException();},
                Approve=input=>{throw new InvalidOperationException();}, Collect=(id,online,cancel)=>
                id=="physical" ? new Evidence("physical","warning","Errore","","disks=1 unhealthy=1 complete=0") :
                Evidence.Missing(id,"Assente") };
            var protect=failing.Run("PC molto lento",null,CancellationToken.None);
            Test(!protect.Verified && protect.MediaWarning && !protect.Consulted && protect.Outcome.Contains("dati"),
                "media warning prevents further investigation");
            Evidence state=Net(false,'a');
            var agent=new Agent { Investigation=true,Collect=(id,online,cancel)=> id=="network"?state:Evidence.Missing(id,"Assente") };
            var t=CancellationToken.None;
            var first=agent.Run("Rete",null,t);
            first.ObservedUtc=DateTime.UtcNow.AddSeconds(-10);
            state=Evidence.Missing("network","Riprovare");
            var gap=agent.Run("Rete",first,t);
            state=Net(true,'b');
            var other=agent.Run("Rete",gap,t);
            other.Items.Add(new Evidence("web","ok","Test","",""));
            Harness.Review(other,gap);
            Test(gap.Baseline==first && !gap.Verified && !other.Verified && !other.Difference.Contains("ripristinato"),"adapter change");
            state=Net(true,'a');
            var back=agent.Run("Rete",other,t);
            Test(!back.Verified && back.Baseline==first && back.CaseId==first.CaseId,"preserve the first fault");
            back.Items.Add(new Evidence("web","info","","",""));
            Harness.Review(back,other);
            Test(!back.Verified,"cached reachability");
            back.Find("web").Status="ok";
            Harness.Review(back,other);
            Test(back.Verified && !back.Functional && !Harness.Confirm(back,other,DateTime.UtcNow) &&
                !Harness.Confirm(back,back,DateTime.UtcNow.AddHours(1)),"independent review");
            back.Archived=true;
            Test(!Harness.Confirm(back,back,DateTime.UtcNow),"archive cannot attest");
            back.Archived=false;
            Test(Harness.Confirm(back,back,DateTime.UtcNow) && !Harness.Confirm(back,back,DateTime.UtcNow) &&
                agent.Run("Rete",back,t).Baseline==null,"close once");
            int calls=0;
            agent.Approve=s=>true;
            agent.Ask=(s,ct)=>{
                Test(!s.Contains(new string('a',64)) && !s.Contains("RIGHE_PRIVATE"),"local state projection");
                if(++calls<=2)return "{\"tools\":[\"network\"]}";
                return "{\"proof\":[\"network.configured=1\"],\"hypothesis\":\"Prova\",\"next\":\"Misura\",\"verify\":\"Ripeti\"}";
            };
            var reviewed=agent.Run("Rete",null,t);
            Test(calls==3 && reviewed.Consulted && reviewed.Validation.Count==2 && !reviewed.Verified,"stalled planner");
            using(var cancel=new CancellationTokenSource()) {
                agent.Ask=(s,ct)=>{cancel.Cancel();return "{\"tools\":[]}";};
                bool stopped=false;
                try {agent.Run("Rete",null,cancel.Token);}catch(OperationCanceledException){stopped=true;}
                Test(stopped,"cancellation wins");
            }
            var faulty=Pnp(null,28,"A");
            var good=Pnp(faulty,0,"A");
            Test(!faulty.Verified && good.Verified && !good.Functional && !Pnp(faulty,0,"B").Verified,"PnP identity");
            good.Find("devices").SafeFacts="complete=1 present=1 disabled=0 unknown=1 faults=0";
            Harness.Review(good,faulty);
            Test(!good.Verified,"reject uncorroborated device evidence");
            Console.WriteLine("PASS harness · fault retention, independent review, stale results, cancellation and repeated tool requests");
        }
    }
}
