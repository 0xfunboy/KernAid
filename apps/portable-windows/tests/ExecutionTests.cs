using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace KernAid.Portable
{
    internal static class ExecutionTests
    {
        static void Check(bool success,string what)
        {
            if(!success)throw new Exception("Execution failed · "+what);
        }
        static CaseFile Read(string question,bool running=false,CaseFile prior=null,bool restored=false,string topic=null)
        {
            var agent=new Agent { RepeatTopic=topic, Collect=(id,online,cancel)=>{
                if(id=="index_query")return new Evidence(id,"ok","Indice di prova","","responded=1");
                if(id=="physical")return new Evidence(id,"info","","","disks=1 health_warning=0 unhealthy=0 health_unknown=0 complete=0");
                if(id=="services") {
#if KERNAID_CHAT_TRIAL
                    if(ServiceTarget.TrialRequested(question)) {
                        var r=new Collectors.ServiceReading();
                        r.Observe(ServiceTarget.Trial,running?"Running":"Stopped","Manual","Own Process",running?123u:0u,
                            running||restored?0u:1066u,running||restored?0u:7101u);
                        return new Evidence(id,"info","","","trial_running="+r.Running+" trial_failed="+r.Failed+
                            " trial_exit="+r.Exit+" trial_detail="+r.Detail);
                    }
#endif
                    var state=running?"1":"0";
                    var failed=running||restored?"0":"1";
                    return new Evidence(id,"info","","","audiosrv_running="+state+" audiosrv_failed="+failed+" stisvc_running="+state+
                        " stisvc_failed="+failed+" wsearch_running="+state+" wsearch_failed="+failed);
                }
                return AgentTests.Fake(id,online,cancel);
            }};
            var result=prior==null ? agent.Run(question,null,CancellationToken.None) : agent.Measure(question,prior,CancellationToken.None);
            result.Mode=WorkMode.Automatic;
            if(prior==null)result.ObservedUtc=result.ObservedUtc.AddSeconds(-1);
            return result;
        }
        static Execution Job(string text,bool fresh=true,WorkMode mode=WorkMode.Automatic)
        {
            return new Execution(new WorkOrder(text,mode,"",false),fresh);
        }
        static string Choice(Execution job,CaseFile c)
        {
            return job.Select(c,new[]{c},DateTime.UtcNow);
        }
        static string Reason(Execution job,CaseFile c,DateTime? instant=null)
        {
            var work=new[]{c};
            var now=instant??DateTime.UtcNow;
            string before=job.Select(c,work,now);
            string reason=job.Blocker(c,work,now);
            Check(job.Select(c,work,now)==before && (before=="" || reason==""),
                "explaining a decision never consumes it or contradicts an eligible review");
            return reason;
        }
        static void ServiceBlockers(string audio)
        {
            var job=Job(audio);
            var broken=Read(audio);
            Check(Reason(job,broken)=="" && Choice(job,broken)=="audio","eligible automatic repair");
            var messages=new HashSet<string>();
            messages.Add(Reason(job,broken,broken.ObservedUtc.AddMinutes(16)));
            messages.Add(Reason(job,Read(audio,true)));
            messages.Add(Reason(job,Read(audio,false,null,true)));
            var unknown=Read(audio);
            unknown.Items.Remove(unknown.Find("services"));
            messages.Add(Reason(job,unknown));
            broken.Items.Remove(broken.Find("physical"));
            messages.Add(Reason(job,broken));
            broken.Items.Add(new Evidence("physical","warning","","","disks=1 health_warning=1 unhealthy=0 health_unknown=0"));
            messages.Add(Reason(job,broken));
            Check(messages.Count==6 && messages.All(s=>s.Length>0),"separate causes for stale, running, ineligible stop, missing service and disk conditions");
            foreach(var text in new[]{"Solo diagnosi audio","Audio senza intervenire","Risolvi la lentezza","Controlla i driver","La stampante non stampa"})
                Check(Reason(Job(text),Read(text))=="","no refusal for a passive or unrelated question");
            Check(Reason(Job(audio,false),unknown)=="" && Reason(Job(audio,true,WorkMode.Assisted),unknown)=="" &&
                Reason(Job(audio,true,WorkMode.Diagnosis),unknown)=="","no cross-mode or repeat refusal");
        }
        static CaseFile AudioStopped(string text)
        {
            var sample=Read(text,false,null,true,"audio");
            var reading=new Collectors.ServiceReading();
            reading.Observe(ServiceTarget.For(sample),"Stopped","Auto","Own Process",0u,0u,0u);
            sample.Find("services").SafeFacts+=" audiosrv_clean="+reading.CleanStop;
            return sample;
        }
        static async Task AudioResume()
        {
            const string explicitAudio="Audio di Windows non funziona. Riattiva il servizio audio.";
            foreach(var text in new[]{explicitAudio,"Riattiva Audio di Windows.","L’audio non funziona, sistemalo!",
                "Ripara l’audio di Windows che non va.","Il servizio audio non risponde. Risolvi."}) {
                var test=AudioStopped(text);
                Check(Choice(Job(text),test)=="resume_audio" && Choice(Job(text,false),test)=="" &&
                    Choice(Job(text,true,WorkMode.Assisted),test)=="" && Choice(Job(text,true,WorkMode.Diagnosis),test)=="",
                    "fresh focused audio instruction required · "+text);
            }
            foreach(var text in new[]{"Audio di Windows non funziona.","Riattiva Audio di Windows?",
                "Non riattivare Audio di Windows.","L’audio non va, risolvi se puoi.",
                "Ho fermato apposta il servizio. Riattiva Audio di Windows.","«Riattiva Audio di Windows.»",
                "Riattiva Audio di Windows e la stampante.","Audio del browser non funziona. Risolvi.",
                "Riattiva Audio di Windows. Non fare modifiche.","L’audio non funziona, ripara il Wi-Fi."})
                Check(Choice(Job(text),AudioStopped(text))=="","passive or ambiguous audio request · "+text);
            var before=AudioStopped(explicitAudio);
            var target=ServiceTarget.For(before);
            foreach(var action in new Action<Collectors.ServiceReading>[] {
                r=>r.Observe(target,"Stopped","Auto","Share Process",0u,0u,0u),
                r=>r.Observe(target,"Stopped","Manual","Own Process",0u,0u,0u),
                r=>r.Observe(target,"Stopped","Auto","Own Process",94u,0u,0u),
                r=>r.Observe(target,"Stopped","Auto","Own Process",0u,0u,1u),
                r=>r.Observe(target,"Stopped","Auto","Own Process",0u,0u,null),
                r=>r.Observe(target,"Stopped","Auto","Own Process",0u,0,0u),
                r=>r.Observe(target,"Stopped","Auto","Own Process",0u,1066u,1u)}) {
                var reading=new Collectors.ServiceReading();action(reading);
                Check(reading.CleanStop!="1","strict automatic own process clean audio stop");
            }
            var missing=Read(explicitAudio,false,null,true);
            missing.Find("services").SafeFacts+=" wsearch_clean=1";
            Check(Choice(Job(explicitAudio),missing)=="" && MaintenanceLink.Decode("resume_audio",81071).Result=="" &&
                MaintenanceLink.Decode("resume_audio",84071).Result=="","cross-service evidence and receipts cannot be reused");
            var after=await Job(explicitAudio).Run(new[]{before},()=>true,
                (c,v)=>Task.FromResult(MaintenanceLink.Decode(v,85071)),c=>{
                    var measured=Read(explicitAudio,true,c);
                    measured.Items.Remove(measured.Find("sound"));
                    measured.Items.Add(ExtraCollectors.AssessSound(new ExtraCollectors.SoundDevice[0],true));
                    return Task.FromResult(measured);
                },u=>{},CancellationToken.None);
            Check(before.Receipt=="Applied" && after!=null && target.State(after)==1 && !after.Verified &&
                !Harness.Confirm(after,after,DateTime.UtcNow) && !after.Functional && Desktop.VerifiedStart(after,DateTime.UtcNow),
                "service restarted without device evidence remains open with rollback history");
            Console.WriteLine("PASS Audio resume, typed stop evidence, explicit intent, scoped receipt and missing playback device");
        }
        static Agent PairProbe(string topic,int printing,int searching,int jobs=0,bool indexResponded=true)
        {
            return new Agent {RepeatTopic=topic, CurrentQuestionOnly=true, Collect=(id,online,cancel)=>{
                if(id=="physical")return new Evidence(id,"info","","","disks=1 health_warning=0 unhealthy=0 health_unknown=0 complete=0");
                if(id=="services")return new Evidence(id,"info","","",
                    "spooler_running="+printing+" spooler_failed=0 spooler_clean="+(1-printing)+
                    " wsearch_running="+searching+" wsearch_failed=0 wsearch_clean="+(1-searching));
                if(id=="printing")return new Evidence(id,"info","","","complete=1 jobs="+jobs);
                if(id=="index_query")return new Evidence(id,"info","","","responded="+(indexResponded?1:0));
                return AgentTests.Fake(id,online,cancel);
            }};
        }

        static async Task PairTests()
        {
            const string symptoms="La stampante non stampa e la ricerca di Windows non funziona.";
            const string request=symptoms+" Risolvi entrambi i problemi.";
            foreach(var text in new[]{request,ServicePair.Draft,"Windows Search non va. Non riesco a stampare. Ripara tutto!",
                "Sistema entrambi i guasti. La stampa non funziona, WSearch non risponde.",
                "WSearch non trova i file e la stampante non va. Risolvi tutti e due."}) {
                var parsed=new WorkOrder(text,WorkMode.Automatic,"",false);
                Check(parsed.Topics.Length==2 && parsed.Topics.Contains("print") && parsed.Topics.Contains("performance") &&
                    Execution.RepairIntent(text,"resume_search") && Execution.RepairIntent(text,"resume_spooler"),
                    "two independently named symptoms with collective intent · "+text);
            }
            foreach(var text in new[]{symptoms,symptoms+" Controlla entrambi.",symptoms+" Ripara il Wi-Fi.",
                ServicePair.Draft+" Solo diagnosi.",ServicePair.Draft.TrimEnd('.')+"?","Non "+ServicePair.Draft,
                symptoms+" Non risolvere entrambi i problemi.",symptoms+" Risolvi entrambi i problemi?",
                "Lascia stare la ricerca. "+request,request+" Non avviare servizi.",request+" Annulla.",
                "Il tecnico dice «"+request+"»","La stampante non stampa e lo scanner non funziona. Risolvi entrambi.",
                "La stampa non va e la stampa non funziona. Risolvi entrambi.",
                "La stampante non va e la ricerca del browser non funziona. Risolvi tutto."})
                Check(!ServicePair.Requested(text) && !Execution.RepairIntent(text,"resume_search") &&
                    !Execution.RepairIntent(text,"resume_spooler"),"do not expand intent · "+text);

            var cancel=CancellationToken.None;
            string diagnosis=symptoms+" Controlla entrambi i problemi.";
            var readOnly=new WorkOrder(diagnosis,WorkMode.Automatic,"",false);
            foreach(string topic in readOnly.Topics) {
                var adviser=PairProbe(topic,0,0);
                adviser.Team=adviser.Investigation=true;
                adviser.Approve=input=>true;
                int requests=0;
                adviser.Ask=(input,token)=>{
                    requests++;
                    return "{\"checks\":[\"service_history\"]}";
                };
                var answer=adviser.Run(diagnosis,null,cancel);
                var service=ServiceTarget.For(answer);
                string prefix="services."+service.Key;
                Check(requests==1 && answer.Consulted && answer.Receipt=="" &&
                    new[]{prefix+"_running=0",prefix+"_clean=1",prefix+"_failed=0"}.All(answer.Citations.Contains),
                    topic+" · single cited review of a measured stop, no repair receipt");
                var measured=answer.Find("services");
                string initial=measured.SafeFacts;
                foreach(string invalid in new[]{initial.Replace(service.Key+"_clean=1",service.Key+"_clean=nd"),
                    initial.Replace(service.Key+"_failed=0",service.Key+"_failed=1"),
                    initial+" "+service.Key+"_running=1",initial.Replace(service.Key+"_running=0",service.Key+"_running=1")}) {
                    measured.SafeFacts=invalid;
                    Check(!new Ledger(answer).CanConclude(answer),topic+" · uncertain or conflicting service evidence requires investigation");
                }
                measured.SafeFacts=initial;
                answer.Find("physical").SafeFacts="disks=1 health_warning=0 unhealthy=0 health_unknown=1";
                Check(!new Ledger(answer).CanConclude(answer),topic+" · do not skip review if media health is unknown");
            }
            var queued=PairProbe("print",0,0,2).Run(diagnosis,null,cancel);
            Check(!new Ledger(queued).CanConclude(queued),"queued jobs require investigation even with a clean stop");
            foreach(var counters in new[]{new ExtraCollectors.PrintCounters{Jobs=2,Spooling=0},
                new ExtraCollectors.PrintCounters{Jobs=0,Spooling=1}}) {
                var partialQueue=ExtraCollectors.AssessPrinting(new[]{counters},true);
                queued.Items.Remove(queued.Find("printing"));
                queued.Items.Add(partialQueue);
                queued.Mode=WorkMode.Automatic;
                queued.Question=request;
                Check(!partialQueue.Comparable && !new Ledger(queued).CanConclude(queued) && Triage.HasQueuedWork(queued) &&
                    Triage.PrintJobs(queued)<0 && WorkOrder.View(queued,DateTime.UtcNow)=="",
                    "positive queue counters still matter when cumulative printer errors are unavailable");
            }
            var both=readOnly.Topics.Select(t=>PairProbe(t,0,0).Run(diagnosis,null,cancel)).ToArray();
            var last=both.Last();
            foreach(var c in both){c.CaseId=last.CaseId;c.Mode=readOnly.Mode;}
            var observed=DateTime.UtcNow;
            Check(ServicePair.Offer(both,last,observed) && ServicePair.Offer(both.Reverse().ToArray(),last,observed) &&
                both.All(c=>new Execution(readOnly,true).Select(c,both,observed)=="") &&
                !ServicePair.Offer(both,last,observed.AddMinutes(16)) &&
                !ServicePair.Offer(both.Take(1).ToArray(),last,observed),"two stopped services offer editable input only");
            foreach(var reason in new[]{"mode","case","baseline","receipt","ambiguous","permission","media","phase"}) {
                var test=readOnly.Topics.Select(t=>PairProbe(t,0,0).Run(diagnosis,null,cancel)).ToArray();
                foreach(var c in test){c.CaseId=last.CaseId;c.Mode=readOnly.Mode;}
                switch(reason) {
                    case "mode":test[0].Mode=WorkMode.Diagnosis;break;
                    case "case":test[0].CaseId="elsewhere";break;
                    case "baseline":test[0].Find("services").SafeFacts="spooler_clean=0";break;
                    case "receipt":test[1].Receipt="Applied";break;
                    case "ambiguous":foreach(var c in test)c.Question=symptoms+" Controlla anche il Wi-Fi.";break;
                    case "permission":foreach(var c in test)c.Question=symptoms+" Non intervenire.";break;
                    case "media":test[0].Items.Remove(test[0].Find("physical"));break;
                    case "phase":test[0].Remeasured=true;break;
                }
                Check(!ServicePair.Offer(test,test.Last(),DateTime.UtcNow),"pair suggestion guard · "+reason);
            }
            foreach(bool reversed in new[]{false,true}) {
                // Two synchronous mock callbacks can share a 15.625 ms clock
                // tick in Hyper-V. Model the sequence with explicit UTC times
                // in the past, keeping the real freshness and ordering checks.
                var start=DateTime.UtcNow.AddSeconds(-5);
                Func<CaseFile,int,CaseFile> at=(sample,step)=>{
                    sample.ObservedUtc=start.AddSeconds(step);
                    return sample;
                };
                var order=new WorkOrder(request,WorkMode.Automatic,"",false);
                if(reversed)order.Adopt(WorkProposal.Parse(Wire.Json().Serialize(new {topics=new[]{"performance","print"},
                    copy="none",extensions=new string[0],application="",clarification=""})));
                var batch=order.Topics.Select(t=>PairProbe(t,0,0).Run(request,null,cancel)).ToArray();
                foreach(var c in batch) {
                    c.CaseId=batch[0].CaseId;c.ObservedUtc=start;c.Mode=order.Mode;
                }
                int p=Array.FindIndex(batch,c=>c.Topic=="print"),s=1-p;
                var first=new Execution(order,true);
                var stopped=batch[p];
                Check(first.Select(stopped,batch,DateTime.UtcNow)=="resume_spooler" &&
                    first.Select(batch[s],batch,DateTime.UtcNow)=="" && !ServicePair.CanContinue(order,batch,stopped,DateTime.UtcNow),
                    "the provider cannot order service starts");
                var original=batch[s].Find("services").SafeFacts;
                batch[s].Find("services").SafeFacts=original.Replace("wsearch_clean=1","wsearch_clean=0");
                Check(first.Select(stopped,batch,DateTime.UtcNow)=="","conflicting snapshots");
                batch[s].Find("services").SafeFacts=original;
                int grants=0;
                var running=await first.Run(batch,()=>true,(c,v)=>{
                    Check(c==stopped && v=="resume_spooler" && first.CanCommit(c,batch,v,DateTime.UtcNow) &&
                        !first.CanCommit(c,batch,"resume_search",DateTime.UtcNow),"first scoped handoff");
                    grants++;
                    return Task.FromResult(MaintenanceLink.Decode(v,86071));
                },c=>Task.FromResult(at(PairProbe(c.Topic,1,0).Measure(request,c,cancel),1)),u=>{},cancel);
                Check(stopped.Receipt=="Applied" && running.Verified && !running.Functional && grants==1,
                    "a running spooler with an empty queue is not proof of printing");
                var pending=batch[s];
                batch[p]=running;
                Check(!ServicePair.CanContinue(order,batch,running,DateTime.UtcNow),"stale other reading");
                batch[s]=at(Execution.Revisit(pending,stopped,running,PairProbe(null,1,0),cancel),2);
                Check(ServicePair.CanContinue(order,batch,running,DateTime.UtcNow) && !batch[s].Consulted,
                    "second service measured independently after print");
                running.Find("printing").SafeFacts="complete=1 jobs=1";
                Check(!ServicePair.CanContinue(order,batch,running,DateTime.UtcNow),"queue now occupied");
                running.Find("printing").SafeFacts="complete=1 jobs=0";
                stopped.Receipt="Restored";
                Check(!ServicePair.CanContinue(order,batch,running,DateTime.UtcNow),"no restart after rollback");
                stopped.Receipt="Applied";
                var second=new Execution(order,true);
                var search=batch[s];
                var updated=await second.Run(batch,()=>true,(c,v)=>{
                    Check(v=="resume_search" && c==search && second.CanCommit(c,batch,v,DateTime.UtcNow) &&
                        !first.CanCommit(c,batch,v,DateTime.UtcNow),"independent second handoff");
                    search.Find("services").SafeFacts=original;
                    Check(!second.CanCommit(c,batch,v,DateTime.UtcNow),"changed print state at commit");
                    search.Find("services").SafeFacts=running.Find("services").SafeFacts;
                    grants++;
                    return Task.FromResult(MaintenanceLink.Decode(v,84071));
                },c=>Task.FromResult(at(PairProbe(c.Topic,1,1,0,!reversed).Measure(request,c,cancel),3)),u=>{},cancel);
                Check(updated!=null && updated.Verified==!reversed && !updated.Functional && grants==2 &&
                    search.Receipt=="Applied" && updated.Find("index_query")!=null,"separate index query and receipt");
                var latest=at(Execution.Revisit(running,search,updated,PairProbe(null,1,1),cancel),4);
                Check(latest.Verified && !latest.Functional && latest.Baseline==stopped && updated.Baseline==search &&
                    Desktop.VerifiedStart(latest,DateTime.UtcNow) && Desktop.WorkReceipt(updated)!="" &&
                    !ServicePair.CanContinue(order,new[]{latest,updated},latest,DateTime.UtcNow),
                    "two attributable operation records, no third action");
                var changed=at(Execution.Revisit(running,search,updated,PairProbe(null,1,1,2),cancel),4);
                Check(!changed.Verified && !changed.Functional && Desktop.WorkReceipt(changed)!="",
                    "new jobs invalidate queue verification without losing the original receipt");
                var final=new[]{latest,updated};
                var now=DateTime.UtcNow;
                Check(Desktop.VerifiedStart(updated,now) &&
                    !Harness.Confirm(changed,Desktop.LatestForTest(changed,final,updated,now),now) &&
                    !Harness.Confirm(running,Desktop.LatestForTest(running,final,updated,now),now) &&
                    Harness.Confirm(latest,Desktop.LatestForTest(latest,final,updated,now),now) &&
                    latest.Functional && !updated.Functional &&
                    Harness.Confirm(updated,Desktop.LatestForTest(updated,final,updated,now),now)==!reversed,
                    "separate functional checks for current results only, distinct rollback even if index proof fails");
            }
            Console.WriteLine("PASS service pair · independent intent, latest state, two scoped handoffs, queue and index, no replay");
        }

        internal static async Task Run()
        {
            await PairTests();
            await AudioResume();
            const string request="La ricerca di Windows non trova i file. Riattiva Windows Search.";
            foreach(bool authorized in new[]{false,true})using(var cancel=new CancellationTokenSource()) {
                var interrupted=Read(request,false,null,true);
                interrupted.Find("services").SafeFacts+=" wsearch_clean=1";
                var work=new[]{interrupted};
                var job=Job(request);
                int grants=0;
                if(!authorized)cancel.Cancel();
                try {
                    await job.Run(work,()=>true,(c,v)=>{
                        Check(authorized && job.CanCommit(c,work,v,DateTime.UtcNow),"live authorization at handoff");
                        grants++;
                        cancel.Cancel();
                        return Task.FromResult(new MaintenanceLink.Handoff("Applied",true));
                    },c=>{throw new InvalidOperationException("Measurement attempted after stop");},p=>{},cancel.Token);
                    Check(!authorized,"expected interrupted measurement");
                } catch(OperationCanceledException) {Check(cancel.IsCancellationRequested,"unexpected cancellation");}
                Check(grants==(authorized?1:0) && interrupted.Receipt==(authorized?"Applied":"") &&
                    interrupted.Superseded==authorized && !interrupted.Verified,"stopping before or after a committed action preserves the real receipt");
            }
            Console.WriteLine("PASS Full Auto stop before authorization and after commit, receipt and invalidation");
            var clean=Read(request,false,null,true);
            clean.Find("services").SafeFacts+=" wsearch_clean=1";
            Check(Choice(Job(request),clean)=="resume_search" && !ServiceTarget.For(clean).Failed(clean),
                "explicit resume of a clean automatic Search stop is a distinct review");
            var expanded=new WorkOrder(request,WorkMode.Automatic,"",false);
            expanded.Adopt(WorkProposal.Parse(Wire.Json().Serialize(new {topics=new[]{"generic"},
                copy="none",extensions=new string[0],application="",clarification=""})));
            var generic=new Agent{RepeatTopic="generic",Collect=AgentTests.Fake}.Run(request,null,CancellationToken.None);
            generic.CaseId=clean.CaseId;
            generic.Mode=clean.Mode;
            var cohort=new[]{generic,clean};
            Check(expanded.Topics.SequenceEqual(cohort.Select(item=>item.Topic)) &&
                new Execution(expanded,true).Select(clean,cohort,DateTime.UtcNow)=="resume_search",
                "provider can add a general reading without losing an explicitly requested review");
            generic.Superseded=true;
            Check(new Execution(expanded,true).Select(clean,cohort,DateTime.UtcNow)=="",
                "additional readings still have to be fresh");
            const string symptom="Windows Search non trova i file.";
            var inferred=new WorkOrder(symptom,WorkMode.Automatic,"",false);
            inferred.Adopt(WorkProposal.Parse(Wire.Json().Serialize(new {topics=new[]{"performance"},
                copy="none",extensions=new string[0],application="",clarification=""})));
            var passiveSearch=Read(symptom,false,null,true);
            passiveSearch.Find("services").SafeFacts+=" wsearch_clean=1";
            Check(Choice(new Execution(inferred,true),passiveSearch)=="","proposal cannot request a clean restart");
            foreach(var text in new[]{"La barra di ricerca di Windows non trova nessun documento. Risolvi.",
                "La ricerca nel menu Start non funziona, sistemala", "Ripara la ricerca di Windows che non risponde!"}){
                var test=Read(text,false,null,true);
                Check(test.Topic=="performance" && test.Find("services")!=null,"missing search scope · "+text);
                test.Find("services").SafeFacts+=" wsearch_clean=1";
                Check(Choice(Job(text),test)=="resume_search" && Choice(Job(text,false),test)=="",
                    "one explicit request to repair one observed Search symptom opens review only on a fresh submission");
            }
            foreach(var text in new[]{"Non riattivare Windows Search.","Windows Search non funziona.","Avvia Windows Search?",
                "La barra di ricerca del browser non funziona. Risolvi.", "La ricerca di Windows non va. Non risolvere.",
                "La barra di ricerca non funziona. Sistemala se puoi.", "La ricerca di Windows non va. Ripara la stampante.",
                "La ricerca di Windows non funziona. Risolvi. Salva i file.", "La ricerca di Windows non va. Risolvi?",
                "Ho fermato apposta il servizio. Riattiva Windows Search.", "La ricerca di Windows non va. Risolvi. Audio assente.",
                "La CPU è al massimo. Riattiva Windows Search.","Riattiva Windows Search. Senza modifiche.",
                "Riattiva Windows Search. Annulla.","Riattiva Windows Search. Aspetta.",
                "Riattiva Windows Search. Poi vediamo.","Il manuale dice. Riattiva Windows Search."}){
                var test=Read(text,false,null,true,"performance");
                test.Find("services").SafeFacts+=" wsearch_clean=1";
                Check(Choice(Job(text),test)=="","unclear or conflicting requests cannot select clean restart");
            }
            clean.Receipt="Applied";
            var check=Read(request,true,clean);
            Harness.Review(check,clean,"Applied");
            Check(check.Verified && !check.Functional && check.Count("index_query","responded")==1,"query proof after restart");
            check.Items.Remove(check.Find("index_query"));
            Harness.Review(check,clean,"Applied");
            Check(!check.Verified && !check.Functional,"service state alone cannot confirm the catalog");
            Console.WriteLine("PASS clean Search resume requires operator request and independent query proof");
            Check(Collectors.FailedService("Stopped","Auto","Own Process",1066u,7101u) &&
                Collectors.FailedService("Stopped","Auto","Own Process",1067u,null) &&
                !Collectors.FailedService("Stopped","Manual","Own Process",1067u,null) &&
                !Collectors.FailedService("Stopped","Auto","Share Process",1067u,null) &&
                !Collectors.FailedService("Stopped","Auto","Own Process",1077u,null) &&
                !Collectors.FailedService("Stopped","Auto","Own Process",1066u,0u) &&
                !Collectors.FailedService("Running","Auto","Own Process",1067u,null),"failed start and eligibility");
            string audio="Risolvi il problema audio";
            foreach(var intentCase in new[]{
                new[]{"Ripara lo scanner","scanner"},new[]{"Avvia Windows Search","resume_search"},
                new[]{"Riattiva Audio di Windows","resume_audio"},new[]{"Riattiva la stampa","resume_spooler"},
                new[]{"Internet non funziona. Windows Update non cerca aggiornamenti. Risolvi tutto","enable_link"},
                new[]{"Internet non funziona. Windows Update non cerca aggiornamenti. Risolvi tutto","update_proxy"}})
                Check(Execution.RepairIntent(intentCase[0],intentCase[1]) &&
                    !Execution.RepairIntent("Non intervenire. "+intentCase[0],intentCase[1]) &&
                    !Execution.RepairIntent("Elimina la cartella. "+intentCase[0],intentCase[1]) &&
                    !Execution.RepairIntent("Lascia stare la rete. "+intentCase[0],intentCase[1]) &&
                    !Execution.RepairIntent(intentCase[0]+". Annulla.",intentCase[1]) &&
                    !Execution.RepairIntent(intentCase[0]+"?",intentCase[1]),"automatic action needs affirmative intent, no deletion or conditional request");
            Check(!Execution.RepairIntent("Lascia stare la rete. Risolvi tutto.","enable_link"),"broad repair cannot override exclusions");
            Check(!Execution.RepairIntent("Verifica lo scanner","scanner") &&
                !Execution.RepairIntent("Riattiva la stampa","online") && !Execution.RepairIntent("Aggiorna i driver","drivers"),
                "read-only question and manual package selection do not authorize a write");
            ServiceBlockers(audio);
            var target=ServiceTarget.For(new CaseFile {Topic="audio",Question=audio});
            var invalid=new Collectors.ServiceReading();
            invalid.Observe(target,"Stopped","Auto","Own Process",92u,1066u,7101u);
            Check(invalid.Running=="nd" && invalid.Failed=="nd","live PID on a stopped service prevents automatic review");
            var runningInvalid=new Collectors.ServiceReading();
            runningInvalid.Observe(target,"Running","Auto","Own Process",0u,0u,0u);
            Check(runningInvalid.Running=="nd","running state without a PID is inconclusive");
            var manual=new Collectors.ServiceReading();
            manual.Observe(target,"Stopped","Manual","Own Process",0u,1066u,7101u);
            Check(manual.Failed=="0","a failed manual production service is never eligible for an automatic start");
            Check(Choice(Job(audio),Read(audio,false,null,true))=="","clean stop is not a failed start");
            var sample=Read(audio);
            Check(Choice(Job(audio),sample)=="audio" && Choice(Job(audio,false),sample)=="" &&
                Choice(Job(audio,true,WorkMode.Assisted),sample)=="" && Choice(Job(audio,true,WorkMode.Diagnosis),sample)=="","submission boundary");
            foreach(var text in new[]{"Non modificare nulla, audio assente","Solo diagnosi audio","Audio senza intervenire"}) {
                Check(Choice(Job(text),Read(text))=="","read-only intent");
            }
            sample.Items.Remove(sample.Find("physical"));
            Check(Choice(Job(audio),sample)=="","no storage evidence");
            sample.Items.Add(new Evidence("physical","warning","","","disks=1 health_warning=1 unhealthy=0 health_unknown=0"));
            Check(Choice(Job(audio),sample)=="","storage danger");
            var copy=new WorkOrder("Salva i PDF e risolvi il problema audio",WorkMode.Automatic,"",false);
            var prerequisite=new CaseFile {Question=copy.Question,Topic="data",Mode=copy.Mode};
            var sound=Read(audio);sound.Question=copy.Question;sound.CaseId=prerequisite.CaseId;
            var pair=new[]{prerequisite,sound};
            var flow=new Execution(copy,true);
            Check(flow.Select(sound,pair,DateTime.UtcNow)=="","copy not verified");
            prerequisite.CopiedFiles=2;
            Check(flow.Select(sound,pair,DateTime.UtcNow)=="audio","copy verified");
            prerequisite.ApplicationExport=true;
            Check(flow.Select(sound,pair,DateTime.UtcNow)=="","application restore not verified");
            int calls=0;
            string drivers="Aggiorna tutti i driver del PC";
            var search=Job(drivers);
            Check(!search.Search("audio",()=>{calls++;return true;}) && !search.Search("drivers",()=>{calls++;return false;}) &&
                !search.Search("drivers",()=>{calls++;return true;}) && calls==1,"one explicit consent for Windows Update");
            var driverReasons=new HashSet<string>{Reason(search,Read(drivers))};
            Check(calls==1,"explaining cache-only evidence never repeats the consent prompt");
            search=Job(drivers);
            var offers=Read(drivers);
            offers.Items.Remove(offers.Find("driver_cache"));
            offers.Items.Remove(offers.Find("pnp"));
            offers.Items.Remove(offers.Find("devices"));
            var index=new DriverMatch();
            index.AddDevice(@"m\001","Lab",new[]{@"HW\A"},null,0);
            index.AddDriver(@"m\001","Lab driver","1.2.3");
            var inventory=index.Inventory();
            offers.Items.Add(inventory);
            offers.Items.Add(new Evidence("devices","info","","","present=1 disabled=0 faults=0 complete=1 unknown=0"));
            string match="source=online result=complete offers=1 "+inventory.SafeFacts+" match_direct=1 match_unverified=0 match_disabled=0 match_installed=";
            offers.Items.Add(new Evidence("driver_online","info","","",match+"1"){LocalState=inventory.LocalState});
            driverReasons.Add(Reason(search,offers));
            var passive=Job("Controlla i driver");
            offers.Question="Controlla i driver";
            Check(Choice(passive,offers)=="" && Reason(passive,offers)=="","online evidence alone grants no permission");
            offers.Question=drivers;
            Check(Choice(search,offers)=="" && search.Search("drivers",()=>true) && Choice(search,offers)=="online" && Reason(search,offers)=="",
                "online search and single installed driver");
            foreach(var issue in new[]{"offers=0","offers=2","match_direct=0","match_unverified=1","match_disabled=1"}) {
                var previous=issue.StartsWith("offers")?"offers=1":issue.StartsWith("match_direct")?"match_direct=1":issue.Replace("=1","=0");
                offers.Find("driver_online").SafeFacts=match.Replace(previous,issue)+"1";
                Check(Choice(search,offers)=="","rejected driver condition "+issue);
                driverReasons.Add(Reason(search,offers));
            }
            offers.Find("driver_online").SafeFacts=match+"1";
            offers.Scope="display";
            Check(Choice(search,offers)=="","a device family is not an individual target");
            driverReasons.Add(Reason(search,offers));
            offers.Scope="";
            offers.Items.Remove(offers.Find("driver_online"));
            offers.Items.Add(new Evidence("driver_online","info","","",match+"0"){LocalState=inventory.LocalState});
            Check(Choice(search,offers)=="","no verified driver to back up");
            driverReasons.Add(Reason(search,offers));
            offers.Items.Remove(offers.Find("driver_online"));
            offers.Items.Add(new Evidence("driver_online","warning","","",match.Replace("result=complete","result=partial")+"1"));
            Check(Harness.CrossCheck(offers) && DriverDiagnosis.ValidEvidence(inventory) &&
                Triage.CompleteOffers(offers,true)<0 && Choice(search,offers)=="" &&
                !DriverDiagnosis.ValidEvidence(offers.Find("driver_online")),"local device identity survives partial WUA with no offer authority");
            driverReasons.Add(Reason(search,offers));
            offers.Items.Remove(offers.Find("driver_online"));
            offers.Items.Add(new Evidence("driver_online","info","","",match+"1"){LocalState=""});
            Check(!Harness.CrossCheck(offers) && Choice(search,offers)=="","completed but inconsistent catalog fails closed");
            driverReasons.Add(Reason(search,offers));
            Check(driverReasons.Count==11 && driverReasons.All(s=>s.Length>0),
                "cache, consent, no offer, multiple, ambiguous, unknown, disabled, class, version, partial and identity mismatch have distinct causes");
            Console.WriteLine("PASS automatic review reasons, 6 service conditions and 11 driver conditions, no extra consent");
            var tasks=new List<string[]> {new[]{audio,"audio"},new[]{"Ripara lo scanner","scanner"},
                new[]{"Ripara il servizio StiSvc","scanner"},new[]{"Ripara Windows Search","search"}};
#if KERNAID_CHAT_TRIAL
            string question="Il servizio "+TrialChat.Name+" non parte, trova il guasto e riparalo";
            tasks.Add(new[]{question,"trial"});
            Check(!ServiceTarget.TrialRequested(question.Replace(TrialChat.Name,TrialChat.Name+"x")) &&
                Choice(Job(question),Read(question,false,null,true))=="" &&
                Choice(Job(question),Read(question,true))=="","exact trial name and failed start required");
            var wrongError=new Collectors.ServiceReading();
            wrongError.Observe(ServiceTarget.Trial,"Stopped","Manual","Own Process",0u,1066u,7102u);
            Check(wrongError.Failed=="nd" && wrongError.Running=="nd","service watchdog failure is not a test fault");
            Console.WriteLine("PASS disposable trial name and exact SCM failure recognition");
#else
            Check(ServiceTarget.All.Count()==3 && !Triage.Labels.ContainsKey("trial"),"production service catalog excludes lab");
#endif
            foreach(var task in tasks) {
                foreach(string outcome in new[]{"Applied","Restored","Pending","","Other","StillBroken","LostReceipt","MissingHealth","AfterRestoreRunning"}) {
                    var before=Read(task[0]);
                    var job=Job(task[0]);
                    int launches=0,probes=0;
                    var history=new List<Execution.Update>();
                    Func<CaseFile,string,Task<MaintenanceLink.Handoff>> review=(c,v)=>{
                        Check(c==before && v==task[1],"target selection");launches++;
                        if(v!="trial") {
                            Check(job.CanCommit(before,new[]{before},v,DateTime.UtcNow) &&
                                !job.CanCommit(before,new[]{before},v,DateTime.UtcNow.AddMinutes(17)) &&
                                !job.CanCommit(before,new[]{before},"enable_link",DateTime.UtcNow) &&
                                !Job(before.Question).CanCommit(before,new[]{before},v,DateTime.UtcNow),
                                "only the selected target in a live, fresh execution can grant the handoff");
                        }
                        if(outcome=="LostReceipt")return Task.FromResult(v=="trial" ?
                            new MaintenanceLink.Handoff(uncertain:true) : MaintenanceLink.Decode(v,-1));
                        string resultCode=outcome=="Other" || outcome=="StillBroken" || outcome=="MissingHealth"?"Applied":
                            outcome=="AfterRestoreRunning"?"Restored":outcome;
                        return Task.FromResult(new MaintenanceLink.Handoff(resultCode,outcome!="Other" && outcome!=""));
                    };
                    Func<CaseFile,Task<CaseFile>> probe=c=>{
                        probes++;
                        var measured=Read(c.Question,outcome!="StillBroken" && outcome!="Restored",c,outcome=="Restored");
                        if(outcome=="MissingHealth")measured.Items.Remove(measured.Find("physical"));
                        return Task.FromResult(measured);
                    };
                    var work=new[]{before};
                    var result=await job.Run(work,()=>true,review,probe,history.Add,CancellationToken.None);
                    await job.Run(work,()=>true,review,probe,history.Add,CancellationToken.None);
                    bool verify=outcome!="Pending" && outcome!="" && outcome!="LostReceipt";
                    Check(before.Superseded==(outcome!="") && (outcome!="LostReceipt" || before.Receipt==""),
                        "abnormal exit invalidates measurements without claiming a repair "+task[1]+" "+outcome);
                    Check(launches==1 && probes==(verify?1:0) && (result!=null)==verify &&
                        (result==null || (result.Verified==(outcome=="Applied") && !result.Functional)) &&
                        (outcome!="Other" || before.Receipt=="") && history.All(u=>u.plan.Count(i=>i.status=="in_progress")<=1),
                        "single run, independent measurement and scoped receipt "+task[1]+" "+outcome);
                    if(result!=null) {
                        Check(result.Activity.Count(x=>x.StartsWith("Verifica delle misure "))==1 &&
                            result.Activity.Any(x=>x.Contains("misure superata"))==result.Verified &&
                            result.Baseline==before && WorkOrder.Next(result)==result.Outcome,
                            "one final review and consistent action panel for "+task[1]+" "+outcome);
                        if(outcome=="Restored" || outcome=="AfterRestoreRunning")
                            Check(result.Outcome.Contains(outcome=="Restored"?"nuovamente fermo":"discrepanza") &&
                                !Harness.Confirm(result,result,DateTime.UtcNow),"rollback or drift never closes the issue");
                    }
                }
            }
            Console.WriteLine("PASS automatic execution, media, backup, WUA, exact review, failed and ambiguous outcomes, fresh measurements");
        }
    }
}
