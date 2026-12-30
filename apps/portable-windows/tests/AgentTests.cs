using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;

namespace KernAid.Portable
{
    internal static class AgentTests
    {
        const string Question = "Devi aggiornare tutti i driver dell'OS";
        static readonly Dictionary<string,string> Data = new Dictionary<string,string> {
            {"devices","present=150 faults=1 missing_drivers=1 disabled=0 cm28=1 complete=1 unknown=0"},
            {"drivers","drivers=137 signed=137 unsigned=0 version_unknown=0 signature_unknown=0 complete=1"},
            {"driver_cache","source=cache result=complete offers=2 marked_optional=1 match_direct=1 match_compatible=0 match_ambiguous=0 match_none=0 match_unknown=1 match_installed=1"},
            {"storage","volumes=1 low=0 unknown=0 system_free_mib=51200 system_free_pct=25"},
            {"services","selected=9 running=7 disabled=0 auto_stopped=0"},
            {"network","interfaces=2 up=1 addressed=1 gateway=1 dns=1 configured=1 unknown=0"},
            {"system","os=windows build=26100 os64=1 logical_cpu=8 ram_mib=8192 uptime_h=24"},
            {"updates","reboot=0 disabled=0 history=1 days=30 success=2 failed=1 complete=1"},
            {"sound","devices=1 faults=0 disabled=0 missing_driver=0 status_errors=0 unknown=0 complete=1"},
            {"antivirus","health=0 clam_bundle=1 complete=1"},
            {"events","days=7 logs=2 complete=1 critical=0 errors=0 unexpected_power=0 whea=0 app_errors=0"}
        };
        internal static Evidence Fake(string id,bool approved,CancellationToken cancel)
        {
            if (approved || id == "driver_online") throw new Exception("Unexpected external lookup");
            return new Evidence(id,id=="devices" ? "warning" : id=="antivirus" ? "ok" : "info","Test sintetico","PRIVATE_LOCAL_INVENTORY",Data.ContainsKey(id) ? Data[id] : "unavailable");
        }
        static void Check(bool success, string label)
        {
            if (!success) throw new Exception("FAILED " + label);
            Console.WriteLine("PASS " + label);
        }
        static void DisclosureGuardCases()
        {
            // Field names, empty markers and fictitious paths only.
            foreach(string text in new[]{
                @"Salva D:\Lavoro\file.pdf", "Apri E:/Documenti", @"\\server.invalid\share", "//server.invalid/share",
                @"%USERPROFILE%\Documenti", @"$env:APPDATA\prova", "file:///tmp/esempio", "/home/esempio",
                @"\u0044:\u005cDocumenti", "D%3A%5CDocumenti", "Ｄ：＼Documenti", "test%40example.invalid",
                "https://@example.invalid/", "https://example.invalid/?access_token=", "Authorization:",
                "{\"client_secret\":\"\"}", @"{""\u0070assword"":""""}", "a\u200bpi-key =", "Nome utente:",
                "chiave di ripristino:", "PIN:", "codice fiscale:", "indirizzo 192.168.10.15"
            }) {
                var input=Wire.Json().Serialize(new{question=text});
                if(!Agent.Sensitive(text) || !Agent.Sensitive(input) || !Agent.Sensitive("Specialista · windows\n"+input))
                    throw new Exception("Private field escaped disclosure checks");
            }
            foreach(string text in new[]{
                "C: pieno, come libero spazio?", "Windows Update KB5044284 segnala 0x80070005.",
                "Non riesco ad accedere al mio account Microsoft.", "Il PIN di Windows non funziona.",
                "il gioco artificial hart fa pochi FPS , come posso migliorare ?",
                "Salva i PDF sulla chiavetta", "SFC /scannow", "https://learn.microsoft.com/it-it/windows/"
            })
                if(Agent.Sensitive(text) || Agent.Sensitive(Wire.Json().Serialize(new{question=text})))
                    throw new Exception("Ordinary troubleshooting question blocked");
            foreach(var topic in Triage.Labels.Keys) {
                var c=new CaseFile {Topic=topic,Question=Triage.Labels[topic],Scope="",Difference=""};
                foreach(string id in Triage.Plan(topic,false,false))
                    c.Items.Add(id=="knowledge" ? Knowledge.Local(topic) : Fake(id,false,CancellationToken.None));
                string payload=Agent.Input(c,null,Triage.Remaining(c),DecisionIssue.None);
                if(Agent.Sensitive(payload) || Agent.Sensitive("Specialista · windows\n"+payload))
                    throw new Exception("Ordinary ledger blocked for "+topic);
            }
            Check(Agent.Sensitive(null) && Agent.Sensitive(new string(' ',131073)),
                "private paths, labels, encoded data and oversize inputs stay local; ordinary questions and ledgers remain usable");
        }
        static Evidence Network(int total,int up,int ip,int gateway,int dns,int configured)
        {
            return new Evidence("network",configured==0 ? "warning" : "info","Conteggi","",
                "interfaces="+total+" up="+up+" addressed="+ip+" gateway="+gateway+" dns="+dns+
                " configured="+configured+" unknown=0");
        }

        static string Assessment(params string[] proof)
        {
            return Wire.Json().Serialize(new {proof=proof,hypothesis="Ipotesi di prova",next="Verifica locale",verify="Ripeti"});
        }

        static void NetworkProofCases()
        {
            var sample=Network(1,0,0,0,0,0);
            int calls=0;
            string answer="";
            var agent=new Agent {
                Collect=(id,approved,token)=>id=="network" ? sample : Fake(id,approved,token),
                Approve=payload=>true,
                Ask=(payload,token)=>{
                    var input=(Dictionary<string,object>)Wire.Json().DeserializeObject(payload);
                    var primary=(object[])input["primary"];
                    if (primary.Length!=1 || (string)primary[0]!="network") throw new Exception("Network anchor missing");
                    return ++calls==1 ? "{\"tools\":[]}" : answer;
                }
            };
            foreach (var proof in new[]{"devices.faults=1","network.unknown=0","network.up=1"}) {
                calls=0;
                answer=Assessment(proof);
                var c=agent.Run("Verifica la rete",null,CancellationToken.None);
                Check(!c.Consulted && calls==3 && c.Reply==Triage.Local(c) && c.Citations.Length==0,
                    "unrelated, metadata-only or false proof keeps local network assessment "+proof);
            }
            foreach (var proof in new[]{"network.up=0","network.configured=0","network.dns=0"}) {
                calls=0;
                answer=Assessment("devices.faults=1",proof);
                var c=agent.Run("Verifica la rete",null,CancellationToken.None);
                Check(c.Consulted && calls==2 && c.Citations.Contains(proof) &&
                    c.Reply.StartsWith("Stato di rete rilevato sul PC\n"+Triage.NetworkAdvice(c),StringComparison.Ordinal) &&
                    c.Reply.Contains("Ipotesi di prova"),"measured network state before AI advice "+proof);
            }
            sample=Network(1,0,0,0,0,1);
            calls=0;
            answer=Assessment("network.configured=1");
            var inconsistent=agent.Run("Verifica la rete",null,CancellationToken.None);
            Check(!inconsistent.Consulted && inconsistent.Reply==Triage.Local(inconsistent),
                "inconsistent measurements cannot be cited");
            calls=0;
            answer=Assessment("network.status=unknown","services.running=7");
            var unknown=agent.Run("Verifica la rete",null,CancellationToken.None);
            Check(unknown.Consulted && unknown.Reply.Contains(Triage.NetworkAdvice(unknown)),
                "unavailable network status supports cautious guidance");

            foreach (var status in new[]{"ok","info","warning"}) {
                var c=new CaseFile { Topic="network",Question="Verifica la rete" };
                c.Items.Add(Network(1,1,1,1,1,1));
                c.Items.Add(new Evidence("web",status,"Fonte di prova","","Guida"));
                bool online=status=="ok";
                string payload=Agent.Input(c,null,new string[0],DecisionIssue.None);
                string local=Triage.Local(c);
                Check(local.Contains("Microsoft Learn ha risposto")==online &&
                    local.Contains("servizio segnalato")==online && local.Contains("non è stato verificato")!=online &&
                    payload.Contains("Microsoft Learn ha risposto")==online,
                    "only a fresh Microsoft Learn reply confirms reachability "+status);
            }
        }

        static void FreshnessAfterFollowup()
        {
            const string text="Ripara il problema audio";
            DateTime cutoff=DateTime.MinValue;
            int calls=0;
            var agent=new Agent {
                Collect=(id,online,cancel)=>{
                    if(id=="physical")return new Evidence(id,"info","","","disks=1 health_warning=0 unhealthy=0 health_unknown=0 complete=0");
                    if(id=="services")return new Evidence(id,"warning","","","audiosrv_running=0 audiosrv_failed=1");
                    return Fake(id,online,cancel);
                },
                Approve=payload=>true,
                Ask=(payload,token)=>{
                    if(++calls==1) {
                        cutoff=DateTime.UtcNow;
                        if(!SpinWait.SpinUntil(()=>DateTime.UtcNow>cutoff,2000))throw new TimeoutException();
                        return "{\"tools\":[\"updates\"]}";
                    }
                    return calls==2?"{\"tools\":[]}":Assessment("devices.cm28=1","updates.failed=1");
                }
            };
            var sample=agent.Run(text,null,CancellationToken.None);
            sample.Mode=WorkMode.Automatic;
            var job=new Execution(new WorkOrder(text,sample.Mode,"",false),true);
            var work=new[]{sample};
            Check(sample.Find("updates")!=null && sample.ObservedUtc<=cutoff &&
                job.Select(sample,work,DateTime.UtcNow)=="audio" &&
                job.Select(sample,work,cutoff.AddMinutes(15).AddTicks(1))=="",
                "an AI follow-up cannot renew the eligibility of old service and disk readings");
        }

        static void PlanningBudgetCases()
        {
            const string update="{\"tools\":[\"updates\"]}", events="{\"tools\":[\"events\"]}";
            string final=Assessment("devices.cm28=1","updates.failed=1");
            foreach (var replies in new[] {
                new[]{update,"{",events,final},
                new[]{update,events,"{\"tools\":[\"storage\"]}",final},
                new[]{"{",update,"{",final},
                new[]{update,events,"{","{"}
            }) {
                int calls=0, reviews=0;
                var planning=new List<bool>();
                var retries=new List<bool>();
                var agent=new Agent { Collect=Fake, Approve=payload=>{reviews++; return true;} };
                agent.Ask=(payload,token)=>{
                    var input=(Dictionary<string,object>)Wire.Json().DeserializeObject(payload);
                    planning.Add(((object[])input["available"]).Length>0);
                    retries.Add((bool)input["format_retry"]);
                    return replies[calls++];
                };
                var result=agent.Run("Audio assente",null,CancellationToken.None);
                bool twoBatches=replies.Contains(events);
                bool secondBatchDone=replies[1]==events;
                bool success=replies[3]==final;
                Check(calls==4 && reviews==(twoBatches ? 3 : 2) && result.Consulted==success &&
                    planning.SequenceEqual(new[]{true,true,!secondBatchDone,false}) &&
                    retries.SequenceEqual(new[]{false,replies[0]=="{",replies[1]=="{",secondBatchDone}) &&
                    result.Items.Count(e=>e.Id=="updates")==1 && result.Items.Count(e=>e.Id=="events")== (twoBatches ? 1 : 0) &&
                    result.Find("storage")==null && (success || result.Reply==Triage.Local(result)),
                    "bounded planning and format recovery without tool replay "+String.Join(" ",replies.Take(3)));
            }
        }

        static void TargetedCorrectionCases()
        {
            foreach(var fault in new[] {
                new { reason=DecisionIssue.MissingPrimary, reply=Assessment("updates.failed=1","events.critical=0") },
                new { reason=DecisionIssue.UnknownFact, reply=Assessment("devices.cm28=0") },
                new { reason=DecisionIssue.ProofList, reply=Assessment("devices.cm28=1","devices.cm28=1") },
                new { reason=DecisionIssue.Fields, reply="{\"tools\":[\"events\"]}" },
                new { reason=DecisionIssue.Paragraphs, reply=Assessment("devices.cm28=1").Replace("Ripeti","") },
                new { reason=DecisionIssue.Json, reply="[" }
            }) {
                int calls=0,reviews=0;
                var agent=new Agent { Collect=Fake, Approve=s=>{reviews++;return true;} };
                agent.Ask=(s,token)=>{
                    if(++calls==1) return "{\"tools\":[\"updates\",\"events\"]}";
                    if(calls==2) return "{\"tools\":[]}";
                    if(calls==3) return fault.reply.Replace("Ipotesi di prova","DISCARDED_RESPONSE");
                    var input=(Dictionary<string,object>)Wire.Json().DeserializeObject(s);
                    var sent=(Dictionary<string,object>)Wire.Json().DeserializeObject(System.Text.Encoding.UTF8.GetString(Model.Body(s)));
                    var system=(Dictionary<string,object>)((object[])sent["messages"])[0];
                    if((string)input["retry_reason"]!=fault.reason.ToString() || !(bool)input["format_retry"] ||
                        ((object[])input["available"]).Length!=0 || s.Contains("DISCARDED_RESPONSE") ||
                        !((string)system["content"]).Contains(Model.Correction(fault.reason))) throw new Exception("Incorrect correction");
                    return Assessment("devices.cm28=1","updates.failed=1");
                };
                var result=agent.Run("Audio assente",null,CancellationToken.None);
                Check(result.Consulted && calls==4 && reviews==2 && result.Citations.SequenceEqual(new[]{"devices.cm28=1","updates.failed=1"}) &&
                    result.Validation.Single().Contains(fault.reason.ToString()) && !result.Validation.Single().Contains("DISCARDED_RESPONSE") &&
                    result.Items.Count(e=>e.Id=="updates" || e.Id=="events")==2,
                    "targeted correction with current facts and no rejected content "+fault.reason);
            }
        }

        static void GuidedCases()
        {
            var sample=new Agent { Collect=Fake }.Run(Question,null,CancellationToken.None);
            var ledger=new Ledger(sample);
            var none=new string[0];
            var pick=Decision.Parse("{\"checks\":[\"hardware\",\"catalog\"]}",none,ledger);
            Check(sample.Reply.Contains(Collectors.Problem(28)) && sample.Reply.Contains("ID hardware") &&
                sample.Reply.Contains("Verifica finale") && !sample.Consulted && sample.Citations.Length==0,
                "offline device guidance retains the measured diagnosis and functional retest");
            Check(pick.Sources.Contains("devices.cm28=1") && pick.Sources.Contains("driver_cache.offers=2") &&
                pick.Text.Contains(Collectors.Problem(28)) && !pick.Text.Contains(Collectors.Problem(12)) &&
                !pick.Text.Contains("PRIVATE_LOCAL_INVENTORY"),"driver diagnosis bound to current device and catalog facts");
            foreach(var bad in new[] { Assessment("devices.cm28=1"),"{\"checks\":[]}","{\"checks\":[\"hardware\",\"hardware\"]}",
                "{\"checks\":[\"timeline\"]}","{\"checks\":[\"queue\"]}","{\"checks\":[\"catalog\"],\"next\":\"extra\"}" }) {
                try { Decision.Parse(bad,none,ledger); throw new Exception("Ineligible choice accepted"); }
                catch(ModelException ex) { if(ex.Issue!=DecisionIssue.CheckSelection) throw; }
            }
            sample.Items.Remove(sample.Find("devices"));
            sample.Items.Add(new Evidence("devices","warning","","","faults=1 cm12=1 missing_drivers=0 complete=1"));
            pick=Decision.Parse("{\"checks\":[\"device_history\"]}",none,new Ledger(sample));
            Check(pick.Sources.Contains("devices.cm12=1") && !pick.Sources.Contains("devices.cm28=1") &&
                pick.Text.Contains(Collectors.Problem(12)) && !pick.Text.Contains(Collectors.Problem(28)),
                "changed snapshot rebuilds diagnosis and drops old proof");
            int calls=0;
            var print=new Agent {
                Collect=(id,online,cancel)=> id=="services" ? new Evidence(id,"warning","","","spooler_running=0 stisvc_running=0") : Fake(id,online,cancel),
                Approve=s=>true,
                Ask=(s,t)=> ++calls==1 ? "{\"tools\":[]}" : calls==2 ? "{\"checks\":[\"catalog\"]}" : "{\"checks\":[\"queue\"]}"
            }.Run("Non riesco a stampare con la stampante di rete",null,CancellationToken.None);
            Check(print.Consulted && print.Citations.SequenceEqual(new[]{"services.spooler_running=0"}) &&
                print.Validation.Single().Contains("CheckSelection") && print.Reply.Contains("coda") && calls==3,
                "stopped print spooler accepts only current service checks after retry");
            string offline=Triage.Local(print);
            Check(offline.Contains("registro Sistema") && offline.Contains("Conserva la coda") &&
                offline.Contains("Verifica finale") && !offline.Contains("suggerito dall’AI"),"offline spooler checks without AI attribution");
        }

        static void NetworkCases()
        {
            var inactive=Network(1,0,0,0,0,0);
            var connected=Network(1,1,1,1,1,1);
            inactive.LocalState=connected.LocalState=new string('a',64);
            Check(Triage.NetworkStatus(Network(0,0,0,0,0,0))==Triage.NetworkState.Absent &&
                Triage.NetworkStatus(inactive)==Triage.NetworkState.Inactive,"absent versus inactive adapters");
            Check(Triage.NetworkStatus(Network(1,1,0,0,0,0))==Triage.NetworkState.NoAddress &&
                Triage.NetworkStatus(Network(1,1,1,0,1,0))==Triage.NetworkState.NoGateway &&
                Triage.NetworkStatus(Network(1,1,1,1,0,0))==Triage.NetworkState.NoDns,"partial network configuration");
            Check(Triage.NetworkStatus(Network(2,2,1,1,1,0))==Triage.NetworkState.Split &&
                Triage.NetworkStatus(Network(2,2,1,1,1,1))==Triage.NetworkState.Configured,
                "aggregate network counts require a joint match on one adapter");
            var incomplete=new Evidence("network","info","Test","",Data["network"].Replace("unknown=0","unknown=1"));
            foreach (var e in new[] {null, Evidence.Missing("network","Test"), incomplete,
                new Evidence("network","unknown","Test","",Data["network"]),
                new Evidence("network","warning","Test","","interfaces=1 up=0 configured=0"),
                new Evidence("network","info","Test","",Data["network"]+" configured=0"),
                Network(1,2,1,1,1,1), Network(1,1,0,1,1,1), Network(1,1,1,1,1,0)})
                if (Triage.NetworkStatus(e)!=Triage.NetworkState.Unknown) throw new Exception("Unreliable network data accepted");
            Check(true,"missing, incomplete and inconsistent network observations");

            Evidence current=inactive;
            var agent=new Agent { Collect=(id,approved,token)=>id=="network" ? current : Fake(id,approved,token) };
            var first=agent.Run("Verifica la rete",null,CancellationToken.None);
            current=connected;
            var second=agent.Run("Verifica la rete",first,CancellationToken.None);
            current=incomplete;
            var third=agent.Run("Verifica la rete",second,CancellationToken.None);
            current=inactive;
            var lost=agent.Run("Verifica la rete",second,CancellationToken.None);
            Check(second.Difference.Contains("Collegamento ripristinato") && lost.Difference.Contains("Collegamento perso") &&
                !third.Difference.Contains("Collegamento"),"state transitions require two reliable observations");
            Check(first.Reply!=second.Reply && second.Reply!=third.Reply &&
                second.Difference.Contains("Connessioni configurate   0 → 1") && !third.Difference.Contains("Connessioni configurate") &&
                second.Reply.Contains(Workers.Titles["devices"]) && second.Find("knowledge").Details.Contains("https://") &&
                second.Reply.Contains(Workers.Titles["knowledge"]) && !second.Consulted,
                "offline network reassessment, other warnings, guide and valid comparisons");
        }
        static void BenchCases()
        {
            string flags="spooler_running=0 audiosrv_running=1 stisvc_running=0";
            var bench=new Agent { Collect=(id,online,cancel)=>id=="services" ?
                new Evidence("services","info","Test","",flags) : Fake(id,online,cancel) };
            var stopped=bench.Run("Non stampa",null,CancellationToken.None);
            var audio=bench.Run("Audio assente",null,CancellationToken.None);
            flags="spooler_running=1 audiosrv_running=0 stisvc_running=nd";
            var ready=bench.Run("Non stampa",stopped,CancellationToken.None);
            var noAudio=bench.Run("Audio assente",audio,CancellationToken.None);
            Check(stopped.Reply.Contains("stampa è fermo") && stopped.Reply.Contains("su richiesta") &&
                ready.Difference.Contains("Spooler in esecuzione (1 = sì)   0 → 1") && !ready.Difference.Contains("Audio in esecuzione") &&
                !ready.Difference.Contains("Acquisizione immagini in esecuzione") && ready.Reply.Contains("immagini non disponibile") &&
                noAudio.Reply.Contains("Audio di Windows risulta fermo") && noAudio.Difference.Contains("Audio in esecuzione (1 = sì)   1 → 0") &&
                !noAudio.Difference.Contains("Spooler"),"specific service states, unknown imaging and scoped comparisons");
            var requests=new[] {
                new[]{"Schermo nero dopo l'accesso","display","devices"},
                new[]{"Recuperare i dati sul vecchio SSD","data","storage"},
                new[]{"Devo reinstallare Windows 11","reset","events"},
                new[]{"Avviso antivirus su Windows","protection","updates"},
                new[]{"Outlook non si avvia","office","events"},
                new[]{"Stampante di rete bloccata","print","network"}
            };
            foreach(var r in requests) {
                var sample=new Agent{Collect=Fake,Web=true}.Run(r[0],null,CancellationToken.None);
                var guide=sample.Find("knowledge");
                string payload=Agent.Input(sample,null,Triage.Remaining(sample),DecisionIssue.None);
                var rows=(object[])((Dictionary<string,object>)Wire.Json().DeserializeObject(payload))["observations"];
                var row=rows.Cast<Dictionary<string,object>>().Single(x=>(string)x["id"]=="knowledge");
                string body=BenchGuides.Body(r[1]);
                Check(sample.Topic==r[1] && sample.Find(r[2])!=null && sample.Find("web").Status=="info" &&
                    guide.Details.Contains(BenchGuides.Link(r[1])) && guide.Details.Contains(body) &&
                    ((string)row["reference"]).Contains(body) && !Agent.Sensitive(payload) &&
                    !payload.Contains("PRIVATE_LOCAL_INVENTORY") && !payload.Contains("https://"),
                    "bench case and shared guide "+r[1]);
                if(r[1]=="protection") {
                    Check(Collectors.AntivirusReading(sample)!=null && new Ledger(sample).Checks.Active,
                        "Windows reports antivirus health separately from update history");
                    Check(sample.Reply.Contains(Collectors.AntivirusSummary(0)) && sample.Reply.Contains("ClamAV"),
                        "portable scanner and Windows protection both addressed locally");
                } else Check(sample.Reply.Contains(body),"bench case local guidance "+r[1]);
            }
            Check(Triage.Topic("Schermo nero con codice di arresto","")=="crashes" &&
                Triage.Topic("Aggiorna driver stampante","")=="drivers" &&
                Triage.Topic("Su Linux recuperare i dati","")=="linux","scope before symptom");
        }

        static void Reject(string value)
        {
            var sample = new CaseFile { Topic="audio" };
            foreach (var id in new[] {"system","devices","drivers"}) sample.Items.Add(Fake(id,false,CancellationToken.None));
            try { Decision.Parse(value,value.Contains("\"tools\"") ? new[] {"updates"} : new string[0],new Ledger(sample)); }
            catch (ModelException) { return; }
            throw new Exception("Invalid control accepted");
        }

        static void ProviderOutage(CaseFile previous)
        {
            // Exercise a failed first request and a failure after collecting more
            // evidence. An unfinished plan must never become an AI assessment.
            foreach (bool afterTools in new[]{false,true}) {
                int requests=0, reviews=0;
                var agent=new Agent { Collect=Fake, Approve=payload=>{ reviews++; return true; } };
                agent.Ask=(payload,token)=>{
                    requests++;
                    if(afterTools && requests==1) return "{\"tools\":[\"updates\",\"events\"]}";
                    throw new ModelException("HTTP 503");
                };
                var result=agent.Run(Question,previous,CancellationToken.None);
                Check(requests==(afterTools ? 2 : 1) && reviews==requests &&
                    !result.Consulted && result.Citations.Length==0 && !String.IsNullOrEmpty(result.Notice) &&
                    result.Reply==Triage.Local(result) && result.Reply.Length>0 && result.Difference.Length>0 &&
                    previous.Items.All(e=>result.Find(e.Id)!=null && result.Find(e.Id).SafeFacts==e.SafeFacts) &&
                    (result.Find("updates")!=null)==afterTools && (result.Find("events")!=null)==afterTools &&
                    result.Find("driver_online")==null && result.Find("web")==null,
                    "provider outage retains local diagnosis and evidence "+(afterTools ? "after tools" : "at planning"));
            }
        }

        public static int Main(string[] args)
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            if (args.Length > 0 && args[0]=="--collect") return Workers.Child(args);
            if (args.Length==1 && args[0]=="--live-work-plan")return WorkProposalTests.Live();
            if (args.Length==1 && args[0]=="--live-service-plan")return ServicePlanTests.Live();
            var fake = new Agent { Collect=Fake, Web=false, Online=false, Approve=input=>!input.Contains("PRIVATE_LOCAL_INVENTORY") };
            if (args.Length == 1 && (args[0]=="--live-synthetic" || args[0]=="--live-search-synthetic" || args[0]=="--live-network-synthetic" || args[0]=="--live-performance-synthetic")) {
                fake.Investigation=fake.Team=true;
                fake.Web=args[0]=="--live-search-synthetic";
                int calls=0;
                fake.Ask=(s,t)=>{
                    if (s.Contains("PRIVATE_LOCAL_INVENTORY")) throw new Exception();
                    Interlocked.Increment(ref calls);
                    string result=Model.Complete(s,System.IO.File.ReadAllText(Environment.GetEnvironmentVariable("KERNAID_PRIVATE_GEMROUTER_KEY_FILE")).Trim(),t,
                        trace=>Console.WriteLine("Router " + trace));
                    Console.WriteLine("Gemrouter HTTP success. JSON length " + result.Length);
                    return result;
                };
                fake.Collected=(e,ms,model)=>{if(model) Console.WriteLine("Requested additional tool " + e.Id);};
                CaseFile priorCase=null;
                string issue=fake.Web ? "Windows Update non si completa e ha segnalato 0x80070005. Come verifico la causa?" : Question;
                if(args[0]=="--live-performance-synthetic") {
                    issue="Il PC rallenta mentre lavoro. Come posso isolare il problema?";
                    fake.Collect=(id,online,cancel)=> id=="performance" ? PerformanceDiagnosis.Summarize(3750,
                        new[]{93,96,98,97,96},new[]{52,53,52,54,51},true) : Fake(id,online,cancel);
                }
                if(args[0]=="--live-network-synthetic") {
                    issue="Ethernet non rispondeva. Ho ricollegato il cavo. Cosa resta da verificare?";
                    var offline=new Agent { Collect=(id,online,cancel)=>id=="network" ? Network(2,0,0,0,0,0) : Fake(id,online,cancel) };
                    priorCase=offline.Run("Il PC non si connette a Internet",null,CancellationToken.None);
                }
                var sample=fake.Run(issue,priorCase,CancellationToken.None);
                foreach(string reason in sample.Validation) Console.WriteLine("Validation "+reason);
                if(args[0]=="--live-performance-synthetic" && !sample.Citations.Any(c=>c.StartsWith("performance.cpu_",StringComparison.Ordinal))) return 4;
                if(priorCase!=null && (!sample.Difference.Contains("0 → 1") ||
                    !sample.Citations.Any(c=>c.StartsWith("network.",StringComparison.Ordinal)))) return 3;
                if (fake.Web && sample.Find("web").Status!="ok") return 2;
                Console.WriteLine("Calls " + calls + " accepted " + sample.Consulted + " " + sample.Notice);
                if (!sample.Consulted) {
                    Check(sample.Citations.Length==0 && !String.IsNullOrWhiteSpace(sample.Notice) &&
                        sample.Reply==Triage.Local(sample) && sample.Reply.Length>0 &&
                        Triage.Plan(sample.Topic,fake.Web,false).All(id=>sample.Find(id)!=null),
                        "local evidence and notice preserved without an AI assessment");
                }
                if (sample.Consulted) Console.WriteLine("Validated references " + sample.Citations.Length);
                return sample.Consulted ? 0 : 1;
            }
            Check(GuestAgentTests.Cases((payload,guestCancel)=>{
                var doc=(Dictionary<string,object>)Wire.Json().DeserializeObject(payload);
                if(doc.ContainsKey("specialist") || ((object[])doc["available"]).Length>0)return "{\"tools\":[]}";
                switch((string)doc["topic"]) {
                    case "drivers":return "{\"checks\":[\"hardware\"]}";
                    case "performance":return "{\"checks\":[\"cpu_processes\"]}";
                    case "network":return Assessment("network.configured=1");
                    default:throw new InvalidOperationException();
                }
            },CancellationToken.None)==0 &&
                GuestAgentTests.Cases((payload,guestCancel)=>{throw new ModelException("Offline");},CancellationToken.None)==84 &&
                GuestAgentTests.Cases((payload,guestCancel)=>"{}",CancellationToken.None)==87,
                "isolated model scenarios require cited findings and distinguish an offline provider from an invalid answer");
            BenchIntegrationTests.Run();
            foreach(string symptom in new[]{"Durante il gioco ho pochi FPS","Stuttering continuo","Cali del frame rate","Bloccato a 30fps"}) {
                var game=new Agent {Collect=(id,online,cancel)=>id=="performance" ?
                    PerformanceDiagnosis.Summarize(3750,new[]{93,96,98,97,96},new[]{52,53,52,54,51},true) : Fake(id,online,cancel)};
                var before=game.Run(symptom,null,CancellationToken.None);
                game.Collect=(id,online,cancel)=>id=="performance" ?
                    PerformanceDiagnosis.Summarize(3750,new[]{21,26,28,27,26},new[]{52,53,52,54,51},true) : Fake(id,online,cancel);
                var after=game.Run(symptom,before,CancellationToken.None);
                Check(before.Topic=="performance" && before.Find("devices")!=null && before.Find("drivers")!=null &&
                    PerformanceDiagnosis.Recovered(before.Find("performance"),after.Find("performance")) &&
                    !after.Verified && !after.Functional && after.Outcome.Contains("FPS") && ServiceTarget.For(after)==null,
                    "frame rate work distinguishes CPU recovery from actual rendering performance");
            }
            ConnectionProbeTests.Run();
            RescueHandoffTests.Run();
            WuProbeTests.Run();
            ClamTests.Run();
            QuarantineTests.Run();
            TransportTests.Run();
            DisclosureGuardCases();
            WorkOrderTests.Run();
            CollectorTests.SnapshotTests();
            ExecutionTests.Run().GetAwaiter().GetResult();
            ContinuationTests.Run();
            WorkProposalTests.Run();
            ApplicationCatalogTests.Run();
            BenchCases();
            DriverOfferTests.Run();
            PerformanceTests.Run();
            ExtraTests.Run();
            ClinicalChecksTests.Run();
            BootHistoryTests.Run();
            OcrReaderTests.Run();
            Check(ScreenshotCodes.Parse("0x80070005\r\nKB5044284\n").Length==2,"limited image codes only");
            foreach(string extra in new[]{"KB5044284\nTest","0x87654321 \n","KB123456\nKB123456\n"}) {
                bool refused=false;
                try { ScreenshotCodes.Parse(extra); } catch(System.IO.InvalidDataException) {refused=true;}
                Check(refused,"reject untrusted image worker text");
            }
            Check(Triage.Topic("Il cliente lamenta che il computer è diventato lentissimo e ogni tanto si blocca. Sistemalo.","")=="performance" &&
                Triage.Plan("performance",false,false).Contains("physical") && Triage.Plan("performance",false,false).Contains("boot_history"),
                "slow machines with freezes need performance and storage evidence");
            ArchiveTests.Run();
            HarnessTests.Run();
            NetworkCases();
            NetworkProofCases();
            FreshnessAfterFollowup();
            PlanningBudgetCases();
            TargetedCorrectionCases();
            GuidedCases();
            Check(Triage.Topic(Question,"")=="drivers" && Triage.Topic("devi aggiornare tutti i driver dellos bla bla","")=="drivers","actual driver prompt");
            Check(Triage.Topic("Non si connette al Wi-Fi","")=="network" && Triage.Topic("Come proseguo?","network")=="network","follow-up topic");
            Check(Triage.Code("errore 0x80070005 con altro testo")=="0x80070005","typed issue code");
            var stop=CancellationToken.None;
            var local=fake.Run(Question,null,stop);
            ProviderOutage(local);
            Check(local.Find("storage")==null && local.Find("driver_cache")!=null && local.Find("devices")!=null && local.Reply.Contains("28"),"evidence-driven offline driver triage");
            Check(!Triage.Remaining(local).Contains("driver_online"),"driver allowlist");
            Check(Triage.Matches(local).Length > 0, "joined offer coverage");
            int callsFake=0;
            fake.Ask=(msg,token)=>{
                callsFake++;
                if (msg.Contains("PRIVATE_LOCAL_INVENTORY")) throw new Exception();
                if (callsFake==1) return "{\"tools\":[\"updates\"]}";
                if (callsFake==2) return "{\"tools\":[]}";
                if (!msg.Contains("failed=1")) throw new Exception();
                return "{\"checks\":[\"device_history\",\"timeline\"]}";
            };
            var ai=fake.Run(Question,null,stop);
            Check(callsFake==3 && ai.Consulted && ai.Find("updates")!=null &&
                ai.Citations.Contains("devices.cm28=1") && ai.Citations.Contains("updates.failed=1"),"model/tool/result loop with evidence");
            fake.Approve=s=>false;
            var rejected=fake.Run("controlla ancora",ai,stop);
            Check(!rejected.Consulted && callsFake==3 && rejected.Difference.Length>0,"denied disclosure and local comparison");
            fake.Approve=s=>true;
            Check(!fake.Run("driver in C:\\Users\\Example\\Downloads",null,stop).Consulted && callsFake==3,"private path stays local");
            Check(new Agent { Collect=Fake }.Run("su Linux cosa controllo?",null,stop).Items.All(e=>e.Id=="knowledge"),"other OS is advisory only");
            foreach (string value in new[] {"{\"tools\":[\"driver_online\"]}","{\"tools\":[\"devices\"]}","{\"tools\":[\"cmd\"]}",
                "{\"tools\":[\"updates\"],\"args\":\"extra\"}","{\"tools\":[\"updates\",\"updates\"]}",
                "{\"hypothesis\":\"x\",\"next\":\"x\",\"verify\":\"x\",\"proof\":[\"devices.faults=0\"]}",
                "{\"hypothesis\":\"x\",\"next\":\"x\",\"verify\":\"x\",\"proof\":[\"system.build=26100\"]}",
                "{\"hypothesis\":\"x\",\"next\":\"x\",\"verify\":\"x\",\"proof\":[\"updates.failed=1\"]}"}) Reject(value);
            Check(true,"closed tool schema, changed, non-primary or absent evidence");
            var partial=new CaseFile { Topic="crashes" };
            var prior=new CaseFile { Topic="crashes" };
            prior.Items.Add(new Evidence("events","warning","Test","","complete=1 critical=3"));
            partial.Items.Add(new Evidence("events","warning","Test","","complete=0 critical=0"));
            Check(Triage.Difference(prior,partial)=="","incomplete inventory cannot show improvement");
            Check(Triage.Topic("Problemi con il driver audio","linux")=="linux" && Triage.Topic("Il Wi-Fi non funziona","macos")=="macos"
                && Triage.Topic("ora su Windows il Wi-Fi non funziona","macos")=="network", "OS boundaries across turns");
            var deniedWeb=new Agent {Web=true,Online=true,Collect=Fake}.Run("driver 0x80070005 C:\\Users\\Example",null,stop);
            Check(deniedWeb.Find("web")==null && deniedWeb.Find("driver_online")==null && deniedWeb.Find("driver_cache")!=null, "sensitive question skips connected services");
            foreach(string k in Triage.Labels.Keys) {
                var ids=Triage.Plan(k,true,false);
                Check(!ids.Contains("driver_online") && ids.Distinct().Count()==ids.Length && ids.All(id=>Workers.Titles.ContainsKey(id)),"declared tools " + k);
            }
            var empty=new CaseFile {Topic="network"};
            empty.Items.Add(Evidence.Missing("network","Test"));
            empty.Items.Add(new Evidence("web","warning","Test","","Unavailable"));
            var available=new Ledger(empty);
            bool rejectedUnknown=false;
            try {available.Verify(new[]{"network.configured=0"});} catch(FormatException) {rejectedUnknown=true;}
            Check(rejectedUnknown && !available.Has("web"),"missing measurements do not become zeros or online facts");
            var gate=new Agent { Collect=Fake };
            int sends=0, reviews=0;
            gate.Approve=payload=>++reviews==1;
            gate.Ask=(s,t)=>{sends++; return "{\"tools\":[\"events\"]}";};
            var redacted=gate.Run(Question,null,stop);
            Check(reviews==2 && sends==1 && redacted.Find("events")!=null && !redacted.Consulted,"new tool data requires separate approval before sending");
            var previous=new CaseFile {Question="PRIVATE_PREVIOUS",Consulted=true,Topic="drivers",Scope="PRIVATE_CLASS",Code="KB5001234"};
            var fresh=new Agent {Collect=Fake,RepeatTopic="drivers",CurrentQuestionOnly=true,Web=false};
            string disclosure="";
            fresh.Approve=payload=>{disclosure=payload;return false;};
            fresh.Ask=(s,t)=>{throw new InvalidOperationException("Request after denial");};
            var isolated=fresh.Run("Ricontrolla",previous,stop);
            Check(disclosure.Length>0 && !disclosure.Contains("PRIVATE_") && !disclosure.Contains(previous.Code) &&
                isolated.Code=="" && isolated.Scope=="","new online work does not reuse a previous question, class or error code");
            int attempts=0;
            fake.Ask=(s,t)=>{attempts++;return "{\"tools\":[\"driver_online\"]}";};
            Check(!fake.Run(Question,null,stop).Consulted && attempts==2,"invalid request budget");
            using (var cts=new CancellationTokenSource()) {
                cts.Cancel();
                try { fake.Run(Question,null,cts.Token); return 1; } catch (OperationCanceledException) { Check(true,"cancellation"); }
            }
            return 0;
        }
    }
}
