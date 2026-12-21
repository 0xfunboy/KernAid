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
            {"events","days=7 logs=2 complete=1 critical=0 errors=0 unexpected_power=0 whea=0 app_errors=0"}
        };
        static Evidence Fake(string id,bool approved,CancellationToken cancel)
        {
            if (approved || id == "driver_online") throw new Exception("Unexpected external lookup");
            return new Evidence(id,id=="devices" ? "warning" : "info","Test sintetico","PRIVATE_LOCAL_INVENTORY",Data.ContainsKey(id) ? Data[id] : "unavailable");
        }
        static void Check(bool success, string label)
        {
            if (!success) throw new Exception("FAILED " + label);
            Console.WriteLine("PASS " + label);
        }
        static void Reject(string value)
        {
            var sample = new CaseFile { Topic="drivers" };
            foreach (var id in new[] {"system","devices","drivers"}) sample.Items.Add(Fake(id,false,CancellationToken.None));
            try { Decision.Parse(value,value.Contains("\"tools\"") ? new[] {"updates"} : new string[0],new Ledger(sample)); }
            catch (ModelException) { return; }
            throw new Exception("Invalid control accepted");
        }

        public static int Main(string[] args)
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            if (args.Length > 0 && args[0]=="--collect") return Workers.Child(args);
            var fake = new Agent { Collect=Fake, Web=false, Online=false, Approve=input=>!input.Contains("PRIVATE_LOCAL_INVENTORY") };
            if (args.Length == 1 && (args[0]=="--live-synthetic" || args[0]=="--live-search-synthetic")) {
                fake.Web=args[0]=="--live-search-synthetic";
                int calls=0;
                fake.Ask=(s,t)=>{
                    if (s.Contains("PRIVATE_LOCAL_INVENTORY")) throw new Exception();
                    calls++;
                    string result=Model.Complete(s,System.IO.File.ReadAllText(Environment.GetEnvironmentVariable("KERNAID_PRIVATE_GEMROUTER_KEY_FILE")).Trim(),t);
                    Console.WriteLine("Gemrouter HTTP success. JSON length " + result.Length);
                    return result;
                };
                fake.Collected=(e,ms,model)=>{if(model) Console.WriteLine("Requested additional tool " + e.Id);};
                var sample=fake.Run(fake.Web ? "Windows Update non si completa e ha segnalato 0x80070005. Come verifico la causa?" : Question,null,CancellationToken.None);
                if (fake.Web && sample.Find("web").Status!="ok") return 2;
                Console.WriteLine("Calls " + calls + " accepted " + sample.Consulted + " " + sample.Notice);
                if (sample.Consulted) Console.WriteLine("Validated references " + sample.Citations.Length);
                return sample.Consulted ? 0 : 1;
            }
            DriverOfferTests.Run();
            Check(Triage.Topic(Question,"")=="drivers" && Triage.Topic("devi aggiornare tutti i driver dellos bla bla","")=="drivers","actual driver prompt");
            Check(Triage.Topic("Non si connette al Wi-Fi","")=="network" && Triage.Topic("Come proseguo?","network")=="network","follow-up topic");
            Check(Triage.Code("errore 0x80070005 con altro testo")=="0x80070005","typed issue code");
            var stop=CancellationToken.None;
            var local=fake.Run(Question,null,stop);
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
                return "{\"hypothesis\":\"Caso di test\",\"next\":\"Stato dispositivi\",\"verify\":\"Ricontrolla\",\"proof\":[\"devices.cm28=1\",\"updates.failed=1\"]}";
            };
            var ai=fake.Run(Question,null,stop);
            Check(callsFake==3 && ai.Consulted && ai.Find("updates")!=null,"model/tool/result loop with evidence");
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
