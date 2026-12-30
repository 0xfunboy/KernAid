using System;
using System.Linq;
using System.Threading;

namespace KernAid.Portable
{
    // Exercise the same ledger and decision parser used by the desktop,
    // starting with synthetic observations only.
    internal static class ClinicalChecksTests
    {
        private static void Check(bool success,string label)
        {
            if(!success) throw new InvalidOperationException("ClinicalChecks "+label);
        }

        private static Ledger Case(string topic,params Evidence[] items)
        {
            var c=new CaseFile { Topic=topic };
            c.Items.AddRange(items);
            return new Ledger(c);
        }

        private static Decision Pick(Ledger ledger,params string[] choices)
        {
            return Decision.Parse(Wire.Json().Serialize(new {checks=choices}),new string[0],ledger);
        }

        private static void Reject(Ledger ledger,string choice)
        {
            try { Pick(ledger,choice); }
            catch(ModelException e) { if(e.Issue==DecisionIssue.CheckSelection) return; throw; }
            throw new InvalidOperationException("Unexpected available check "+choice);
        }

        private static Evidence Load(bool cpu,bool ram)
        {
            int[] high={94,96,98,91,55}, normal={30,31,34,32,31};
            return PerformanceDiagnosis.Summarize(3750,cpu ? high : normal,ram ? high : normal,true);
        }

        private static void Performance()
        {
            var cpu=Case("performance",Load(true,false));
            Decision selected=Pick(cpu,"compare_workload");
            Check(selected.Sources.Contains("performance.cpu_high_samples=4") &&
                !selected.Sources.Contains("performance.ram_high_samples=0") && selected.Text.Contains("CPU"),
                "enforce elevated CPU proof even for a generic comparison");
            Reject(cpu,"ram_processes");
            var ram=Case("performance",Load(false,true));
            Check(Pick(ram,"ram_processes").Sources.Contains("performance.ram_high_samples=4"),"RAM proof");
            Reject(ram,"cpu_processes");
            selected=Pick(Case("performance",Load(true,true)),"cpu_processes");
            Check(selected.Sources.Contains("performance.cpu_high_samples=4") &&
                selected.Sources.Contains("performance.ram_high_samples=4"),"both resources are supported by measurements");
            var invalid=Load(true,false);
            invalid.SafeFacts=invalid.SafeFacts.Replace("cpu_high_samples=4","cpu_high_samples=0");
            Check(!Case("performance",invalid).Checks.Active && !Case("performance",Load(false,false)).Checks.Active &&
                !Case("storage",Load(true,true)).Checks.Active &&
                !Case("performance",Evidence.Missing("performance","Unavailable")).Checks.Active,
                "inconsistent, low, unrelated or unavailable sample does not trigger a load diagnosis");
            bool rejected=false;
            try { cpu.Checks.Select(new[]{"cpu_processes"},Case("performance",Load(true,false))); }
            catch(FormatException) { rejected=true; }
            Check(rejected,"proof cannot be supplied by a different observation set");
        }

        private static Evidence Disk(ushort health,ulong errors,byte wear,bool complete)
        {
            var disk=new ExtraCollectors.Disk { Id="PrivateDisk",Health=health,
                Metrics=complete ? new ExtraCollectors.Counter { Id="PrivateDisk", Reads=errors, Writes=0, Wear=wear } : null };
            return ExtraCollectors.AssessDisks(new[]{disk},true);
        }

        private static void Storage()
        {
            var both=Case("performance",Load(true,false),Disk(2,0,20,true));
            var selected=Pick(both,"backup_check");
            Check(selected.Sources.Contains("physical.unhealthy=1") && selected.Sources.Contains("performance.cpu_high_samples=4") &&
                selected.Text.Contains("proteggi i dati") &&
                selected.Text.IndexOf("proteggi i dati",StringComparison.Ordinal)<selected.Text.IndexOf("CPU",StringComparison.Ordinal) &&
                !selected.Text.Contains("PrivateDisk"),"protect data before considering a CPU load");
            Reject(both,"compare_workload");
            Reject(both,"cpu_processes");
            var partial=Case("storage",new Evidence("storage","info","","","volumes=1 low=0"),Disk(1,0,0,false));
            selected=Pick(partial,"media_identity");
            Check(selected.Sources.Contains("physical.health_warning=1") && selected.Sources.Contains("physical.complete=0") &&
                selected.Text.Contains("parziale"),"a detected risk takes priority despite unavailable counters");
            Check(Pick(Case("data",Disk(0,3,100,true)),"backup_check").Sources.Contains("physical.uncorrected_disks=1") &&
                Pick(Case("storage",Disk(0,0,100,true)),"backup_check").Sources.Contains("physical.max_wear_pct=100"),
                "uncorrected errors and reported wear limit on otherwise healthy disk");
            var invalid=Disk(2,0,5,true);
            invalid.SafeFacts=invalid.SafeFacts.Replace("unhealthy=1","unhealthy=2");
            Check(!Case("storage",invalid).Checks.Active && !Case("storage",Disk(0,0,1,true)).Checks.Active &&
                !Case("data",Disk(5,0,1,false)).Checks.Active && !Case("storage",Evidence.Missing("physical","")).Checks.Active,
                "unknown state and impossible disk counters are not evidence of failure");
        }

        private static Evidence Catalog(bool fault)
        {
            var index=new DriverMatch();
            index.AddDevice("PrivateInstance","PrivatePeripheral",new[]{"A"},null,fault ? 28 : 0);
            index.AddDevice("Second","Healthy",new[]{"B"},null,0);
            index.AddDevice("Third","Disabled",new[]{"C"},null,22);
            index.BeginCatalog();
            foreach(string id in new[]{"A","A","B","C","D"}) index.Describe(id);
            return new Evidence("driver_cache","info","","",
                "source=cache result=complete offers=5 marked_optional=0"+index.Facts()){ LocalState=index.Snapshot() };
        }

        private static Evidence Devices(bool fault)
        {
            return new Evidence("devices",fault ? "warning" : "info","","",
                "present=3 disabled=1 cm22=1 unknown=0 complete=1 "+(fault ?
                "faults=1 cm28=1 missing_drivers=1" : "faults=0 missing_drivers=0"));
        }

        private static void Drivers()
        {
            var ledger=Case("drivers",Devices(true),Catalog(true));
            var selected=Pick(ledger,"hardware");
            Check(selected.Sources.Contains("devices.faults=1") && selected.Sources.Contains("driver_cache.match_faulted=2") &&
                selected.Sources.Contains("driver_cache.match_healthy=1") && selected.Sources.Contains("driver_cache.match_disabled=1") &&
                selected.Sources.Contains("driver_cache.match_none=1") && selected.Text.Contains("verificabile · 1") &&
                !selected.Text.Contains("PrivatePeripheral") && !selected.Text.Contains("PrivateInstance"),
                "one failing instance, two matching packages, separate healthy, disabled and unmatched offers");
            var healthy=Case("drivers",Devices(false),Catalog(false));
            Check(Pick(healthy,"catalog").Sources.Contains("driver_cache.match_healthy=3"),
                "availability of a package does not establish a fault");
            Reject(healthy,"device_history");
            var broken=Catalog(true);
            broken.SafeFacts=broken.SafeFacts.Replace("match_faulted=2","match_faulted=4");
            var orphan=Catalog(true);
            orphan.LocalState="";
            foreach(var e in new[] { broken,orphan,Catalog(false) }) {
                selected=Pick(Case("drivers",Devices(true),e),"hardware");
                Check(selected.Text.Contains("Abbinamenti non verificabili") &&
                    !selected.Sources.Any(x=>x.StartsWith("driver_cache.match_",StringComparison.Ordinal)),
                    "inconsistent observations or lost local state suppress device attribution");
            }
            var wrong=Catalog(true);
            wrong.SafeFacts=wrong.SafeFacts.Replace("source=cache","source=online");
            Reject(Case("drivers",Devices(true),wrong),"catalog");
            wrong=Catalog(true);
            wrong.SafeFacts=wrong.SafeFacts.Replace("result=complete","result=partial");
            Reject(Case("drivers",Devices(true),wrong),"catalog");
        }

        private static void RejectFreeText(Ledger ledger,string fact)
        {
            string reply=Wire.Json().Serialize(new {proof=new[]{fact},hypothesis="A",next="B",verify="C"});
            try { Decision.Parse(reply,new string[0],ledger); }
            catch(ModelException e) { if(e.Issue==DecisionIssue.CheckSelection)return; throw; }
            throw new InvalidOperationException("A cited fact does not authorize an arbitrary diagnosis");
        }

        private static void ProviderFlow()
        {
            foreach(var row in new[]{
                new[]{"Avviso antivirus su Windows","protection","antivirus.health=0","windows_security"},
                new[]{"Il PC si riavvia","crashes","events.critical=0","event_timeline"}}) {
                int calls=0;
                string final=Wire.Json().Serialize(new {checks=new[]{row[3]}});
                var agent=new Agent {
                    Collect=AgentTests.Fake,Approve=payload=>true,
                    Ask=(payload,token)=>++calls==1 ? "{\"tools\":[]}" : final
                };
                var report=agent.Run(row[0],null,CancellationToken.None);
                Check(report.Topic==row[1] && calls==2 && report.Consulted && !report.Verified &&
                    report.Citations.Contains(row[2]) && report.Reply.StartsWith("Riscontro locale",StringComparison.Ordinal),
                    "model orders an eligible check with the local reading first "+row[1]);
                calls=0;
                final=Wire.Json().Serialize(new {proof=new[]{row[2]},hypothesis="A",next="B",verify="C"});
                report=agent.Run(row[0],null,CancellationToken.None);
                Check(calls==3 && !report.Consulted && report.Citations.Length==0 &&
                    report.Reply==Triage.Local(report),"arbitrary interpretation falls back to local checks "+row[1]);
                calls=0;
                string id=row[2].Split('.')[0];
                agent.Collect=(key,approved,token)=>key==id ? Evidence.Missing(id,"unavailable") : AgentTests.Fake(key,approved,token);
                report=agent.Run(row[0],null,CancellationToken.None);
                Check(calls==0 && !report.Consulted && !report.Verified && report.Reply==Triage.Local(report),
                    "do not send unrelated measures to infer missing primary evidence "+row[1]);
            }
        }

        private static void Protection()
        {
            var history=new Evidence("updates","info","","","complete=1 failed=15");
            var missing=Case("protection",Evidence.Missing("antivirus","unavailable"),history);
            Check(!missing.Checks.Active && missing.Check(new[]{"updates.failed=15"})==DecisionIssue.MissingPrimary,
                "update history cannot substitute for AV status");
            RejectFreeText(missing,"updates.failed=15");
            foreach(int health in new[]{0,1,2,3}) {
                var row=Collectors.AntivirusStatus(0,health,true);
                var ledger=Case("protection",history,row);
                var answer=Pick(ledger,"on_demand");
                Check(answer.Sources.Length==3 && answer.Sources.Contains("antivirus.health="+health) &&
                    answer.Sources.Contains("antivirus.clam_bundle=1") && answer.Text.Contains(row.Summary) &&
                    row.Comparable==(health!=1) && (row.Status=="warning")== (health>=2),
                    "independent WSC category and portable scanner presence "+health);
                RejectFreeText(ledger,"antivirus.health="+health);
            }
            foreach(var row in new[]{Collectors.AntivirusStatus(1,2,false),Collectors.AntivirusStatus(-1,0,false),
                Collectors.AntivirusStatus(0,4,false)}) {
                var ledger=Case("protection",history,row);
                Check(!row.Comparable && row.Status=="info" &&
                    Pick(ledger,"windows_security").Sources.Contains("antivirus.health=nd"),
                    "WSC errors, unavailable service and out-of-range values are unknown");
                Reject(ledger,"on_demand");
            }
            var conflict=Collectors.AntivirusStatus(0,0,false);
            conflict.SafeFacts="health=0 clam_bundle=1 complete=0";
            Check(!Case("protection",conflict).Checks.Active,"inconsistent WSC evidence");
        }

        private static void Crashes()
        {
            var events=new Evidence("events","warning","","",
                "days=7 logs=2 complete=1 critical=1 errors=46 unexpected_power=1 whea=0 app_errors=0");
            var history=new Evidence("boot_history","info","","",
                "days=7 boots=nd boot_complete=0 bugchecks=1 crash_complete=1 complete=0");
            var ledger=Case("crashes",events,history);
            Decision answer=Pick(ledger,"stop_code","event_timeline");
            Check(answer.Sources.Contains("events.unexpected_power=1") && answer.Sources.Contains("boot_history.bugchecks=1") &&
                answer.Sources.Contains("boot_history.crash_complete=1") && answer.Sources.Length<=12 &&
                answer.Text.Contains("1 evento critico e 46 errori") &&
                Collectors.EventSummary(2,1).Contains("2 eventi critici e 1 errore "), "event grammar and independent bugcheck evidence");
            Reject(ledger,"whea_record");
            Reject(ledger,"app_failures");
            RejectFreeText(ledger,"events.critical=1");
            history.SafeFacts=history.SafeFacts.Replace("crash_complete=1","crash_complete=0");
            ledger=Case("crashes",events,history);
            Reject(ledger,"stop_code");
            Check(!Pick(ledger,"event_timeline").Sources.Any(t=>t.StartsWith("boot_history.",StringComparison.Ordinal)),
                "partial bugcheck count cannot be interpreted as a complete sample");
            events.SafeFacts=events.SafeFacts.Replace("whea=0 app_errors=0","whea=2 app_errors=1");
            Check(Pick(Case("crashes",events),"whea_record","app_failures").Sources.Contains("events.whea=2"),
                "checks require a matching source in the sampled events");
            foreach(string facts in new[]{events.SafeFacts.Replace("whea=2","whea=47"),
                events.SafeFacts.Replace("complete=1","complete=0"),events.SafeFacts.Replace("critical=1","critical=1024"),
                events.SafeFacts.Replace("logs=2","logs=1"),events.SafeFacts+" whea=0"}) {
                var partial=Case("crashes",new Evidence("events","warning","","",facts));
                Check(!partial.Checks.Active,"partial or inconsistent log sample");
                RejectFreeText(partial,"events.unexpected_power=1");
            }
        }

        public static void Run()
        {
            Performance();
            Storage();
            Drivers();
            Protection();
            Crashes();
            ProviderFlow();
            Console.WriteLine("PASS guarded performance, storage protection and per-instance driver guidance");
            Console.WriteLine("PASS grounded Windows antivirus status, scanner eligibility and crash event timelines");
        }
    }
}
