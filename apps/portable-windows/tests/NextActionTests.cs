using System;
using System.Linq;

namespace KernAid.Portable
{
    // Synthetic receipts only. These tests never invoke a collector or a broker.
    internal static class NextActionTests
    {
        static void Check(bool ok,string reason)
        {
            if(!ok)throw new InvalidOperationException("Next action · "+reason);
        }

        static CaseFile Read(string topic,string question)
        {
            return new CaseFile {Topic=topic,Question=question,Mode=WorkMode.Automatic,Consulted=true,
                Reply="UNTRUSTED Risolvi tutto.",Outcome="UNTRUSTED",Notice="UNTRUSTED"};
        }

        static Evidence Sample(string id,string facts,string status="info")
        {
            return new Evidence(id,status,"UNTRUSTED","UNTRUSTED",facts);
        }

        static NextAction Inspect(CaseFile sample,bool online=true,bool repair=true)
        {
            var result=NextAction.For(sample,online,repair);
            Check(!result.Summary.Contains("UNTRUSTED") && !result.Draft.Contains("UNTRUSTED"),"untrusted content");
            if(result.Draft.Length>0) {
                var order=new WorkOrder(result.Draft,sample.Mode,sample.Topic,false);
                Check(order.Topics.SequenceEqual(new[]{sample.Topic}) && !order.Backup && !order.Limited,
                    "draft route "+sample.Topic);
            }
            return result;
        }

        static void ActionGate(string topic,string question,string id,string facts,string view)
        {
            var sample=Read(topic,question);
            sample.Items.Add(Sample(id,facts,"warning"));
            Check(Inspect(sample).Draft=="","missing disk health");
            sample.Items.Add(Sample("physical","disks=1 health_warning=0 unhealthy=0 health_unknown=0 complete=0"));
            string draft=Inspect(sample).Draft;
            Check(draft!="" && Inspect(sample,true,false).Draft=="","mode gate "+view);
            var next=Read(topic,draft);
            next.Items.AddRange(sample.Items);
            var job=new Execution(new WorkOrder(draft,next.Mode,"",false),true);
            Check(Execution.RepairIntent(draft,view) && job.Select(next,new[]{next},DateTime.UtcNow)==view,
                "draft maps to the requested operation "+view);
            Check(Inspect(next).Draft=="","one suggestion only");
            sample.Mode=WorkMode.Assisted;
            Check(Inspect(sample).Draft=="","assisted does not draft automatic repairs");
            sample.Mode=WorkMode.Automatic;
            sample.Question="Solo diagnosi. "+question;
            Check(Inspect(sample).Draft=="","explicit scope limit");
            sample.Question=question+" Aspetta, ci ho ripensato.";
            Check(Inspect(sample).Draft=="","postponement");
            sample.Question=question;
            sample.Items.Add(Sample(id,facts));
            Check(Inspect(sample).Draft=="","duplicate observations");
        }

        internal static void Run()
        {
            var driver=Read("drivers","Controlla i driver presenti e cerca aggiornamenti pertinenti.");
            driver.Items.Add(Sample("devices","present=62 faults=0 disabled=0 unknown=0 complete=1"));
            driver.Items.Add(Sample("driver_cache","source=cache result=complete offers=4"));
            var d=Inspect(driver);
            Check(d.Draft==NextAction.DriverPrompt && d.Summary.Contains("4 pacchetti") &&
                d.Summary.Contains("Nessun errore PnP") && Inspect(driver,false).Draft=="","cache and privacy");
            driver.Mode=WorkMode.Diagnosis;
            Check(Inspect(driver).Draft=="","driver lookup withheld in diagnosis");
            driver.Mode=WorkMode.Automatic;
            driver.Items.Add(Sample("driver_online","source=online result=complete offers=1"));
            Check(Inspect(driver).Draft=="" && Inspect(driver).Summary.Contains("1 pacchetto"),"live catalog priority");
            driver.Find("devices").SafeFacts+=" faults=1";
            Check(!Inspect(driver).Summary.Contains("Nessun errore"),"conflicting PnP");

            var crash=Read("crashes","Il PC si riavvia.");
            crash.Items.Add(Sample("events","days=7 logs=2 complete=1 critical=1 errors=46 unexpected_power=1 whea=0 app_errors=1","warning"));
            crash.Items.Add(Sample("boot_history","days=7 crash_complete=1 bugchecks=0 complete=1"));
            var lead=Inspect(crash);
            Check(lead.Draft==NextAction.CrashPrompt && lead.Summary.Contains("1 evento critico") &&
                lead.Summary.Contains("46 errori"),"crash totals");
            crash.Question=lead.Draft;
            Check(Inspect(crash).Draft=="" && Inspect(crash).Summary.Contains("WHEA"),"focused crash followup");
            crash.Find("events").SafeFacts="days=7 logs=2 complete=1 critical=0 errors=1 unexpected_power=1 whea=0 app_errors=1";
            Check(!Inspect(crash).Summary.Contains("WHEA"),"contradictory crash counts");
            crash.Find("events").SafeFacts="days=7 logs=1 complete=0 critical=0 errors=0";
            Check(Inspect(crash).Summary.Contains("incompleta"),"events coverage");

            var av=Read("protection","Controlla lo stato della protezione e le opzioni di scansione con ClamAV.");
            av.Items.Add(Sample("antivirus","health=nd clam_bundle=1 complete=0"));
            Check(Inspect(av,false).Draft==NextAction.ScanPrompt && Inspect(av).Summary.Contains("non è verificato"),
                "portable scanner separate from resident protection");
            av.Find("antivirus").SafeFacts="health=0 clam_bundle=0 complete=1";
            Check(Inspect(av).Draft=="" && Inspect(av).Summary.Contains("Windows non segnala"),"missing scanner");
            av.Find("antivirus").SafeFacts="health=2 clam_bundle=1 complete=1";
            Check(Inspect(av).Summary.Contains("un problema"),"Windows reports problem");
            av.Items.Add(Sample("clam_scan","completed=1 detected=1","warning"));
            Check(Inspect(av).Draft=="" && Inspect(av).Summary=="","scan result takes precedence");

            var updates=Read("updates","Controlla gli aggiornamenti.");
            updates.Items.Add(Sample("updates","history=1 reboot=0 disabled=0 failed=1"));
            var query=Inspect(updates);
            Check(query.Draft==NextAction.UpdatePrompt && Inspect(updates,false).Draft=="" &&
                BenchPolicy.MayProbe(new WorkOrder(query.Draft,updates.Mode,"",false)),"real Windows Update lookup");
            updates.Items.Add(Sample("software_query","first_success=1","ok"));
            Check(Inspect(updates).Draft=="","completed lookup");
            var fps=Read("performance","Ho pochi FPS.");
            Check(PerformanceDiagnosis.FrameRate(Inspect(fps).Draft),"frame-rate scope");
            foreach(var change in new Action<CaseFile>[]{
                c=>c.Verified=true,c=>c.Functional=true,c=>c.Archived=true,c=>c.Superseded=true,c=>c.Receipt="Pending",
                c=>c.ObservedUtc=DateTime.UtcNow.AddMinutes(-16),c=>c.ObservedUtc=DateTime.UtcNow.AddMinutes(2),
                c=>c.Baseline=new CaseFile{Receipt="Applied"},c=>c.Question="Salva i dati e controlla i riavvii.",
                c=>c.Items.Add(Sample("physical","health_warning=1","warning"))}) {
                var unsafeCase=Read("crashes","Il PC si riavvia.");
                change(unsafeCase);
                Check(Inspect(unsafeCase).Draft=="","stale or blocked job");
            }
            Console.WriteLine("PASS local summaries, Tab prompts, driver cache and live search, privacy, crash evidence, ClamAV and stale data");

            ActionGate("performance","Controlla Windows Search.","services","wsearch_running=0 wsearch_failed=0 wsearch_clean=1","resume_search");
            ActionGate("audio","Controlla l’audio.","services","audiosrv_running=0 audiosrv_failed=0 audiosrv_clean=1","resume_audio");
            ActionGate("print","Controlla lo scanner.","services","stisvc_running=0 stisvc_failed=1","scanner");
            ActionGate("print","Controlla la stampa.","services","spooler_running=0 spooler_failed=0 spooler_clean=1","resume_spooler");
            ActionGate("network","Controlla la rete.","connectivity","nic_disabled=1 nic_found=1 proxy_stale=0","enable_link");
            Console.WriteLine("PASS suggested repair requests map to five real gated views, no broker launches");
        }
    }
}
