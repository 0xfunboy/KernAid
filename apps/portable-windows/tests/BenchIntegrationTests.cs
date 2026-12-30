using System;
using System.Linq;
using System.Threading;

namespace KernAid.Portable
{
    internal static class BenchIntegrationTests
    {
        static void Require(bool ok,string issue)
        {
            if(!ok)throw new Exception("Banco · "+issue);
        }
        static CaseFile Read(string topic,string question,string flags)
        {
            var agent=new Agent { RepeatTopic=topic,Collect=(id,online,cancel)=>{
                if(id=="physical")return new Evidence(id,"info","","","disks=1 health_warning=0 unhealthy=0 health_unknown=0 complete=1");
                if(id=="services")return new Evidence(id,"info","","",flags);
                return AgentTests.Fake(id,online,cancel);
            }};
            var c=agent.Run(question,null,CancellationToken.None);
            c.Mode=WorkMode.Automatic;
            c.ObservedUtc=c.ObservedUtc.AddSeconds(-1);
            c.CaseId="bb06ba190f874579956bf48549ee6792";
            return c;
        }
        internal static void Run()
        {
            const string combo="Internet non funziona. Windows Update non cerca aggiornamenti. Risolvi tutto.";
            var pair=new WorkOrder(combo,WorkMode.Automatic,"",false);
            var batch=pair.Topics.Select(t=>Read(t,combo,"selected=2")).ToArray();
            Require(pair.Topics.SequenceEqual(new[]{"network","updates"}),"due ambiti distinti");
            foreach(var c in batch) {
                c.Items.RemoveAll(v=>v.Id=="connectivity");
                c.Items.Add(new Evidence("connectivity","warning","","","nic_disabled=1 nic_found=1 proxy_stale=1"));
            }
            var first=new Execution(pair,true);
            Require(first.Select(batch[0],batch,DateTime.UtcNow)=="enable_link" &&
                first.Select(batch[1],batch,DateTime.UtcNow)=="update_proxy","prove distinte di Ethernet e WinHTTP");
            var previous=batch[0];
            previous.Receipt="Applied";
            batch[0]=Read("network",combo,"selected=2");
            batch[0].Baseline=previous;
            batch[0].Items.RemoveAll(v=>v.Id=="connectivity");
            batch[0].Items.Add(new Evidence("connectivity","warning","","","nic_disabled=0 nic_found=1 proxy_stale=1"));
            batch[0].ObservedUtc=previous.ObservedUtc.AddMilliseconds(10);
            Require(!Execution.CanReplanConnection(pair,batch,batch[0],DateTime.UtcNow),"scarta le osservazioni precedenti");
            previous.Superseded=batch[1].Superseded=true;
            var oldUpdates=batch[1];
            foreach(var unknown in new[]{1,0}) {
                var sample=new Agent{Collect=(id,online,cancel)=>{
                    Require(!online,"nessun invio o ricerca automatica durante la rilettura");
                    if(id=="physical")return new Evidence(id,"info","","","disks=1 health_warning=0 unhealthy=0 health_unknown="+unknown+" complete=0");
                    if(id=="connectivity")return new Evidence(id,"warning","","","nic_disabled=0 nic_found=1 proxy_stale=1");
                    return AgentTests.Fake(id,online,cancel);
                }};
                batch[1]=Execution.Revisit(oldUpdates,previous,batch[0],sample,CancellationToken.None);
                Require(batch[1].Remeasured==(unknown==0),"salute nota obbligatoria anche senza contatori SMART");
                if(unknown==1)Require(!Execution.CanReplanConnection(pair,batch,batch[0],DateTime.UtcNow),"stop su salute ignota");
            }
            Require(Execution.CanReplanConnection(pair,batch,batch[0],DateTime.UtcNow),"seconda revisione dopo rilettura");
            batch[1].Find("connectivity").SafeFacts="nic_disabled=0 nic_found=1 proxy_stale=nd";
            Require(!Execution.CanReplanConnection(pair,batch,batch[0],DateTime.UtcNow),"ferma la sequenza su proxy ignoto");
            foreach(var text in new[]{"Ripara solo la rete.","Non riparare la rete.","Internet non funziona. Controlla.","Ripara Windows Update?"})
                Require(!BenchPolicy.ConnectionIntent(text,"network") && !BenchPolicy.ConnectionIntent(text,"updates"),"consenso ambiguo");
            const string request="Internet non funziona. Windows Update non cerca aggiornamenti. La stampante non stampa. Riattiva lo spooler di stampa.";
            var order=new WorkOrder(request,WorkMode.Automatic,"",false);
            Require(order.Topics.SequenceEqual(new[]{"network","updates","print"}) && BenchPolicy.MayProbe(order),"ambiti");
            var job=new Execution(order,true);
            Require(BenchPolicy.PrintRequested("Non riesco a stampare. Risolvi.") &&
                !BenchPolicy.PrintRequested("Non riesco a stampare. Risolvi il Wi-Fi.") &&
                !BenchPolicy.PrintRequested("Non riesco a stampare. Non avviare servizi. Risolvi."),"ambito della richiesta");
            var reading=new Collectors.ServiceReading();
            reading.Observe(ServiceTarget.Print,"Stopped","Auto","Own Process",0u,0u,0u);
            string facts="spooler_clean="+reading.CleanStop+" spooler_failed="+reading.Failed+" spooler_running="+reading.Running;
            var group=order.Topics.Select(t=>Read(t,request,facts)).ToArray();
            Require(job.Select(group[2],group,DateTime.UtcNow)=="resume_spooler" &&
                job.Select(group[1],group,DateTime.UtcNow)=="","una sola azione documentata");
            group[1].Items.RemoveAll(e=>e.Id=="physical");
            group[1].Items.Add(new Evidence("physical","warning","","","health_warning=1"));
            Require(job.Select(group[2],group,DateTime.UtcNow)=="","supporto a rischio in altro ambito");
            foreach(var bad in new[]{"","spooler_clean=0 spooler_running=0 spooler_failed=1","spooler_running=0",
                "spooler_clean=1 spooler_failed=0 spooler_running=1"})
                Require(WorkOrder.View(Read("print",request,bad),DateTime.UtcNow)=="","evidenza insufficiente");
            foreach(var unsafeText in new[]{"Lo spooler è fermo","Non riattivare lo spooler","Scanner e stampante. Riattiva la stampa.",
                request+" SFC /scannow",request+" Cancella la coda.","Riattiva lo spooler?", "DISM.exe /Online /Cleanup-Image /RestoreHealth. Ripara la stampa."})
                Require(WorkOrder.View(Read("print",unsafeText,facts),DateTime.UtcNow)=="","revisione non ammessa");
            var before=new Evidence("network","warning","","","interfaces=1 up=0 addressed=0 gateway=0 dns=0 configured=0 unknown=0"){LocalState=new string('a',64)};
            var after=new Evidence("network","info","","","interfaces=1 up=1 addressed=1 gateway=1 dns=1 configured=1 unknown=0"){LocalState=before.LocalState};
            var failure=Evidence.Missing("wu_probe","Ricerca fallita.");
            var success=new Evidence("wu_probe","ok","Risposta.","","complete=1");
            Require(BenchPolicy.CanRetry(before,after,failure) && !BenchPolicy.CanRetry(before,after,success) &&
                !BenchPolicy.CanRetry(before,before,failure),"ripetizione condizionata");
            after.LocalState=new string('b',64);
            Require(!BenchPolicy.CanRetry(before,after,failure),"adattatore cambiato");
            Require(BenchPolicy.SearchResult(before,failure,success).Status=="ok" &&
                BenchPolicy.SearchResult(before,failure,null).Status=="warning","esito della ricerca");
            Require(!Workers.HostTool("clam_scan") && !Workers.HostTool("software_query") &&
                Triage.Topic("Analizza un file con ClamAV","")=="protection","selezione locale");
            foreach(WorkMode mode in Enum.GetValues(typeof(WorkMode)))
            foreach(WorkMode original in Enum.GetValues(typeof(WorkMode)))
            foreach(bool ask in new[]{false,true}) {
                bool direct=mode==WorkMode.Automatic && original==WorkMode.Automatic && !ask;
                Require(BenchPolicy.WithoutReview(mode,original,ask)==direct,"copia automatica solo nella modalità richiesta");
                int prompts=0;
                Func<bool?> decline=()=>{prompts++;return false;};
                Require(BenchPolicy.ScanUpdate(mode,original,ask,true,decline)==false && prompts==0,
                    "Solo locale previene sia il contatto sia la domanda");
                Require(BenchPolicy.ScanUpdate(mode,original,ask,false,decline)==direct && prompts==(direct?0:1),
                    "scansione automatica o scelta esplicita");
                if(!direct)Require(!BenchPolicy.ScanUpdate(mode,original,ask,false,()=>null).HasValue,
                    "scansione annullabile con anteprima");
            }
            Console.WriteLine("PASS Full Auto copy and ClamAV prompts, local override, optional review and cancellation");
            var missing=BenchPolicy.ScanResult(new ClamResult {Status="incomplete",Summary="Nessun verdetto"});
            Require(!missing.Comparable && missing.SafeFacts.Contains("detected=nd"),"incompleto non esclude un rilevamento");
            var interrupted=BenchPolicy.ScanResult(new ClamResult {Status="detected",Partial=true,Detected=1,Scanned=3});
            Require(interrupted.Status=="warning" && interrupted.SafeFacts.Contains("completed=0 detected=1"),
                "il rilevamento resta visibile anche se la scansione è interrotta");
            var omitted=BenchPolicy.ScanResult(new ClamResult {Status="clean",Skipped=1,Scanned=5});
            Require(!omitted.Comparable && omitted.SafeFacts.Contains("completed=0 detected=nd"),
                "le esclusioni impediscono un verdetto completo");
        }
    }
}
