using System;
using System.Linq;
using System.Threading;

namespace KernAid.Portable
{
    internal static class WorkOrderTests
    {
        static void Check(bool success,string what)
        {
            if(!success)throw new InvalidOperationException("Work order · "+what);
            Console.WriteLine("PASS work order · "+what);
        }

        internal static void Run()
        {
            var auto=WorkMode.Automatic;
            var multi=new WorkOrder("Non va il Wi-Fi e non sento l’audio. Trova la causa e risolvi.",auto,"",false);
            var media=new WorkOrder("Salva foto e video su questa chiavetta e poi risolvi il problema",auto,"audio",false);
            var unknown=new WorkOrder(media.Question,auto,"",false);
            var manual=new WorkOrder("Non va lo scanner",auto,"",true);
            var extra=new WorkOrder("Wi-Fi, audio, driver, disco, aggiornamenti",auto,"",false);
            var simple=new WorkOrder("Ottimizza",auto,"",false);
            Check(multi.Topics.SequenceEqual(new[]{"network","audio"}) && !multi.Backup &&
                media.Topics.SequenceEqual(new[]{"data","audio"}) && media.Backup &&
                unknown.Topics.SequenceEqual(new[]{"data","generic"}) &&
                manual.Topics.SequenceEqual(new[]{"data","print"}) && manual.Backup &&
                extra.Limited && extra.Topics.Length==WorkOrder.Limit && simple.Topics.Single()=="performance",
                "independent symptoms, explicit media prerequisite, contextual and unspecified repair, limits");
            foreach(var text in new[]{
                "Controlla i driver presenti e cerca aggiornamenti pertinenti.",
                "Esamina le periferiche, verifica se ci sono aggiornamenti disponibili.",
                "Controlla i driver audio e aggiornali.",
                "Elenca i driver. Sono aggiornati?",
                "Controlla i driver e cerca su Windows Update gli aggiornamenti compatibili.",
                "Cerca aggiornamenti dei driver tramite Windows Update."})
                Check(new WorkOrder(text,auto,"updates",false).Topics.SequenceEqual(new[]{"drivers"}),
                    "driver update scope · "+text);
            foreach(var text in new[]{
                "Controlla i driver e Windows Update.",
                "Aggiorna i driver e Windows.",
                "Controlla i driver e cerca aggiornamenti del sistema operativo.",
                "Controlla le periferiche e verifica gli aggiornamenti software.",
                "Controlla i driver, verifica gli aggiornamenti falliti.",
                "Driver, aggiornamenti."})
                Check(new WorkOrder(text,auto,"",false).Topics.SequenceEqual(new[]{"drivers","updates"}),
                    "independent update scope · "+text);
            Check(new WorkOrder("Salva i PDF, controlla i driver e cerca aggiornamenti, poi verifica la rete.",
                auto,"",false).Topics.SequenceEqual(new[]{"data","drivers","network"}),"retain backup and unrelated symptoms");
            Check(new WorkOrder("Verifica i driver e la rete, cerca aggiornamenti.",auto,"",false).Topics
                .SequenceEqual(new[]{"drivers","network","updates"}),"a new symptom ends device context");
            foreach(var text in new[]{"Ripara i file di sistema con SFC e DISM.","SFC /scannow",
                "DISM.exe /Online /Cleanup-Image /RestoreHealth","Ripara i file protetti."}) {
                foreach(string prior in new[]{"","protection","drivers","audio","network","updates","performance"}) {
                    var repair=new WorkOrder(text,auto,prior,false);
                    if(!repair.Topics.SequenceEqual(new[]{"generic"}) || repair.Backup || BenchPolicy.MayProbe(repair))
                        throw new InvalidOperationException("System integrity must not inherit another topic.");
                }
            }
            var protectedWork=new WorkOrder("Prima salva i PDF, poi ripara i file di sistema con SFC.",auto,"protection",false);
            Check(protectedWork.Backup && protectedWork.Topics.SequenceEqual(new[]{"data","generic"}) &&
                new WorkOrder("Controlla la rete e poi esegui SFC.",auto,"protection",false).Topics.SequenceEqual(new[]{"generic","network"}),
                "system integrity keeps explicit backup and independent diagnostics");
            var external=new WorkOrder("Salva foto e video del MacBook e risolvi l’audio",auto,"",true);
            var repeat=new WorkOrder(media.Question,auto,"audio",true,"audio");
            Check(!external.Backup && external.Topics.Single()=="macos" && !repeat.Backup && repeat.Topics.Single()=="audio",
                "advice and recheck cannot launch a copy");
            int reviews=0;
            foreach(var pair in new[]{new[]{"storage","storage"},new[]{"updates","updates"},new[]{"boot","boot_history"},
                    new[]{"display","devices"},new[]{"crashes","events"},new[]{"protection","antivirus"}}) {
                var result=new CaseFile {Topic=pair[0]};
                result.Items.Add(new Evidence("services","warning","SECONDARY","","running=2"));
                result.Items.Add(new Evidence(pair[1],"info","PRIMARY","",""));
                Check(WorkOrder.Next(result).Contains("PRIMARY") && !WorkOrder.Next(result).Contains("SECONDARY"),
                    "topic summary starts from requested evidence "+pair[0]);
                result.Items.RemoveAt(1);
                Check(!WorkOrder.Next(result).Contains("SECONDARY"),"missing primary reading stays explicit "+pair[0]);
            }
            var denied=new WorkOrder("Audio",auto,"",false);
            var assisted=new WorkOrder("Audio",WorkMode.Assisted,"",false);
            Check(!denied.Review("first",p=>{reviews++;return false;}) && !denied.Review("next",p=>{reviews++;return true;}) &&
                multi.Review("first",p=>{reviews++;return true;}) && multi.Review("next",p=>{reviews++;return false;}) &&
                !multi.Review(@"C:\Users\Example",p=>true) &&
                assisted.Review("first",p=>{reviews++;return true;}) && assisted.Review("next",p=>{reviews++;return false;}) &&
                reviews==3,"one disclosure per job including assisted mode, decline cannot be replayed");
            foreach(WorkMode mode in Enum.GetValues(typeof(WorkMode))) {
                foreach(Sharing share in Enum.GetValues(typeof(Sharing))) {
                    int asked=0;
                    var q=new WorkOrder("Windows Update e rete",mode,"",false);
                    Func<string,bool> allow=value=>{asked++;return value==q.Question;};
                    for(int step=0;step<6;++step)
                        Check(q.Review("step "+step,allow,share)==(share!=Sharing.Local),"all requests obey the privacy choice");
                    Check(asked==(share==Sharing.Review?1:0) && !q.Review(@"D:\Clienti\Privato",allow,share),
                        "privacy prompt count and block unsafe follow-ups");
                    var fresh=new WorkOrder(q.Question,mode,"",false);
                    Check(!fresh.Review(q.Question,p=>false) && !fresh.Review("next",allow),"recheck has its own disclosure");
                }
            }
            var before=new CaseFile { Topic="audio",Question="Messaggio precedente",Consulted=true, Scope="" };
            string flags="audiosrv_running=0 stisvc_running=0 spooler_running=1";
            var agent=new Agent {CurrentQuestionOnly=true, Collect=(id,on,token)=>id=="services"?
                new Evidence("services","info","","",flags):AgentTests.Fake(id,on,token)};
            agent.Approve=payload=>{
                if(payload.Contains(before.Question))throw new Exception("Stale question disclosed");
                return false;
            };
            agent.Ask=(payload,token)=>{throw new Exception("Request after decline");};
            var stop=CancellationToken.None;
            var sound=agent.Run("Nessun audio",before,stop);
            var scan=agent.Run("Lo scanner non funziona",null,stop);
            var print=agent.Run("La stampante non funziona",null,stop);
            var now=DateTime.UtcNow;
            Check(WorkOrder.View(sound,now)=="" && !sound.Verified,"diagnosis never offers a privileged action");
            sound.Mode=scan.Mode=print.Mode=auto;
            Check(WorkOrder.View(sound,now)=="audio" && WorkOrder.View(scan,now)=="scanner" && WorkOrder.View(print,now)=="" &&
                WorkOrder.View(sound,now.AddMinutes(16))=="" && WorkOrder.View(sound,now.AddMinutes(-1))=="",
                "exact service, symptom and fresh reading required");
            sound.Superseded=true;
            Check(WorkOrder.View(sound,now)=="","older observations cannot reopen a guided action");
            flags="audiosrv_running=1 stisvc_running=1 spooler_running=1";
            sound.ObservedUtc=scan.ObservedUtc=DateTime.UtcNow.AddSeconds(-1);
            var restored=agent.Run("Nessun audio",sound,stop);
            var acquired=agent.Run("Lo scanner non funziona",scan,stop);
            var unrelated=agent.Run("La stampante non funziona",scan,stop);
            Check(restored.Verified && !restored.Functional && acquired.Verified && !acquired.Functional &&
                !unrelated.Verified && !Harness.Confirm(restored,acquired,DateTime.UtcNow) &&
                Harness.Confirm(restored,restored,DateTime.UtcNow),"measured recovery and independent functional confirmation");
            var driver=new CaseFile {Topic="drivers",Mode=auto};
            driver.Items.Add(new Evidence("driver_online","info","","","source=online result=complete offers=1"));
            Check(WorkOrder.View(driver,DateTime.UtcNow)=="","online offers never route to a cached selection");
            driver.Items.Clear();
            driver.Items.Add(new Evidence("driver_cache","info","","","source=cache result=complete offers=1"));
            Check(WorkOrder.View(driver,DateTime.UtcNow)=="drivers","cache handoff has a complete cache observation");
        }
    }
}
