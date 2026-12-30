#if KERNAID_POWER_TRIAL && KERNAID_INTERRUPT && KERNAID_SCM_TRIAL
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Microsoft.Win32;

namespace KernAid.Maintenance
{
    // No shutdown capability in the guest. The offline Hyper-V test host
    // controls the separate power cycle after inspecting the parked writer.
    internal static partial class InterruptionController
    {
        static Journal power;
        [DllImport("advapi32.dll",ExactSpelling=true)]
        static extern int RegFlushKey(Microsoft.Win32.SafeHandles.SafeRegistryHandle key);

        // A live SCM 1060 is insufficient immediately before cutting power.
        // Only this lab build flushes SYSTEM. The service key is never edited.
        static void VerifyRemoval(bool persist)
        {
            using(var root=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services",false)) {
                Check.Require(root!=null,"Archivio SYSTEM non disponibile.");
                VerifyRemoved(root);
                if(persist) {
                    Check.Require(RegFlushKey(root.Handle)==0,"Scrittura del registro SYSTEM non confermata.");
                    VerifyRemoved(root);
                }
            }
        }

        static void VerifyRemoved(RegistryKey root)
        {
            Check.Require(ServiceRepair.TrialService.PriorAbsent(TrialBuild.Session),"Registrazione SCM presente.");
            using(var key=root.OpenSubKey(TrialBuild.Name,false))
                Check.Require(key==null && !root.GetSubKeyNames().Contains(TrialBuild.Name,StringComparer.OrdinalIgnoreCase),
                    "Registrazione SYSTEM presente.");
        }
        static string Proof(Journal.InterruptedSeal entry,string boot)
        {
            return Check.Join("LAB Power 1",TrialBuild.Session,boot,entry.Id,entry.PlanHash,
                entry.Stage,entry.Digest,entry.Ticket);
        }

        static Journal.InterruptedSeal ReadCut()
        {
            List<Journal> done;
            var cuts=Journal.Interrupted(out done);
            Require(cuts.Count==1 && done.Count==6 && cuts[0].Stage==Stage.Cancelled && cuts[0].Index==1);
            for(int n=1;n<=6;n++) {
                string end=history.Read("end"+n);
                var j=done.Single(row=>end==Receipt(row,n));
                Require(j.Last==Ends[n] && j.Item.Target==TrialMedia.ServiceName && j.Token.Length==0);
                done.Remove(j);
            }
            Refuses(()=>Journal.History());
            return cuts[0];
        }

        static void BeginPower()
        {
            step=860;
            TrialMedia.VerifyGuest();
            using(var guard=Store.Lock()) {
                Require(report.Flags==16383 && power!=null && power.Last==Stage.Ready &&
                    history.Read("removed")==TrialMedia.ServiceName &&
                    ServiceRepair.TrialService.PriorAbsent(TrialBuild.Session));
                new ServiceOperation(power).CheckBackup();
                string boot=Hardware.Boot();
                string plan=power.Item.Digest();
                report.Write("RECOVERED",69);
                if(!TrialController.Review("Interruzione di alimentazione   ·   solo VM",
                    "Servizio temporaneo rimosso. Sei prove completate. Annullamento di un piano separato mai eseguito.\r\n"+
                    "Durante la pubblicazione del registro sarà tolta alimentazione alla sola VM KernAid-LAB. "+
                    "Nessun servizio verrà avviato. La sessione Windows nella VM verrà persa.\r\n\r\n"+
                    "Prerequisiti   ·   VM isolata, nessun altro lavoro in corso, checkpoint conservato.\r\n"+
                    "Backup   ·   Piano e copie protette sul disco di laboratorio.\r\n"+
                    "Verifica   ·   Al nuovo avvio verificare tutti i registri e l'assenza del servizio.\r\n"+
                    "Ripristino   ·   Solo la copia originale del sigillo. In caso di discordanza preservare il disco.\r\n\r\n"+
                    "Servizio   "+TrialMedia.ServiceName+"\r\nPiano   "+plan,
                    "Prepara lo spegnimento della VM"))throw new OperationCanceledException();
                TrialMedia.VerifyGuest();
                Require(power.Item.Digest()==plan && ServiceRepair.TrialService.PriorAbsent(TrialBuild.Session));
                VerifyRemoval(true);
                history.Record("absence",Check.Join(TrialBuild.Session,boot,plan,TrialMedia.ServiceName));
                history.Record("boot",boot);
                history.Record("unused",Check.Join(boot,power.Item.Id,plan));
                power.Append(Stage.Cancelled,"");
            }
        }

        static void Park(Journal j)
        {
            step=862;
            var item=ReadCut();
            Require(item.Id==j.Item.Id && item.PlanHash==j.Item.Digest());
            history.Record("power",Proof(item,history.Read("boot")));
            VerifyRemoval(false);
            report.Write("INTERRUPTED",70);
            MessageBox.Show("Servizio rimosso. Registro tra evento e sigillo. In attesa dell'interruzione Hyper-V.\r\n"+
                "KernAid-LAB   ·   "+TrialBuild.Session+"\r\nEvento   "+item.Digest+
                "\r\nOK interrompe il collaudo senza certificare la prova.",
                "KernAid-LAB   ·   Punto di spegnimento 70",MessageBoxButtons.OK,MessageBoxIcon.Warning);
            throw new TrialException(863);
        }

        static void ResumePower()
        {
            step=870;
            using(var guard=Store.Lock()) {
                history=new TrialHistory(true);
                string now=Hardware.Boot(),prior=history.Read("boot");
                Require(prior.Length==64 && now.Length==64 && prior!=now && history.Read("removed")==TrialMedia.ServiceName);
                var item=ReadCut();
                VerifyRemoval(false);
                Require(history.Read("absence")==Check.Join(TrialBuild.Session,prior,item.PlanHash,TrialMedia.ServiceName));
                Require(history.Read("power")==Proof(item,prior) &&
                    history.Read("unused")==Check.Join(prior,item.Id,item.PlanHash));
                step=871;
                report.Write("RECOVERED",71);
                if(!TrialController.Review("Dopo il riavvio   ·   recupero del registro",
                    "Nuovo avvio verificato. Servizio assente. I sei registri sono leggibili. "+
                    "Il settimo piano non è stato eseguito. La sua cancellazione è interrotta.\r\n\r\n"+
                    "Pubblicare solo la copia identica già protetta prima dello spegnimento. "+
                    "La verifica confronterà nuovamente tutti i registri in un processo separato. "+
                    "In caso di errore conservare le copie per l'analisi. Nessun comando al servizio.\r\n\r\n"+
                    "Piano   "+item.PlanHash+"\r\nEvento   "+item.Digest+"\r\nServizio   "+TrialMedia.ServiceName,
                    "Conferma il sigillo originale"))throw new TrialException(872);
                step=873;
                TrialMedia.VerifyGuest();
                Require(Proof(ReadCut(),prior)==history.Read("power") &&
                    ServiceRepair.TrialService.PriorAbsent(TrialBuild.Session));
                Journal.CompleteInterrupted(item);
                Refuses(()=>Journal.CompleteInterrupted(item));
                var j=Open(item.Id);
                Require(j.LastHash==item.Digest && j.Last==Stage.Cancelled && j.Token.Length==0);
                history.Record("recovered",Check.Join(now,prior,item.Digest,item.PlanHash,item.Id));
            }
        }

        static void AuditPower(TrialHistory log,List<Journal> entries)
        {
            VerifyRemoval(false);
            string now=Hardware.Boot(),prior=log.Read("boot");
            var j=entries.Single(row=>row.Last==Stage.Cancelled);
            Require(now!=prior && j.Item.Kind==Plan.Service && j.Item.Target==TrialMedia.ServiceName &&
                j.Token.Length==0 && log.Read("unused")==Check.Join(prior,j.Item.Id,j.Item.Digest()) &&
                log.Read("recovered")==Check.Join(now,prior,j.LastHash,j.Item.Digest(),j.Item.Id));
            new ServiceOperation(j).CheckBackup();
            entries.Remove(j);
        }
    }
}
#endif
