#if KERNAID_PRINT_SEARCH_LAB || KERNAID_PRINT_SEARCH_PREFLIGHT
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace KernAid.Maintenance
{
    // One session-bound DVD, two exact service instances. No command line,
    // shell, service name supplied by the user or agent, or network access.
    internal static partial class IndexLab
    {
        static ServiceRepair[] ReadPair()
        {
            var print=Measure("Spooler");
            string status=diagnosis;
            var search=Measure("WSearch");
            diagnosis=status+"\r\n"+diagnosis;
            return new[]{print,search};
        }
        static void MatchPair(ServiceRepair[] pair)
        {
            foreach(var item in pair)Match(item);
        }

        static int PrintSearchTrial()
        {
#if KERNAID_PRINT_SEARCH_PREFLIGHT
            // Count metadata only. A WMI result without jobs need not mean
            // that the protected spool directory is empty.
            string system=Environment.SystemDirectory,root=Path.Combine(system,"spool"),queue=Path.Combine(root,"PRINTERS");
            Store.Plain(Directory.GetParent(system).FullName);
            Store.Plain(system);
            Store.Plain(root);
            Store.Plain(queue);
            var entries=Directory.EnumerateFileSystemEntries(queue).Take(101).ToArray();
            if(entries.Length>0) {
                int jobs=0;
                Query("SELECT JobId FROM Win32_PrintJob",v=>{++jobs;});
                diagnosis="Solo lettura   ·   "+Session+"\r\nLavori   "+jobs+"   Voci nella cartella di stampa   "+
                    (entries.Length>100?"oltre 100":entries.Length.ToString())+"\r\n";
                foreach(string ext in new[]{".spl",".shd",".tmp"}) {
                    var names=entries.Where(p=>String.Equals(Path.GetExtension(p),ext,StringComparison.OrdinalIgnoreCase)).ToArray();
                    diagnosis+=ext+"   "+names.Length+"   vuoti   "+names.Count(p=>{
                        var f=new FileInfo(p);
                        return (f.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))==0 && f.Length==0;
                    })+"\r\n";
                }
                throw new Refusal("Cartella di stampa occupata. Nessun arresto.");
            }
#endif
            var pair=ReadPair();
            string status=diagnosis;
#if KERNAID_PRINT_SEARCH_PREFLIGHT
            Check.Require(pair.All(x=>x.CanRestore),"Occorrono entrambe le istanze attive e arrestabili.");
            MatchPair(pair);
            string result="Solo lettura. Istanze dedicate, dipendenze pronte e coda PDF vuota. Nessun arresto.";
#else
            string result;
            using(var lease=Store.Lock()) {
                Store.SingleLink(lease);
                MatchPair(pair);
                var records=Journal.History().ToArray();
                if(Directory.Exists(Folder))result=InspectPair(pair,records);
                else result=PreparePair(pair,status,records);
                if(result==null)return 2;
                ReadPair();
                status=diagnosis;
            }
#endif
            MessageBox.Show(status+"\r\n"+result,Title,MessageBoxButtons.OK,MessageBoxIcon.Information);
            return 0;
        }

#if KERNAID_PRINT_SEARCH_LAB
        static void ValidatePairWindow(ServiceRepair[] pair,string head,Stopwatch watch)
        {
            Check.Require(History(Journal.History().ToArray())==head,"Il registro è cambiato.");
            MatchPair(pair);
            Check.Require(watch.Elapsed<TimeSpan.FromMinutes(3),"Piano scaduto.");
        }

        static string PreparePair(ServiceRepair[] pair,string status,Journal[] records)
        {
            Check.Require(pair.All(x=>x.CanRestore) && records.All(j=>Stage.Closed(j.Last) ||
                (j.Last==Stage.Verified && j.Item.Target!="WSearch" && j.Item.Target!="Spooler")),
                "Entrambe le istanze devono essere attive e la cronologia già verificata.");
            string head=History(records);
            string plan=status+"\r\nDue arresti ordinari nella sola VM offline. Servono entrambe le conferme prima del primo arresto.\r\n"+
                "1. Spooler. Stampa non disponibile. Solo PDF locale, nessun lavoro e cartella di stampa vuota.\r\n"+
                "2. WSearch. Ricerca indicizzata non disponibile. Nessun intervento sui dati dell’indice.\r\n"+
                "Requisiti   Istanze dedicate, dipendenze pronte, nessun dipendente attivo. Nessuna modifica all’avvio.\r\n"+
                "Backup   Identità, configurazioni e registro iniziale protetti. Intento separato per ogni servizio.\r\n"+
                "Verifica   Doppia lettura SCM e WMI, codice 0 per entrambi. Nessun arresto forzato.\r\n"+
                "Ripristino   Avvio solo dopo verifica degli arresti con le stesse configurazioni. Nuovi PID.";
            var timer=Stopwatch.StartNew();
            if(!Review("1 / 2",plan,"Conferma arresto Spooler") ||
                !Review("2 / 2",plan,"Conferma WSearch e avvia la prova"))return null;
            ValidatePairWindow(pair,head,timer);
            Check.Require(!Directory.Exists(Folder) && !File.Exists(Folder),"Sessione già utilizzata.");
            string initial=String.Join("\n",head,String.Join(",",records.Select(j=>j.Item.Id)),
                pair[0].ConfigId,pair[0].Fingerprint,pair[1].ConfigId,pair[1].Fingerprint,plan);
            Check.Require(Utf.GetByteCount(initial)<120000,"Troppi interventi nel registro del banco.");
            Store.Create(Folder);
            Save("initial",initial);
            for(int i=0;i<2;++i){
                var item=pair[i];
                string pending=Check.Join(Digest(initial),item.Name,item.Fingerprint);
                ValidatePairWindow(pair,head,timer);
                Save(item.Name+"-stop-pending",pending);
                Check.Require(Read("initial")==initial && Read(item.Name+"-stop-pending")==pending,
                    "Intento di arresto non confermato.");
                ValidatePairWindow(pair,head,timer);
                bool observed;
                pair[i]=StopInstance(item,out observed);
                Save(item.Name+"-stopped",String.Join("\n",pending,pair[i].Fingerprint,observed?"1061":"0"));
            }
            MatchPair(pair);
            return "Due arresti confermati. Backup protetti riletti. Apri la chat della versione firmata.\r\n"+
                "Dopo l’intervento chiudi Manutenzione e riapri IndiceLab per la verifica indipendente.";
        }

        // Retain every original head. A previous trial with the same service
        // and clean stop fingerprint is never a receipt for this trial.
        internal static void RequirePairChanges(string original,string retained,Plan[] fresh)
        {
            Check.Require(original==retained && fresh.Length<=2 &&
                fresh.All(p=>p.IsExplicitResume() && (p.Target=="WSearch" || p.Target=="Spooler")) &&
                fresh.Select(p=>p.Target).Distinct().Count()==fresh.Length,
                "Altri interventi oppure più piani sulla stessa istanza.");
        }

        static string VerifyServiceRecord(ServiceRepair current,string original,string stop,Journal job,out string proof)
        {
            string target=current.Name,mark=target+"-verified";
            string[] stopped=stop.Split('\n');
            string observed="   Arresto di prova "+stopped[2]+". ";
            proof="";
            if(job==null) {
                Check.Require(!File.Exists(PathOf(mark)),"Registro di avvio mancante.");
                return observed+"Nessun intervento dell’app. Prova incompleta.";
            }
            Check.Require(job.Item.Config==current.ConfigId && job.Item.Before==stopped[1] && job.Item.Target==target,
                "Il piano non corrisponde allo stato del guasto.");
            new ServiceOperation(job).CheckBackup();
            proof=job.LastHash;
            string evidence=observed+job.Last+"   "+job.Item.Id+"\r\n";
            if(job.Last==Stage.Verified){
                Check.Require(current.CanRestore && current.Fingerprint==job.Token && job.Token!=original &&
                    !File.Exists(PathOf(target+"-restore-pending")),"Istanza diversa da quella verificata.");
                string seal=Check.Join(Digest(stop),job.Item.Digest(),proof,job.Token)+"\n"+proof+"\n"+job.Token;
                if(!File.Exists(PathOf(mark)))Save(mark,seal);
                Check.Require(Read(mark)==seal,"Ricevuta di avvio cambiata.");
                return evidence+"Istanza, configurazione e backup riletto coincidono.";
            }
            Check.Require((job.Last==Stage.Restored || job.Last==Stage.StopObserved) && job.Token=="",
                "Stato non conclusivo. Verifica prima in Manutenzione.");
            if(!File.Exists(PathOf(mark)))return evidence+"Backup riletto. Avvio intermedio non osservato, prova parziale.";
            var saved=Read(mark).Split('\n');
            Check.Require(saved.Length==3 && saved[0]==Check.Join(Digest(stop),job.Item.Digest(),saved[1],saved[2]) &&
                Directory.GetFiles(job.Folder,"*.event").Count(path=>Check.Digest(Store.Read(path))==saved[1])==1,
                "Avvio già verificato assente dalla catena attuale.");
            return evidence+"Backup riletto, avvio verificato nella catena di annullamento.";
        }

        static string InspectPair(ServiceRepair[] pair,Journal[] records)
        {
            Store.Private(Folder);
            string initial=Read("initial"),head=History(records);
            string[] old=initial.Split(new[]{'\n'},7);
            Check.Require(old.Length==7,"Stato iniziale incompleto.");
            string[] ids=old[1].Split(new[]{','},StringSplitOptions.RemoveEmptyEntries);
            var prior=records.Where(j=>ids.Contains(j.Item.Id)).ToArray();
            var fresh=records.Except(prior).ToArray();
            RequirePairChanges(old[0],History(prior),fresh.Select(j=>j.Item).ToArray());
            string evidence="";
            string[] intents=new string[2];
            for(int i=0;i<2;++i){
                var item=pair[i];
                string name=item.Name,original=old[3+i*2];
                Check.Require(item.ConfigId==old[2+i*2],"Configurazione del banco cambiata.");
                var job=fresh.SingleOrDefault(j=>j.Item.Target==name);
                evidence+=name;
                if(!File.Exists(PathOf(name+"-stopped"))){
                    // Partial preparation. Never issue another STOP and never
                    // claim an unacknowledged stop, even if it looks clean.
                    Check.Require(job==null && item.CanRestore && item.Fingerprint==original &&
                        !File.Exists(PathOf(name+"-restore-pending")),"Arresto senza ricevuta. Verifica manuale.");
                    evidence+="   Istanza iniziale invariata. Prova incompleta.\r\n";
                    continue;
                }
                string stop=Read(name+"-stopped");
                string[] s=stop.Split('\n');
                Check.Require(s.Length==3 && (s[2]=="0" || s[2]=="1061") &&
                    s[0]==Check.Join(Digest(initial),name,original) && s[0]==Read(name+"-stop-pending"),
                    "Arresto non abbinato al backup della sessione.");
                string proof;
                evidence+=VerifyServiceRecord(item,original,stop,job,out proof)+"\r\n";
                if(job!=null && job.Last==Stage.Verified)continue;
                string intent=Check.Join(Digest(stop),proof,s[1],head);
                if(File.Exists(PathOf(name+"-restore-pending"))){
                    Check.Require(item.CanRestore && item.Fingerprint!=original && File.Exists(PathOf(name+"-completed")) &&
                        Read(name+"-restore-pending")==intent && Read(name+"-completed")==Check.Join(intent,item.Fingerprint),
                        "Rientro da verificare. Nessuna seconda scrittura.");
                    evidence+="Istanza finale e configurazione confermate.\r\n";
                }else {
                    Check.Require(item.CleanStop && item.Fingerprint==s[1] && !File.Exists(PathOf(name+"-completed")),
                        "Stato diverso dall’arresto identificato.");
                    intents[i]=intent;
                }
            }
            MatchPair(pair);
            if(fresh.Any(j=>j.Last==Stage.Verified))return evidence+
                "Per il rollback usa la cronologia dell’app. Nessun rientro finché un piano rimane attivo.";
            if(intents.All(x=>x==null))return evidence+"Nessun servizio da ripristinare.";
            var timer=Stopwatch.StartNew();
            for(int i=0;i<2;++i) {
                if(intents[i]==null)continue;
                string name=pair[i].Name;
                string plan=evidence+"\r\nRientro del banco. Avvio della sola istanza arrestata di "+name+".\r\n"+
                    "Stato   "+pair[i].Fingerprint+"\r\nConfigurazione   "+pair[i].ConfigId+"\r\n"+
                    "Rischio   Ripresa della stampa o dell’indicizzazione. Nessun lavoro da inviare.\r\n"+
                    "Requisiti   Arresto pulito identico, dipendenze disponibili, rete scollegata, nessun altro piano.\r\n"+
                    "Backup   Stato di arresto e intento protetti nel registro della prova.\r\n"+
                    "Verifica   Nuovo processo, stessa configurazione, letture SCM e WMI.\r\n"+
                    "Annullamento   Arresto ordinario della nuova istanza identificata se la verifica fallisce.";
                if(!Review("Rientro del banco",plan,"Ripristina solo "+name))return null;
            }
            for(int i=0;i<2;++i) {
                if(intents[i]==null)continue;
                string name=pair[i].Name;
                ValidatePairWindow(pair,head,timer);
                string stop=Read(name+"-stopped");
                var job=fresh.SingleOrDefault(j=>j.Item.Target==name);
                Check.Require(Read("initial")==initial && intents[i]==Check.Join(Digest(stop),
                    job==null?"":job.LastHash,pair[i].Fingerprint,head),"Ricevuta modificata.");
                Save(name+"-restore-pending",intents[i]);
                ValidatePairWindow(pair,head,timer);
                var requested=name=="Spooler"?ServiceRepair.ReadRequestedSpooler():ServiceRepair.ReadRequestedSearch();
                Check.Require(requested.Name==name && requested.CanStart && requested.Fingerprint==pair[i].Fingerprint &&
                    requested.ConfigId==pair[i].ConfigId,"Rientro non più idoneo.");
                Guard();
                pair[i]=ResumeInstance(requested,old[3+i*2]);
                Save(name+"-completed",Check.Join(intents[i],pair[i].Fingerprint));
            }
            MatchPair(pair);
            return evidence+"Banco ripristinato. Entrambi attivi, configurazioni invariate.";
        }
#endif
    }
}
#endif
