#if KERNAID_LINK_LAB
using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace KernAid.Maintenance
{
    // This file only belongs to the isolated, session-bound guest DVD.
    // No target, state or authorization is accepted via argv or the network.
    internal static partial class IndexLab
    {
        static string DescribeLink(string nic,string proxy)
        {
            return "Sessione   "+Session+"\r\nScheda   "+nic.Split('|')[2].Substring(0,16)+
                "   PnP "+(LinkOperation.IsDown(nic)?"22 (disabilitata)":"0 (abilitata)")+
                "\r\nWinHTTP   "+proxy.Split('|')[2]+"\r\n";
        }
        static void SetLab(string tag,string kind,string original,string target,string proof)
        {
            Guard();
            Check.Require(LinkOperation.Token(kind,original)==proof,"Impronta iniziale cambiata.");
            Save(tag+"-pending",Check.Join(original,target,proof));
            string token=LinkOperation.Set(kind,original,target,proof);
            Check.Require(token==LinkOperation.Token(kind,target),"Verifica dopo la modifica fallita.");
            Save(tag+"-verified",token);
        }
        static bool Faults(string nic,string proxy,Journal[] history)
        {
            Check.Require(LinkOperation.IsEnabled(nic) && UpdateProxy.CanInject(proxy),"Occorre la configurazione originale.");
            int matches=0;
            Query("SELECT Service,DeviceID,Present FROM Win32_PnPEntity WHERE PNPClass='Net' AND Service='netvsc'",r=>{
                if((bool)r["Present"] && ((string)r["DeviceID"]).StartsWith(@"VMBUS\",StringComparison.OrdinalIgnoreCase))matches++;
            });
            Check.Require(matches==1,"Manca la scheda sintetica dedicata.");
            Check.Require(history.All(j=>Stage.Closed(j.Last) || (j.Last==Stage.Verified && !j.Item.IsConnection)),
                "Il registro richiede una verifica prima della prova.");
            string nt=LinkOperation.Token(Plan.Link,nic),pt=LinkOperation.Token(Plan.Proxy,proxy);
            string stamp=History(history);
            string plan=diagnosis+"\r\nSolo KernAid-LAB offline. Guasto combinato reversibile.\r\n"+
                "1. Configura in WinHTTP il proxy locale 127.0.0.1:49149 senza listener.\r\n"+
                "2. Disabilita la sola Ethernet virtuale mediante Plug and Play.\r\n"+
                "Rischio   Connessione e servizi di aggiornamento non disponibili nella VM.\r\n"+
                "Requisiti   Unica Ethernet disconnessa, WinHTTP diretto, nessun criterio gestito.\r\n"+
                "Backup   Identità, configurazione e stato protetti in ProgramData prima di ogni scrittura.\r\n"+
                "Verifica   Rilettura delle due configurazioni e dell’identità dopo ciascun passaggio.\r\n"+
                "Ripristino   Riabilitazione della stessa scheda e accesso diretto. Nessuna installazione o modifica a servizi.";
            if(!Review(Title,plan,"Simula entrambi i guasti"))return false;
            Guard();
            Check.Require(History(Journal.History().ToArray())==stamp && !Directory.Exists(Folder),"Piano superato.");
            Store.Create(Folder);
            Save("initial",String.Join("\n",nic,proxy,nt,pt,stamp));
            string fault=UpdateProxy.Fault(proxy);
            SetLab("proxy",Plan.Proxy,proxy,fault,pt);
            try{SetLab("nic",Plan.Link,nic,LinkOperation.Other(nic),nt);}
            catch {
                if(LinkOperation.Read(Plan.Link)==nic &&
                    LinkOperation.Token(Plan.Proxy,fault)==Read("proxy-verified"))
                    SetLab("compensated",Plan.Proxy,fault,proxy,Read("proxy-verified"));
                throw;
            }
            Guard();
            diagnosis=DescribeLink(LinkOperation.Read(Plan.Link),LinkOperation.Read(Plan.Proxy))+
                "Guasti verificati. Backup riletto. Apri la chat della versione firmata.";
            return true;
        }
        // The lab must be able to put the bench back even when the app did
        // nothing. That is a different result from observing both repairs.
        internal enum LinkResult { BenchOnly, Partial, Complete }
        internal static LinkResult LinkOutcome(string nic,string proxy,string nt,string pt,
            Plan[] plans,string[] stages,string[] heads)
        {
            Check.Require(plans.Length==stages.Length && plans.Length==heads.Length &&
                plans.All(p=>p!=null && !String.IsNullOrEmpty(p.Id)) &&
                plans.Select(p=>p.Id).Distinct(StringComparer.Ordinal).Count()==plans.Length,
                "Identificativi degli interventi mancanti o duplicati.");
            if(plans.Length==0)return LinkResult.BenchOnly;
            if(plans.Length!=2 || String.IsNullOrEmpty(nt) || String.IsNullOrEmpty(pt) || stages.Any(s=>s!=Stage.Restored) ||
                heads.Any(String.IsNullOrEmpty) || heads[0]==heads[1])return LinkResult.Partial;
            bool ethernet=plans.Any(p=>p.Kind==Plan.Link && p.Target=="Ethernet" &&
                p.Before==LinkOperation.Other(nic) && p.Desired==nic && p.BackupTree==nt);
            bool winhttp=plans.Any(p=>p.Kind==Plan.Proxy && p.Target=="WinHTTP" &&
                p.Before==UpdateProxy.Fault(proxy) && p.Desired==proxy && p.BackupTree==pt);
            return ethernet && winhttp ? LinkResult.Complete : LinkResult.Partial;
        }
        static string LinkSummary(LinkResult result)
        {
            if(result==LinkResult.Complete)
                return "Prova completa. Ethernet e WinHTTP verificati con due backup e due annullamenti.";
            if(result==LinkResult.Partial)
                return "Prova parziale. Mancano riscontri univoci per entrambe le riparazioni e i relativi annullamenti.";
            return "Solo recupero del banco. Nessun intervento di KernAid osservato.";
        }
        internal static string LinkWitness(string session,Plan plan,string head,string token)
        {
            return head+"\n"+token+"\n"+Check.Join(session,plan.Id,plan.Digest(),Stage.Verified,head,token);
        }
        internal static string CheckLinkWitness(string session,Plan plan,string witness,string[] events)
        {
            var parts=witness.Split('\n');
            Check.Require(parts.Length==3 && parts[0]!="" && parts[1]!="" &&
                witness==LinkWitness(session,plan,parts[0],parts[1]) && events.Count(h=>h==parts[0])==1,
                "Ricevuta di verifica assente, duplicata o estranea alla catena di annullamento.");
            return parts[0];
        }
        static bool InspectLinks(string nic,string proxy,Journal[] jobs)
        {
            string[] old=Read("initial").Split('\n');
            Check.Require(old.Length==5 && (nic==old[0] || nic==LinkOperation.Other(old[0])) &&
                (proxy==old[1] || proxy==UpdateProxy.Fault(old[1])),"Stato estraneo alla sessione.");
            var fresh=jobs.Where(j=>j.Item.IsConnection && (j.Item.Desired==old[0] || j.Item.Desired==old[1]) &&
                j.Item.Created>=File.GetCreationTimeUtc(PathOf("initial")).Ticks).ToArray();
            Check.Require(History(jobs.Except(fresh).ToArray())==old[4],"Altri interventi nel registro.");
            bool completed=File.Exists(PathOf("completed"));
            if(completed)Check.Require(nic==old[0] && proxy==old[1] && fresh.All(j=>Stage.Closed(j.Last)),
                "Banco cambiato dopo il rientro.");
            string session=Check.Join(Session,Check.Join(old));
            string[] heads=new string[fresh.Length];
            bool running=false;
            for(int i=0;i<fresh.Length;i++){
                var j=fresh[i];
                var op=new LinkOperation(j);
                op.CheckBackup();
                diagnosis+=j.Item.Target+"   "+j.Last+"   "+j.Item.Id+"\r\n";
                if(j.Last==Stage.Verified) {
                    var now=op.Observe();
                    Check.Require(now.Position==Position.Candidate && now.Healthy && now.Token==j.Token && !String.IsNullOrEmpty(j.Token),
                        "Nuova istanza diversa dal registro.");
                    string name="applied-"+j.Item.Id;
                    string witness=LinkWitness(session,j.Item,j.LastHash,j.Token);
                    if(!File.Exists(PathOf(name)))Save(name,witness);
                    Check.Require(witness==Read(name),"Conferma precedente diversa.");
                    running=true;
                    diagnosis+="Backup e proprietà della modifica verificati.\r\n";
                }else if(j.Last==Stage.Restored) {
                    // After bench recovery the app's original fault is gone.
                    // Revalidate the sealed history, never recreate the fault.
                    if(!completed)Check.Require(op.Observe().Position==Position.Original,"Stato precedente non confermato.");
                    string name="applied-"+j.Item.Id;
                    if(File.Exists(PathOf(name))) {
                        heads[i]=CheckLinkWitness(session,j.Item,Read(name),
                            Directory.GetFiles(j.Folder,"*.event").Select(f=>Check.Digest(Store.Read(f))).ToArray());
                        diagnosis+="Annullamento verificato sulla catena osservata.\r\n";
                    }else diagnosis+="Modifica intermedia non osservata. Prova parziale.\r\n";
                }else Check.Require(Stage.Closed(j.Last),"Prima risolvi l’intervento in sospeso.");
            }
            var outcome=LinkOutcome(old[0],old[1],
                File.Exists(PathOf("nic-verified"))?Read("nic-verified"):null,
                File.Exists(PathOf("proxy-verified"))?Read("proxy-verified"):null,
                fresh.Select(j=>j.Item).ToArray(),fresh.Select(j=>j.Last).ToArray(),heads);
            string receipt=Check.Join(session,History(fresh),outcome.ToString(),
                Check.Join(heads.Where(h=>h!=null).OrderBy(h=>h,StringComparer.Ordinal).ToArray()));
            if(completed){
                Check.Require(Read("completed")==receipt,"Registro o ricevute cambiati dopo il rientro.");
                diagnosis+="Rientro del banco già verificato. "+LinkSummary(outcome);
                return true;
            }
            if(running){diagnosis+="Prova in corso. Per l’annullamento usa il registro di KernAid.";return true;}
            if(nic==old[0] && proxy==old[1]) {
                diagnosis+="Configurazione originale riletta. "+LinkSummary(outcome);return true;
            }
            string nt=LinkOperation.Token(Plan.Link,nic),pt=LinkOperation.Token(Plan.Proxy,proxy);
            if(nic!=old[0])Check.Require(fresh.Any(j=>j.Item.Kind==Plan.Link && j.Last==Stage.Restored) ||
                nt==Read("nic-verified"),"Proprietà della scheda non dimostrata.");
            if(proxy!=old[1])Check.Require(fresh.Any(j=>j.Item.Kind==Plan.Proxy && j.Last==Stage.Restored) ||
                pt==Read("proxy-verified"),"Proprietà del proxy non dimostrata.");
            if(!Review(Title,diagnosis+"\r\nRientro alla configurazione del banco. Ripristina soltanto le configurazioni alterate da questa sessione.\r\n"+
                "Rischio   Ritorno della connettività quando sarà collegato il cavo.\r\n"+
                "Requisiti   Identità e backup verificati, rete scollegata, nessun altro piano.\r\n"+
                "Verifica   Codice 0 e accesso diretto. Se il controllo fallisce conserva i dati e non ripetere una scrittura incerta.",
                "Ripristina il banco"))return false;
            if(proxy!=old[1])SetLab("direct",Plan.Proxy,proxy,old[1],pt);
            if(nic!=old[0])SetLab("enable",Plan.Link,nic,old[0],nt);
            Guard();
            Check.Require(LinkOperation.Read(Plan.Link)==old[0] && LinkOperation.Read(Plan.Proxy)==old[1],"Rientro incompleto.");
            Save("completed",receipt);
            diagnosis=DescribeLink(old[0],old[1])+"Ripristino del banco verificato. "+LinkSummary(outcome);
            return true;
        }
        static int LinkTrial()
        {
            using(var lease=Store.Lock()){
                Store.SingleLink(lease);
                Guard();
                string nic=LinkOperation.Read(Plan.Link);
                diagnosis="Scheda   "+nic.Split('|')[2].Substring(0,16)+"\r\n";
                string proxy=LinkOperation.Read(Plan.Proxy);
                diagnosis=DescribeLink(nic,proxy);
                var jobs=Journal.History().ToArray();
                if(!(Directory.Exists(Folder)?InspectLinks(nic,proxy,jobs):Faults(nic,proxy,jobs)))return 2;
                MessageBox.Show(diagnosis,Title,MessageBoxButtons.OK,MessageBoxIcon.Information);
                return 0;
            }
        }
    }
}
#endif
