using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace KernAid.Portable
{
    internal enum WorkMode { Diagnosis, Assisted, Automatic }
    internal enum Sharing { Automatic, Review, Local }

    // Local fallback plus validated suggestions for this submission.
    // These are investigation scopes. They carry no authority to open the broker.
    internal sealed class WorkOrder
    {
        internal readonly WorkMode Mode;
        internal string[] Topics {get; private set;}
        internal bool Backup {get; private set;}
        internal bool Limited {get; private set;}
        internal WorkProposal Proposal {get; private set;}
        internal bool ApplicationBackup {get; private set;}
        readonly bool repeatOnly,driverUpdatesOnly;
        internal readonly string Question;
        internal bool Automatic { get {return Mode==WorkMode.Automatic;} }
        internal string Labels {get{return String.Join("  ·  ",Topics.Select(t=>Triage.Labels[t]));}}
        internal const int Limit=4;
        internal const string RepeatCaption="Ripeti e confronta";

        internal WorkOrder(string question, WorkMode mode, string previous, bool requestMedia, string repeat=null)
        {
            Question=Wire.Text(question,1800).Trim();
            Mode=mode;
            repeatOnly=repeat!=null;
            string primary=repeat ?? Triage.Topic(Question,previous);
            if(!Triage.Labels.ContainsKey(primary))throw new ArgumentException();
            if(Triage.Advisory(primary) || repeat!=null) {
                Topics=new[]{primary};
                return;
            }
            string topicRequest=BenchPolicy.TopicRequest(Question);
            Backup=requestMedia || WantsBackup(topicRequest);
            ApplicationBackup=Backup && Regex.IsMatch(Question,@"(?i)\b(?:app|applicazion\w*|programm\w*|gestional\w*|software|database)\b");
            var topics=new List<string>();
            // A backup request takes precedence over a driver or service symptom.
            if(Backup)topics.Add("data");
            if(BenchPolicy.NeedsImage(Question))topics.Add("generic");
            string prior="";
            bool driverUpdate=false;
            foreach(string part in Regex.Split(topicRequest,@"(?i)(?:[\r\n,;.!?]+|\s+(?:e(?:\s+poi)?|ed|inoltre|poi|anche|ma)\s+)")) {
                if(String.IsNullOrWhiteSpace(part))continue;
                string t=Triage.Topic(part,"");
                // A coordinated lookup inherits the preceding object. Do not
                // carry the target across an independent diagnostic scope.
                if(prior=="drivers") {
                    if(t=="updates" && ContinuesDriverLookup(part))t="drivers";
                    else if(t=="generic" && driverUpdate && Regex.IsMatch(part,
                        @"(?i)^\s*(?:anche\s+)?(?:(?:il|per il|per)\s+)?(?:windows(?:\s+1[01])?|sistema(?: operativo)?|software|l['’]os)\s*$"))t="updates";
                }
                if(t=="drivers" && Regex.IsMatch(part,@"(?i)\b(?:aggiorn\w*|updates?)\b"))driverUpdate=true;
                prior=t;
                if(t!="generic" && !Triage.Advisory(t) && !topics.Contains(t))topics.Add(t);
            }
            if(primary!="generic" && !topics.Contains(primary))topics.Add(primary);
            driverUpdatesOnly=driverUpdate && !topics.Contains("updates");
            if(Backup && topics.Count==1 && Regex.IsMatch(Question,@"(?i)\b(?:risolv\w*|ripara\w*|sistemalo|sistema\s+(?:il|tutto)|guast\w*|problema|non va)\b"))
                topics.Add(!String.IsNullOrEmpty(previous) && Triage.Labels.ContainsKey(previous) &&
                    previous!="data" && !Triage.Advisory(previous) ? previous : "generic");
            if(topics.Count==0)topics.Add("generic");
            Limited=topics.Count>Limit;
            Topics=topics.Take(Limit).ToArray();
        }

        static bool ContinuesDriverLookup(string clause)
        {
            // Windows Update can be a driver source or a separate problem.
            // Keep lists, system patches and update failures independent.
            string text=Regex.Replace(clause,@"(?i)\b(?:su|da|via|tramite|con)\s+windows\s+update\b","");
            if(!Regex.IsMatch(text,@"(?i)\b(?:aggiorn\w*|updates?)\b") ||
                Regex.IsMatch(text,@"(?i)\b(?:windows|win1[01]|sistema|os|software|app\w*|sicurezza|patch|kb\d+|0x[0-9a-f]+|"+
                    @"cumulativ\w*|cronologia|servizio|error\w*|fallit\w*|blocc\w*|problem\w*|guast\w*|non)\b"))return false;
            return Regex.IsMatch(text,@"(?i)\b(?:cerc\w*|verific\w*|controll\w*|trov\w*|mostr\w*|scaric\w*|install\w*|"+
                @"aggiorna(?:li|le|rli|rle)|aggiornat[ie]|pertinenti|compatibili|relativi|disponibili|nuovi)\b");
        }

        // A missing model, bad response or dropped clause must not erase a
        // locally recognized prerequisite. With no valid proposal ask the operator.
        static bool WantsBackup(string text)
        {
            return Regex.IsMatch(text,@"(?i)\b(?:back[ -]?up|salva(?:te|mi|temi|re|ggio|li|meli)?|copi(?:a|ate|ami|atemi|are)|trasferisci\w*|esporta\w*|metti\w*\s+(?:al sicuro|in salvo)|preserva\w*)\b");
        }

        internal void Adopt(WorkProposal plan)
        {
            if(plan==null || repeatOnly || Topics.Any(Triage.Advisory))throw new FormatException();
            plan=plan.GroundApplication(Question);
            if(driverUpdatesOnly)plan=plan.GroundDriverUpdates();
            if(plan.Topics.Any(Triage.Advisory)) {
                if(Backup || Topics.Any(t=>t!="generic"))
                    throw new WorkProposal.Invalid("sistema proposto in conflitto con i controlli locali");
                Topics=plan.Topics;Proposal=plan;return;
            }
            if(ApplicationBackup && plan.Kind!="application" && plan.Kind!="clarify")throw new FormatException();
            if(Backup && !plan.IsCopy)throw new FormatException();
            var topics=plan.Topics.ToList();
            // The planner can recognize symptoms absent from the local vocabulary.
            // Retain already detected concrete symptoms of a multi-part request.
            foreach(var local in Topics.Where(t=>t!="generic" && (t!="data" || Backup)))
                if(!topics.Contains(local))topics.Add(local);
            if(plan.IsCopy && topics.Count==1 &&
                Regex.IsMatch(Question,@"(?i)\b(?:risolv\w*|ripara\w*|guast\w*|problema)\b"))topics.Add("generic");
            if(topics.Count>Limit)Limited=true;
            Backup=plan.IsCopy;
            ApplicationBackup=ApplicationBackup || plan.Kind=="application";
            Topics=topics.Take(Limit).ToArray();
            Proposal=plan;
        }

        // This is a disclosure decision, never an administrative approval.
        // Each new order has a new decision. Recheck every outgoing payload.
        bool? permitted;
        internal bool Review(string payload, Func<string,bool> preview,Sharing mode=Sharing.Review)
        {
            if((mode!=Sharing.Review && mode!=Sharing.Automatic) || Agent.Sensitive(Question) ||
                Agent.Sensitive(payload))return false;
            if(!permitted.HasValue)permitted=mode==Sharing.Automatic || (preview!=null && preview(Question));
            return permitted.Value;
        }

        internal static bool Fresh(CaseFile c,DateTime now)
        {
            return c!=null && !c.Archived && !c.Superseded && !c.MediaWarning && now>=c.ObservedUtc &&
                now-c.ObservedUtc<=TimeSpan.FromMinutes(15);
        }

        // A short follow-up can refer to a single, independently observed fault.
        // Carry only the catalog identity. The old prompt, model response,
        // measurements, permissions and proposals never become input to a write.
        internal static ServiceTarget Continuation(string text,IList<CaseFile> work,CaseFile latest,DateTime now)
        {
            if(work.Count!=1 || latest==null || latest!=work[0] || !Fresh(latest,now) ||
                latest.Verified || latest.Functional || latest.Receipt!="" || latest.CopiedFiles!=0 ||
                String.IsNullOrEmpty(latest.Question) || Agent.Sensitive(latest.Question))return null;
            var service=ServiceTarget.For(latest);
            if(service==null || service==ServiceTarget.Print || !service.Failed(latest))return null;
            var original=new WorkOrder(latest.Question,latest.Mode,"",false);
            if(original.Backup || original.Limited || original.Topics.Length!=1 || original.Topics[0]!=service.Topic)
                return null;
            // Only a new affirmative command. Never resolve a reference in a
            // quoted condition, question, negation, or another named request.
            if(String.IsNullOrWhiteSpace(text) || text.Length>160 || !Regex.IsMatch(text,
                @"\A\s*(?:(?:ok|bene|allora|adesso|ora|quindi|vai|per favore)[,\s]+){0,3}"+
                @"(?:risolvi|ripara|sistema|riattiva|avvia)(?:lo|la|mi|melo|mela)?"+
                @"(?:\s+(?:il (?:problema|guasto|servizio)|tutto))?(?:[,\s]+(?:ora|adesso|per favore|tu)){0,2}[.!\s]*\z",
                RegexOptions.IgnoreCase|RegexOptions.CultureInvariant))return null;
            return service;
        }

        internal static string WithContext(string text,ServiceTarget reference)
        {
            return reference==null ? text : "Servizio Windows · "+reference.Name+" — "+text;
        }

        // Fixed view hints only. The elevated application independently reads live
        // state, checks preconditions, and binds approval to the plan and backup.
        internal static string View(CaseFile c,DateTime now)
        {
            if(!Fresh(c,now) || c.Mode==WorkMode.Diagnosis || c.Verified || c.Receipt!="" || BenchPolicy.NeedsImage(c.Question))return "";
            if(c.Topic=="network" || c.Topic=="updates")return BenchPolicy.ConnectionView(c);
            var service=ServiceTarget.For(c);
            if(service==ServiceTarget.Print)return (BenchPolicy.PrintRequested(c.Question) || ServicePair.Requested(c.Question)) && service.State(c)==0 &&
                c.Count("services","spooler_failed")==0 && c.Count("services","spooler_clean")==1 &&
                Execution.HealthyMedia(c) && !Triage.HasQueuedWork(c) ? service.View : "";
            if(service!=null && service.Key=="wsearch" && service.State(c)==0 &&
                c.Count("services","wsearch_failed")==0 && c.Count("services","wsearch_clean")==1 &&
                Execution.HealthyMedia(c))return "resume_search";
            if(service!=null && service.Key=="audiosrv" && service.State(c)==0 &&
                c.Count("services","audiosrv_failed")==0 && c.Count("services","audiosrv_clean")==1 &&
                Execution.HealthyMedia(c))return "resume_audio";
            if(service!=null && service.State(c)==0)return service.View;
            if(c.Topic=="drivers" && Triage.CompleteOffers(c,true)>0 && c.Count("driver_online","match_direct")>0 &&
                c.Count("driver_online","pnp_complete")==1)return "online";
            if(c.Topic=="drivers" && c.Find("driver_online")==null && Triage.CompleteOffers(c,false)>0)return "drivers";
            return "";
        }

        internal static string Next(CaseFile c)
        {
            if(c.MediaWarning)return c.Outcome;
            if(c.Receipt!="")return "Esito di Manutenzione da controllare. "+CaseArchive.Receipt(c.Receipt);
            if(c.Superseded)return c.Outcome;
            if(c.SystemIntegrity)return c.BenchNote!="" ? c.BenchNote : BenchPolicy.IntegrityOutcome;
            // Ambiguity prevents selecting a service to change. It must not
            // hide the two independent measurements already collected.
            if(c.ExecutionLog!="" && c.Topic=="print")return c.Outcome;
            if(ServiceTarget.Ambiguous(c))return c.Topic=="print" ? Triage.PeripheralStatus(c) : c.Outcome;
            if(c.ExecutionLog!="" && c.Baseline!=null)return c.Outcome;
#if KERNAID_CHAT_TRIAL
            if(c.Topic=="trial")return c.Outcome;
#endif
            if(c.Topic=="drivers" && Triage.CompleteOffers(c,true)>0)
                return "Offerte online da valutare. In Manutenzione apri Windows Update e verifica la singola periferica.";
            if(c.Verified)return c.Outcome;
            if(Triage.Advisory(c.Topic))return "Consulenza disponibile. Nessun controllo sul PC Windows.";
            if(c.Topic=="network")return Triage.NetworkAdvice(c);
            if(c.Topic=="audio" || c.Topic=="print")return Triage.PeripheralStatus(c);
            if(c.Topic=="drivers" || c.Topic=="performance")return c.Outcome;
            if(c.Topic=="updates" && c.Count("updates","reboot")==1)
                return "Windows segnala un riavvio in sospeso. Salva il lavoro e verifica eventuali aggiornamenti prima di riavviare.";
            // Lead with the requested measurement. Unrelated log warnings
            // cannot answer a capacity, update, startup or device question.
            string key=c.Topic=="storage" || c.Topic=="data" ? "storage" :
                c.Topic=="boot" ? "boot_history" : c.Topic=="updates" ? "updates" :
                c.Topic=="display" ? "devices" : c.Topic=="crashes" ? "events" :
                c.Topic=="protection" ? "antivirus" : "";
            if(key!="") {
                var primary=c.Find(key);
                if(primary==null || !primary.Usable || String.IsNullOrWhiteSpace(primary.Summary))
                    return Workers.Titles[key]+" · Misura non disponibile. Apri i controlli sul PC per i dettagli.";
                string result=primary.Summary;
                if(key=="storage" && c.Count(key,"low")>0)
                    result+=" Volumi con spazio ridotto · "+c.Count(key,"low")+".";
                if(!primary.Comparable || (key=="storage" && c.Count(key,"unknown")>0))
                    result+=" Dati parziali. Controlla i dettagli.";
                return result;
            }
            var warning=c.Items.FirstOrDefault(e=>e.Status=="warning" && e.Id!="web" && e.Id!="knowledge");
            if(warning!=null)return Workers.Titles[warning.Id]+" · "+warning.Summary;
            var missing=c.Items.Where(e=>!e.Comparable && e.Id!="web" && e.Id!="knowledge").Select(e=>Workers.Titles[e.Id]).ToArray();
            if(missing.Length>0)return "Controlli incompleti · "+String.Join(", ",missing);
            return "Nessuna riparazione automatica comprovata. Controlla il sintomo e i risultati della diagnosi.";
        }
    }
}
