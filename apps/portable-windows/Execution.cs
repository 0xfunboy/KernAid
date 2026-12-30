using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace KernAid.Portable
{
    // A collective instruction is actionable only if the entire local text
    // resolves to two distinct, supported service symptoms. Unknown qualifiers,
    // an additional problem, or a request for advice do not inherit permission.
    internal static class ServicePair
    {
        internal const string Draft="Riattiva lo spooler di stampa e Windows Search.";
        internal const string Finding="Stampa e ricerca sono ferme. Se l’arresto non era voluto, puoi chiedere di riattivare entrambi i servizi.";
        static readonly Regex Parts=new Regex(@"(?:\s*[.,;!\r\n]+\s*|\s+(?:e(?!\s+due\b)|ed|inoltre|anche)\s+)",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
        const string Print=@"(?:(?:la\s+)?(?:stampante|stampa)\s+non\s+(?:stampa|va|funziona|risponde)|non\s+(?:stampo|riesco\s+a\s+stampare))";
        const string Search=@"(?:(?:la\s+)?(?:barra di ricerca di windows|ricerca (?:di |su )?windows|ricerca nel menu start)|windows search|wsearch)\s+non\s+(?:funziona|va|risponde|(?:trova|mostra|restituisce|cerca)(?:\s+(?:(?:i|le)\s+)?(?:file|risultati|cartelle|documenti|nulla|niente))?)";
        const string Collective=@"(?:per favore\s+)?(?:risolvi|ripara|sistema)\s+(?:tutto|(?:entrambi|tutti e due)(?:\s+i\s+(?:problemi|guasti))?|tutti i (?:problemi|guasti))";

        static bool Match(string text,string pattern)
        {
            return Regex.IsMatch(text,@"\A"+pattern+@"\z",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
        }

        internal static bool Requested(string text)
        {
            if(String.IsNullOrWhiteSpace(text) || text.Length>1800)return false;
            if(String.Equals(text.Trim(),Draft,StringComparison.OrdinalIgnoreCase))return true;
            var parts=Parts.Split(text.Trim()).Where(p=>p.Length!=0).ToArray();
            if(parts.Length!=3)return false;
            int i=Match(parts[0],Collective)?1:Match(parts[2],Collective)?0:-1;
            return i>=0 && ((Match(parts[i],Print) && Match(parts[i+1],Search)) ||
                (Match(parts[i],Search) && Match(parts[i+1],Print)));
        }

        // A draft is a new, editable request. Never construct it from model
        // output or use previous measurements as authorization for either start.
        internal static bool Offer(IList<CaseFile> work,CaseFile latest,DateTime now)
        {
            if(work==null || work.Count!=2 || latest==null || !work.Contains(latest) ||
                String.IsNullOrWhiteSpace(latest.CaseId) || String.IsNullOrWhiteSpace(latest.Question) ||
                latest.Question.Length>1800 || Agent.Sensitive(latest.Question) ||
                work.Any(c=>c==null || c.CaseId!=latest.CaseId || c.Question!=latest.Question ||
                    c.Mode!=WorkMode.Automatic || c.Functional || c.Verified || c.Remeasured ||
                    c.Receipt!="" || c.ExecutionLog!="" || c.CopiedFiles!=0 || !WorkOrder.Fresh(c,now) ||
                    !Execution.HealthyMedia(c) || !Agree(c,0,0)))return false;
            var print=work.FirstOrDefault(c=>c.Topic=="print");
            var search=work.FirstOrDefault(c=>c.Topic=="performance");
            if(ServiceTarget.For(print)!=ServiceTarget.Print || ServiceTarget.For(search)==null ||
                Triage.HasQueuedWork(print))return false;
            // Both symptoms must be stated by the operator. A qualified,
            // conditional or negated instruction is not an invitation to act.
            var parts=Parts.Split(latest.Question.Trim()).Where(p=>p.Length!=0).ToArray();
            if(parts.Length==3 && !Match(parts[2],@"(?:controlla|verifica|analizza|diagnostica)\s+(?:entrambi|tutti e due)(?:\s+i\s+(?:problemi|guasti))?"))return false;
            return (parts.Length==2 || parts.Length==3) &&
                ((Match(parts[0],Print) && Match(parts[1],Search)) ||
                 (Match(parts[0],Search) && Match(parts[1],Print)));
        }

        // Both readers see all catalogued services. Require agreement, including
        // a fresh clean stop for every start. The broker still validates its own
        // prerequisites and authorizes only the one bound target.
        static bool Agree(CaseFile sample,int print,int search)
        {
            var evidence=sample.Find("services");
            if(evidence==null || !evidence.Comparable)return false;
            return sample.Count("services","spooler_running")==print && sample.Count("services","spooler_failed")==0 &&
                sample.Count("services","spooler_clean")==1-print &&
                sample.Count("services","wsearch_running")==search && sample.Count("services","wsearch_failed")==0 &&
                sample.Count("services","wsearch_clean")==1-search;
        }
        internal static bool Eligible(WorkOrder order,IList<CaseFile> work,CaseFile target,DateTime now)
        {
            if(!order.Automatic || order.Backup || order.Limited || work.Count!=2 || !work.Contains(target) ||
                !order.Topics.SequenceEqual(work.Select(c=>c.Topic)) ||
                !order.Topics.Contains("print") || !order.Topics.Contains("performance") ||
                work.Any(c=>c.Mode!=WorkMode.Automatic || c.CaseId!=target.CaseId || c.Question!=order.Question ||
                    !WorkOrder.Fresh(c,now) || c.Receipt!="" || !Execution.HealthyMedia(c)))return false;
            var printer=work.First(c=>c.Topic=="print");
            var index=work.First(c=>c.Topic=="performance");
            if(ServiceTarget.For(printer)!=ServiceTarget.Print || ServiceTarget.For(index)==null)return false;
            int print=Harness.ServiceState(printer),search=Harness.ServiceState(index);
            if(print<0 || search<0 || !work.All(c=>Agree(c,print,search)))return false;
            // Print first, regardless of provider order. A running service
            // does not require restarting. Never retry a prior intervention.
            if(target==printer)return print==0 && !Triage.HasQueuedWork(printer) && !work.Any(c=>c.Remeasured || c.Verified);
            if(print!=1 || search!=0 || Triage.PrintJobs(printer)!=0)return false;
            if(!index.Remeasured)return !printer.Remeasured && !printer.Verified;
            return !printer.Remeasured && printer.Verified && printer.ObservedUtc<=index.ObservedUtc &&
                AppliedPrint(printer);
        }
        internal static bool CanContinue(WorkOrder order,IList<CaseFile> work,CaseFile latest,DateTime now)
        {
            if(latest==null || latest.Topic!="print" || !work.Contains(latest) || work.Count!=2 ||
                !Requested(order.Question))return false;
            var other=work.FirstOrDefault(c=>c!=latest);
            return other!=null && other.Remeasured && Eligible(order,work,other,now) && WorkOrder.View(other,now)=="resume_search";
        }
        static bool AppliedPrint(CaseFile printer)
        {
            var before=printer.Baseline;
            return before!=null && before.Superseded && !before.Archived && before.Mode==WorkMode.Automatic &&
                before.CaseId==printer.CaseId && before.Topic==printer.Topic && before.Question==printer.Question &&
                before.Scope==printer.Scope && before.ObservedUtc<printer.ObservedUtc &&
                before.Receipt=="Applied" && before.ExecutionLog!="" && printer.ExecutionLog!="" &&
                Agree(before,0,0) && Agree(printer,1,0) && Triage.PrintJobs(printer)==0;
        }
        // The second intervention invalidated every earlier observation. Only
        // the first service's OWN receipt plus a new queue and state reading
        // can re-establish its result. Do not copy any functional confirmation.
        internal static bool RecheckPrint(CaseFile prior,CaseFile reviewed,CaseFile sample)
        {
            if(prior.Topic!="print" || reviewed.Topic!="performance" || !reviewed.Remeasured ||
                !Requested(prior.Question) || !AppliedPrint(prior) || !Agree(reviewed,1,0) ||
                !sample.Remeasured || !Execution.HealthyMedia(sample))return false;
            Harness.Review(sample,prior.Baseline,"Applied");
            sample.ExecutionLog="Spooler di stampa · "+CaseArchive.Receipt(prior.Baseline.Receipt)+" "+sample.Outcome;
            sample.Activity.Add(sample.ExecutionLog);
            return true;
        }
    }

    // Local publisher of the Codex update_plan wire format (see
    // openai/codex, codex-rs/protocol/src/plan_tool.rs). Only the executor
    // advances these states. No plan, message or provider can authorize a write.
    internal sealed class Execution
    {
        readonly WorkOrder order;
        readonly string[] requested;
        readonly HashSet<string> attempted=new HashSet<string>();
        readonly HashSet<string> consented=new HashSet<string>();
        bool halted;
        public Execution(WorkOrder job,bool freshSubmission)
        {
            order=job;
            requested=new WorkOrder(job.Question,job.Mode,"",false).Topics;
            halted=!job.Automatic || !freshSubmission || Agent.Sensitive(job.Question) || BenchPolicy.NeedsImage(job.Question) ||
                Regex.IsMatch(job.Question,@"(?i)\b(?:sol[oa](?:mente)? (?:controll\w*|diagnos\w*|verific\w*|anal\w*|lettura|report|informazion\w*)|(?:non|senza) (?:fare|modific\w*|cambi\w*|aggiorn\w*|install\w*|interven\w*|ripar\w*|tocca\w*|usare|acced\w*|avvia\w*|riavvia\w*|sistem\w*|proced\w*)|offline|diagnos\w* soltanto|do not|read.only)\b");
        }

        // A combined job can open a second, independent review only after
        // the first repair and a complete new local probe of the other fault.
        internal static bool CanReplanConnection(WorkOrder order,IList<CaseFile> work,CaseFile latest,DateTime now)
        {
            if(!order.Automatic || order.Backup || order.Limited || work.Count!=2 || latest==null ||
                !work.Contains(latest) || latest.Baseline==null || latest.Baseline.Receipt!="Applied" ||
                !order.Topics.Contains("network") || !order.Topics.Contains("updates") ||
                !order.Topics.SequenceEqual(work.Select(c=>c.Topic)) ||
                work.Any(c=>c.Question!=order.Question || c.CaseId!=latest.CaseId || !WorkOrder.Fresh(c,now) ||
                    c.Mode!=WorkMode.Automatic || !HealthyMedia(c) || c.Receipt!=""))return false;
            var other=work.First(c=>c!=latest);
            string key=latest.Topic=="network"?"nic_disabled":"proxy_stale";
            return latest.Baseline.Topic==latest.Topic && latest.Baseline.CaseId==latest.CaseId &&
                latest.Baseline.Count("connectivity",key)==1 && latest.Count("connectivity",key)==0 &&
                latest.ObservedUtc>latest.Baseline.ObservedUtc && other.Remeasured &&
                other.ObservedUtc>=latest.ObservedUtc && BenchPolicy.ConnectionView(other)!="";
        }
        public bool MaySearch(string topic)
        {
            return !halted && !order.Limited && topic=="drivers" && requested.Contains(topic) &&
                order.Topics.Contains(topic) && Regex.IsMatch(order.Question,@"(?i)\b(?:aggiorn\w*|cerca\w*|install\w*|trova\w*|risolv\w*|ripar\w*|sistem\w*|update)\b");
        }

        // A transient CPU peak and a temporarily disconnected adapter need
        // a second reading. Retain the first observation, never replay a
        // provider call or Windows Update search, and bound the wait.
        internal static bool NeedsSample(CaseFile before)
        {
            if(before==null || before.Verified || before.Functional || before.MediaWarning || before.Superseded)return false;
            if(before.Topic=="print")return (ServiceTarget.For(before)==null || ServiceTarget.For(before)==ServiceTarget.Print) &&
                Triage.PrintJobs(before)>0 && before.ExecutionLog=="";
            if(before.Topic=="performance")return (!Harness.SearchSymptom(before.Question) || ServiceTarget.Ambiguous(before)) &&
                PerformanceDiagnosis.Sustained(before.Find("performance"));
            if(before.Topic!="network")return false;
            var net=before.Find("network");
            var state=Triage.NetworkStatus(net);
            return state!=Triage.NetworkState.Configured && state!=Triage.NetworkState.Unknown && Harness.SameAdapter(net,net);
        }

        internal static CaseFile SampleAgain(CaseFile before,string question,Agent probe,CancellationToken cancel)
        {
            if(!NeedsSample(before) || probe.Online || (probe.Web && before.Topic!="network") || probe.Ask!=null || probe.Approve!=null ||
                (!before.Archived && question!=before.Question))throw new InvalidOperationException();
            probe.RepeatTopic=before.Topic;
            probe.Progress(before.Topic=="network"?"Ricontrollo la stessa scheda e la connettività":
                before.Topic=="print"?"Ricontrollo lo spooler e il numero di lavori in coda":"Ripeto la misura di CPU e memoria");
            if(cancel.WaitHandle.WaitOne(2500))cancel.ThrowIfCancellationRequested();
            var after=probe.Run(question,before,cancel);
            after.Mode=WorkMode.Automatic;
            if(before.Topic=="print" && !after.MediaWarning) {
                string comparison=Triage.PrintComparison(before,after);
                after.Difference=comparison+"\n"+after.Difference;
                after.Outcome=comparison+"\n"+after.Outcome;
            }
            after.ExecutionLog="Secondo campione automatico · "+after.Outcome;
            after.Activity.Add(after.ExecutionLog);
            return after;
        }

        public bool Search(string topic,Func<bool> ask)
        {
            if(!MaySearch(topic) || !attempted.Add("online_search"))return false;
            if(!ask())return false;
            consented.Add("online");
            return true;
        }

        // A service intervention invalidates all other readings in the same
        // job. Rebuild only those original observations, without a provider,
        // Windows Update search, copy operation or second maintenance action.
        internal static CaseFile Revisit(CaseFile prior,CaseFile reviewed,CaseFile current,
            Agent probe,CancellationToken cancel)
        {
            if(prior==null || reviewed==null || current==null || prior==reviewed || prior.Topic==current.Topic ||
                !prior.Superseded || !reviewed.Superseded || prior.CopiedFiles!=0 || prior.Topic=="data" ||
                prior.Archived || prior.Receipt!="" || Triage.Advisory(prior.Topic) || prior.MediaWarning ||
                prior.Mode!=WorkMode.Automatic || reviewed.Mode!=WorkMode.Automatic || current.Mode!=WorkMode.Automatic ||
                prior.CaseId!=current.CaseId || prior.Question!=current.Question ||
                reviewed.CaseId!=current.CaseId || reviewed.Question!=current.Question || reviewed.Topic!=current.Topic ||
                current.ObservedUtc<=reviewed.ObservedUtc || !WorkOrder.Fresh(current,DateTime.UtcNow) ||
                (reviewed.Receipt!="Applied" && reviewed.Receipt!="Restored") ||
                probe.Web || probe.Online || probe.Ask!=null || probe.Approve!=null)
                throw new InvalidOperationException();
            cancel.ThrowIfCancellationRequested();
            probe.RepeatTopic=prior.Topic;
            probe.CurrentQuestionOnly=true;
            var sample=probe.Measure(prior.Question,prior,cancel);
            if(sample.ObservedUtc<=prior.ObservedUtc || sample.ObservedUtc<current.ObservedUtc ||
                sample.Scope!=prior.Scope || sample.Topic!=prior.Topic || sample.Question!=prior.Question ||
                sample.CaseId!=prior.CaseId || sample.Consulted || sample.Receipt!="" ||
                sample.Find("driver_online")!=null || sample.Find("web")!=null)throw new InvalidOperationException();
            // A change elsewhere cannot earn credit for the primary repair.
            // Keep the factual comparison from Measure but infer no recovery.
            sample.Mode=WorkMode.Automatic;
            sample.Remeasured=HasNewEvidence(sample);
            if(!ServicePair.RecheckPrint(prior,reviewed,sample))Harness.Review(sample,null);
            sample.Activity.Add((sample.Remeasured?"Nuovo controllo locale":"Controllo locale inconcludente")+
                " dopo la manutenzione di "+Triage.Labels[reviewed.Topic]+".");
            return sample;
        }

        static bool HasNewEvidence(CaseFile sample)
        {
            if(sample.Topic=="network")return Triage.NetworkStatus(sample.Find("network"))!=Triage.NetworkState.Unknown;
            if(sample.Topic=="drivers")return Harness.CrossCheck(sample);
            var service=ServiceTarget.For(sample);
            if(service!=null)return service.State(sample)>=0;
            var required=Triage.Plan(sample.Topic,false,false).Where(id=>id!="system" && id!="knowledge").ToArray();
            // Some drives report a reliable health state but no SMART counters.
            // Use the same health gate for both reviews of the connection work.
            return required.Length>0 && required.All(id=>sample.Topic=="updates" && id=="physical"
                ? HealthyMedia(sample) : sample.Find(id)!=null && sample.Find(id).Comparable);
        }

        internal static bool HealthyMedia(CaseFile c)
        {
            var disk=c.Find("physical");
            return disk!=null && disk.Usable && !c.MediaWarning && c.Count("physical","disks")>0 &&
                c.Count("physical","health_warning")==0 && c.Count("physical","unhealthy")==0 &&
                c.Count("physical","health_unknown")==0;
        }

        internal string Select(CaseFile target,IList<CaseFile> work,DateTime now)
        {
            string view;
            Assess(target,work,now,out view);
            return view;
        }

        internal string Blocker(CaseFile target,IList<CaseFile> work,DateTime now)
        {
            string view;
            return Assess(target,work,now,out view);
        }

        // Re-run the local decision, including scope, original request, live
        // cohort, health and backup, while the child holds the prepared digest.
        // The consumed executor cannot be reused for a second launch.
        internal bool CanCommit(CaseFile target,IList<CaseFile> work,string view,DateTime now)
        {
            if(!halted || !attempted.Contains(view) || MaintenanceLink.AutoView(view)==0 ||
               target==null || !RepairIntent(order.Question,view))return false;
            return new Execution(order,true).Select(target,work,now)==view;
        }

        // A hold/withdrawal applies to the whole submission, including a
        // broad "fix everything" following an exclusion. Check at both ends
        // of the handoff so no broker is even opened for a withdrawn job.
        static bool Withdrawn(string question)
        {
            return Regex.IsMatch(question,@"\b(?:annull\w*|aspett\w*|attend\w*|sospend\w*|rimand\w*|fermati|ferma|stop|basta|rinunc\w*|lascia\w*|ignora\w*|dimentica\w*|esclud\w*|tranne|eccetto|salvo|revoc\w*|ripensat\w*|più\s+tardi|per\s+ora|al\s+momento|in\s+seguito|prima\s+chiedi\w*)\b",
                RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
        }

        internal static bool RepairIntent(string question,string view)
        {
            if(String.IsNullOrWhiteSpace(question) || MaintenanceLink.AutoView(view)==0 ||
                Withdrawn(question) || Agent.Sensitive(question) || BenchPolicy.NeedsImage(question) ||
                Regex.IsMatch(question,@"(?i)[?«»""“”<>]|\b(?:mai|evita\w*|senza|sol[oa]|soltanto|se|ipot\w*|spiega\w*|esempio|simula\w*|cancell\w*|elimin\w*|svuot\w*|rimuov\w*|formatta\w*|disattiva\w*|disabilita\w*|non\s+(?!va\b|si sente\b|funziona\b|cerca\b|trova\b|riesco\b|si connette\b|risponde\b|stampa\b|stampo\b)\w+)\b"))return false;
            switch(view) {
                case "resume_search":return ReviewRequested(question) || ServicePair.Requested(question);
                case "resume_audio":return AudioReviewRequested(question);
                case "resume_spooler":return BenchPolicy.PrintRequested(question) || ServicePair.Requested(question);
                case "enable_link":return BenchPolicy.ConnectionIntent(question,"network");
                case "update_proxy":return BenchPolicy.ConnectionIntent(question,"updates");
            }
            // Failed services may also be followed up by an explicit "fix it"
            // command. The service must still match today's fresh readings.
            if(view=="audio" && AudioReviewRequested(question))return true;
            if(view=="search" && ReviewRequested(question))return true;
            string component=view=="scanner" ? @"(?:lo\s+)?(?:scanner|stisvc|acquisizione immagini)" :
                view=="audio" ? @"(?:l['’])?(?:audio|audiosrv)" : @"(?:windows search|wsearch|la ricerca)";
            return Regex.IsMatch(question,@"(?i)(?:\A|[,.!;—]|\be(?:d)?\s+)\s*(?:(?:ok|bene|allora|adesso|ora|quindi|vai|per favore)[,\s]+){0,3}"+
                @"(?:risolvi|ripara|sistema|riattiva|ripristina|avvia)(?:lo|la|mi|melo|mela)?(?:\s+il (?:problema|guasto|servizio))?(?:\s+(?:tutto|"+
                component+@"))?\s*[.!]*\s*\z");
        }

        // A symptom alone permits diagnosis. A direct request to fix one
        // broken Windows search function can open the same review as a named
        // resume. Never infer intent from a provider's wording or a past turn.
        static bool ReviewRequested(string question)
        {
            if(Regex.IsMatch(question,@"(?i)\b(?:senza|evita\w*|non\s+(?:devi|voglio|avvia\w*|riattiva\w*|riprend\w*|risolv\w*|sistem\w*|ripar\w*)|se|solo|soltanto|lascia\w*|volutamente|intenzional\w*|apposta|disabilita\w*|ferma\w*|arresta\w*)\b|[?«»""“”]"))return false;
            const string target=@"(?:windows search|wsearch|(?:la\s+)?(?:barra di ricerca di windows|ricerca (?:di |su )?windows|ricerca nel menu start))";
            const string defect=@"(?:non\s+(?:funziona|va|risponde|(?:trova|mostra|restituisce|cerca)\b[^.,!\r\n]{0,80})|è bloccata)";
            const string resume=@"(?:per favore\s+)?(?:avvia|riattiva|riprendi|ripristina)\s+(?:il servizio\s+)?(?:windows search|wsearch|l['’]indicizzazione(?: di windows)?)";
            if(Regex.IsMatch(question,@"(?i)\A\s*(?:"+target+@"\s+"+defect+@"\s*[,!.]\s*)?"+resume+@"\s*[.!]*\s*\z"))return true;
            const string request=@"(?:per favore\s+)?(?:risolvi|ripara|sistema)(?:lo|la|mi)?(?:\s+(?:il problema|il guasto|la ricerca))?(?:\s+per favore)?";
            return Regex.IsMatch(question,@"(?i)\A\s*(?:"+target+@"\s+"+defect+@"\s*[,!.]\s*"+request+
                "|"+request+@"\s+"+target+@"\s+che\s+"+defect+@")\s*[.!]*\s*\z");
        }

        // Match the entire request. A mention, a quoted instruction or
        // instructions about another output/device are not consent to review.
        static bool AudioReviewRequested(string question)
        {
            const string service=@"(?:(?:il\s+)?servizio\s+)?(?:audiosrv|audio(?:\s+(?:di\s+)?windows)?)";
            const string target=@"(?:l['’])?"+service;
            const string symptom=target+@"\s+(?:non\s+(?:funziona|va|risponde|si sente)|è\s+(?:muto|assente|bloccato))";
            const string fix=@"(?:per favore\s+)?(?:risolvi|ripara|sistema)(?:lo|mi)?(?:\s+(?:il problema|il guasto))?(?:\s+per favore)?";
            const string resume=@"(?:per favore\s+)?(?:avvia|riattiva|riprendi|ripristina)\s+"+target;
            return Regex.IsMatch(question,@"\A\s*(?:"+resume+"|"+symptom+@"\s*[,!.]\s*(?:"+fix+"|"+resume+")|"+
                fix+@"\s+"+target+@"\s+che\s+(?:non funziona|non va|non risponde|non si sente))\s*[.!]*\s*\z",
                RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
        }

        // A single decision supplies both the executable view and the local
        // explanation. Only the last line can return a view. A diagnosis,
        // another topic or a prior review should not generate a refusal.
        string Assess(CaseFile target,IList<CaseFile> work,DateTime now,out string selected)
        {
            selected="";
            if(halted || order.Limited || target==null || !work.Contains(target) ||
                work.Count!=order.Topics.Length || !order.Topics.SequenceEqual(work.Select(c=>c.Topic)) ||
                work.Any(c=>c.Mode!=WorkMode.Automatic || c.Question!=order.Question || c.CaseId!=target.CaseId || c.Receipt!="") ||
                !requested.Contains(target.Topic) || target.Verified || Withdrawn(order.Question))return "";
            var service=ServiceTarget.For(target);
            bool pair=ServicePair.Requested(order.Question);
            if(pair && !ServicePair.Eligible(order,work,target,now))return "";
            if(service==ServiceTarget.Print && !pair && !BenchPolicy.PrintRequested(order.Question))return "";
            bool connection=target.Topic=="network" || target.Topic=="updates";
            if(service==null && target.Topic!="drivers" && !connection)return "";
            if(target.Topic=="drivers" && !consented.Contains("online") && !MaySearch("drivers"))return "";
            if(work.Any(c=>c.MediaWarning))
                return "Windows segnala un problema al supporto. Metti al sicuro i dati prima di intervenire.";
            if(work.Any(c=>!WorkOrder.Fresh(c,now)))
                return "Le misure del lavoro non sono più valide. Ripeti i controlli prima di intervenire.";
            if(order.Backup) {
                if(work[0].Topic!="data" || work[0].CopiedFiles<=0)
                    return "Manca la verifica della copia richiesta. Completa il backup prima di intervenire.";
                if(work[0].ApplicationExport && !work[0].RestoreConfirmed)
                    return "Verifica il ripristino dell’esportazione su un sistema di prova prima di intervenire.";
            }
            var view=WorkOrder.View(target,now);
            if(attempted.Contains(view))return "";
            if(connection) {
                if(order.Backup || view=="" || view!=BenchPolicy.ConnectionView(target))return "";
            } else if(target.Topic=="drivers") {
                // Cached offers and a broad device class cannot identify a
                // single package. Leave selection and licensing to the technician.
                string reason=DriverBlocker(target);
                if(reason!="" || view!="online")return reason;
            } else {
                int state=service.State(target);
                if(state<0)return "Windows non ha confermato lo stato di "+service.Name+". Ripeti il controllo dei servizi.";
                if(state==1)return service.Caption+" è già in esecuzione. "+(service.View=="audio" ?
                    "Verifica l’uscita audio selezionata." : service.View=="scanner" ?
                    "Verifica se Windows rileva lo scanner." : service.View=="search" ?
                    "Verifica quali cartelle sono incluse nell’indice." : "Nessun avvio necessario.");
                if(service==ServiceTarget.Print) {
                    if(view!="resume_spooler")
                        return "Lo spooler è fermo. Controlla se l’arresto era intenzionale prima di chiedere di riattivare la stampa.";
                } else if(view=="resume_audio") {
                    if(service.Key!="audiosrv" || requested.Length!=1 || requested[0]!=service.Topic || order.Backup ||
                        !AudioReviewRequested(order.Question))
                        return "Audio di Windows è fermo senza errori. Se l’arresto non era voluto, chiedi di riattivare Audio di Windows.";
                } else if(view=="resume_search") {
                    // This is a separate read-only review of a deliberate stop.
                    // It may be offered manually. Only a fresh operator request
                    // for this service or function can open it automatically.
                    // The provider may suggest additional measurements. Count
                    // operator targets, not provider scopes. All observations
                    // still pass the cohort, freshness and disk guards above.
                    if(service.Key!="wsearch" || order.Backup || (!pair &&
                        (requested.Length!=1 || requested[0]!=service.Topic || !ReviewRequested(order.Question))))
                        return "Windows Search è fermo senza errori. Se l’arresto non era voluto, chiedi di riattivare Windows Search.";
                } else if(service.View!=view)return "";
                else if(!service.Failed(target))
                    return service.Name+" è fermo. Manca un errore che consenta un avvio controllato. Verifica tipo di avvio e codice Windows nei dettagli dei servizi.";
            }
            if(!HealthyMedia(target))return "Lo stato di salute dei dischi non è confermato. Verifica i supporti prima di intervenire.";
            selected=view;
            return "";
        }

        string DriverBlocker(CaseFile target)
        {
            const string id="driver_online";
            if(!consented.Contains("online")) {
                if(target.Find(id)==null && target.Find("driver_cache")!=null)
                    return "Il catalogo locale non basta per scegliere un aggiornamento. Usa «Cerca driver online» e autorizza la ricerca.";
                return "Manca il consenso alla ricerca su Windows Update. Invia di nuovo la richiesta e autorizza la ricerca.";
            }
            int offers=Triage.CompleteOffers(target,true);
            if(offers<0)return "Ricerca di Windows Update incompleta. Verifica la connessione e lo stato del servizio, poi riprova.";
            if(offers==0)return "Windows Update non ha proposto driver in questa ricerca. Verifica le versioni offerte dal produttore per il modello esatto.";
            if(offers>1)return "Windows Update ha proposto "+offers+" pacchetti. In Manutenzione verifica un solo pacchetto per volta.";
            if(!String.IsNullOrEmpty(target.Scope))return "La categoria richiesta non identifica una singola periferica. Verifica il modello e il pacchetto in Manutenzione.";
            if(target.Find("pnp")==null || !Harness.CrossCheck(target))
                return "Gli inventari delle periferiche e dei driver sono incompleti o discordanti. Ripeti i controlli.";
            if(target.Count(id,"match_direct")!=1)return "L’offerta non identifica con certezza una sola periferica. Confronta gli ID hardware.";
            if(target.Count(id,"match_unverified")!=0)return "Stato della periferica non confermato. Verificalo in Gestione dispositivi.";
            int disabled=target.Count(id,"match_disabled");
            if(disabled!=0)return disabled==1 ?
                "La periferica associata risulta disabilitata. Verifica il motivo in Gestione dispositivi." :
                "Impossibile confermare se la periferica è abilitata. Ripeti il controllo.";
            if(target.Count(id,"match_installed")!=1)
                return "Manca una versione verificabile del driver da salvare per il ripristino. Controlla la scheda Driver in Gestione dispositivi.";
            return "";
        }

        public static string Caption(string view)
        {
            switch(view) {
                case "online":return "Driver Windows Update";
                case "drivers":return "Driver in cache";
                case "resume_search":return "Ripresa di Windows Search";
                case "resume_audio":return "Ripresa di Audio di Windows";
                case "resume_spooler":return "Ripresa dello spooler di stampa";
                case "enable_link":return "Riattivazione Ethernet";
                case "update_proxy":return "Ripristino WinHTTP per Windows Update";
                default:
                    var service=ServiceTarget.All.SingleOrDefault(x=>x.View==view);
                    if(service==null)throw new ArgumentException();
                    return service.Caption;
            }
        }

        public sealed class Item
        {
            public string step {get;internal set;}
            public string status {get;internal set;}
        }
        public sealed class Update
        {
            public string explanation {get;internal set;}
            public Item[] plan {get;internal set;}
        }
        public static Update Progress(string view,int step,string message)
        {
            string[] labels={"Verifica dei requisiti per "+Caption(view),"Verifica del piano, backup e intervento","Nuova misura sul PC"};
            return new Update{explanation=message,plan=labels.Select((label,i)=>new Item{
                step=label,status=i<step?"completed":i==step?"in_progress":"pending"}).ToArray()};
        }

        // One review per set of observations. Any administrative action makes
        // the other preconditions stale. Replanning requires fresh observations.
        public async Task<CaseFile> Run(IList<CaseFile> work,Func<bool> ready,
            Func<CaseFile,string,Task<MaintenanceLink.Handoff>> review,Func<CaseFile,Task<CaseFile>> measure,
            Action<Update> show,CancellationToken cancel)
        {
            if(halted || !ready())return null;
            foreach(var before in work) {
                cancel.ThrowIfCancellationRequested();
                string view=Select(before,work,DateTime.UtcNow);
                if(view=="")continue;
                show(Progress(view,0,"Controllo le condizioni locali"));
                cancel.ThrowIfCancellationRequested();
                if(!ready() || Select(before,work,DateTime.UtcNow)!=view || !attempted.Add(view))return null;
                halted=true;
                show(Progress(view,1,"Controllo amministrativo per "+Caption(view)));
                cancel.ThrowIfCancellationRequested();
                var receipt=await review(before,view);
                if(receipt==null)throw new InvalidOperationException();
                bool bound=receipt.Matched && view!="online" && view!="drivers";
                if(bound)before.Receipt=receipt.Result;
                string message=receipt.Note!="" ? receipt.Note :
                    receipt.Result=="" ? "Nessun intervento confermato." :
                    (bound?Caption(view)+" · ":"Esito della console non attribuibile al dispositivo · ")+CaseArchive.Receipt(receipt.Result);
                before.Activity.Add(message);
                before.ExecutionLog=message;
                if(!receipt.Invalidate) {show(Progress(view,2,message));return null;}
                foreach(var c in work) {
                    if(c.CopiedFiles>0)continue;
                    c.Superseded=true;
                    c.Functional=c.Verified=false;
                    c.Outcome="Misura precedente alla manutenzione. Ripeti il controllo.";
                }
                if(receipt.Result!="Applied" && receipt.Result!="Restored") {
                    show(Progress(view,2,message));return null;
                }
                show(Progress(view,2,message+" Ripeto i controlli locali."));
                cancel.ThrowIfCancellationRequested();
                var after=await measure(before);
                if(after==null || after.Topic!=before.Topic || after.CaseId!=before.CaseId || after.Question!=before.Question ||
                    after.Scope!=before.Scope || after.ObservedUtc<=before.ObservedUtc || after.Archived || after.Superseded)
                    throw new InvalidOperationException();
                after.Mode=WorkMode.Automatic;
                Harness.Review(after,before,bound?receipt.Result:"Unmatched");
                after.ExecutionLog=message+" "+after.Outcome;
                show(Progress(view,3,message));
                return after;
            }
            return null;
        }
    }
}
