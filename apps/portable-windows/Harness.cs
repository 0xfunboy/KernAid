using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace KernAid.Portable
{
    // The local reader, verifier and review selector share a closed catalog.
    // Service names never come from the question, WMI result or model.
    internal sealed class ServiceTarget
    {
        internal readonly string Name,Key,View,Caption,Topic;
        ServiceTarget(string name,string key,string view,string caption,string topic)
        {
            Name=name;Key=key;View=view;Caption=caption;Topic=topic;
        }
        static readonly ServiceTarget Audio=new ServiceTarget("Audiosrv","audiosrv","audio","Audio Windows","audio");
        static readonly ServiceTarget Scan=new ServiceTarget("StiSvc","stisvc","scanner","Acquisizione immagini","print");
        static readonly ServiceTarget Search=new ServiceTarget("WSearch","wsearch","search","Windows Search","performance");
#if KERNAID_CHAT_TRIAL
        internal static readonly ServiceTarget Trial=new ServiceTarget(TrialChat.Name,"trial","trial","Servizio temporaneo KernAid-LAB","trial");
        internal static bool TrialRequested(string question)
        {
            return Regex.IsMatch(Trial.Name,@"\AKernAidLabT[0-9a-f]{12}\z") &&
                Regex.IsMatch(question??"", @"\b"+Regex.Escape(Trial.Name)+@"\b", RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
        }
#endif
        // All is the failure-code catalog. A deliberate print stop can only
        // enter the narrower, separate resume review, never crash recovery.
        internal static readonly ServiceTarget Print=new ServiceTarget("Spooler","spooler","resume_spooler","Spooler di stampa","print");
        internal static IEnumerable<ServiceTarget> All
        {
            get {
                yield return Audio;yield return Scan;yield return Search;
#if KERNAID_CHAT_TRIAL
                if(!TrialRequested(Trial.Name))throw new InvalidOperationException();
                yield return Trial;
#endif
            }
        }
        internal static ServiceTarget For(CaseFile c)
        {
            if(c==null)return null;
            if(c.Topic==Audio.Topic)return Audio;
            // A shared diagnostic topic is not a single action target. Keep
            // both sets of observations but require a focused new request.
            if(Ambiguous(c))return null;
            if(c.Topic==Search.Topic && Harness.SearchSymptom(c.Question))return Search;
            if(c.Topic==Scan.Topic && MentionsScan(c.Question))return Scan;
            if(c.Topic==Print.Topic && Regex.IsMatch(c.Question??"",@"(?i)\b(?:stamp\w*|spooler)\b"))return Print;
#if KERNAID_CHAT_TRIAL
            if(c.Topic==Trial.Topic && TrialRequested(c.Question))return Trial;
#endif
            return null;
        }
        static bool MentionsScan(string question)
        {
            return Regex.IsMatch(question??"",@"(?i)\b(?:scanner\w*|scansione|acquisizione|stisvc)\b");
        }
        internal static bool Ambiguous(CaseFile c)
        {
            string q=c.Question??"";
            if(c.Topic==Scan.Topic && MentionsScan(q))
                return Regex.IsMatch(q,@"(?i)\b(?:stamp\w*|spooler|coda di stampa|multifunzione)\b");
            if(c.Topic==Search.Topic && Harness.SearchSymptom(q))
                return PerformanceDiagnosis.FrameRate(q) || Regex.IsMatch(q,@"(?i)\b(?:cpu|ram|processore|memoria|ventol\w*|surriscald\w*|(?:pc|computer|sistema)\s+(?:è\s+)?lent\w*)\b");
            return false;
        }
        internal int State(CaseFile c)
        {
            var e=c.Find("services");
            if(e==null || !e.Comparable)return -1;
            int value=c.Count("services",Key+"_running");
            return value==0 || value==1 ? value : -1;
        }
        internal bool Failed(CaseFile c)
        {
            if(State(c)!=0 || c.Count("services",Key+"_failed")!=1)return false;
#if KERNAID_CHAT_TRIAL
            if(this==Trial)return c.Count("services","trial_exit")==1066 && c.Count("services","trial_detail")==7101;
#endif
            return true;
        }
    }

    // Planner, bounded readers, then an independent local verifier. A model
    // may request another observation, never mark a step or a case as passed.
    internal static class Harness
    {
        public static string Criterion(string topic)
        {
            switch(topic) {
                case "audio": return "Confrontare lo stato di Audio di Windows e controllare i dispositivi rilevati. La ripartenza del servizio non dimostra che l’uscita funzioni. Riprodurre un suono sull’uscita interessata.";
                case "network": return "Confrontare la stessa scheda, verificare IP, gateway e DNS. Con Ricerca web controllare anche una risposta HTTPS recente da Microsoft Learn. Riprovare il servizio segnalato.";
                case "drivers": return "Correlare gli errori con le periferiche presenti, le versioni e il catalogo. Ritrovare le stesse istanze senza nuovi problemi e provare la funzione interessata.";
                case "print": return "Controllare separatamente coda locale, spooler e acquisizione immagini. Il totale dei lavori non dimostra l'esito di un documento. Conservare la coda e verificare la funzione interessata.";
                case "performance": return "Misurare CPU e RAM su cinque intervalli. Ripetere a parità di attività e verificare sia la riduzione del carico persistente sia il tempo percepito.";
                default: return Triage.Advisory(topic) ? "Consultare la guida sul sistema indicato. Nessuna misura Windows." :
                    "Confrontare i dati disponibili e riprodurre il sintomo. La valutazione finale spetta al tecnico.";
            }
        }

        public static bool SameAdapter(Evidence a,Evidence b)
        {
            return a!=null && b!=null && Regex.IsMatch(a.LocalState??"", @"\A[0-9a-f]{64}\z") &&
                a.LocalState==b.LocalState && a.SafeFacts!=null && b.SafeFacts!=null &&
                a.SafeFacts.Split(' ').Contains("interfaces=1") && b.SafeFacts.Split(' ').Contains("interfaces=1");
        }

        static Evidence Inventory(CaseFile c) { return c.Find("pnp") ?? c.Find("driver_online") ?? c.Find("driver_cache"); }
        // A disappearing fault elsewhere on the PC cannot establish recovery
        // for the class requested by the technician. Unknown counts stay unknown.
        internal static int TargetFaults(CaseFile c)
        {
            int total=c.Count("devices","faults");
            if(String.IsNullOrEmpty(c.Scope))return total;
            int present=c.Count("devices","present"), count=c.Count("devices","class_"+c.Scope);
            int affected=c.Count("devices","fault_"+c.Scope);
            if(count<=0 || count>present || affected<0 || affected>count || affected>total ||
                total-affected>present-count)return -1;
            return affected;
        }

        internal static bool CrossCheck(CaseFile c)
        {
            var e=Inventory(c);
            var catalog=c.Find("driver_online") ?? c.Find("driver_cache");
            if(c.Find("pnp")!=null && catalog!=null && catalog.Comparable &&
                (!DriverDiagnosis.ValidEvidence(catalog) || catalog.LocalState!=e.LocalState))return false;
            var devices=c.Find("devices"); var drivers=c.Find("drivers");
            return e!=null && e.Comparable && devices!=null && devices.Comparable && drivers!=null && drivers.Comparable &&
                c.Count("devices","complete")==1 && c.Count("drivers","complete")==1 &&
                c.Count("devices","unknown")==0 && c.Count(e.Id,"pnp_complete")==1 &&
                c.Count(e.Id,"pnp_present")>0 && c.Count(e.Id,"pnp_present")==c.Count("devices","present") &&
                c.Count(e.Id,"pnp_faults")>=0 && c.Count(e.Id,"pnp_faults")==c.Count("devices","faults") &&
                c.Count(e.Id,"pnp_disabled")>=0 && c.Count(e.Id,"pnp_disabled")==c.Count("devices","disabled") &&
                DriverDiagnosis.ValidEvidence(e);
        }

        // A stopped service is an observation, never enough to authorize a
        // repair. A later running state still needs the operator's audio/scan test.
        internal static bool SearchSymptom(string question)
        {
            return Regex.IsMatch(question??"", @"(?i)\b(?:wsearch|windows search|indicizzazion\w*|ricerca (?:di |su )?windows|barra di ricerca|ricerca nel menu start)\b");
        }
        internal static int ServiceState(CaseFile c)
        {
            var target=ServiceTarget.For(c);
            return target==null?-1:target.State(c);
        }

        static bool Fault(CaseFile c)
        {
            if(c.MediaWarning)return false;
            if(ServiceState(c)==0)return true;
            if(c.Topic=="performance") return PerformanceDiagnosis.Sustained(c.Find("performance"));
            if(c.Topic=="drivers") return CrossCheck(c) && TargetFaults(c)>0;
            if(c.Topic!="network") return false;
            var n=c.Find("network"); var state=Triage.NetworkStatus(n);
            return SameAdapter(n,n) && state!=Triage.NetworkState.Unknown && state!=Triage.NetworkState.Configured;
        }

        // Retain the first measurable fault across inconclusive attempts.
        // Never allow "compare" on an old UI turn to bypass a newer result.
        public static CaseFile Reference(CaseFile old,CaseFile c)
        {
            if(old==null || old.Topic!=c.Topic || c.CaseId!=old.CaseId || old.Functional ||
                (c.Topic=="performance" && SearchSymptom(old.Question)!=SearchSymptom(c.Question)) ||
                (c.Topic=="performance" && PerformanceDiagnosis.FrameRate(old.Question)!=PerformanceDiagnosis.FrameRate(c.Question)) ||
                (c.Topic=="drivers" && old.Scope!=c.Scope)) return null;
            var prior=old.Baseline;
            if(prior!=null && prior.Topic==c.Topic && prior.CaseId==c.CaseId && !prior.Functional &&
                (c.Topic!="drivers" || prior.Scope==c.Scope) && Fault(prior)) return prior;
            return Fault(old) ? old : null;
        }

        public static void Review(CaseFile c,CaseFile previous,string intervention=null)
        {
            // A maintenance result must refer to the fault immediately before
            // the action. Never substitute a more distant baseline for it.
            var source=intervention==null?Reference(previous,c):previous;
            c.Baseline=source;
            c.Verified=false;
            c.Functional=false;
            c.Outcome=c.SystemIntegrity ? BenchPolicy.IntegrityOutcome : "Valutazione del tecnico richiesta.";
            bool fresh=!c.Archived && source!=null && source.ObservedUtc<c.ObservedUtc &&
                (intervention==null || (intervention=="Applied" && Execution.HealthyMedia(c)));
            var service=ServiceTarget.For(c);
            if(service!=null)c.Verified=fresh && !source.Archived && ServiceTarget.For(source)==service &&
                service.State(source)==0 && service.State(c)==1;
            if(c.Topic=="performance" && ServiceTarget.Ambiguous(c)) {
                var services=c.Find("services");
                int running=services!=null && services.Comparable ? c.Count("services","wsearch_running") : -1;
                c.Outcome=PerformanceDiagnosis.Assess(c.Find("performance"))+"\n"+
                    (running==1 ? "Windows Search è in esecuzione." : running==0 ? "Windows Search è fermo." :
                    "Stato di Windows Search non disponibile.")+" Queste misure non attribuiscono il carico al servizio.";
            } else if(c.Topic=="performance" && SearchSymptom(c.Question)) {
                c.Outcome=c.Verified ? "Windows Search è tornato in esecuzione. Cerca un file noto e controlla i risultati." :
                    ServiceState(c)==1 ? "Windows Search è in esecuzione. Verifica le cartelle incluse nell’indice." :
                    ServiceState(c)==0 && c.Count("services","wsearch_clean")==1 ?
                    "Windows Search è configurato per l’avvio automatico e risulta fermo con codice 0. L’arresto potrebbe essere intenzionale." :
                    ServiceState(c)==0 ? "Windows Search è fermo. Controllo dell’ultimo errore necessario." : "Stato di Windows Search non disponibile.";
                if(c.Verified && intervention=="Applied" && (c.Find("index_query")!=null || source.Count("services","wsearch_clean")==1)) {
                    var query=c.Find("index_query");
                    c.Verified=query!=null && query.Comparable && c.Count("index_query","responded")==1;
                    c.Outcome=c.Verified ?
                        "Windows Search è ripartito e l'indice risponde alla ricerca di prova. Cerca un file noto per confermare il risultato." :
                        "Windows Search è ripartito. La risposta dell'indice non è confermata. Ripeti la ricerca prima di chiudere.";
                }
#if KERNAID_CHAT_TRIAL
            } else if(c.Topic=="trial") {
                c.Verified=c.Verified && service.Failed(source) && c.Count("services","trial_exit")==0 && c.Count("services","trial_detail")==0;
                c.Outcome=c.Verified ? service.Name+" in esecuzione. Nuova misura Windows dopo l’errore 1066/7101." : Triage.PeripheralStatus(c);
#endif
            } else if(c.Topic=="audio" || c.Topic=="print") {
                if(service==ServiceTarget.Print && c.Verified) {
                    c.Verified=Triage.PrintJobs(c)==0;
                    c.Outcome="Lo spooler è tornato in esecuzione. "+(c.Verified ?
                        "Coda locale vuota. Stampa una pagina di prova prima di chiudere il lavoro." :
                        "Coda non verificata o lavori presenti. Controlla la destinazione senza cancellare i documenti.");
                } else if(c.Topic=="audio" && c.Verified) {
                    var sound=c.Find("sound");
                    c.Verified=sound!=null && sound.Comparable && c.Count("sound","devices")>0 &&
                        c.Count("sound","complete")==1 && c.Count("sound","faults")==0 && c.Count("sound","unknown")==0;
                    c.Outcome="Audio di Windows è tornato in esecuzione. "+(c.Verified ?
                        "Dispositivi rilevati. Uscita e riproduzione da verificare. Riproduci un suono sull’uscita interessata." :
                        "Nessuna uscita audio verificata. Riproduzione non confermata. Controlla dispositivi e driver prima di riprovare.");
                } else c.Outcome=c.Verified ?
                    "Acquisizione immagini è tornata in esecuzione. Prova lo scanner con un documento." : Triage.PeripheralStatus(c);
            } else if(c.Topic=="network") {
                var current=c.Find("network");
                var state=Triage.NetworkStatus(current);
                bool same=source!=null && SameAdapter(source.Find("network"),current);
                var web=c.Find("web");
                bool reachable=web!=null && web.Status=="ok";
                c.Verified=fresh && same && state==Triage.NetworkState.Configured && reachable;
                c.Outcome=state==Triage.NetworkState.Unknown ? "Rilevamento di rete incompleto. Ripeti il controllo." :
                    state!=Triage.NetworkState.Configured ? "Manca una connessione con IP, gateway e DNS." :
                    !same ? "Rete configurata. Manca un guasto iniziale documentato sulla stessa scheda." :
                    !reachable ? "Configurazione ristabilita. Attiva Ricerca web e ripeti per verificare l’accesso HTTPS a Microsoft Learn." :
                    c.Verified ? "Stessa scheda configurata e Microsoft Learn raggiungibile. Prova il servizio segnalato." : "Ripeti la verifica con dati aggiornati.";
            } else if(c.Topic=="performance") {
                var now=c.Find("performance");
                bool frames=PerformanceDiagnosis.FrameRate(c.Question);
                c.Verified=!frames && fresh && PerformanceDiagnosis.Recovered(source.Find("performance"),now);
                c.Outcome=frames ? PerformanceDiagnosis.FrameAssessment(now) :
                    c.Verified ? "Pressione sulle risorse rientrata. Ripeti l’attività che risultava lenta." : PerformanceDiagnosis.Assess(now);
            } else if(c.Topic=="drivers") {
                bool consistent=CrossCheck(c);
                int affected=TargetFaults(c);
                bool scoped=!String.IsNullOrEmpty(c.Scope);
                string family="class_"+c.Scope;
                bool sameClass=!scoped || source==null || (c.Count("devices",family)==source.Count("devices",family) &&
                    c.Count("drivers",family)>0 && c.Count("drivers",family)<=c.Count("drivers","drivers"));
                c.Verified=fresh && consistent && affected==0 && sameClass && DriverDiagnosis.Recovered(Inventory(source),Inventory(c));
                c.Outcome=!consistent ? "Inventari incompleti o discordanti. Ricontrolla dispositivi, versioni e catalogo." :
                    affected<0 || !sameClass ? "Classe richiesta assente, cambiata o non verificabile. Ricontrolla le periferiche e i driver della classe " + DriverClasses.Label(c.Scope) + "." :
                    source!=null ? DriverDiagnosis.Compare(Inventory(source),Inventory(c)) :
                    affected>0 ? "Errori presenti. Apri i dettagli dei dispositivi e verifica a quali sono abbinate le offerte." :
                    c.Count("devices","faults")>0 ? "Errori PnP rilevati solo in altre classi. Verifica separatamente il sintomo segnalato." :
                    "Nessun errore PnP misurato. Verifica il sintomo e la versione prevista dal produttore.";
                if(c.Find("pnp")!=null && Triage.CompleteOffers(c,c.Find("driver_online")!=null)<0)
                    c.Outcome+=" Catalogo incompleto. Nessun aggiornamento confermato.";
            }
            if(fresh && intervention=="Applied" && (c.Topic=="network" || c.Topic=="updates")) {
                string key=c.Topic=="network"?"nic_disabled":"proxy_stale";
                bool measured=source.Topic==c.Topic && source.Count("connectivity",key)==1 &&
                    c.Find("connectivity")!=null && c.Find("connectivity").Comparable && c.Count("connectivity",key)==0;
                c.Verified=false;
                c.Outcome=!measured?"Configurazione non confermata. Rileggi il registro e ripeti il controllo.":
                    c.Topic=="updates"?"Proxy WinHTTP inattivo rimosso. Ripeti la ricerca online per verificare Windows Update.":
                    "Scheda Ethernet riattivata. "+Triage.NetworkAdvice(c);
                if(measured)c.BenchNote=c.Outcome;
            }
            if(c.MediaWarning) {
                c.Verified=false;
                c.Outcome="Priorità ai dati. Sospendi le prove intensive e verifica il backup prima di proseguire.";
            } else if(intervention!=null && !fresh) {
                c.Verified=false;
                if(intervention=="Restored") {
                    c.Outcome="Ripristino eseguito. Il problema resta aperto.";
                    if(service!=null)c.Outcome+=service.State(c)==0?" Il servizio è nuovamente fermo.":
                        service.State(c)==1?" Il servizio risulta in esecuzione. Verifica la discrepanza.":" Stato del servizio non disponibile.";
                } else c.Outcome=intervention=="Applied" ?
                    "Modifica applicata. Mancano misure affidabili per verificare l’intervento." :
                    "Esito non attribuibile al componente. Risoluzione non dimostrata.";
            }
            if(source!=null && source!=previous) {
                string baseline=Triage.Difference(source,c);
                if(baseline.Length>0)c.Difference+="\n\nConfronto con il guasto iniziale\n"+baseline;
            }
            c.Activity.Add(c.Verified ? "Verifica delle misure superata. Manca la prova funzionale." : "Verifica delle misure aperta.");
            if(c.Notice!=null && c.Notice.Length>0)c.Activity.Add("Consultazione AI non completata. Disponibile il riscontro locale.");
        }

        public static bool Confirm(CaseFile c, CaseFile latest, DateTime now)
        {
            if(c==null || latest!=c || c.Archived || c.Superseded || !c.Verified || c.Functional || c.Baseline==null ||
                now<c.ObservedUtc || now-c.ObservedUtc>TimeSpan.FromMinutes(15))return false;
            c.Functional=true;
            c.Activity.Add("Prova funzionale confermata dal tecnico.");
            return true;
        }

        public static string Details(CaseFile c)
        {
            var lines=new List<string> {c.Plan, "", "Rilevamento · "+c.ObservedUtc.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss")};
            if(c.Baseline!=null)lines.Add("Guasto iniziale · "+c.Baseline.ObservedUtc.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss"));
            lines.AddRange(c.Activity);
            lines.AddRange(c.Items.Select(e=>Workers.Titles[e.Id]+" · "+(e.Comparable?"disponibile":"incompleto")));
            lines.Add("");
            lines.Add(c.Outcome);
            if(c.Archived)lines.Add("Dati storici. Ripeti la misurazione prima di procedere.");
            return String.Join("\n",lines);
        }
    }
}
