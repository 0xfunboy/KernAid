using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace KernAid.Portable
{
    internal sealed class CaseFile
    {
        public string Question, Topic, Code, Scope, Reply, Notice, Difference;
        public string BenchNote="";
        // Local UI status only. A manual maintenance review is not proof of
        // a repair for this case and cannot be replayed as a work receipt.
        internal string IntegrityHeadline="";
        // Current-turn advice only. Never serialized as a maintenance receipt.
        internal string IntegrityGuidance="";
        public string Plan="", Outcome="", Receipt="", ExecutionLog="", CaseId=Guid.NewGuid().ToString("N");
        public bool Verified, Functional, Archived, Superseded, Remeasured;
        public WorkMode Mode=WorkMode.Diagnosis;
        public int CopiedFiles=0;
        public bool ApplicationExport=false, RestoreConfirmed=false;
        public DateTime ObservedUtc=DateTime.UtcNow;
        public CaseFile Baseline;
        public readonly List<string> Activity=new List<string>();
        public string[] Citations = new string[0];
        public bool Consulted;
        public readonly List<Model.Trace> Requests = new List<Model.Trace>();
        public readonly List<string> Validation = new List<string>();
        public readonly List<Evidence> Items = new List<Evidence>();
        public Evidence Find(string id) { return Items.FirstOrDefault(e => e.Id == id); }
        public bool MediaWarning { get { var e=Find("physical");return e!=null && e.Status=="warning"; } }
        internal bool SystemIntegrity { get { return Topic=="generic" && BenchPolicy.NeedsImage(Question); } }
        public string Fact(string id, string name)
        {
            Evidence e = Find(id);
            if (e == null) return "";
            Match m = Regex.Match(e.SafeFacts ?? "", @"(?:^| )" + Regex.Escape(name) + @"=([0-9]+)(?: |$)");
            return m.Success ? m.Groups[1].Value : "";
        }
        public int Count(string id,string name)
        {
            int v; return Int32.TryParse(Fact(id,name),out v) ? v : -1;
        }
    }

    internal static class Triage
    {
        public static readonly Dictionary<string,string> Labels = new Dictionary<string,string> {
            {"drivers","Driver e dispositivi"}, {"network","Rete e Wi-Fi"}, {"crashes","Blocchi e riavvii"},
            {"updates","Windows Update"}, {"performance","PC lento"}, {"boot","Avvio di Windows"},
            {"storage","Spazio su disco"}, {"audio","Audio"}, {"generic","Controllo generale"},
            {"linux","Linux"}, {"macos","macOS"}
        };
        static Triage()
        {
            foreach(var pair in BenchGuides.Labels) Labels.Add(pair.Key,pair.Value);
#if KERNAID_CHAT_TRIAL
            Labels.Add(ServiceTarget.Trial.Topic,ServiceTarget.Trial.Caption);
#endif
        }

        public static string Topic(string q, string previous)
        {
            string s = q.ToLowerInvariant();
            if (Regex.IsMatch(s, @"\b(linux|ubuntu|fedora|debian|grub|systemd|mint)\b")) return "linux";
            if (Regex.IsMatch(s, @"\b(macos|os x|macbook|imac|mac mini|sul mac|su mac)\b")) return "macos";
            if (Advisory(previous) && !Regex.IsMatch(s,@"\b(windows|win10|win11)\b")) return previous;
            // A protected-file operation starts its own local investigation.
            // Do not infer a subject from the last turn or add a provider tool.
            if (BenchPolicy.NeedsImage(s)) return "generic";
#if KERNAID_CHAT_TRIAL
            if(ServiceTarget.TrialRequested(q))return ServiceTarget.Trial.Topic;
#endif
            if (Regex.IsMatch(s, @"driver|gestione dispositivi|periferic|\bpnp\b|codice (10|28|31|43|52)\b|aggiorna\w*.{0,30}scheda (?:video|di rete|audio)")) return "drivers";
            if (Regex.IsMatch(s,@"\bstisvc\b"))return "print";
            string bench=BenchGuides.Match(s);
            if (bench!=null) return bench;
            if (Harness.SearchSymptom(s)) return "performance";
            if (Regex.IsMatch(s, @"wi[\s-]?fi|ethernet|conness|connett|connession|internet|\brete\b|\bdns\b|dhcp|router|naviga")) return "network";
            if (Regex.IsMatch(s, @"audio|suono|microfon|cuffi[ea]|altoparlant")) return "audio";
            if (Regex.IsMatch(s, @"windows update|\bkb\d{6,8}\b|0x8024|aggiornamento (?:bloccato|fallito)")) return "updates";
            if (Regex.IsMatch(s, @"bsod|schermo blu|schermata blu|whea|blue screen|crash|riavvi|freeze|si spegne|arresto improvviso|codice di arresto|stop code")) return "crashes";
            if (Regex.IsMatch(s, @"aggiorn|windows update|update|\bkb\d{6,8}\b|0x8024")) return "updates";
            if (Regex.IsMatch(s, @"avvi|(?<!re)boot|accende|schermo nero|bcd|uefi")) return "boot";
            if (PerformanceDiagnosis.FrameRate(s) || Regex.IsMatch(s, @"ottimizz|lent[oa]|lentissim|lentezza|prestazioni|rallent|cpu|\bram\b|surriscald|ventol|lag\b")) return "performance";
            if (Regex.IsMatch(s, @"blocc")) return "crashes";
            if (Regex.IsMatch(s, @"spazio|disc[oh]|\b(ssd|hdd|nvme|ntfs)\b|partizion|archiviazion")) return "storage";
            if (!String.IsNullOrEmpty(previous) && Labels.ContainsKey(previous) &&
                !Regex.IsMatch(s, @"generale|complet[oa]|panoramica|altr[oa] problema|nuova diagnosi|\bwindows\b")) return previous;
            return "generic";
        }

        public static string Code(string q)
        {
            return Regex.Match(q, @"(?i)\b(?:0x[0-9a-f]{8}|KB[0-9]{6,8})\b").Value;
        }
        public static bool Advisory(string topic) { return topic == "linux" || topic == "macos"; }

        public static string[] Plan(string topic, bool web, bool online)
        {
            if (Advisory(topic)) return new[] {"knowledge"};
            string tools;
            switch (topic) {
#if KERNAID_CHAT_TRIAL
                case "trial": tools = "services physical"; break;
#endif
                case "drivers": tools = "devices drivers " + (online ? "driver_online" : "driver_cache") + " physical pnp"; break;
                case "network": tools = "network devices services connectivity physical"; break;
                case "audio": tools = "devices services drivers sound physical"; break;
                case "performance": tools = "performance storage events physical reliability boot_history"; break;
                case "crashes": tools = "events devices updates performance reliability boot_history"; break;
                case "boot": tools = "events storage updates boot_history physical"; break;
                case "updates": tools = "updates services storage network connectivity physical"; break;
                case "storage": tools = "storage events physical"; break;
                case "display": tools = "devices drivers events updates"; break;
                case "data": tools = "storage events physical"; break;
                case "reset": tools = "storage updates events"; break;
                case "protection": tools = "antivirus updates services"; break;
                case "office": tools = "network storage events"; break;
                case "print": tools = "devices services network printing physical"; break;
                default: tools = "devices events updates storage performance network"; break;
            }
            return ("system " + tools + " knowledge" + (web ? " web" : "")).Split(' ');
        }

        public static string[] Remaining(CaseFile c)
        {
            if (Advisory(c.Topic)) return new string[0];
            return Workers.Titles.Keys.Where(id => Workers.HostTool(id) && id != "driver_online" && id!="index_query" && id!="antivirus" && c.Find(id) == null &&
                !(id == "driver_cache" && c.Find("driver_online") != null)).ToArray();
        }

        public static string Difference(CaseFile old, CaseFile current)
        {
            if (old == null || old.Topic != current.Topic || Advisory(old.Topic)) return "";
            if(current.Topic=="protection") {
                var previous=Collectors.AntivirusReading(old);
                var latest=Collectors.AntivirusReading(current);
                if(previous==null || latest==null || !previous.Comparable || !latest.Comparable)return "";
                return "Prima · "+previous.Summary+"\nOra · "+latest.Summary;
            }
            if(current.Topic=="crashes") {
                if(!new Ledger(old).Checks.Active || !new Ledger(current).Checks.Active)return "";
                return "Campioni di 7 giorni · prima → ora\n"+
                    String.Join("\n",new[]{"critical Eventi critici","errors Errori","unexpected_power Kernel-Power 41",
                        "whea WHEA","app_errors Errori o blocchi delle app"}.Select(field=>{
                            var parts=field.Split(new[]{' '},2);
                            return parts[1]+"   "+old.Fact("events",parts[0])+" → "+current.Fact("events",parts[0]);
                        }));
            }
            var note = new List<string>();
            if (current.Topic=="drivers" && old.Find("driver_cache")!=null && current.Find("driver_online")!=null) {
                int cached=CompleteOffers(old,false), live=CompleteOffers(current,true);
                if(cached>=0 && live>=0) {
                    note.Add("Offerte nella cache precedente   "+cached+"   ·   Offerte online attuali   "+live);
                    if(cached!=live) note.Add("Le due fonti differiscono. La cache può essere superata. La differenza non dimostra che un driver sia stato installato o rimosso.");
                } else note.Add("Confronto fra cache e catalogo online non disponibile. Una delle ricerche è incompleta.");
            }
            if (current.Topic=="network") {
                var previous=NetworkStatus(old.Find("network"));
                var latest=NetworkStatus(current.Find("network"));
                bool same=Harness.SameAdapter(old.Find("network"),current.Find("network"));
                if (same && previous==NetworkState.Inactive && latest==NetworkState.Configured)
                    note.Add("Collegamento ripristinato sulla stessa scheda. Ora ha IP, gateway e DNS. Prima di chiudere verifica il servizio segnalato.");
                if (same && previous==NetworkState.Configured && latest==NetworkState.Inactive)
                    note.Add("Collegamento perso. Nessuna delle schede rilevate è attiva.");
            }
            if(current.Topic=="performance")note.Add(PerformanceDiagnosis.Compare(old.Find("performance"),current.Find("performance")));
            var service=ServiceTarget.For(current);
            if(service!=null && current.Topic!="audio" && current.Topic!="print" && ServiceTarget.For(old)==service && service.State(old)>=0 && service.State(current)>=0)
                note.Add(service.Caption+" · "+(service.State(old)==1?"in esecuzione":"fermo")+" → "+(service.State(current)==1?"in esecuzione":"fermo"));
            foreach (var x in new[] {"devices faults Problemi dispositivi","devices missing_drivers Driver assenti",
                "driver_cache offers Offerte in cache","driver_online offers Offerte online","drivers unsigned Driver senza firma dichiarata",
                "updates failed Errori di aggiornamento","updates reboot Riavvio richiesto (1 = sì)","network configured Connessioni configurate",
                "storage system_free_mib Spazio libero (MiB)","performance ram_used_pct RAM in uso (%)","events critical Eventi critici",
                "services auto_stopped Servizi automatici fermi","services spooler_running Spooler in esecuzione (1 = sì)",
                "services stisvc_running Acquisizione immagini in esecuzione (1 = sì)","services audiosrv_running Audio in esecuzione (1 = sì)"}) {
                var a = x.Split(new[] {' '},3);
                if(a[0]=="performance" && current.Topic=="performance") continue;
                if (a[0]=="services" && a[1].EndsWith("_running") && current.Topic!=(a[1]=="audiosrv_running" ? "audio" : "print")) continue;
                if (old.Find(a[0]) == null || current.Find(a[0]) == null || !old.Find(a[0]).Comparable || !current.Find(a[0]).Comparable) continue;
                if (a[0]=="network" &&
                    (NetworkStatus(old.Find("network"))==NetworkState.Unknown ||
                     NetworkStatus(current.Find("network"))==NetworkState.Unknown)) continue;
                string before = old.Fact(a[0],a[1]), now = current.Fact(a[0],a[1]);
                if (before.Length > 0 && now.Length > 0)
                    note.Add(a[2] + "   " + before + " → " + now);
            }
            if (current.Topic == "drivers" && old.Find("drivers") != null && current.Find("drivers") != null) {
                var b = old.Find("drivers"); var a = current.Find("drivers");
                if (!old.Archived && a.Comparable && b.Comparable && a.Details != b.Details)
                    note.Add("Inventario driver cambiato. Controlla le versioni nei due elenchi.");
            }
            return String.Join("\n",note);
        }

        internal static int CompleteOffers(CaseFile c,bool online)
        {
            string id=online ? "driver_online" : "driver_cache";
            var e=c.Find(id);
            if(e==null || !e.Comparable ||
                !e.SafeFacts.StartsWith("source="+(online ? "online" : "cache")+" result=complete ",StringComparison.Ordinal)) return -1;
            return c.Count(id,"offers");
        }

        internal static string CatalogAdvice(CaseFile c)
        {
            var online=c.Find("driver_online");
            if(online==null) {
                var cached=c.Find("driver_cache");
                if(cached!=null && !cached.Comparable && DriverDiagnosis.ValidEvidence(c.Find("pnp")))
                    return "Catalogo locale incompleto. Inventario PnP disponibile separatamente. La ricerca online richiede il tuo consenso.";
                return cached==null ? "" : cached.Summary+" La cache può essere superata. Usa «Cerca driver online» per consultare il servizio configurato sul PC.";
            }
            int offers=CompleteOffers(c,true);
            if(offers<0) return online.Summary+" Ricerca non conclusiva. Verifica lo stato di Windows Update e i criteri del PC prima di riprovare.";
            if(offers==0) return online.Summary+" Nessun pacchetto da valutare in questa ricerca. Se il difetto persiste, controlla il codice della periferica e la versione prevista dal produttore per il modello esatto.";
            return online.Summary+" Apri il risultato della ricerca per controllare i modelli e le classi delle offerte.";
        }

        public static string Matches(CaseFile c)
        {
            Evidence offers = c.Find("driver_online") ?? c.Find("driver_cache");
            if (offers == null || !offers.Comparable || c.Count(offers.Id,"offers") <= 0) return "";
            int exact = c.Count(offers.Id,"match_direct"), compatible = c.Count(offers.Id,"match_compatible"),
                ambiguous = c.Count(offers.Id,"match_ambiguous"), missing = c.Count(offers.Id,"match_none"),
                unknown = c.Count(offers.Id,"match_unknown");
            if (Math.Min(exact,Math.Min(compatible,Math.Min(ambiguous,Math.Min(missing,unknown)))) < 0 ||
                exact + compatible + ambiguous + missing + unknown != c.Count(offers.Id,"offers")) return "";
            return "Confronto con i dispositivi presenti\nCorrispondenze dirette " + exact +
                "   ·   Solo compatibili " + compatible + "   ·   Ambigue " + ambiguous +
                "   ·   Nessuna corrispondenza " + missing + "   ·   Dati insufficienti " + unknown +
                "\nApri «" + Workers.Titles[offers.Id] + "» per esaminare le singole offerte. Una corrispondenza non implica che l’aggiornamento sia necessario.";
        }

        internal enum NetworkState { Unknown, Absent, Inactive, NoAddress, NoGateway, NoDns, Split, Configured }

        internal static NetworkState NetworkStatus(Evidence e)
        {
            if (e==null || e.Id!="network" || !e.Comparable) return NetworkState.Unknown;
            var counts=new Dictionary<string,int>();
            foreach (string token in e.SafeFacts.Split(' ')) {
                var pair=token.Split('=');
                int n;
                if (pair.Length!=2 || counts.ContainsKey(pair[0]) ||
                    !Int32.TryParse(pair[1],System.Globalization.NumberStyles.None,
                        System.Globalization.CultureInfo.InvariantCulture,out n) || n>128)
                    return NetworkState.Unknown;
                counts.Add(pair[0],n);
            }
            if (counts.Count!=7 || !new[]{"interfaces","up","addressed","gateway","dns","configured","unknown"}.All(counts.ContainsKey)
                || counts["unknown"]!=0) return NetworkState.Unknown;
            int total=counts["interfaces"], up=counts["up"], ip=counts["addressed"],
                gateway=counts["gateway"], dns=counts["dns"], configured=counts["configured"];
            // Only "configured" counts addresses, gateways and DNS on the same adapter.
            if (up>total || ip>up || gateway>up || dns>up || configured>ip || configured>gateway ||
                configured>dns || ip+gateway+dns>2*up+configured) return NetworkState.Unknown;
            if (total==0) return NetworkState.Absent;
            if (up==0) return NetworkState.Inactive;
            if (ip==0) return NetworkState.NoAddress;
            if (gateway==0) return NetworkState.NoGateway;
            if (dns==0) return NetworkState.NoDns;
            return configured==0 ? NetworkState.Split : NetworkState.Configured;
        }

        internal static string NetworkAdvice(CaseFile c)
        {
            switch (NetworkStatus(c.Find("network"))) {
                case NetworkState.Absent:
                    return "Il controllo non ha rilevato schede di rete. Verifica se la scheda compare in Gestione dispositivi e leggi il suo stato.";
                case NetworkState.Inactive:
                    return "Windows rileva le interfacce di rete, ma nessuna è attiva. Controlla il collegamento Ethernet o la connessione Wi-Fi, poi scegli «"+
                        WorkOrder.RepeatCaption+"».";
                case NetworkState.NoAddress:
                    return "Il collegamento è attivo, ma manca un indirizzo IP utilizzabile. Nelle proprietà della connessione verifica l’indirizzo assegnato e se è previsto il DHCP.";
                case NetworkState.NoGateway:
                    return "C’è un indirizzo IP, ma manca il gateway sulle interfacce attive. Se devi raggiungere altre reti, verifica il gateway predefinito nelle proprietà della connessione.";
                case NetworkState.NoDns:
                    return "Nessuna interfaccia attiva indica un server DNS. Nelle proprietà della connessione verifica come vengono assegnati i server DNS.";
                case NetworkState.Split:
                    return "Indirizzo IP, gateway e DNS risultano distribuiti fra più interfacce. Apri «Rete e configurazione» e verifica i dati della connessione che vuoi usare.";
                case NetworkState.Configured:
                    var web=c.Find("web");
                    if (web!=null && web.Status=="ok")
                        return "Almeno una connessione ha indirizzo IP, gateway e DNS. Microsoft Learn ha risposto durante questo controllo. Verifica ora il servizio segnalato e confronta il risultato con un altro dispositivo sulla stessa rete.";
                    return "Almeno una connessione ha indirizzo IP, gateway e DNS. L’accesso a Internet non è stato verificato. Prova due siti diversi e confronta il risultato con un altro dispositivo sulla stessa rete.";
                default:
                    return "Dati di rete insufficienti per valutare la connessione. Ripeti il controllo e confronta lo stato indicato da Windows in «Rete e Internet».";
            }
        }

        internal static string PeripheralStatus(CaseFile c)
        {
#if KERNAID_CHAT_TRIAL
            if(c.Topic=="trial") {
                var target=ServiceTarget.For(c);
                if(target==null || target.State(c)<0)return "Impossibile identificare lo stato del servizio temporaneo.";
                if(target.Failed(c))return target.Name+" fermo. Windows ha registrato l’errore di avvio 1066/7101.";
                return target.Name+(target.State(c)==1?" in esecuzione.":" fermo senza il guasto di avvio previsto.");
            }
#endif
            if(c.Topic!="print" && c.Topic!="audio") return "";
            var service=c.Find("services");
            if(service==null || !service.Comparable) return "Stato dei servizi non verificato. Controlla la scheda Servizi di Windows.";
            if(c.Topic=="audio") {
                int audio=c.Count("services","audiosrv_running");
                if(audio==0 && c.Count("services","audiosrv_clean")==1 && c.Count("services","audiosrv_failed")==0)
                    return "Audio di Windows è configurato per l’avvio automatico e risulta fermo con codice 0. Controlla se l’arresto era intenzionale.";
                if(audio==0) return "Il servizio Audio di Windows risulta fermo. Controlla il tipo di avvio e gli eventi all’ora del guasto prima di intervenire.";
                return audio==1 ? "Audio di Windows è in esecuzione. Verifica anche l’uscita selezionata e il volume dell’app." : "Stato di Audio di Windows non disponibile.";
            }
            int spooler=c.Count("services","spooler_running"), acquisition=c.Count("services","stisvc_running");
            int jobs=PrintJobs(c);
            string queue=jobs<0 && HasQueuedWork(c) ? "Windows segnala attività di stampa. Conserva la coda e ricontrollala." :
                jobs<0 ? "Totale della coda non verificabile." :
                jobs==0 ? "Nessun lavoro nella coda locale al momento della lettura." :
                "Lavori in coda su tutte le stampanti locali · "+jobs+".";
            string print=spooler==0 ? "Lo spooler di stampa è fermo. Se la stampa è bloccata, verifica i criteri del PC e gli eventi del servizio. Conserva la coda." :
                spooler==1 ? "Lo spooler di stampa è in esecuzione. Verifica la destinazione e la coda della stampante." : "Stato dello spooler non disponibile.";
            return print+" "+queue+"\n"+(acquisition==0 ? "Acquisizione immagini di Windows è ferma. Se si avvia su richiesta, questo può essere normale." :
                acquisition==1 ? "Acquisizione immagini di Windows è in esecuzione." : "Stato di Acquisizione immagini non disponibile.");
        }

        // A missing cumulative counter cannot cancel a positive current count.
        // Missing counts alone never establish an empty queue.
        internal static bool HasQueuedWork(CaseFile c)
        {
            return c.Count("printing","jobs")>0 || c.Count("printing","spooling")>0;
        }

        internal static int PrintJobs(CaseFile c)
        {
            var queue=c.Find("printing");
            if(c.Count("printing","jobs")==0 && HasQueuedWork(c))return -1;
            return queue!=null && queue.Comparable && c.Count("printing","complete")==1 ?
                c.Count("printing","jobs") : -1;
        }

        // A queue is an aggregate, so neither a decrease nor an empty queue
        // proves delivery. Do not query printer connections or document names.
        internal static string PrintComparison(CaseFile first,CaseFile second)
        {
            int a=PrintJobs(first), b=PrintJobs(second);
            if(first.Topic!="print" || second.Topic!="print" || first.CaseId!=second.CaseId ||
                first.ObservedUtc>=second.ObservedUtc || first.Archived || second.Archived || a<0 || b<0)
                return "Confronto della coda non disponibile.";
            return "Totale lavori in coda · "+a+" → "+b+". "+
                (a==b && b>0 ? "Il totale è stabile. Potrebbero essere lavori diversi." :
                "Il totale non conferma che il documento sia stato stampato.");
        }

        internal static string DriverClassAdvice(CaseFile c)
        {
            var devices=c.Find("devices");
            int affected=devices!=null && devices.Comparable && c.Count("devices","complete")==1 &&
                c.Count("devices","unknown")==0 ? Harness.TargetFaults(c) : -1;
            string status=affected<0 ? "Classe assente o stato PnP non verificabile. Controlla la periferica in Gestione dispositivi." :
                affected>0 ? "Periferiche della classe con errori PnP · "+affected+"." :
                c.Count("devices","faults")>0 ? "Gli errori PnP rilevati riguardano altre classi. Verifica separatamente il sintomo segnalato." :
                "Nessun errore PnP nella classe. Verifica la funzione e la versione del driver.";
            var offers=c.Find("driver_online") ?? c.Find("driver_cache");
            int candidates=offers!=null && offers.Comparable ? c.Count(offers.Id,"class_"+c.Scope) : -1;
            return "Classe richiesta · "+DriverClasses.Label(c.Scope)+". "+status+" "+(candidates<0 ?
                "Copertura del catalogo sconosciuta." : "Offerte della stessa classe · "+candidates+
                ". La classe non conferma che il pacchetto sia adatto alla singola periferica.");
        }

        public static string Local(CaseFile c)
        {
            Evidence guide = c.Find("knowledge");
            if (Advisory(c.Topic))
                return "Consulenza per " + Labels[c.Topic] + ". Nessuna scansione del Windows locale.\n\n" + (guide == null ? "Guida non disponibile." : guide.Details);
            var paragraphs = new List<string>();
            var checks=c.Topic=="drivers" || c.Topic=="print" || c.Topic=="performance" || c.Topic=="storage" || c.Topic=="data" || GuidedChecks.RequiresMenu(c.Topic) ? new Ledger(c).Checks : null;
            if(GuidedChecks.RequiresMenu(c.Topic)) {
                if(checks.Active)return checks.Offline();
                return c.Topic=="protection" ?
                    "Stato antivirus non verificabile. Apri Sicurezza di Windows e controlla il prodotto attivo e gli avvisi." :
                    "I registri disponibili non bastano a ricostruire il blocco. Annota l’ora del problema e confrontala con la cronologia di affidabilità.";
            }
            if (c.Topic == "drivers") {
                int faults = c.Count("devices","faults"), missing = c.Count("devices","missing_drivers");
                if (checks.Active) paragraphs.Add(checks.Offline());
                else if (missing > 0) paragraphs.Add("Dispositivi senza driver (codice 28) · " + missing + ". Parti da queste voci in Stato dispositivi.");
                else if (faults > 0) paragraphs.Add("Dispositivi con problemi · " + faults + ". Apri Stato dispositivi e controlla i codici prima di scegliere un pacchetto.");
                else if (faults == 0 && c.Find("devices").Comparable) paragraphs.Add("Windows non segnala guasti sui dispositivi esaminati. Questo non dimostra che tutti i driver siano aggiornati.");
                else paragraphs.Add("Lo stato dei dispositivi è incompleto. Controlla Gestione dispositivi prima di intervenire.");
                var offers = c.Find("driver_online") ?? c.Find("driver_cache");
                if (offers != null) paragraphs.Add(CatalogAdvice(c));
                if (!String.IsNullOrEmpty(c.Scope)) paragraphs.Insert(0,DriverClassAdvice(c));
                if(!checks.Active) {
                    paragraphs.Add("Evita l'aggiornamento in blocco. In Windows Update controlla gli aggiornamenti facoltativi per il dispositivo interessato. Se il problema è iniziato dopo un aggiornamento, verifica se è disponibile Ripristina driver nelle proprietà del dispositivo.");
                    paragraphs.Add("Dopo un intervento manuale usa «Ripeti e confronta» e prova di nuovo la periferica. La diagnosi non installa driver.");
                }
            } else {
                var inspect = c.Items.Where(x => x.Id != "knowledge" && x.Id != "web" && x.Id != "system").ToList();
                bool network=c.Topic=="network";
                if (network) paragraphs.Add(NetworkAdvice(c));
                string peripheral=PeripheralStatus(c);
                if (peripheral.Length>0) paragraphs.Add(peripheral);
                var clues = inspect.Where(x => (!network || x.Id!="network") && (!x.Usable || x.Status=="warning")).ToList();
                if (clues.Count > 0)
                    paragraphs.Add("Controlli da approfondire\n" + String.Join("\n",clues.Select(x => Workers.Titles[x.Id] + " · " + x.Summary)));
                else if (!network && peripheral.Length==0 && !BenchGuides.Labels.ContainsKey(c.Topic))
                    paragraphs.Add("Nessun allarme prioritario nei controlli eseguiti. Per circoscrivere il problema indica quando succede, cosa stavi facendo e l'eventuale codice di errore.");
                if (checks!=null && checks.Active) paragraphs.Insert(0,checks.Offline());
                else if (guide != null && guide.Usable) paragraphs.Add(network ? "Apri «Guide tecniche» per i controlli passo passo e le fonti Microsoft." :
                    guide.Details.Split(new[]{"Fonti ufficiali consultate","https://"},StringSplitOptions.None)[0].Trim());
            }
            return String.Join("\n\n",paragraphs);
        }
    }

    // One monotonic budget per diagnostic turn. Count overlapping requests
    // once. Reading the consent preview and running local tools cost no time
    // here. Each specialist leaves the coordinator time to finish.
    internal sealed class ProviderBudget
    {
        readonly object sync=new object();
        readonly Func<long> now;
        readonly int totalMs, specialistMs;
        long start,used;
        int active;
        internal ProviderBudget(int total=90000,int specialist=20000,Func<long> clock=null)
        {
            if(total<1 || specialist<1 || specialist>total)throw new ArgumentOutOfRangeException();
            var elapsed=Stopwatch.StartNew();
            now=clock??(()=>elapsed.ElapsedMilliseconds);
            totalMs=total; specialistMs=specialist;
        }
        static ModelException Expired()
        {
            return new ModelException("Tempo disponibile per l’analisi AI esaurito.");
        }
        public string Call(Func<string,CancellationToken,string> send,string input,CancellationToken stop,bool specialist)
        {
            stop.ThrowIfCancellationRequested();
            int allowed;
            long begin;
            lock(sync) {
                begin=now();
                if(active==0)start=begin;
                long remaining=totalMs-used-(begin-start);
                if(remaining<=0)throw Expired();
                allowed=(int)Math.Min(remaining,specialist ? specialistMs : totalMs);
                active++;
            }
            try {
                using(var limit=CancellationTokenSource.CreateLinkedTokenSource(stop)) {
                    limit.CancelAfter(allowed);
                    try {
                        string result=send(input,limit.Token);
                        stop.ThrowIfCancellationRequested();
                        if(limit.IsCancellationRequested || now()-begin>=allowed)throw Expired();
                        return result;
                    } catch(OperationCanceledException) {
                        stop.ThrowIfCancellationRequested();
                        if(limit.IsCancellationRequested)throw Expired();
                        throw;
                    }
                }
            } finally {
                lock(sync) {
                    if(--active==0)used+=now()-start;
                }
            }
        }
    }

    internal sealed class Agent
    {
        public Func<string, bool, CancellationToken, Evidence> Collect = Workers.Run;
        internal Evidence AuthorizedQuery;
        public Func<string,CancellationToken,string> Ask;
        public Func<string,bool> Approve;
        public Action<string> Progress = s => {};
        public Action<Evidence,long,bool> Collected = (e,ms,agent) => {};
        public bool Web, Online, Investigation, Team;
        public bool CurrentQuestionOnly;
        public string RepeatTopic;

        public static bool Sensitive(string q)
        {
            // This guard is also used on assembled JSON and specialist batches.
            // Never log a match or return a rewritten prompt to the caller.
            if(q==null || q.Length>131072)return true;
            try {
                for(int pass=0;pass<=2;pass++) {
                    if(ContainsPrivateData(q))return true;
                    string decoded=DisclosureText(q);
                    if(decoded==q)return false;
                    q=decoded;
                }
                // Ambiguous nested encodings stay on the PC.
                return true;
            } catch(ArgumentException){return true;}
              catch(UriFormatException){return true;}
              catch(RegexMatchTimeoutException){return true;}
        }

        static string DisclosureText(string value)
        {
            var timeout=TimeSpan.FromMilliseconds(250);
            if(value.IndexOf('%')>=0)value=Uri.UnescapeDataString(value);
            if(value.IndexOf('\\')>=0) {
                value=Regex.Replace(value,@"\\u([0-9A-Fa-f]{4})",
                    m=>((char)Convert.ToInt32(m.Groups[1].Value,16)).ToString(),RegexOptions.None,timeout);
                value=value.Replace(@"\/","/").Replace("\\\"","\"");
            }
            return Regex.Replace(value.Normalize(NormalizationForm.FormKC),@"[\p{Cf}\p{Cc}]","",RegexOptions.None,timeout);
        }

        static bool ContainsPrivateData(string value)
        {
            const string credentials=
                @"\b(?:password|passwd|pwd|passphrase|api[._ -]?(?:key|secret)|client[._ -]?secret|secret|"+
                @"(?:access[._ -]?|refresh[._ -]?|id[._ -]?)?token|bearer|chiave (?:privata|di ripristino|api)|"+
                @"(?:private|recovery|account)[._ -]?key)\b(?:[""']?\s*[:=]|\s+\S+)|"+
                @"\b(?:authorization|cookie|set-cookie|user(?:name)?|nome utente|account|credenziali|pin|otp|codice fiscale|iban|telefono|cellulare)\b[""']?\s*[:=]|"+
                @"\b(?:pin|otp|telefono|cellulare)\s+\+?\d{4,}|"+
                @"(?:\d{6}-){7}\d{6}|[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}|(?:sk-|ghp_|github_pat_)[a-zA-Z0-9_-]{10,}|"+
                @"-----BEGIN|[a-z0-9+/=_-]{40,}|\beyJ[\w-]+\.[\w-]+\.[\w-]+\b";
            const string locations=
                @"(?<!\w)[a-z]:[\\/]|\\\\|(?<![:\w])//[^/\s]|(?:\A|[\s""'])(?:~|\.{1,2})[\\/]|"+
                @"\b(?:file|smb):[\\/]|/(?:users|home|root|volumes)/|(?:%|\$env:)(?:userprofile|appdata|localappdata|homedrive|homepath)\b|"+
                @"\b[a-z][a-z0-9+.-]*://[^\s/""'<>]*@|\bhttps?://[^\s""'<>]*[?#]|"+
                @"[\w.+-]@[\w.-]+\.[a-z]{2,}|\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|"+
                @"\b(?:(?:10|127)\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2}\b";
            return Regex.IsMatch(value,credentials+"|"+locations,RegexOptions.IgnoreCase|RegexOptions.CultureInvariant,
                TimeSpan.FromMilliseconds(250));
        }

        // A fresh run repeats local checks. The network provider sees numeric
        // projections, never the detailed local inventory or event text.
        public static string Input(CaseFile c, CaseFile old, string[] allowed, DecisionIssue retry, bool canConclude=false)
        {
            var ledger = new Ledger(c);
            string context = "";
            if (old != null && !old.Archived && old.Consulted && old.Topic == c.Topic && !Sensitive(old.Question))
                context = Wire.Text(old.Question, 700);
            return Wire.Json().Serialize(new { question=c.Question, topic=c.Topic, requested_class=c.Scope, previous=context, changes=context.Length==0?"":c.Difference,
                verification_goal=ledger.Checks.Goal??Harness.Criterion(c.Topic),
                observations=ledger.Observations, primary=ledger.Primary, available=allowed,
                checks=ledger.Checks.Menu, can_conclude=canConclude,
                format_retry=retry!=DecisionIssue.None, retry_reason=retry.ToString() });
        }

        public CaseFile Run(string question, CaseFile old, CancellationToken stop)
        {
            var report=Measure(question,old,stop);
            Harness.Review(report,old);
            stop.ThrowIfCancellationRequested();
            return report;
        }

        // After maintenance the executor must bind the receipt before the
        // verifier publishes any outcome, including entries in the activity log.
        internal CaseFile Measure(string question, CaseFile old, CancellationToken stop)
        {
            stop.ThrowIfCancellationRequested();
            var report=Investigate(question,old,stop);
            stop.ThrowIfCancellationRequested();
            Progress("Verifico i riscontri e confronto le misure");
            stop.ThrowIfCancellationRequested();
            return report;
        }

        CaseFile Investigate(string question, CaseFile old, CancellationToken stop)
        {
            var c = new CaseFile { Question=Wire.Text(question,1800).Trim() };
            if(old!=null)c.CaseId=old.CaseId;
            c.Topic = RepeatTopic!=null && Triage.Labels.ContainsKey(RepeatTopic) ? RepeatTopic : Triage.Topic(c.Question, old == null ? "" : old.Topic);
            if(c.SystemIntegrity) {
                c.Code=c.Scope=c.Difference="";
                c.Activity.Add("Piano locale · "+BenchPolicy.IntegrityTitle);
                c.Plan=c.Reply=BenchPolicy.IntegrityPlan;
                CollectBatch(c,new[]{"system","storage","physical"},false,stop);
                return c;
            }
            c.Plan=Harness.Criterion(c.Topic);
            var service=ServiceTarget.For(c);
            if(service!=null)c.Plan="Controllare l'ultimo avvio di "+service.Name+" e la salute dei dischi. Dopo l'intervento verificare lo stesso servizio con una nuova lettura Windows e riprovare la funzione.";
            c.Activity.Add(old!=null && old.Archived ? "Ripresa con nuove misure. Gli esiti storici non autorizzano interventi." : "Piano locale · "+Triage.Labels[c.Topic]);
            c.Code = Triage.Code(c.Question);
            if (!CurrentQuestionOnly && c.Code.Length == 0 && old != null && old.Topic == c.Topic) c.Code = old.Code;
            if (Online && c.Topic != "drivers") throw new InvalidOperationException();
            c.Scope = !CurrentQuestionOnly && old!=null && old.Archived && old.Topic==c.Topic && RepeatTopic==c.Topic && c.Question==old.Question ?
                old.Scope : DriverClasses.Scope(c.Question);
            if (!CurrentQuestionOnly && c.Scope.Length == 0 && old != null && old.Topic == c.Topic && Regex.IsMatch(c.Question,@"(?i)^(?:e ora|come proseguo|riprova|ricontrolla|continua)\b"))
                c.Scope=old.Scope;
            bool sensitive = Sensitive(c.Question);
            var baseline=Triage.Plan(c.Topic,Web && !sensitive,Online && !sensitive);
            if(c.Topic=="performance" && Harness.SearchSymptom(c.Question))baseline=baseline.Concat(new[]{"services"}).ToArray();
            if(c.Topic=="performance" && PerformanceDiagnosis.FrameRate(c.Question))
                baseline=baseline.Concat(new[]{"devices","drivers"}).Distinct().ToArray();
            CollectBatch(c,baseline,false,stop);
            if(c.Topic=="updates" && AuthorizedQuery!=null && AuthorizedQuery.Id=="software_query") {
                c.Items.Add(AuthorizedQuery);
                c.BenchNote="Ricerca alle "+DateTime.Now.ToString("HH:mm")+" · "+AuthorizedQuery.Summary;
                c.Activity.Add(c.BenchNote);
            }
            if(service!=null && service.Key=="wsearch" && old!=null && old.Receipt=="Applied" &&
                old.Question==c.Question && ServiceTarget.For(old)==service && service.State(old)==0 &&
                service.State(c)==1 && !c.MediaWarning && Ask==null && !Web && !Online)
                CollectBatch(c,new[]{"index_query"},false,stop);
            c.Difference = Triage.Difference(old,c);
            c.Reply = Triage.Local(c);
            if (sensitive) { c.Notice = "Possibili dati riservati nella domanda. Analisi mantenuta sul PC."; return c; }
            if (Ask == null || Approve == null) return c;
            var evidence=new Ledger(c);
            if (GuidedChecks.RequiresMenu(c.Topic) && !evidence.Checks.Active) {
                c.Notice="Dati insufficienti per ordinare i controlli. Mostro le verifiche locali.";
                return c;
            }
            if(StopForMedia(c))return c;
            var budget=new ProviderBudget();
            int maxCalls=Investigation ? 6 : 4, maxBatches=Investigation ? 4 : 2;
            int batches = 0;
            bool finish = false, reviewed = false;
            // A validated menu or a complete link configuration already gives
            // the coordinator a basis for a cited answer. Let it ask for a
            // missing observation in that same turn. Inconclusive cases still
            // use the independent specialist plans and their separate previews.
            bool direct=Investigation && Team && evidence.CanConclude(c);
            if(direct)c.Activity.Add("Misure iniziali disponibili. Il coordinatore può rispondere o richiedere altri controlli.");
            if(Investigation && Team && !direct) {
                int used;
                string[] proposed=Specialists.Nominate(this,c,budget,stop,out used);
                if(proposed==null)return c;
                maxCalls-=used;
                if(proposed.Length>0) {
                    CollectBatch(c,proposed,true,stop);
                    batches++;
                    c.Difference=Triage.Difference(old,c);
                    c.Reply=Triage.Local(c);
                    if(StopForMedia(c))return c;
                    if(!proposed.Any(id=>c.Find(id).Comparable))finish=true;
                } else if(used>0) finish=true;
            }
            DecisionIssue retry=DecisionIssue.None;
            for (int call=0; call < maxCalls; call++) {
                stop.ThrowIfCancellationRequested();
                // A formatting error costs a call, not a batch. Reserve the last
                // call for a diagnosis, even after a retry in the planning phase.
                string[] available = finish || batches >= maxBatches || call == maxCalls-1
                    ? new string[0] : Triage.Remaining(c);
                bool canConclude=direct && available.Length>0 && retry==DecisionIssue.None;
                string input = Input(c,CurrentQuestionOnly ? null : old,available,retry,canConclude);
                if (Sensitive(input)) { c.Notice = "Contesto potenzialmente sensibile. Invio bloccato."; return c; }
                if (!reviewed && !Approve(input)) { c.Notice = "Invio annullato. Mostro la diagnosi locale."; return c; }
                reviewed = true;
                Progress(available.Length>0 && !canConclude ? "Gemrouter  ·  Scelta dei controlli aggiuntivi" : "Gemrouter  ·  Valutazione delle evidenze");
                string raw;
                try { raw = budget.Call(Ask,input,stop,false); }
                catch (ModelException ex) { c.Notice = ex.Message + " Mostro i risultati locali."; return c; }
                stop.ThrowIfCancellationRequested();
                Decision d;
                try { d = Decision.Parse(raw,available,new Ledger(c),canConclude); }
                catch (ModelException ex) {
                    bool assessing=available.Length==0 || (canConclude && ex.Issue!=DecisionIssue.Tools);
                    c.Validation.Add("Passaggio "+(call+1)+" · "+(assessing ? "Diagnosi" : "Controlli")+" · "+ex.Issue+" · "+Model.Correction(ex.Issue));
                    if(canConclude && assessing) {
                        // Correct an invalid answer once. The correction must
                        // never reopen planning or run a tool on a retry.
                        if(retry!=DecisionIssue.None)break;
                        finish=true;retry=ex.Issue;continue;
                    }
                    if(Investigation && retry!=DecisionIssue.None && available.Length>0 && call+1<maxCalls) {
                        c.Activity.Add("Pianificazione senza progressi. Concludo con le misure ottenute.");
                        finish=true; retry=DecisionIssue.None; continue;
                    }
                    if (retry!=DecisionIssue.None || call == maxCalls-1) break;
                    if(available.Length == 0 || call+1 < maxCalls-1) retry=ex.Issue;
                    continue;
                }
                retry = DecisionIssue.None;
                if (d.Tools != null) {
                    if (d.Tools.Length == 0) { finish = true; continue; }
                    reviewed = false;
                    CollectBatch(c,d.Tools,true,stop);
                    if(Investigation && !d.Tools.Any(id=>c.Find(id).Comparable)) {
                        c.Activity.Add("Approfondimento inconcludente. Interrompo la raccolta aggiuntiva.");
                        finish=true;
                    }
                    batches++;
                    c.Difference = Triage.Difference(old,c);
                    c.Reply = Triage.Local(c);
                    if(StopForMedia(c))return c;
                    continue;
                }
                c.Consulted = true;
                c.Activity.Add("Risposta AI con riferimenti controllati sulle misure attuali.");
                c.Citations = d.Sources;
                c.Reply = c.Topic=="network" ? "Stato di rete rilevato sul PC\n" +
                    Triage.NetworkAdvice(c) + "\n\n" + d.Text : d.Text;
                string peripheral=Triage.PeripheralStatus(c);
                if(peripheral.Length>0) c.Reply=peripheral+"\n\n"+c.Reply;
                if(c.Topic=="drivers" && c.Find("driver_online")!=null)
                    c.Reply=Triage.CatalogAdvice(c)+"\n\n"+c.Reply;
                if(c.Topic=="drivers" && !String.IsNullOrEmpty(c.Scope))
                    c.Reply=Triage.DriverClassAdvice(c)+"\n\n"+c.Reply;
                return c;
            }
            c.Notice = "Risposta AI non verificabile. Mostro i dati raccolti sul PC.";
            return c;
        }

        static bool StopForMedia(CaseFile c)
        {
            if(!c.MediaWarning)return false;
            c.Notice="Anomalia del supporto. Raccolta aggiuntiva sospesa per proteggere i dati.";
            return true;
        }

        void CollectBatch(CaseFile c,string[] keys,bool requested,CancellationToken stop)
        {
            if (keys.Any(id => !Workers.Titles.ContainsKey(id) || c.Find(id) != null || (id=="driver_online" && (requested || !Online))))
                throw new InvalidOperationException();
            var results = new Evidence[keys.Length];
            Progress((requested ? "L’agente approfondisce" : "Diagnosi in corso") + "  ·  " + String.Join(", ", keys.Select(i=>Workers.Titles[i])));
            Parallel.For(0,keys.Length, new ParallelOptions { CancellationToken=stop, MaxDegreeOfParallelism=3 }, i=>{
                string id=keys[i];
                var timer=Stopwatch.StartNew();
                Evidence e;
                try {
                    if (id=="knowledge") e=Knowledge.Local(c.Topic);
                    else if (id=="web") e=Knowledge.Search(c.Topic,c.Code,c.Topic=="network");
                    else e=Collect(id,Online && !requested && id=="driver_online",stop);
                } catch (OperationCanceledException) { throw; }
                  catch { e=Evidence.Missing(id,"Dati non disponibili."); }
                stop.ThrowIfCancellationRequested();
                if (e == null || e.Id != id) e=Evidence.Missing(id,"Risultato non convalidato.");
                results[i]=e;
                Collected(e,timer.ElapsedMilliseconds,requested);
            });
            // CaseFile timestamps the start of this observation. Later batches
            // add different tools and cannot renew the original evidence.
            c.Items.AddRange(results);
            c.Activity.Add((requested ? "Approfondimento AI" : "Controlli iniziali")+" · "+results.Count(e=>e.Comparable)+" di "+results.Length+
                " utilizzabili · "+String.Join(", ",keys.Select(id=>Workers.Titles[id])));
        }
    }
}
