using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace KernAid.Portable
{
    // The model can prioritize follow-up checks. Their eligibility, evidence,
    // wording and result criteria come from the current local snapshot.
    internal sealed class GuidedChecks
    {
        sealed class Option
        {
            public string Fact, Text;
            public Option(string fact,string text) { Fact=fact;Text=text; }
        }
        readonly Dictionary<string,Option> options=new Dictionary<string,Option>();
        readonly List<string> required=new List<string>();
        string finding, verification;
        public readonly bool Constrained;
        internal readonly bool CleanService;
        internal string Goal { get { return CleanService ? verification : null; } }
        internal static bool RequiresMenu(string topic) { return topic=="crashes" || topic=="protection"; }
        public bool Active { get { return options.Count>0; } }
        public object[] Menu {
            get { return options.Select(x=>(object)new {id=x.Key, fact=x.Value.Fact, check=x.Value.Text}).ToArray(); }
        }

        private static string Token(CaseFile c,string id,string name)
        {
            return id+"."+name+"="+c.Fact(id,name);
        }

        // The ledger whitelists token syntax. Also require unambiguous fields
        // from the same observation, including those used only as prerequisites.
        private static bool Snapshot(Evidence e,IDictionary<string,Evidence> facts)
        {
            if(e==null || !e.Usable || String.IsNullOrEmpty(e.SafeFacts) || e.SafeFacts.Length>2400) return false;
            var keys=new HashSet<string>();
            foreach(string item in e.SafeFacts.Split(' ')) {
                string[] pair=item.Split('=');
                Evidence owner;
                if(pair.Length!=2 || !keys.Add(pair[0]) || !facts.TryGetValue(e.Id+"."+item,out owner) || owner!=e)
                    return false;
                int n;
                if(pair[0]!="source" && pair[0]!="result" && pair[1]!="nd" &&
                    (!Int32.TryParse(pair[1],NumberStyles.None,CultureInfo.InvariantCulture,out n) ||
                    n.ToString(CultureInfo.InvariantCulture)!=pair[1])) return false;
            }
            return true;
        }

        private bool ProtectData(CaseFile c,IDictionary<string,Evidence> facts)
        {
            if(c.Topic!="storage" && c.Topic!="data" && c.Topic!="performance") return false;
            const string id="physical";
            var e=c.Find(id);
            if(!Snapshot(e,facts) || e.Status!="warning") return false;
            int disks=c.Count(id,"disks"), complete=c.Count(id,"complete");
            string[] names={"health_warning","unhealthy","health_unknown","counters","uncorrected_disks"};
            int[] counts=names.Select(name=>c.Count(id,name)).ToArray();
            if(disks<1 || disks>64 || complete<0 || complete>1 || counts.Any(x=>x>disks) ||
                counts.Take(3).Where(x=>x>0).Sum()>disks) return false;
            if(complete==1 && (counts.Any(x=>x<0) || counts[2]!=0 || counts[3]!=disks)) return false;
            foreach(string field in names.Concat(new[]{"max_temp_c","max_wear_pct"}))
                if(c.Count(id,field)<0 && !facts.ContainsKey(id+"."+field+"=nd")) return false;
            int wear=c.Count(id,"max_wear_pct");
            if(wear>254 || c.Count(id,"max_temp_c")>254) return false;
            var alerts=new List<string>();
            foreach(string name in new[]{"unhealthy","health_warning","uncorrected_disks","max_wear_pct"}) {
                if(c.Count(id,name)<(name=="max_wear_pct" ? 100 : 1)) continue;
                required.Add(Token(c,id,name));
                string value=c.Fact(id,name);
                alerts.Add(name=="unhealthy" ? "Supporti in stato critico · "+value :
                    name=="health_warning" ? "Supporti con avviso di Windows · "+value :
                    name=="uncorrected_disks" ? "Supporti con errori cumulativi non corretti · "+value :
                    "Usura massima indicata · "+value+"%");
            }
            if(alerts.Count==0) return false;
            string risk=required[0];
            required.Add(Token(c,id,"complete"));
            finding="Prima proteggi i dati. Sospendi le prove sotto carico e le riparazioni sull’originale.\n"+
                String.Join("\n",alerts)+(complete==0 ? "\nRilevamento parziale. I valori riguardano i soli dati leggibili." : "")+
                "\nLo stesso supporto può avere più segnalazioni. Queste misure da sole non stabiliscono la causa del sintomo.";
            options.Add("backup_check",new Option(risk,"Controlla se esiste già una copia recente su un altro supporto. Verificane la leggibilità senza scrivere sull’originale. Se i dati sono insostituibili e manca una copia, coinvolgi il laboratorio di recupero prima di altre letture."));
            options.Add("media_identity",new Option(risk,"Apri il controllo dei supporti fisici e confronta capacità e tipo con l’inventario del PC. Se l’associazione con i volumi resta dubbia, fermati. La lettera di unità da sola non identifica il supporto."));
            verification="Prima di proseguire conferma sul supporto di destinazione che i dati necessari siano recuperabili. Esegui le prove successive su una copia verificata.";
            return true;
        }

        private void Load(CaseFile c,bool protect)
        {
            // Sustained already validates every aggregate against the five
            // samples and rejects irregular intervals and inconsistent status.
            int cpu=c.Count("performance","cpu_high_samples"), ram=c.Count("performance","ram_high_samples");
            string processor=Token(c,"performance","cpu_high_samples");
            string memory=Token(c,"performance","ram_high_samples");
            var findings=new List<string>();
            if(cpu>=4) { required.Add(processor); findings.Add("CPU al 90% o oltre in "+cpu+" intervalli su cinque"); }
            if(ram>=4) { required.Add(memory); findings.Add("RAM in uso al 90% o oltre in "+ram+" intervalli su cinque"); }
            required.Add(Token(c,"performance","samples"));
            finding+=(protect ? "\nRinvia l’analisi del carico finché i dati non sono al sicuro.\n" : "")+
                String.Join("\n",findings)+".";
            if(protect) return;
            finding+="\nIl campione è breve. Verifica se coincide con il rallentamento e se il carico è previsto per l’attività.";
            if(cpu>=4) options.Add("cpu_processes",new Option(processor,"Apri «Carico e memoria» e confronta il tempo CPU dei processi con Gestione attività, Dettagli, colonna CPU. Ricontrolla i PID perché possono cambiare. Osserva se il consumo scende al termine dell’attività."));
            if(ram>=4) options.Add("ram_processes",new Option(memory,"In Gestione attività apri Prestazioni, Memoria. Confronta la memoria disponibile con i processi che occupano più RAM durante il rallentamento. Una singola lettura alta non dimostra una perdita di memoria."));
            options.Add("compare_workload",new Option(cpu>=4 ? processor : memory,"Annota durata e operazione in corso, poi confronta una misura a riposo e una durante il sintomo. Lascia in esecuzione i servizi e i processi di sistema."));
            verification="Usa «Ripeti e confronta» a parità di attività. Verifica che il carico scenda e che la stessa operazione torni a completarsi nei tempi attesi.";
        }

        private static int Offers(CaseFile c,IDictionary<string,Evidence> facts,bool online)
        {
            if(online && c.Find("driver_cache")!=null) return -1;
            var e=c.Find(online ? "driver_online" : "driver_cache");
            if(!Snapshot(e,facts)) return -1;
            int n=Triage.CompleteOffers(c,online);
            return n<=256 ? n : -1;
        }

        private bool Correlate(CaseFile c,string id,int offers)
        {
            var e=c.Find(id);
            int present=c.Count("devices","present"), faults=c.Count("devices","faults"), disabled=c.Count("devices","disabled");
            if(!DriverDiagnosis.ValidEvidence(e) || c.Count("devices","unknown")!=0 ||
                present!=c.Count(id,"pnp_present") || faults!=c.Count(id,"pnp_faults") ||
                disabled!=c.Count(id,"pnp_disabled")) return false;
            string[] names={"match_direct","match_compatible","match_ambiguous","match_none","match_unknown",
                "match_faulted","match_healthy","match_disabled","match_unverified","match_installed","marked_optional"};
            var counts=names.ToDictionary(name=>name,name=>c.Count(id,name));
            int direct=counts["match_direct"], affected=counts["match_faulted"],
                healthy=counts["match_healthy"], inactive=counts["match_disabled"];
            if(counts.Values.Any(x=>x<0 || x>offers) ||
                direct+counts["match_compatible"]+counts["match_ambiguous"]+counts["match_none"]+counts["match_unknown"]!=offers ||
                affected+healthy+inactive!=direct || counts["match_unverified"]!=0 || counts["match_installed"]>direct ||
                (affected>0 && faults==0) || (healthy>0 && present==faults+disabled) ||
                (inactive>0 && disabled==0)) return false;
            required.AddRange(names.Take(9).Select(name=>Token(c,id,name)));
            required.Add(Token(c,id,"pnp_complete"));
            finding+="\nPacchetti offerti in "+(id=="driver_cache" ? "cache" : "Windows Update")+" · "+offers+
                ". Più pacchetti possono riguardare la stessa periferica.\n"+
                "Offerte dirette per periferiche in errore · "+affected+
                "\nOfferte dirette per periferiche senza errori PnP · "+healthy+
                "\nOfferte dirette per periferiche disabilitate · "+inactive+
                "\nOfferte senza abbinamento diretto verificabile · "+(offers-direct)+".";
            if(affected>0) finding+="\nNei dettagli confronta il codice e la versione della singola istanza. La corrispondenza hardware non dimostra che il pacchetto risolva il problema.";
            else if(faults>0) finding+="\nNessuna offerta è abbinata direttamente a una periferica in errore in questa ricerca.";
            if(inactive>0) finding+="\nVerifica se la disabilitazione è intenzionale.";
            return true;
        }

        // For these two investigations the model may order local checks but
        // cannot diagnose a component or infer protection from unrelated data.
        private void Protection(CaseFile c,IDictionary<string,Evidence> facts)
        {
            const string id="antivirus";
            Evidence e=c.Find(id);
            if(!Snapshot(e,facts))return;
            int bundle=c.Count(id,"clam_bundle");
            Evidence expected=Collectors.AntivirusReading(c);
            if(expected==null)return;
            required.AddRange(e.SafeFacts.Split(' ').Select(t=>id+"."+t));
            finding=expected.Summary+"\n"+(bundle==1 ?
                "File di ClamAV presenti in KernAid. Il motore e le firme vengono verificati all’avvio della scansione." :
                "File di ClamAV non rilevati nella cartella Antivirus di KernAid.")+
                "\nClamAV è uno scanner su richiesta. Il controllo dello stato non avvia una scansione.";
            options.Add("windows_security",new Option(required[0],
                "Apri Sicurezza di Windows e controlla il prodotto attivo e gli avvisi in «Protezione da virus e minacce»."));
            if(bundle==1)
                options.Add("on_demand",new Option(Token(c,id,"clam_bundle"),
                    "Per una seconda verifica usa ClamAV su un singolo file o sulle unità fisse. Controlla l’ambito prima di avviare."));
            options.Add("alert_origin",new Option(required[0],
                "Se compare un avviso, confronta fonte e orario con la cronologia dell’antivirus. Evita i collegamenti nell’avviso."));
            verification="Ripeti il controllo dello stato. Se hai avviato una scansione, verifica anche il suo esito e gli elementi non esaminati.";
        }

        private void Crashes(CaseFile c,IDictionary<string,Evidence> facts)
        {
            const string id="events";
            if(!Snapshot(c.Find(id),facts) || c.Count(id,"days")!=7 ||
                c.Count(id,"logs")!=2 || c.Count(id,"complete")!=1)return;
            int critical=c.Count(id,"critical"),errors=c.Count(id,"errors"),power=c.Count(id,"unexpected_power"),
                whea=c.Count(id,"whea"),apps=c.Count(id,"app_errors");
            if(new[]{critical,errors,power,whea,apps}.Any(v=>v<0 || v>1024) ||
                critical+errors>1024 || power+whea+apps>critical+errors)return;
            required.AddRange(new[]{"days","logs","complete","critical","errors","unexpected_power","whea","app_errors"}
                .Select(name=>Token(c,id,name)));
            int bugchecks=c.Count("boot_history","bugchecks");
            bool history=Snapshot(c.Find("boot_history"),facts) && c.Count("boot_history","days")==7 &&
                c.Count("boot_history","crash_complete")==1 && bugchecks>=0 && bugchecks<=128;
            if(history)
                required.AddRange(new[]{"days","crash_complete","bugchecks"}.Select(name=>Token(c,"boot_history",name)));
            finding=Collectors.EventSummary(critical,errors)+
                "\nKernel-Power 41 · "+power+"    WHEA · "+whea+"    Blocchi o errori delle app · "+apps+
                "\nArresti con bugcheck · "+(history ? bugchecks.ToString(CultureInfo.InvariantCulture) : "dato incompleto")+
                "\n"+(power>0 ?
                "L’evento 41 segnala un arresto imprevisto. Da solo non ne indica la causa." :
                "Questi conteggi non permettono di risalire alla causa del blocco.");
            options.Add("event_timeline",new Option(Token(c,id,"unexpected_power"),
                "Annota l’ora del blocco. Nei registri Sistema e Applicazione cerca il primo errore che lo precede e confrontalo con altri episodi."));
            if(whea>0)
                options.Add("whea_record",new Option(Token(c,id,"whea"),
                    "Nel registro Sistema apri gli eventi WHEA-Logger vicini al blocco. Confronta origine e componente segnalato fra gli episodi."));
            if(history && bugchecks>0)
                options.Add("stop_code",new Option(Token(c,"boot_history","bugchecks"),
                    "Nel registro Sistema confronta gli orari e i codici di arresto degli eventi WER 1001 con il riavvio segnalato."));
            if(apps>0)
                options.Add("app_failures",new Option(Token(c,id,"app_errors"),
                    "Nella cronologia affidabilità confronta l’ora del blocco con gli errori delle app. Verifica se il problema riguarda un solo programma."));
            verification="Al prossimo utilizzo nelle stesse condizioni verifica se il sintomo ricompare. Confronta gli orari dei nuovi eventi con quelli annotati.";
        }

        public GuidedChecks(CaseFile c, IDictionary<string,Evidence> facts)
        {
            Constrained=RequiresMenu(c.Topic);
            if(c.Topic=="protection") { Protection(c,facts);return; }
            if(c.Topic=="crashes") { Crashes(c,facts);return; }
            bool protect=ProtectData(c,facts);
            var load=c.Find("performance");
            if(c.Topic=="performance" && PerformanceDiagnosis.Sustained(load) && Snapshot(load,facts)) {
                Load(c,protect);
                return;
            }
            if(protect) return;
            // A clean stop identifies a condition to investigate. It says
            // nothing about intent, cause, or permission to restart a service.
            var target=ServiceTarget.For(c);
            CleanService=target!=null && !ServiceTarget.Ambiguous(c) &&
                (target==ServiceTarget.Print || target.Key=="wsearch" || target.Key=="audiosrv") &&
                !PerformanceDiagnosis.Sustained(load) && Execution.HealthyMedia(c) &&
                Snapshot(c.Find("physical"),facts) && Snapshot(c.Find("services"),facts) &&
                target.State(c)==0 && c.Count("services",target.Key+"_clean")==1 &&
                c.Count("services",target.Key+"_failed")==0 &&
                (target!=ServiceTarget.Print || !Triage.HasQueuedWork(c));
            if(CleanService) {
                string stop=Token(c,"services",target.Key+"_running");
                required.Add(stop);
                required.Add(Token(c,"services",target.Key+"_clean"));
                required.Add(Token(c,"services",target.Key+"_failed"));
                if(target!=ServiceTarget.Print) {
                    finding=target.Caption+" è fermo. Windows non segnala errori di arresto. La causa resta da verificare.";
                    options.Add("service_history",new Option(stop,"Controlla se l’arresto di "+target.Name+" nel registro Sistema coincide con l’inizio del problema."));
                    if(target.Key=="wsearch") {
                        options.Add("indexed_folders",new Option(stop,"Verifica se la cartella in cui manca il risultato è inclusa nell’indice di Windows."));
                        verification="Dopo l’intervento ricontrolla Windows Search e cerca per nome un documento noto in una cartella indicizzata.";
                    } else {
                        options.Add("audio_output",new Option(stop,"Controlla il dispositivo di uscita selezionato e il suo volume."));
                        verification="Dopo l’intervento ricontrolla Audio Windows e riproduci il suono di prova sull’uscita interessata.";
                    }
                    return;
                }
            }
            var devices=c.Find("devices");
            bool online=c.Find("driver_online")!=null;
            int n=c.Topic=="drivers" ? Offers(c,facts,online) : -1;
            int faults=c.Count("devices","faults");
            bool drivers=c.Topic=="drivers" && Snapshot(devices,facts) && devices.Comparable &&
                c.Count("devices","complete")==1 && (faults>0 || faults==0 && n>0 && c.Count("devices","unknown")==0);
            bool printing=c.Topic=="print" && facts.ContainsKey("services.spooler_running=0") &&
                c.Find("services").Comparable;
            if(drivers) {
                string fault="devices.faults="+c.Fact("devices","faults");
                if(!facts.ContainsKey(fault)) return;
                required.Add(fault);
                var codes=new List<string>();
                for(int i=1;i<=57;i++) {
                    int count=c.Count("devices","cm"+i);
                    if(count<=0 || i==22) continue;
                    string key="devices.cm"+i+"="+count;
                    if(!facts.ContainsKey(key)) continue;
                    if(codes.Count<5) {
                        codes.Add("Codice "+i+" · "+Collectors.Problem(i)+" · "+count);
                        required.Add(key);
                    }
                }
                finding="Dispositivi con problemi rilevati da Windows · "+c.Fact("devices","faults")+". Apri «Stato dispositivi» per l’elenco."+
                    (codes.Count>0 ? "\n"+String.Join("\n",codes) : "");
                string missing="devices.missing_drivers="+c.Fact("devices","missing_drivers");
                if(c.Count("devices","missing_drivers")>0 && c.Count("devices","cm28")==c.Count("devices","missing_drivers") && facts.ContainsKey(missing)) {
                    required.Add(missing);
                    finding+="\nPer il codice 28 manca il driver. In Gestione dispositivi apri Proprietà, Dettagli, ID hardware. Confronta gli ID e la versione di Windows con i sistemi supportati dal produttore del modello esatto.";
                }
                string id=online ? "driver_online" : "driver_cache";
                string offers=id+".offers="+n;
                if(n>0) {
                    required.Add(offers);
                    if(!Correlate(c,id,n))
                        finding+="\nAbbinamenti non verificabili. Ripeti il controllo dei dispositivi e del catalogo prima di attribuire un’offerta a una periferica.";
                }
                finding+="\nEvita aggiornamenti in blocco. Prima di un cambio verifica backup e possibilità di ripristino.";
                if(faults>0) options.Add("device_history",new Option(fault,"Nelle proprietà della periferica apri Eventi e controlla se l’errore è comparso alla prima installazione o dopo una modifica. Annota data e codice."));
                options.Add("hardware",new Option(fault,faults>0 ?
                    "Confronta classe e ID hardware della voce in errore con la periferica segnalata. Se sono diverse, verifica separatamente il sintomo segnalato." :
                    "Apri Gestione dispositivi e identifica la periferica interessata. Verifica la versione con il produttore per il modello esatto. L’assenza di errori PnP non dimostra che il driver sia aggiornato."));
                if(n>=0 && facts.ContainsKey(offers))
                    options.Add("catalog",new Option(offers,online ? (n==0 ?
                        "Il servizio non offre driver. Confronta il modello con il catalogo ufficiale del produttore." :
                        "Controlla classe e corrispondenza hardware di ogni offerta. Se l’associazione è incerta, fermati.") :
                        "La cache può essere superata. Usa «Cerca driver online» e confronta le offerte con la periferica interessata."));
                verification=faults>0 ? "Dopo un intervento autorizzato, usa «Ripeti e confronta». Controlla che la stessa periferica sia ancora presente, senza il codice rilevato, e provane la funzione. La sola diminuzione del conteggio non basta." :
                    "Ripeti il controllo, confronta la versione della stessa periferica e provane la funzione. Le variazioni del catalogo da sole non dimostrano l’aggiornamento.";
            } else if(printing) {
                const string stopped="services.spooler_running=0";
                if(!CleanService)required.Add(stopped);
                finding="Lo stato attuale dello spooler non spiega perché si sia fermato. Verifica prima se il problema riguarda tutte le postazioni.";
                options.Add("service_history",new Option(stopped,"Apri il registro Sistema nel Visualizzatore eventi e cerca gli eventi del servizio Spooler di stampa all’ora del blocco. Annota l’eventuale codice di arresto."));
                options.Add("queue",new Option(stopped,"Confronta stampante selezionata e numero di lavori con una postazione funzionante. Se la coda è condivisa, coinvolgi il responsabile prima di intervenire."));
                if(facts.ContainsKey("network.configured=0") && Triage.NetworkStatus(c.Find("network"))!=Triage.NetworkState.Unknown)
                    options.Add("connection",new Option("network.configured=0","Per una stampante di rete verifica la connessione del PC con «Rete e Wi-Fi» e confronta un’altra postazione."));
                verification="Dopo l’intervento, usa «Ripeti e confronta». Controlla lo stato dello spooler e chiedi conferma della stampa del lavoro atteso una sola volta.";
            } else return;
            string failed="updates.failed="+c.Fact("updates","failed");
            if(c.Count("updates","failed")>0 && facts.ContainsKey(failed) && c.Find("updates").Comparable)
                options.Add("timeline",new Option(failed,"Confronta data e codice dell’aggiornamento fallito con l’inizio del problema. Controlla se un tentativo successivo è riuscito. La coincidenza temporale non prova la causa."));
        }
        public Decision Select(string[] ids,Ledger ledger)
        {
            if(!Active || ledger==null || ledger.Checks!=this || ids==null || ids.Length<1 || ids.Length>3 || ids.Distinct().Count()!=ids.Length ||
                ids.Any(id=>id==null || !options.ContainsKey(id))) throw new FormatException();
            string[] proof=required.Concat(ids.Select(id=>options[id].Fact)).Distinct().ToArray();
            ledger.Verify(proof);
            return new Decision { Sources=proof, Text=Render(ids,"Controlli in ordine di priorità suggerito dall’AI") };
        }
        public string Offline()
        {
            return Render(options.Keys.OrderBy(id=>id,StringComparer.Ordinal),"Controlli disponibili sul PC");
        }
        string Render(IEnumerable<string> ids,string heading)
        {
            return "Riscontro locale\n"+finding+"\n\n"+heading+"\n"+
                String.Join("\n",ids.Select((id,i)=>(i+1)+". "+options[id].Text))+
                "\n\nVerifica finale\n"+verification;
        }
    }
}
