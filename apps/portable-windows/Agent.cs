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
        public string[] Citations = new string[0];
        public bool Consulted;
        public readonly List<Evidence> Items = new List<Evidence>();
        public Evidence Find(string id) { return Items.FirstOrDefault(e => e.Id == id); }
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
        public static string Topic(string q, string previous)
        {
            string s = q.ToLowerInvariant();
            if (Regex.IsMatch(s, @"\b(linux|ubuntu|fedora|debian|grub|systemd|mint)\b")) return "linux";
            if (Regex.IsMatch(s, @"\b(macos|os x|macbook|imac|mac mini|sul mac|su mac)\b")) return "macos";
            if (Advisory(previous) && !Regex.IsMatch(s,@"\b(windows|win10|win11)\b")) return previous;
            if (Regex.IsMatch(s, @"driver|gestione dispositivi|periferic|\bpnp\b|codice (10|28|31|43|52)\b")) return "drivers";
            if (Regex.IsMatch(s, @"wi[\s-]?fi|ethernet|conness|connett|connession|internet|\brete\b|\bdns\b|dhcp|router|naviga")) return "network";
            if (Regex.IsMatch(s, @"audio|suono|microfon|cuffi[ea]|altoparlant")) return "audio";
            if (Regex.IsMatch(s, @"windows update|\bkb\d{6,8}\b|0x8024|aggiornamento (?:bloccato|fallito)")) return "updates";
            if (Regex.IsMatch(s, @"bsod|schermo blu|schermata blu|whea|blue screen|crash|blocc|riavvi|freeze|si spegne|arresto improvviso")) return "crashes";
            if (Regex.IsMatch(s, @"aggiorn|windows update|update|\bkb\d{6,8}\b|0x8024")) return "updates";
            if (Regex.IsMatch(s, @"avvi|(?<!re)boot|accende|schermo nero|bcd|uefi")) return "boot";
            if (Regex.IsMatch(s, @"lent[oa]|prestazioni|rallent|cpu|\bram\b|surriscald|ventol|lag\b")) return "performance";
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
                case "drivers": tools = "devices drivers " + (online ? "driver_online" : "driver_cache"); break;
                case "network": tools = "network devices services"; break;
                case "audio": tools = "devices services drivers"; break;
                case "performance": tools = "performance storage events"; break;
                case "crashes": tools = "events devices updates performance"; break;
                case "boot": tools = "events storage updates"; break;
                case "updates": tools = "updates services storage network"; break;
                case "storage": tools = "storage events"; break;
                default: tools = "devices events updates storage performance network"; break;
            }
            return ("system " + tools + " knowledge" + (web ? " web" : "")).Split(' ');
        }

        public static string[] Remaining(CaseFile c)
        {
            if (Advisory(c.Topic)) return new string[0];
            return Workers.Titles.Keys.Where(id => Workers.HostTool(id) && id != "driver_online" && c.Find(id) == null &&
                !(id == "driver_cache" && c.Find("driver_online") != null)).ToArray();
        }

        public static string Difference(CaseFile old, CaseFile current)
        {
            if (old == null || old.Topic != current.Topic || Advisory(old.Topic)) return "";
            var note = new List<string>();
            foreach (var x in new[] {"devices faults Problemi dispositivi","devices missing_drivers Driver assenti",
                "driver_cache offers Offerte in cache","driver_online offers Offerte online","drivers unsigned Driver senza firma dichiarata",
                "updates failed Errori di aggiornamento","updates reboot Riavvio richiesto (1 = sì)","network configured Connessioni configurate",
                "storage system_free_mib Spazio libero (MiB)","performance ram_used_pct RAM in uso (%)","events critical Eventi critici",
                "services auto_stopped Servizi automatici fermi"}) {
                var a = x.Split(new[] {' '},3);
                if (old.Find(a[0]) == null || current.Find(a[0]) == null || !old.Find(a[0]).Comparable || !current.Find(a[0]).Comparable) continue;
                string before = old.Fact(a[0],a[1]), now = current.Fact(a[0],a[1]);
                if (before.Length > 0 && now.Length > 0)
                    note.Add(a[2] + "   " + before + " → " + now);
            }
            if (current.Topic == "drivers" && old.Find("drivers") != null && current.Find("drivers") != null) {
                var b = old.Find("drivers"); var a = current.Find("drivers");
                if (a.Comparable && b.Comparable && a.Details != b.Details)
                    note.Add("Inventario driver cambiato. Controlla le versioni nei due elenchi.");
            }
            return String.Join("\n",note);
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

        public static string Local(CaseFile c)
        {
            Evidence guide = c.Find("knowledge");
            if (Advisory(c.Topic))
                return "Consulenza per " + Labels[c.Topic] + ". Nessuna scansione del Windows locale.\n\n" + (guide == null ? "Guida non disponibile." : guide.Details);
            var paragraphs = new List<string>();
            if (c.Topic == "drivers") {
                int faults = c.Count("devices","faults"), missing = c.Count("devices","missing_drivers");
                if (missing > 0) paragraphs.Add("Windows indica " + missing + " dispositivi senza driver (codice 28). Parti da queste voci in Stato dispositivi.");
                else if (faults > 0) paragraphs.Add("Windows segnala problemi su " + faults + " dispositivi. Apri Stato dispositivi e controlla i codici prima di scegliere un pacchetto.");
                else if (faults == 0 && c.Find("devices").Usable) paragraphs.Add("Windows non segnala guasti sui dispositivi esaminati. Questo non dimostra che tutti i driver siano aggiornati.");
                else paragraphs.Add("Lo stato dei dispositivi è incompleto. Controlla Gestione dispositivi prima di intervenire.");
                var offers = c.Find("driver_online") ?? c.Find("driver_cache");
                if (offers != null) paragraphs.Add(offers.Summary + (offers.Id == "driver_cache" ?
                    " La cache può essere superata. Usa «Cerca driver online» per consultare il servizio configurato sul PC." :
                    " Apri il risultato della ricerca per controllare i modelli e le classi delle eventuali offerte."));
                if (!String.IsNullOrEmpty(c.Scope)) {
                    string label = DriverClasses.Label(c.Scope);
                    var candidates = offers != null && offers.Comparable ? c.Count(offers.Id,"class_"+c.Scope) : -1;
                    paragraphs.Add("Classe richiesta · " + label + ". " + (candidates < 0 ? "Copertura del catalogo sconosciuta." :
                        "Offerte della stessa classe · " + candidates + ". La classe non conferma che il pacchetto sia adatto alla singola periferica."));
                }
                paragraphs.Add("Evita l'aggiornamento in blocco. In Windows Update controlla gli aggiornamenti facoltativi per il dispositivo interessato. Se il problema è iniziato dopo un aggiornamento, verifica se è disponibile Ripristina driver nelle proprietà del dispositivo.");
                paragraphs.Add("Dopo un intervento manuale usa «Ripeti e confronta» e prova di nuovo la periferica. KernAid non ha installato alcun driver.");
            } else {
                var inspect = c.Items.Where(x => x.Id != "knowledge" && x.Id != "web" && x.Id != "system").ToList();
                var clues = inspect.Where(x => !x.Usable || x.Status == "warning").ToList();
                paragraphs.Add(clues.Count > 0 ? "Controlli da approfondire\n" + String.Join("\n",clues.Select(x => Workers.Titles[x.Id] + " · " + x.Summary)) :
                    "Nessun allarme prioritario nei controlli eseguiti. Per circoscrivere il problema indica quando succede, cosa stavi facendo e l'eventuale codice di errore.");
                if (guide != null) paragraphs.Add(guide.Details.Split(new[]{"https://"},StringSplitOptions.None)[0].Trim());
            }
            return String.Join("\n\n",paragraphs);
        }
    }

    internal sealed class Agent
    {
        public Func<string, bool, CancellationToken, Evidence> Collect = Workers.Run;
        public Func<string,CancellationToken,string> Ask;
        public Func<string,bool> Approve;
        public Action<string> Progress = s => {};
        public Action<Evidence,long,bool> Collected = (e,ms,agent) => {};
        public bool Web, Online;

        public static bool Sensitive(string q)
        {
            return Regex.IsMatch(q, @"(?i)(?:\b(?:password|passwd|api[ _-]?key|secret|token|bearer|chiave privata|chiave di ripristino)\s*[:= ]\s*\S+|(?:\d{6}-){7}\d{6}|[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}|(?:sk-|ghp_|github_pat_)[a-zA-Z0-9_-]{10,}|-----BEGIN|[a-z0-9+/=_-]{40,}|[\w.+-]+@[\w.-]+\.[a-z]{2,}|[A-Z]:\\Users\\[^\s\\]+)");
        }

        // A fresh run repeats local checks. The network provider sees numeric
        // projections, never the detailed local inventory or event text.
        public static string Input(CaseFile c, CaseFile old, string[] allowed, bool retry)
        {
            var ledger = new Ledger(c);
            string context = "";
            if (old != null && old.Consulted && old.Topic == c.Topic && !Sensitive(old.Question))
                context = Wire.Text(old.Question, 700) + "\n" + Wire.Text(old.Reply, 1300);
            return Wire.Json().Serialize(new { question=c.Question, topic=c.Topic, requested_class=c.Scope, previous=context, changes=c.Difference,
                observations=ledger.Observations, primary=ledger.Primary, available=allowed, format_retry=retry });
        }

        public CaseFile Run(string question, CaseFile old, CancellationToken stop)
        {
            var c = new CaseFile { Question=Wire.Text(question,1800).Trim() };
            c.Topic = Triage.Topic(c.Question, old == null ? "" : old.Topic);
            c.Code = Triage.Code(c.Question);
            if (c.Code.Length == 0 && old != null && old.Topic == c.Topic) c.Code = old.Code;
            if (Online && c.Topic != "drivers") throw new InvalidOperationException();
            c.Scope = DriverClasses.Scope(c.Question);
            if (c.Scope.Length == 0 && old != null && old.Topic == c.Topic && Regex.IsMatch(c.Question,@"(?i)^(?:e ora|come proseguo|riprova|ricontrolla|continua)\b"))
                c.Scope=old.Scope;
            bool sensitive = Sensitive(c.Question);
            CollectBatch(c,Triage.Plan(c.Topic,Web && !sensitive,Online && !sensitive),false,stop);
            c.Difference = Triage.Difference(old,c);
            c.Reply = Triage.Local(c);
            if (sensitive) { c.Notice = "Possibili dati riservati nella domanda. Analisi mantenuta sul PC."; return c; }
            if (Ask == null || Approve == null) return c;
            bool retry = false, finish = false, reviewed = false;
            for (int round=0; round < 4; round++) {
                stop.ThrowIfCancellationRequested();
                string[] available = finish || round >= 2 ? new string[0] : Triage.Remaining(c);
                string input = Input(c,old,available,retry);
                if (Sensitive(input)) { c.Notice = "Contesto potenzialmente sensibile. Invio bloccato."; return c; }
                if (!reviewed && !Approve(input)) { c.Notice = "Invio annullato. Mostro la diagnosi locale."; return c; }
                reviewed = true;
                Progress(available.Length>0 ? "Gemrouter  ·  Scelta dei controlli aggiuntivi" : "Gemrouter  ·  Valutazione delle evidenze");
                string raw;
                try { raw = Ask(input,stop); }
                catch (ModelException ex) { c.Notice = ex.Message + " Mostro i risultati locali."; return c; }
                stop.ThrowIfCancellationRequested();
                Decision d;
                try { d = Decision.Parse(raw,available,new Ledger(c)); }
                catch (ModelException) {
                    if (retry || round == 3) break;
                    retry = true; continue;
                }
                retry = false;
                if (d.Tools != null) {
                    if (d.Tools.Length == 0) { finish = true; continue; }
                    reviewed = false;
                    CollectBatch(c,d.Tools,true,stop);
                    c.Difference = Triage.Difference(old,c);
                    c.Reply = Triage.Local(c);
                    continue;
                }
                c.Consulted = true;
                c.Citations = d.Sources;
                c.Reply = d.Text;
                return c;
            }
            c.Notice = "Risposta AI non verificabile. Mostro i dati raccolti sul PC.";
            return c;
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
                    else if (id=="web") e=Knowledge.Search(c.Topic,c.Code);
                    else e=Collect(id,Online && !requested && id=="driver_online",stop);
                } catch (OperationCanceledException) { throw; }
                  catch { e=Evidence.Missing(id,"Dati non disponibili."); }
                stop.ThrowIfCancellationRequested();
                if (e == null || e.Id != id) e=Evidence.Missing(id,"Risultato non convalidato.");
                results[i]=e;
                Collected(e,timer.ElapsedMilliseconds,requested);
            });
            c.Items.AddRange(results);
        }
    }
}
