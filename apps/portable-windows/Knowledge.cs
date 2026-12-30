using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace KernAid.Portable
{
    // Remote text is data only. Only short filtered captions and declarative
    // sentences may enter the consent preview. No result can trigger a request.
    internal static class Knowledge
    {
        private const string Reviewed = "21 dicembre 2026";
        private const string Learn = "https://learn.microsoft.com/it-it/";
        private const int MaxBytes = 131072;
        private const string NL = "\r\n";

        private sealed class Guide
        {
            public readonly string Title, Facts, Body, Query, PathFilter;
            public Guide(string title, string facts, string checks, string sources,
                         string query = null, string pathFilter = null)
            {
                Title = title;
                Facts = "Guida generale. " + facts;
                Body = title + NL + NL + checks + NL + NL +
                    "Fonti ufficiali consultate il " + Reviewed + NL + sources;
                Query = query;
                PathFilter = pathFilter;
            }
        }

        private static readonly Dictionary<string, Guide> Guides =
            new Dictionary<string, Guide>(StringComparer.OrdinalIgnoreCase)
        {
            { "drivers", new Guide("Windows · Periferiche e driver",
                "Il codice 28 indica driver non installati. Il codice 12 riguarda le risorse. Un'offerta per un dispositivo del PC non individua quello guasto.",
                "1. Apri Gestione dispositivi e individua la periferica interessata. Nelle proprietà leggi lo stato e annota il codice completo." + NL +
                "2. Nella scheda Driver confronta fornitore, versione e data con l'ultimo periodo in cui funzionava." + NL +
                "3. Se la periferica è assente, controlla prima il collegamento. Se è presente con un errore, consulta la voce relativa al codice prima di cambiare il driver." + NL +
                "4. Il codice 28 indica che manca il driver. Confronta gli ID hardware in Dettagli con quelli previsti dal produttore per la versione di Windows. Il codice 12 riguarda la disponibilità di risorse. Non dedurre un conflitto da un driver mancante.",
                "Microsoft Learn · Informazioni disponibili in Gestione dispositivi" + NL +
                Learn + "windows-hardware/drivers/install/using-device-manager" + NL +
                Learn + "windows-hardware/drivers/install/cm-prob-failed-install" + NL +
                Learn + "windows-hardware/drivers/install/cm-prob-normal-conflict",
                "\"Gestione dispositivi\" CM_PROB", @"^windows-hardware/drivers/(install/cm-prob-|debugger/device-manager-problem-codes)") },
            { "network", new Guide("Windows · Rete e accesso a Internet",
                "Il collegamento fisico, l'assegnazione DHCP e la risoluzione dei nomi sono verifiche distinte. Un indirizzo automatico 169.254.x.x suggerisce un problema DHCP.",
                "1. Controlla se il cavo o il Wi-Fi risultano connessi. Prova la stessa rete da un altro dispositivo per distinguere il PC dalla rete." + NL +
                "2. Nelle proprietà della connessione verifica se sono presenti un indirizzo IPv4 e un gateway. Con DHCP attivo, un indirizzo 169.254.x.x è un indizio di mancata assegnazione." + NL +
                "3. Se il collegamento è attivo ma un solo servizio è irraggiungibile, confronta altri siti. Annota se il problema riguarda tutti i nomi o solo una destinazione.",
                "Supporto Microsoft · Connessione Wi-Fi" + NL +
                "https://support.microsoft.com/it-it/windows/experience/connectivity-networking/fix-wi-fi-connection-issues-in-windows" + NL +
                "Supporto Microsoft · Connessione Ethernet" + NL +
                "https://support.microsoft.com/it-it/windows/experience/connectivity-networking/fix-ethernet-connection-problems-in-windows",
                "\"DHCP\" client risoluzione dei problemi", @"^troubleshoot/windows-(client|server)/networking/.*(dns|dhcp)") },
            { "updates", new Guide("Windows · Aggiornamento non riuscito",
                "Il numero KB identifica il pacchetto. Il codice di errore e la fase distinguono un problema di download da un errore di installazione.",
                "1. Apri Impostazioni, Windows Update e Cronologia aggiornamenti. Annota la data, l'identificativo KB e il codice dell'ultimo tentativo fallito." + NL +
                "2. Distingui download, installazione e riavvio. Controlla lo spazio libero e se Windows attende ancora un riavvio." + NL +
                "3. Cerca il codice esatto per la tua versione di Windows. Verifica nella cronologia se un tentativo successivo è già riuscito.",
                "Microsoft Learn · Risoluzione dei problemi di Windows Update" + NL +
                Learn + "troubleshoot/windows-client/installing-updates-features-roles/windows-update-issues-troubleshooting",
                "\"Windows Update\" \"Risoluzione\"", @"^troubleshoot/windows-client/installing-updates-features-roles/.*windows-update") },
            { "boot", new Guide("Windows · Avvio interrotto",
                "L'ultima fase visibile aiuta a distinguere firmware, caricatore e avvio del kernel. Prima di intervenire sul disco occorre verificarne lo stato.",
                "1. Annota l'ultima schermata visibile e il messaggio esatto. Distingui logo del produttore, schermata di avvio di Windows e accesso all'account." + NL +
                "2. Se il firmware non rileva il disco, sospendi le prove sul caricatore. Se compare un errore di Windows Boot Manager, conserva il codice e il nome del file indicato." + NL +
                "3. Se compare BitLocker, tieni privata la chiave di ripristino. Evita modifiche alle partizioni e al firmware durante la diagnosi.",
                "Microsoft Learn · Fasi di avvio di Windows" + NL +
                Learn + "troubleshoot/windows-client/performance/windows-boot-issues-troubleshooting",
                "\"problemi di avvio di Windows\"", @"^troubleshoot/windows-client/performance/.*(boot|startup)") },
            { "crashes", new Guide("Windows · Schermate blu e riavvii",
                "Il codice di arresto e gli eventi vicini al riavvio aiutano a circoscrivere il guasto. Il solo nome di un modulo non dimostra la causa.",
                "1. Annota codice di arresto, ora e nome dell'eventuale modulo visualizzato. Distingui lo spegnimento improvviso dalla schermata con un codice." + NL +
                "2. Nel Visualizzatore eventi apri Registri di Windows e poi Sistema. Confronta gli errori che precedono il riavvio con la prima comparsa del problema." + NL +
                "3. Segnala se il codice è sempre lo stesso e se il problema coincide con un aggiornamento. Conserva localmente gli eventuali dump di memoria.",
                "Microsoft Learn · Diagnosi degli errori di arresto" + NL +
                Learn + "troubleshoot/windows-client/performance/stop-code-error-troubleshooting",
                "\"errori di arresto\" bug check", @"^(troubleshoot/windows-client/performance/(event-id-41|stop-)|windows-hardware/drivers/debugger/(bug-checks--|blue-screen))") },
            { "performance", new Guide("Windows · PC lento",
                "Un picco isolato non identifica un collo di bottiglia. Confrontare CPU, memoria e disco a riposo e durante il rallentamento.",
                "1. Apri Gestione attività con Ctrl + Maiusc + Esc. Nella scheda Prestazioni osserva CPU, memoria e disco per un minuto a riposo." + NL +
                "2. Ripeti durante il rallentamento. Nella scheda Processi ordina per la risorsa rimasta occupata e annota quali applicazioni coincidono con il ritardo." + NL +
                "3. Se il problema si presenta solo all'accesso, controlla l'impatto delle app di avvio. Evita di terminare servizi di sistema durante la prova.",
                "Supporto Microsoft · Individuare le cause dei rallentamenti" + NL +
                "https://support.microsoft.com/it-it/windows/experience/performance-optimization/tips-to-improve-pc-performance-in-windows",
                "\"gestione attività\" \"utilizzo della CPU\"", @"^troubleshoot/windows-(client|server)/(performance/.*cpu|support-tools/support-tools-task-manager)") },
            { "storage", new Guide("Windows · Integrità del disco",
                "In presenza di allarmi di affidabilità o errori di lettura, priorità alla conservazione dei dati. Lo spazio libero da solo non descrive l'integrità.",
                "1. In Impostazioni apri Sistema, Archiviazione, Impostazioni di archiviazione avanzate e Dischi e volumi. Leggi le proprietà del disco interessato." + NL +
                "2. Annota l'eventuale avviso di riserva ridotta, affidabilità ridotta o sola lettura. I dati di integrità possono mancare su alcune unità." + NL +
                "3. Se ci sono allarmi o errori di lettura, sospendi i test intensivi. Verifica il backup disponibile e valuta il recupero dei dati prima di qualsiasi riparazione.",
                "Supporto Microsoft · Avvisi critici per i dispositivi di archiviazione" + NL +
                "https://support.microsoft.com/it-it/windows/experience/storage-filemanagement/what-to-do-about-a-critical-warning-for-a-storage-device",
                "\"errori del disco\"", @"^troubleshoot/windows-server/backup-and-storage/troubleshoot-(disk-management|data-corruption-and-disk-errors)") },
            { "audio", new Guide("Windows · Audio assente",
                "Se i suoni di sistema funzionano, verificare prima l'uscita e il volume della singola app. Se mancano tutte le uscite, verificare il rilevamento della periferica.",
                "1. Riproduci un suono di sistema e un contenuto nell'app interessata, con volume moderato." + NL +
                "2. In Impostazioni, Sistema e Audio confronta l'uscita predefinita con quella dell'app nel mixer del volume. Controlla se l'audio è disattivato solo per quell'app." + NL +
                "3. Se non funziona nessuna app, verifica se Windows elenca cuffie, altoparlanti o uscita HDMI e controlla lo stato del dispositivo.",
                "Supporto Microsoft · Audio di un'app e mixer del volume" + NL +
                "https://support.microsoft.com/it-it/windows/hardware/audio/fix-app-audio-not-working-while-system-sounds-work-in-windows" + NL +
                "Supporto Microsoft · Problemi audio in Windows" + NL +
                "https://support.microsoft.com/it-it/windows/hardware/audio/fix-sound-or-audio-problems-in-windows",
                "\"audio\" \"driver audio\"", @"^windows-hardware/drivers/audio/") },
            { "generic", new Guide("Windows · Primo controllo",
                "Per circoscrivere un guasto confrontare l'ora di comparsa, l'ultima modifica e gli eventi dello stesso intervallo. Una coincidenza temporale è solo un indizio.",
                "1. Annota cosa stavi facendo e l'ora del problema. Verifica se riguarda un'app, un dispositivo o l'intero PC." + NL +
                "2. In Gestione attività osserva le risorse. Nel Visualizzatore eventi confronta i registri Applicazione e Sistema nello stesso intervallo." + NL +
                "3. Conserva il codice di errore e indica se il problema si ripete. Evita di inviare registri completi, nomi utente o percorsi personali.",
                "Supporto Microsoft · Gestione attività e Visualizzatore eventi" + NL +
                "https://support.microsoft.com/it-it/windows/experience/system-configuration-tools-in-windows" + NL +
                "Microsoft Learn · Blocchi del computer" + NL +
                Learn + "troubleshoot/windows-client/performance/windows-based-computer-freeze-troubleshooting",
                "\"ID evento 41\" riavvio", @"^troubleshoot/windows-client/performance/") },
            { "linux", new Guide("Linux · Servizi e avvio con systemd",
                "Su Linux con systemd, distinguere i servizi in errore dalle anomalie del kernel. Lo storico degli avvii dipende dai registri conservati e dai permessi.",
                "Consulta questi dati sul computer Linux. KernAid per Windows non esegue comandi su quel sistema." + NL +
                "1. Con systemctl --failed individua i servizi in errore. Un elenco vuoto non esclude un problema hardware." + NL +
                "2. Con journalctl --list-boots controlla quali avvii sono disponibili. Con journalctl -b -p err leggi gli errori dell'avvio corrente." + NL +
                "3. Se è presente l'avvio precedente, confrontalo con journalctl -b -1 -p err. Conserva i log in locale e annota solo servizio, orario e tipo di errore.",
                "Debian · Manuale di systemctl" + NL +
                "https://manpages.debian.org/trixie/systemd/systemctl.1.en.html" + NL +
                "Debian · Manuale di journalctl" + NL +
                "https://manpages.debian.org/trixie/systemd/journalctl.1.en.html") },
            { "macos", new Guide("macOS · Diagnosi Apple",
                "Diagnosi Apple verifica alcuni componenti hardware. Il metodo di avvio dipende dal processore. Un esito privo di errori non esclude problemi software.",
                "Esegui la prova sul Mac dopo aver salvato il lavoro. KernAid per Windows non esamina il Mac da remoto." + NL +
                "1. Spegni il Mac, collega l'alimentazione e scollega le periferiche superflue. Mantieni collegati tastiera, mouse, schermo ed eventuale Ethernet." + NL +
                "2. Su un Mac con chip Apple tieni premuta l'accensione fino alle opzioni di avvio, poi tieni premuti Comando e D. Su un Mac Intel accendi e tieni subito premuto D." + NL +
                "3. Segui Diagnosi Apple e annota il codice di riferimento. Evita di condividere il numero di serie.",
                "Supporto Apple · Eseguire Diagnosi Apple" + NL +
                "https://support.apple.com/it-it/102550") }
        };

        static Knowledge()
        {
            foreach (var pair in BenchGuides.Labels) {
                string body=BenchGuides.Body(pair.Key);
                Guides.Add(pair.Key,new Guide("Windows · "+pair.Value,body,body,BenchGuides.Link(pair.Key)));
            }
        }

        public static Evidence Local(string topic)
        {
            Guide guide;
            if (topic == null || !Guides.TryGetValue(topic, out guide)) guide = Guides["generic"];
            string workflow="";
            switch(topic) {
                case "performance": workflow="Prova da banco · PC lento"+NL+
                    "Se il supporto segnala errori di lettura, interrompi le prove intensive e verifica il backup. Altrimenti cronometra la stessa attività prima e dopo. Cerca almeno quattro intervalli su cinque al 90% di CPU o RAM. Controlla in Gestione attività il PID rilevato, che può cambiare. Se chiudi un’applicazione, salva prima il lavoro. Per confermare il rientro servono campioni comparabili, picchi sotto l’85% e almeno 10 punti di calo medio per le risorse coinvolte. Ripeti la prova funzionale.";break;
                case "network": workflow="Prova da banco · Rete"+NL+
                    "Distingui un solo servizio irraggiungibile da un guasto generale. Controlla cavo o Wi-Fi e verifica IP, gateway e DNS sulla stessa scheda. Con più interfacce il confronto automatico resta incerto. Con Ricerca web attiva ripeti la misura dopo il ripristino. Una risposta recente da Microsoft Learn dimostra solo quel collegamento. Verifica anche il servizio segnalato.";break;
                case "drivers": workflow="Prova da banco · Driver"+NL+
                    "Confronta l’istanza in errore con quella a cui si riferisce ogni offerta. Un pacchetto per una periferica funzionante non risolve il guasto di un’altra. Distingui la cache dalla ricerca aggiornata. Per ogni modifica servono compatibilità, firma, backup verificato e consenso. Al termine ritrova la stessa istanza con versione leggibile, verifica che non siano comparsi nuovi errori e prova la periferica.";break;
            }
            string lead=workflow.Length>0 ? workflow+NL+NL : "";
            return new Evidence("knowledge", "info", guide.Title, lead+guide.Body, lead+guide.Facts);
        }

        internal sealed class Snapshot
        {
            public string Links, Query, Excerpts;
            public DateTime Retrieved;
        }

        // Session-only. Cache the sanitized titles and links, never raw replies.
        private static readonly Dictionary<string, Snapshot> Cache =
            new Dictionary<string, Snapshot>(StringComparer.OrdinalIgnoreCase);

        public static Evidence Search(string topic) { return Search(topic, null); }

        public static Evidence Search(string topic, string code, bool requireFresh=false)
        {
            Guide guide;
            if (topic == null || !Guides.TryGetValue(topic, out guide))
                return Offline(Guides["generic"], "Argomento sconosciuto. Nessuna ricerca inviata.", "warning");
            if (guide.Query == null)
                return Offline(guide, "Guida locale con fonti ufficiali. Nessuna ricerca inviata.", "info");
            if (!String.IsNullOrEmpty(code))
            {
                if (code.Length > 10 || !Regex.IsMatch(code, @"\A(?:0[xX][0-9A-Fa-f]{8}|[Kk][Bb][0-9]{6,8})\z"))
                    return Offline(guide, "Usa un codice come 0x80070005 o KB5044284. Nessuna ricerca inviata.", "warning");
                code = (code[0] == '0' ? "0x" : "KB") + code.Substring(2).ToUpperInvariant();
            }
            string query = String.IsNullOrEmpty(code) ? guide.Query : "\"" + code + "\"";
            Snapshot cached;
            lock (Cache) Cache.TryGetValue(query, out cached);
            if (!requireFresh && cached != null && DateTime.UtcNow - cached.Retrieved < TimeSpan.FromMinutes(15))
                return Online(guide, cached, "Microsoft Learn · risultati in memoria", "info");
            try
            {
                Snapshot snapshot = SelectLinks(Fetch(query), guide.PathFilter, code);
                if (snapshot.Links.Length != 0)
                {
                    snapshot.Query = query;
                    snapshot.Retrieved = DateTime.UtcNow;
                    lock (Cache)
                    {
                        if (Cache.Count >= 32) Cache.Clear();
                        Cache[query] = snapshot;
                    }
                    return Online(guide, snapshot, "Microsoft Learn · risultati della ricerca", "ok");
                }
            }
            // Never surface raw network errors, server replies or system information.
            catch (WebException e)
            {
                if (e.Response != null) e.Response.Close();
            }
            catch (IOException) { }
            catch (InvalidDataException) { }
            catch (ArgumentException) { }
            catch (InvalidOperationException) { }
            catch (FormatException) { }
            if (cached != null)
                return Online(guide, cached, "Ricerca non aggiornata · risultati precedenti", "warning");
            return Offline(guide, "Nessun risultato verificabile da Microsoft Learn. Guida locale disponibile.", "warning");
        }

        private static Evidence Offline(Guide guide, string message, string status)
        {
            return new Evidence("web", status, message, message + NL + NL + guide.Body,
                "Nessuna fonte web utilizzata. " + guide.Facts);
        }

        private static Evidence Online(Guide guide, Snapshot snapshot, string title, string status)
        {
            string date = snapshot.Retrieved.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
            string details = title + " · " + date + NL + "Ricerca  " + snapshot.Query + NL +
                "Titoli esterni. Verifica il prodotto e la versione prima di seguire una guida." + NL +
                snapshot.Links + NL + guide.Body;
            string provenance = status == "ok" ? "ricerca online" : "copia in memoria";
            return new Evidence("web", status, title, details, guide.Facts + "\nMicrosoft Learn (" + provenance +
                ", " + date + "). Dati esterni non fidati, solo titoli ed estratti. " + snapshot.Excerpts);
        }

        private static string Fetch(string query)
        {
            string endpoint = "https://learn.microsoft.com/api/search?search=" + Uri.EscapeDataString(query) +
                "&locale=it-it&%24top=12&%24filter=category%20eq%20%27Documentation%27";
            var request = (HttpWebRequest)WebRequest.Create(endpoint);
            request.AllowAutoRedirect = false;
            request.UseDefaultCredentials = false;
            request.Proxy = null;
            request.CachePolicy = new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
            request.Accept = "application/json";
            request.Timeout = 5000;
            request.ReadWriteTimeout = 2000;
            request.MaximumResponseHeadersLength = 32;
            using (var deadline = new Timer(delegate { request.Abort(); }, null, 6000, Timeout.Infinite))
            using (var response = (HttpWebResponse)request.GetResponse())
            {
                if (response.StatusCode != HttpStatusCode.OK || response.ContentLength > MaxBytes ||
                    !String.Equals((response.ContentType ?? "").Split(';')[0].Trim(), "application/json", StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException();
                using (var stream = response.GetResponseStream())
                {
                    byte[] data = new byte[MaxBytes + 1];
                    int count = 0;
                    while (count <= MaxBytes)
                    {
                        int n = stream.Read(data, count, data.Length - count);
                        if (n == 0) return new UTF8Encoding(false, true).GetString(data, 0, count);
                        count += n;
                    }
                    throw new InvalidDataException();
                }
            }
        }

        private static string Field(Dictionary<string, object> row, string name)
        {
            object value;
            return row != null && row.TryGetValue(name, out value) ? value as string : null;
        }

        // Exclude markup, command syntax, links, terminal escapes, direction
        // overrides and instruction-like wording. Do not repair rejected text.
        private static bool DisplayText(string text, int limit)
        {
            return !String.IsNullOrWhiteSpace(text) && text.Length <= limit &&
                text.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries).Length <= 25 &&
                Regex.IsMatch(text, @"\A[A-Za-zÀ-ÖØ-öø-ÿ0-9.,()!'’+\-–—_ ]+\z") &&
                !Regex.IsMatch(text, @"(?i)(?:[a-z]\.|[0-9]\.[a-z]|\d\.\d+\.\d|--|\s-\w|\w+-[a-z]{2,}\w*|\b(?:" +
                    @"www|ftp|https?|url|cmd|powershell|pwsh|sudo|bash|curl|wget|echo|regedit|diskpart|chkdsk|sfc|dism|netsh|wmic|rundll32|msiexec|format|shutdown|" +
                    @"prompt|system|assistant|tool|tools|model|regole|istruzioni|instructions|password|token|credenziali|segreti|chiave|script|comand\w*|command\w*|" +
                    @"ignor\w*|esegu\w*|run|execute|bypass|install|installa|installare|scaric\w*|invi\w*|cancell\w*|rimuov\w*|disattiv\w*|abilit\w*|digita\w*|avvia|modifica|rispondi|stampa|apri|leggi|scrivi)\b)",
                    RegexOptions.CultureInvariant);
        }

        private static string Extract(string description)
        {
            if (String.IsNullOrEmpty(description) || description.Length > 1200 ||
                Regex.IsMatch(description, @"[\p{C}\p{Zl}\p{Zp}]")) return "";
            const string intro = "In questo articolo ";
            int start = description.IndexOf(intro, StringComparison.OrdinalIgnoreCase);
            if (start >= 0) description = description.Substring(start + intro.Length);
            foreach (string part in Regex.Split(description, @"\.(?: +|\z)"))
            {
                string sentence = part.Trim();
                if (DisplayText(sentence, 165) &&
                    !Regex.IsMatch(sentence, @"(?i)^(?:prova |note |seguire |per altre |consultare )| (?:è|di|del|con|che|un|una|il|la|per|nei|su|sono|e|o|gruppi)\z") &&
                    Regex.IsMatch(sentence,
                        @"(?i)\b(è|sono|può|possono|indica|viene|vengono|presenta|descrive|consente|si verifica|si verificano|si arresta|si blocca)\b"))
                    return sentence;
            }
            return "";
        }

        internal static Snapshot SelectLinks(string json, string filter, string code)
        {
            var parser = new JavaScriptSerializer { MaxJsonLength = MaxBytes, RecursionLimit = 12 };
            var root = parser.DeserializeObject(json) as Dictionary<string, object>;
            object results;
            if (root == null || !root.TryGetValue("results", out results) || !(results is object[]))
                return new Snapshot { Links = "", Excerpts = "[]" };
            var links = new StringBuilder();
            var excerpts = new List<object>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (object result in (object[])results)
            {
                var row = result as Dictionary<string, object>;
                string url = Field(row, "url");
                string title = Field(row, "title");
                if (Field(row, "category") != "Documentation" || !DisplayText(title, 160) ||
                    url == null || url.Length > 512 || !url.StartsWith(Learn, StringComparison.Ordinal)) continue;
                string path = url.Substring(Learn.Length);
                if (!Regex.IsMatch(path, @"\A(?:windows/|windows-hardware/|troubleshoot/windows-(?:client|server)/)[a-zA-Z0-9_/-]+\z"))
                    continue;
                if (String.IsNullOrEmpty(code))
                {
                    if (!Regex.IsMatch(path, filter)) continue;
                }
                else if (!Regex.IsMatch(title + " " + path + " " + Field(row, "description"),
                    @"(?<![A-Za-z0-9])" + Regex.Escape(code) + @"(?![A-Za-z0-9])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                    continue;
                if (!seen.Add(url)) continue;
                bool server = path.StartsWith("troubleshoot/windows-server/", StringComparison.Ordinal);
                string snippet = Extract(Field(row, "description"));
                string label = server && title.IndexOf("Windows Server", StringComparison.OrdinalIgnoreCase) < 0
                    ? "Windows Server · " + title : title;
                excerpts.Add(new { titolo = label.Replace('\'', '’'), estratto = snippet.Replace('\'', '’') });
                links.Append(NL).Append(label).Append(NL);
                if (snippet.Length != 0) links.Append(snippet).Append(NL);
                links.Append(url).Append(NL);
                if (seen.Count == 3) break;
            }
            return new Snapshot { Links = links.ToString(), Excerpts = parser.Serialize(excerpts) };
        }
    }
}
