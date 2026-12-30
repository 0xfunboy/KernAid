using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace KernAid.Portable
{
    // Explicit, local, opt-in. The format is a projection, never a serialization
    // of CaseFile. No transcript, approval, provider response or execution state.
    internal static class CaseArchive
    {
        private const int Version = 0x3143414b; // KAC1
        private const int Limit = 5 * 1024 * 1024;
        private const int MaxTurns = 10;
        private static readonly Encoding Utf8 = new UTF8Encoding(false, true);
        private const string Family = @"(?:display|monitor|network|media|bluetooth|printer|camera|storage|usb|keyboard|mouse|other)";
        private const string Catalog = "source result offers marked_optional match_direct match_compatible match_ambiguous match_none match_unknown match_installed pnp_complete pnp_present pnp_faults pnp_disabled match_faulted match_healthy match_disabled match_unverified";
        private static readonly Dictionary<string,string> Fields = new Dictionary<string,string> {
            {"system", "os build os64 logical_cpu ram_mib uptime_h"},
            {"index_query", "responded"},
            {"devices", "present faults disabled missing_drivers unknown complete"},
            {"drivers", "drivers signed unsigned signature_unknown version_unknown complete"},
            {"pnp", "pnp_complete pnp_present pnp_faults pnp_disabled"},
            {"updates", "reboot disabled history complete days success failed"},
            {"software_query","first_configured first_success retried retry_success"},
            {"connectivity","nic_disabled nic_found proxy_stale"},
            {"clam_scan","completed detected signatures_updated"},
            {"antivirus","health clam_bundle complete"},
            {"network", "interfaces up addressed gateway dns configured unknown"},
            {"events", "days logs complete critical errors unexpected_power whea app_errors"},
            {"reliability", "days records app_errors app_hangs unexpected_shutdown failed_updates other complete"},
            {"boot_history", "days boots boot_last_ms boot_median_ms boot_peak_ms boot_complete bugchecks crash_complete complete"},
            {"physical", "disks health_warning unhealthy health_unknown counters uncorrected_disks max_temp_c max_wear_pct complete"},
            {"storage", "volumes low unknown system_free_mib system_free_pct"},
            {"performance", "sample_ms cpu_pct ram_used_pct samples cpu_peak_pct cpu_high_samples ram_peak_pct ram_high_samples complete"},
            {"services", "selected running disabled auto_stopped spooler_running audiosrv_running stisvc_running wsearch_running audiosrv_failed stisvc_failed wsearch_failed wsearch_clean audiosrv_clean spooler_failed spooler_clean"
#if KERNAID_CHAT_TRIAL
                +" trial_running trial_failed trial_exit trial_detail"
#endif
            },
            {"sound", "devices faults disabled missing_driver status_errors unknown complete"},
            {"printing", "jobs spooling job_errors not_ready_errors paper_errors complete"},
            {"driver_cache", Catalog}, {"driver_online", Catalog}
        };

        private static void Require(bool valid)
        {
            if (!valid) throw new InvalidDataException("Dati della pratica non validi o formato non supportato.");
        }

        private static string Scope(CaseFile c)
        {
            return Regex.IsMatch(c.Scope ?? "", @"\A" + Family + @"\z") ? c.Scope : "";
        }

        private static void Check(Evidence e)
        {
            Require(e != null && e.Id != null && Fields.ContainsKey(e.Id));
            Require(e.Usable || e.Status == "unknown" || e.Status == "error");
            string facts = e.SafeFacts;
            Require(!String.IsNullOrEmpty(facts) && facts.Length <= 2400);
            bool catalog = e.Id == "driver_cache" || e.Id == "driver_online";
            if (facts == "unavailable") {
                Require(!e.Usable && String.IsNullOrEmpty(e.LocalState));
                return;
            }
            var names = new HashSet<string>();
            foreach (string token in facts.Split(' ')) {
                int split = token.IndexOf('=');
                Require(split > 0);
                string key = token.Substring(0, split), value = token.Substring(split + 1);
                bool cm = e.Id == "devices" && Regex.IsMatch(key, @"\Acm(?:[1-9]|[1-4][0-9]|5[0-7]|_other)\z");
                bool family = (e.Id == "devices" || ((catalog || e.Id == "drivers") && key.StartsWith("class_", StringComparison.Ordinal))) &&
                    Regex.IsMatch(key, @"\A(?:class|fault|missing)_" + Family + @"\z");
                Require(names.Add(key) && (cm || family || (" " + Fields[e.Id] + " ").Contains(" " + key + " ")));
                switch (key) {
                    case "os": Require(value == "windows"); break;
                    case "source": Require(value == (e.Id == "driver_online" ? "online" : "cache")); break;
                    case "result": Require(value == "complete" || value == "partial" || value == "unavailable"); break;
                    default: Require(Regex.IsMatch(value, @"\A(?:[0-9]{1,14}|nd)\z")); break;
                }
            }
            if (String.IsNullOrEmpty(e.LocalState)) return;
            Require(e.Comparable);
            if (e.Id == "network") {
                Require(Regex.IsMatch(e.LocalState, @"\A[a-f0-9]{64}\z") &&
                    facts.Split(' ').Contains("interfaces=1") && Triage.NetworkStatus(e) != Triage.NetworkState.Unknown);
            } else {
                Require((catalog || e.Id=="pnp") && e.LocalState.Length <= 196608 && DriverDiagnosis.ValidEvidence(e));
            }
        }

        private static List<Evidence> Measures(CaseFile c)
        {
            var result = new List<Evidence>();
            var seen = new HashSet<string>();
            foreach (Evidence e in c.Items) {
                // Skip web results, knowledge and any future non-archive workers.
                if (e == null || e.Id == null || !Fields.ContainsKey(e.Id)) continue;
                Check(e);
                Require(seen.Add(e.Id));
                result.Add(e);
            }
            Require(!seen.Contains("driver_online") || !seen.Contains("driver_cache"));
            return result;
        }

        private static string CheckPractice(IList<CaseFile> cases)
        {
            Require(cases != null && cases.Count > 0 && cases.Count <= MaxTurns && cases[0] != null);
            string id = cases[0].CaseId;
            Guid guid;
            Require(Guid.TryParseExact(id, "N", out guid) && guid != Guid.Empty && guid.ToString("N") == id);
            foreach (CaseFile c in cases) {
                Require(c != null && c.CaseId == id && c.Topic != null && Triage.Labels.ContainsKey(c.Topic));
                Require(c.Baseline == null || (c.Baseline != c && c.Baseline.CaseId == id && c.Baseline.Topic == c.Topic &&
                    (c.Topic != "drivers" || Scope(c) == Scope(c.Baseline))));
            }
            return id;
        }

        private static void WriteObservation(BinaryWriter writer, CaseFile c)
        {
            Require(c.ObservedUtc.Kind == DateTimeKind.Utc && c.ObservedUtc.Ticks > 0);
            writer.Write(c.ObservedUtc.Ticks);
            writer.Write(Scope(c));
            List<Evidence> measures = Measures(c);
            writer.Write(measures.Count);
            foreach (Evidence e in measures) {
                writer.Write(e.Id);
                writer.Write(e.Status);
                writer.Write(e.SafeFacts);
                writer.Write(e.LocalState ?? "");
            }
        }

        private static CaseFile ReadObservation(BinaryReader reader, string id, string topic)
        {
            long ticks = reader.ReadInt64();
            Require(ticks > 0 && ticks <= DateTime.MaxValue.Ticks);
            var c = new CaseFile {
                CaseId = id, Archived = true, Verified = false, Functional = false, Consulted = false,
                ObservedUtc = new DateTime(ticks, DateTimeKind.Utc), Topic = topic,
                Question = Triage.Labels[topic], Code = "", Scope = reader.ReadString(), Receipt = "", Difference = "",
                Notice = "Pratica riaperta. Le misure sono storiche. Ripeti i controlli prima di intervenire.",
                Outcome = "Da ricontrollare", Plan = "Raccogli nuove misure. " + Next(topic)
            };
            Require(c.Scope == Scope(c));
            int count = reader.ReadInt32();
            Require(count >= 0 && count <= Fields.Count);
            for (int i = 0; i < count; i++) {
                var e = new Evidence(reader.ReadString(), reader.ReadString(), "", "", reader.ReadString());
                e.LocalState = reader.ReadString();
                c.Items.Add(e);
            }
            Require(Measures(c).Count == count);
            foreach (Evidence e in c.Items) e.Summary = "Misura storica. " + Summary(c, e);
            c.Reply = c.Notice + Environment.NewLine + Overview(c) + Environment.NewLine + c.Plan;
            return c;
        }

        private static byte[] Encode(IList<CaseFile> cases)
        {
            string id = CheckPractice(cases);
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream, Utf8)) {
                writer.Write(Version);
                writer.Write(id);
                writer.Write(cases.Count);
                foreach (CaseFile c in cases) {
                    writer.Write(c.Topic);
                    WriteObservation(writer, c);
                    // Store one original reference observation, never its history.
                    // Closed incidents must not become the reference for a new fault.
                    bool unresolved = c.Baseline != null && !c.Functional;
                    writer.Write(unresolved);
                    if (unresolved) WriteObservation(writer, c.Baseline);
                }
                writer.Flush();
                Require(stream.Length < Limit);
                return stream.ToArray();
            }
        }

        private static List<CaseFile> Decode(byte[] payload)
        {
            Require(payload.Length < Limit);
            using (var stream = new MemoryStream(payload, false))
            using (var reader = new BinaryReader(stream, Utf8)) {
                Require(reader.ReadInt32() == Version);
                string id = reader.ReadString();
                int count = reader.ReadInt32();
                Require(count > 0 && count <= MaxTurns);
                var result = new List<CaseFile>(count);
                for (int i = 0; i < count; i++) {
                    string topic = reader.ReadString();
                    Require(Triage.Labels.ContainsKey(topic));
                    CaseFile c = ReadObservation(reader, id, topic);
                    byte hasBaseline = reader.ReadByte();
                    Require(hasBaseline <= 1);
                    if (hasBaseline == 1) c.Baseline = ReadObservation(reader, id, topic);
                    result.Add(c);
                }
                Require(stream.Position == stream.Length);
                CheckPractice(result);
                return result;
            }
        }

        // Two separate DPAPI scopes also bind a roaming user profile to this
        // Windows installation. No machine name, SID or key is written by the app.
        private static byte[] Protect(byte[] bytes, bool saving)
        {
            byte[] local = Encoding.ASCII.GetBytes("KernAid.KAC1.local");
            byte[] user = Encoding.ASCII.GetBytes("KernAid.KAC1.user");
            byte[] inner = null;
            try {
                if (saving) {
                    inner = ProtectedData.Protect(bytes, local, DataProtectionScope.LocalMachine);
                    return ProtectedData.Protect(inner, user, DataProtectionScope.CurrentUser);
                }
                inner = ProtectedData.Unprotect(bytes, user, DataProtectionScope.CurrentUser);
                return ProtectedData.Unprotect(inner, local, DataProtectionScope.LocalMachine);
            } catch (CryptographicException ex) {
                throw new InvalidDataException("Protezione della pratica non disponibile. Controlla il file, l'utente e il PC di origine.", ex);
            } finally {
                if (inner != null) Array.Clear(inner, 0, inner.Length);
                Array.Clear(bytes, 0, bytes.Length);
            }
        }

        private static string LocalFile(string path)
        {
            Require(!String.IsNullOrEmpty(path) && Regex.IsMatch(path, @"\A[A-Za-z]:\\") &&
                path.IndexOf(':', 2) < 0 && Path.GetExtension(path).Equals(".kac", StringComparison.OrdinalIgnoreCase));
            string full = Path.GetFullPath(path);
            DriveType drive = new DriveInfo(Path.GetPathRoot(full)).DriveType;
            Require(drive == DriveType.Fixed || drive == DriveType.Removable);
            Require(!Regex.IsMatch(Path.GetFileName(full), @"\A(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]) *\.", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant));
            for (var dir = new DirectoryInfo(Path.GetDirectoryName(full)); dir != null; dir = dir.Parent)
                Require(dir.Exists && (dir.Attributes & FileAttributes.ReparsePoint) == 0);
            return full;
        }

        public static void Save(string path, IList<CaseFile> cases)
        {
            string full = LocalFile(path);
            byte[] data = Protect(Encode(cases), true);
            Require(data.Length > 0 && data.Length <= Limit);
            using (var file = new FileStream(full, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough))
            using (var writer = new BinaryWriter(file, Utf8, true))
            using (var reader = new BinaryReader(file, Utf8, true)) {
                writer.Write(Version);
                writer.Write(data.Length);
                writer.Write(data);
                writer.Flush();
                file.Flush(true);
                file.Position = 0;
                Require(reader.ReadInt32() == Version && reader.ReadInt32() == data.Length &&
                    reader.ReadBytes(data.Length).SequenceEqual(data) && file.Position == file.Length);
            }
        }

        public static List<CaseFile> Load(string path)
        {
            string full = LocalFile(path);
            Require((File.GetAttributes(full) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0);
            byte[] data;
            using (var file = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var reader = new BinaryReader(file)) {
                Require(file.Length > 8 && file.Length <= Limit + 8 && reader.ReadInt32() == Version);
                int length = reader.ReadInt32();
                Require(length == file.Length - 8);
                data = reader.ReadBytes(length);
                Require(data.Length == length);
            }
            byte[] bytes = Protect(data, false);
            try { return Decode(bytes); }
            finally { Array.Clear(bytes, 0, bytes.Length); }
        }

        private static string Next(string topic)
        {
            switch (topic) {
                case "network": return "Apri il servizio che prima era irraggiungibile e verifica che continui a funzionare.";
                case "drivers": return "Ripeti sullo stesso dispositivo l'operazione che dava errore.";
                case "performance": return "Ripeti il lavoro che rallentava il PC nelle stesse condizioni e confronta i tempi.";
                case "print": return "Verifica con una pagina di prova sulla stampante interessata.";
                case "audio": return "Prova di nuovo la riproduzione o la registrazione sul dispositivo interessato.";
                default: return "Ripeti l'operazione che mostrava il problema e annota l'esito.";
            }
        }

        private static string Title(string id)
        {
            string title;
            if (Workers.Titles.TryGetValue(id, out title)) return title;
            switch (id) {
                case "physical": return "Stato dei dischi fisici";
                case "reliability": return "Cronologia affidabilità";
                default: throw new InvalidDataException();
            }
        }

        private static string Summary(CaseFile c, Evidence e)
        {
            if (!e.Comparable) return Title(e.Id) + " · dati incompleti o non disponibili.";
            string key = "", label = "";
            switch (e.Id) {
                case "network":
                    switch (Triage.NetworkStatus(e)) {
                        case Triage.NetworkState.Absent: return "Nessuna scheda di rete rilevata.";
                        case Triage.NetworkState.Inactive: return "Nessun collegamento di rete attivo.";
                        case Triage.NetworkState.NoAddress: return "Collegamento attivo senza un indirizzo IP utilizzabile.";
                        case Triage.NetworkState.NoGateway: return "Manca l'indirizzo del gateway per raggiungere altre reti.";
                        case Triage.NetworkState.NoDns: return "Manca il server DNS per risolvere i nomi dei siti.";
                        case Triage.NetworkState.Split: return "Configurazione di rete distribuita tra più schede.";
                        case Triage.NetworkState.Configured: return "Configurazione di rete presente su almeno una scheda.";
                        default: return "Configurazione di rete da verificare.";
                    }
                case "devices": key = "faults"; label = "Dispositivi con errore"; break;
                case "drivers": key = "drivers"; label = "Driver rilevati"; break;
                case "driver_online": case "driver_cache": key = "offers"; label = "Proposte di aggiornamento driver"; break;
                case "events": key = "critical"; label = "Eventi critici negli ultimi sette giorni"; break;
                case "antivirus":
                    var reading=Collectors.AntivirusReading(c);
                    return reading!=null ? reading.Summary : Collectors.AntivirusSummary(-1);
                case "reliability": key = "app_hangs"; label = "Blocchi di applicazioni registrati"; break;
                case "boot_history": key = "bugchecks"; label = "Arresti con controllo errori registrati"; break;
                case "physical": key = "unhealthy"; label = "Dischi con stato critico segnalato"; break;
                case "updates": key = "failed"; label = "Aggiornamenti non riusciti negli ultimi 30 giorni"; break;
                case "storage": key = "low"; label = "Volumi con poco spazio"; break;
                case "services": key = "auto_stopped"; label = "Servizi automatici fermi"; break;
                case "sound": key = "faults"; label = "Dispositivi audio con anomalie"; break;
                case "printing": key = "jobs"; label = "Lavori in coda di stampa"; break;
                case "performance":
                    string cpu = c.Fact(e.Id, "cpu_pct"), ram = c.Fact(e.Id, "ram_used_pct");
                    if (cpu != "" && ram != "") return "Uso medio del processore " + cpu + "% e della memoria " + ram + "%.";
                    break;
                case "system": key = "build"; label = "Versione Windows, build"; break;
            }
            string value = c.Fact(e.Id, key);
            return value == "" ? Title(e.Id) + " · misura non disponibile." : label + " · " + value + ".";
        }

        private static string Overview(CaseFile c)
        {
            string[] ids;
            switch (c.Topic) {
                case "network": ids = new[] { "network" }; break;
                case "drivers": ids = new[] { "devices", "driver_online", "driver_cache" }; break;
                case "performance": ids = new[] { "performance", "storage" }; break;
                case "crashes": case "boot": ids = new[] { "events", "boot_history", "reliability", "storage" }; break;
                case "updates": ids = new[] { "updates" }; break;
                case "protection": ids = new[] { "antivirus" }; break;
                case "storage": case "data": ids = new[] { "storage", "physical" }; break;
                default: ids = c.SystemIntegrity ? new[] { "system", "storage", "physical" } :
                    new[] { "devices", "services", "events" }; break;
            }
            string result = String.Join(" ", ids.Select(c.Find).Where(e => e != null).Select(e => Summary(c, e)));
            return result == "" ? "Nessuna misura sintetica disponibile per questo controllo." : result;
        }

        private static void Observation(StringBuilder text, CaseFile c, bool customer)
        {
            List<Evidence> measures = Measures(c);
            text.AppendLine(Overview(c));
            if (!customer) foreach (Evidence e in measures)
                text.AppendLine("  " + Title(e.Id) + " [" + e.Status + "] " + e.SafeFacts);
        }

        private static string Date(CaseFile c)
        {
            return c.ObservedUtc.ToString("dd/MM/yyyy HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
        }

        internal static string Receipt(string state)
        {
            switch (state) {
                case "Applied": return "Modifica applicata.";
                case "Restored": return "Stato precedente ripristinato.";
                case "StopObserved1061": return "Il processo si è chiuso regolarmente e il servizio è fermo. Windows non ha confermato il comando di arresto (1061).";
                case "Conflict": return "Conflitto. Verificare lo stato prima di proseguire.";
                case "Pending": return "Operazione in sospeso. Controllare il registro di ripristino.";
                case "Failed": return "Operazione non riuscita. Controllare il registro di ripristino.";
                default: return "";
            }
        }

        public static string Report(IList<CaseFile> cases, bool customer)
        {
            string id = CheckPractice(cases);
            var text = new StringBuilder();
            text.AppendLine(customer ? "KernAid | Riepilogo per il cliente" : "KernAid | Rapporto tecnico");
            if (!customer) text.AppendLine("Pratica " + id);
            for (int i = 0; i < cases.Count; i++) {
                CaseFile c = cases[i];
                var heading = c.SystemIntegrity ? BenchPolicy.IntegrityTitle : Triage.Labels[c.Topic];
                text.AppendLine().AppendLine((i + 1).ToString(CultureInfo.InvariantCulture) + ". " + heading + " | " + Date(c));
                if (c.Topic == "drivers" && Scope(c) != "") text.AppendLine("Classe richiesta · " + DriverClasses.Label(c.Scope));
                if (c.Baseline != null) {
                    text.AppendLine("Riferimento storico del " + Date(c.Baseline));
                    Observation(text, c.Baseline, customer);
                    text.AppendLine("Controllo del " + Date(c));
                }
                Observation(text, c, customer);
                if(c.CopiedFiles>0 && !c.Archived)
                    text.AppendLine("Copia verificata con SHA-256 · "+c.CopiedFiles+" file nella selezione. Originali conservati.");
                if(c.ApplicationExport && !c.Archived)
                    text.AppendLine(c.RestoreConfirmed ? "Ripristino dell’esportazione verificato dal tecnico." :
                        "Prova di ripristino dell’applicazione ancora necessaria.");
                string receipt = Receipt(c.Receipt);
                if (!customer && !c.Archived && receipt != "") text.AppendLine("Manutenzione locale · " + receipt);
                if (!customer && !c.Archived && c.ExecutionLog!="") text.AppendLine(c.ExecutionLog);
                if (c.Archived) text.AppendLine("Misure storiche. Occorre ripetere il controllo.");
                else if (!c.Verified) text.AppendLine("Risoluzione da verificare.");
                else if (i == cases.Count - 1 && c.Functional) text.AppendLine("Controllo tecnico superato. Funzionamento confermato dall'operatore.");
                else text.AppendLine("Controllo tecnico superato. Prova di funzionamento da confermare.");
            }
            CaseFile last = cases[cases.Count - 1];
            if (last.Archived || !last.Verified || !last.Functional)
                text.AppendLine().AppendLine("Prossima verifica").AppendLine(last.SystemIntegrity ?
                    "Controlla l’esito di Manutenzione e riprova il sintomo segnalato prima di chiudere la pratica." : Next(last.Topic));
            return text.ToString();
        }
    }
}
