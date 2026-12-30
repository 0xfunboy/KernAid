using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Management;
using System.Text;

namespace KernAid.Portable
{
    // Collectors run in the existing unelevated, time-limited worker.
    // No serials, SMART commands, event messages, product or user names.
    internal static class ExtraCollectors
    {
        private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
        private const int DiskLimit = 64, RecordLimit = 4096, Days = 7;

        private static EnumerationOptions Options()
        {
            return new EnumerationOptions {
                Rewindable = false, ReturnImmediately = true, BlockSize = 16, Timeout = TimeSpan.FromSeconds(3)
            };
        }

        private static bool Query(string scope, string query, int limit, Action<ManagementObject> read)
        {
            try
            {
                using (var search = new ManagementObjectSearcher(scope, query, Options()))
                using (var rows = search.Get())
                {
                    int count = 0;
                    foreach (ManagementObject row in rows)
                    using (row)
                    {
                        if (++count > limit) return false;
                        read(row);
                    }
                    return true;
                }
            }
            catch (Exception) { return false; }
        }

        private static string Count(int value, bool complete)
        {
            // Positive partial results are lower bounds. Never publish a false zero.
            return value > 0 || complete ? value.ToString(Inv) : "nd";
        }

        internal sealed class SoundDevice
        {
            public uint? Code;
            public string Status;
        }

        public static Evidence Sound()
        {
            var sample = new List<SoundDevice>();
            bool complete = Query(@"root\cimv2",
                "SELECT ConfigManagerErrorCode, Status FROM Win32_SoundDevice", 128,
                row => sample.Add(new SoundDevice {
                    Code = row["ConfigManagerErrorCode"] as uint?, Status = row["Status"] as string
                }));
            return AssessSound(sample, complete);
        }

        internal static Evidence AssessSound(IList<SoundDevice> sample, bool enumerated)
        {
            if (sample.Count == 0) return Evidence.Missing("sound", enumerated ?
                "Windows non ha elencato dispositivi audio. Verifica anche le periferiche e i driver." :
                "Windows non ha fornito lo stato dei dispositivi audio.");
            int faults=0, disabled=0, missing=0, errors=0, unknown=0;
            bool codesKnown=enumerated, statesKnown=enumerated;
            var details = new StringBuilder();
            foreach (var row in sample) {
                bool known = row.Code.HasValue && row.Code.Value <= 57;
                bool ok = String.Equals(row.Status,"OK",StringComparison.OrdinalIgnoreCase);
                bool error = String.Equals(row.Status,"Error",StringComparison.OrdinalIgnoreCase) ||
                    String.Equals(row.Status,"Degraded",StringComparison.OrdinalIgnoreCase) ||
                    String.Equals(row.Status,"Pred Fail",StringComparison.OrdinalIgnoreCase) ||
                    String.Equals(row.Status,"NonRecover",StringComparison.OrdinalIgnoreCase) ||
                    String.Equals(row.Status,"No Contact",StringComparison.OrdinalIgnoreCase) ||
                    String.Equals(row.Status,"Lost Comm",StringComparison.OrdinalIgnoreCase) ||
                    String.Equals(row.Status,"Stressed",StringComparison.OrdinalIgnoreCase);
                if (!known) codesKnown=false;
                if (!ok && !error) statesKnown=false;
                if (!known || (!ok && !error)) unknown++;
                if (error) errors++;
                if (known && row.Code!=0 || error) faults++;
                if (row.Code==22) disabled++;
                if (row.Code==28) missing++;
                details.Append("Dispositivo audio  ·  ").Append(ok ? "Stato OK" : error ? "Stato anomalo" : "Stato non confermato")
                    .Append("  ·  ").Append(!known ? "Codice non disponibile" :
                        row.Code==22 ? "Disabilitato (22)" : row.Code==28 ? "Driver mancante (28)" :
                        "Codice Windows " + row.Code.Value.ToString(Inv)).AppendLine();
            }
            bool complete = codesKnown && statesKnown;
            if (!complete) details.AppendLine("Dati incompleti. I conteggi positivi sono valori minimi.");
            details.Append("Una disabilitazione può essere intenzionale. La rilevazione non prova la riproduzione o la registrazione.");
            string facts = "devices="+sample.Count.ToString(Inv)+" faults="+Count(faults,complete)+
                " disabled="+Count(disabled,codesKnown)+" missing_driver="+Count(missing,codesKnown)+
                " status_errors="+Count(errors,statesKnown)+" unknown="+Count(unknown,enumerated)+
                " complete="+(complete?"1":"0");
            string summary = faults>0 ? "Dispositivi audio da verificare  ·  "+(complete?"":"almeno ")+faults.ToString(Inv) :
                complete ? "Nessun errore segnalato per i dispositivi audio rilevati." :
                "Dati audio incompleti. Verifica le periferiche in Gestione dispositivi.";
            return new Evidence("sound",faults>0?"warning":complete?"ok":"info",summary,details.ToString(),facts);
        }

        internal sealed class PrintCounters
        {
            public uint? Jobs, Spooling, Errors, NotReady, OutOfPaper;
        }

        public static Evidence Printing()
        {
            // Read only the aggregate counters of the local spooler. No printer
            // enumeration, remote printer connections, document or queue names.
            var rows = new List<PrintCounters>();
            bool complete = Query(@"root\cimv2",
                "SELECT Jobs, JobsSpooling, JobErrors, NotReadyErrors, OutOfPaperErrors "+
                "FROM Win32_PerfRawData_Spooler_PrintQueue WHERE Name = '_Total'",1,
                row => rows.Add(new PrintCounters {
                    Jobs=row["Jobs"] as uint?, Spooling=row["JobsSpooling"] as uint?,
                    Errors=row["JobErrors"] as uint?, NotReady=row["NotReadyErrors"] as uint?,
                    OutOfPaper=row["OutOfPaperErrors"] as uint?
                }));
            return AssessPrinting(rows,complete);
        }

        private static string Metric(uint? value)
        {
            return value.HasValue ? value.Value.ToString(Inv) : "nd";
        }

        internal static Evidence AssessPrinting(IList<PrintCounters> rows,bool enumerated)
        {
            if (!enumerated || rows.Count!=1 || !rows[0].Jobs.HasValue)
                return Evidence.Missing("printing","Totale della coda di stampa non disponibile. Controlla lo stato dello spooler.");
            var q=rows[0];
            bool complete=q.Spooling.HasValue && q.Errors.HasValue && q.NotReady.HasValue && q.OutOfPaper.HasValue;
            string facts="jobs="+Metric(q.Jobs)+" spooling="+Metric(q.Spooling)+" job_errors="+Metric(q.Errors)+
                " not_ready_errors="+Metric(q.NotReady)+" paper_errors="+Metric(q.OutOfPaper)+" complete="+(complete?"1":"0");
            string summary="Lavori in coda  ·  "+Metric(q.Jobs)+(complete?"":"  ·  contatori parziali");
            string details="Totale dello spooler locale  ·  "+Metric(q.Jobs)+" in coda  ·  "+Metric(q.Spooling)+" in acquisizione."+
                "\r\n\r\nErrori cumulativi dall’ultimo riavvio dei contatori"+
                "\r\nLavori  ·  "+Metric(q.Errors)+"\r\nStampante non pronta  ·  "+Metric(q.NotReady)+
                "\r\nCarta esaurita  ·  "+Metric(q.OutOfPaper)+(complete?"":"\r\nnd indica un dato non disponibile.")+
                "\r\n\r\nUna sola lettura non dimostra un blocco. Gli errori passati possono essere già risolti. "+
                "Verifica con una pagina di prova prima di chiudere il caso.";
            return new Evidence("printing","info",summary,details,facts);
        }

        internal sealed class Disk
        {
            public string Id;
            public ushort? Health, Media;
            public ulong? Size;
            public Counter Metrics;
        }

        internal sealed class Counter
        {
            public string Id;
            public ulong? Reads, Writes;
            public byte? Temperature, Wear;
        }

        private static Counter RelatedCounter(ManagementObject disk)
        {
            // A standalone counter could belong to MSFT_Disk instead. Request
            // this specific association and also verify the reported DeviceId.
            try
            {
                Counter found = null;
                using (var related = disk.GetRelated("MSFT_StorageReliabilityCounter",
                    "MSFT_PhysicalDiskToStorageReliabilityCounter", null, null,
                    "StorageReliabilityCounter", "PhysicalDisk", false, Options()))
                {
                    foreach (ManagementBaseObject row in related)
                    using (row)
                    {
                        if (found != null) return null;
                        found = new Counter {
                            Id = row["DeviceId"] as string,
                            Reads = row["ReadErrorsUncorrected"] as ulong?,
                            Writes = row["WriteErrorsUncorrected"] as ulong?,
                            Temperature = row["Temperature"] as byte?, Wear = row["Wear"] as byte?
                        };
                    }
                }
                return found;
            }
            catch (Exception) { return null; } // Unsupported or unavailable without elevation.
        }

        public static Evidence Physical()
        {
            var sample = new List<Disk>();
            bool complete = Query(@"root\Microsoft\Windows\Storage",
                "SELECT ObjectId, DeviceId, HealthStatus, MediaType, Size FROM MSFT_PhysicalDisk", DiskLimit,
                row => sample.Add(new Disk {
                    Id = row["DeviceId"] as string, Health = row["HealthStatus"] as ushort?,
                    Media = row["MediaType"] as ushort?, Size = row["Size"] as ulong?,
                    Metrics = RelatedCounter(row)
                }));
            return AssessDisks(sample, complete);
        }

        internal static Evidence AssessDisks(IList<Disk> sample, bool enumerated)
        {
            if (sample.Count == 0) return Evidence.Missing("physical", "Windows non ha restituito lo stato dei supporti.");
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Disk d in sample)
                if (String.IsNullOrWhiteSpace(d.Id) || d.Id.Length > 512 || d.Id.Any(Char.IsControl) ||
                    d.Id != d.Id.Trim() || !ids.Add(d.Id))
                    return Evidence.Missing("physical", "Impossibile distinguere con certezza i supporti fisici.");

            var details = new StringBuilder();
            int warning = 0, unhealthy = 0, unknown = 0, counters = 0, errors = 0, temp = -1, wear = -1;
            int wearSamples = 0;
            foreach (Disk d in sample)
            {
                string state;
                if (d.Health == 0) state = "nessun avviso di Windows";
                else if (d.Health == 1) { warning++; state = "avviso di Windows"; }
                else if (d.Health == 2) { unhealthy++; state = "stato critico segnalato da Windows"; }
                else { unknown++; state = "stato sconosciuto"; }
                uint numeric;
                string label = d.Media == 3 ? "HDD" : d.Media == 4 ? "SSD" : "Supporto";
                if (UInt32.TryParse(d.Id, NumberStyles.None, Inv, out numeric) && numeric.ToString(Inv) == d.Id)
                    label += "  ·  ID fisico " + numeric.ToString(Inv);
                if (d.Size > 0) label += "  ·  " + (d.Size.Value / 1073741824d).ToString("N1", CultureInfo.GetCultureInfo("it-IT")) + " GiB";
                details.Append(label).Append("  ·  ").AppendLine(state);
                Counter c = d.Metrics;
                if (c == null || !String.Equals(d.Id, c.Id, StringComparison.OrdinalIgnoreCase))
                {
                    details.AppendLine("   Contatori non disponibili per questo supporto.");
                    continue;
                }
                bool reads = c.Reads.HasValue && c.Reads != UInt64.MaxValue;
                bool writes = c.Writes.HasValue && c.Writes != UInt64.MaxValue;
                if (reads && writes) counters++;
                if ((reads && c.Reads > 0) || (writes && c.Writes > 0)) errors++;
                details.Append("   Errori non corretti in lettura  ").Append(reads ? c.Reads.Value.ToString(Inv) : "n.d.")
                    .Append("  ·  in scrittura  ").AppendLine(writes ? c.Writes.Value.ToString(Inv) : "n.d.");
                if (c.Temperature > 0 && c.Temperature < Byte.MaxValue)
                {
                    temp = Math.Max(temp, (int)c.Temperature.Value);
                    details.Append("   Temperatura  ").Append(c.Temperature.Value.ToString(Inv)).AppendLine(" °C");
                }
                if (c.Wear < Byte.MaxValue)
                {
                    wearSamples++;
                    wear = Math.Max(wear, (int)c.Wear.Value);
                    details.Append("   Usura indicata  ").Append(c.Wear.Value.ToString(Inv)).AppendLine("%");
                }
            }
            bool healthKnown = enumerated && unknown == 0;
            bool errorsKnown = enumerated && counters == sample.Count;
            bool complete = healthKnown && errorsKnown;
            bool concern = unhealthy + warning + errors > 0 || wear >= 100;
            if (!complete) details.AppendLine("Rilevamento parziale. Un supporto, il controller o le autorizzazioni possono limitare le letture.");
            details.AppendLine("Gli errori sono cumulativi. Temperatura e usura sono facoltative. I massimi riguardano solo le letture disponibili.");
            details.AppendLine("L’ID fisico non identifica una lettera di unità. Verifica il supporto prima di intervenire.");
            if (concern) details.AppendLine("Proteggi i dati prima di altre prove. Evita riparazioni sul supporto originale.");
            string summary = concern ? "Segnali di rischio sui supporti. Dai priorità alla copia dei dati." :
                complete ? "Windows e i contatori letti non segnalano anomalie sui supporti esaminati." :
                "Stato dei supporti parziale. Mancano dati per escludere problemi.";
            string facts = "disks=" + sample.Count.ToString(Inv) + " health_warning=" + Count(warning, healthKnown) +
                " unhealthy=" + Count(unhealthy, healthKnown) + " health_unknown=" + Count(unknown, enumerated) +
                " counters=" + Count(counters, errorsKnown) + " uncorrected_disks=" + Count(errors, errorsKnown) +
                " max_temp_c=" + (temp < 0 ? "nd" : temp.ToString(Inv)) +
                " max_wear_pct=" + (wear < 0 ? "nd" : Count(wear, enumerated && wearSamples == sample.Count)) +
                " complete=" + (complete ? "1" : "0");
            return new Evidence("physical", concern ? "warning" : complete ? "ok" : "info", summary,
                details.ToString().TrimEnd(), facts);
        }

        internal sealed class Record
        {
            public string Log, Source;
            public uint? Number, Identifier;
            public DateTime? Utc;
        }

        public static Evidence Reliability()
        {
            var now = DateTime.UtcNow;
            var rows = new List<Record>();
            string query = "SELECT Logfile, SourceName, RecordNumber, EventIdentifier, TimeGenerated " +
                "FROM Win32_ReliabilityRecords WHERE TimeGenerated >= '" +
                ManagementDateTimeConverter.ToDmtfDateTime(now.AddDays(-Days)) + "' AND TimeGenerated <= '" +
                ManagementDateTimeConverter.ToDmtfDateTime(now) + "'";
            bool complete = Query(@"root\cimv2", query, RecordLimit, row => {
                var record = new Record {
                    Log = row["Logfile"] as string, Source = row["SourceName"] as string,
                    Number = row["RecordNumber"] as uint?, Identifier = row["EventIdentifier"] as uint?
                };
                string date = row["TimeGenerated"] as string;
                if (date != null && date.Length == 25 && date.IndexOf('*') < 0)
                    record.Utc = ManagementDateTimeConverter.ToDateTime(date).ToUniversalTime();
                rows.Add(record);
            });
            return AssessRecords(rows, complete, now);
        }

        // Never classify by number alone. An event identifier is source-specific.
        private static int Category(Record r)
        {
            const StringComparison cmp = StringComparison.OrdinalIgnoreCase;
            if (r.Log.Equals("Application", cmp))
            {
                if (r.Identifier == 1000 && r.Source.Equals("Application Error", cmp)) return 0;
                if (r.Identifier == 1002 && r.Source.Equals("Application Hang", cmp)) return 1;
            }
            if (r.Log.Equals("System", cmp))
            {
                if (r.Identifier == 6008 && r.Source.Equals("EventLog", cmp)) return 2;
                if (r.Identifier == 20 && r.Source.Equals("Microsoft-Windows-WindowsUpdateClient", cmp)) return 3;
            }
            return 4;
        }

        internal static Evidence AssessRecords(IList<Record> rows, bool complete, DateTime now)
        {
            var valid = new List<Record>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Record r in rows)
            {
                if (!r.Utc.HasValue || r.Utc.Value.Kind != DateTimeKind.Utc || r.Utc < now.AddDays(-Days) || r.Utc > now ||
                    !r.Number.HasValue || !r.Identifier.HasValue || String.IsNullOrWhiteSpace(r.Log) ||
                    String.IsNullOrWhiteSpace(r.Source) || r.Log.Length > 256 || r.Source.Length > 256 ||
                    r.Log.Any(Char.IsControl) || r.Source.Any(Char.IsControl) ||
                    !seen.Add(r.Log + "\0" + r.Number.Value.ToString(Inv) + "\0" + r.Utc.Value.Ticks.ToString(Inv)))
                {
                    complete = false;
                    continue;
                }
                valid.Add(r);
            }
            if (valid.Count == 0) return Evidence.Missing("reliability",
                "Nessun dato di affidabilità leggibile negli ultimi sette giorni. La cronologia può essere vuota o disattivata.");

            string[] labels = { "Errori applicazione", "Applicazioni bloccate", "Arresti imprevisti", "Aggiornamenti non riusciti", "Altre registrazioni" };
            string[] names = { "app_errors", "app_hangs", "unexpected_shutdown", "failed_updates", "other" };
            var counts = new int[names.Length];
            var recent = new StringBuilder();
            int shown = 0;
            foreach (Record r in valid.OrderByDescending(row => row.Utc))
            {
                int category = Category(r);
                counts[category]++;
                if (category < 4 && ++shown <= 10)
                    recent.Append(r.Utc.Value.ToLocalTime().ToString("dd/MM/yyyy HH:mm", Inv)).Append("  ·  ").AppendLine(labels[category]);
            }
            var facts = new StringBuilder("days=").Append(Days.ToString(Inv)).Append(" records=").Append(valid.Count.ToString(Inv));
            var details = new StringBuilder("Cronologia affidabilità di Windows degli ultimi sette giorni.\n");
            if (!complete) details.AppendLine("Campione incompleto. I conteggi indicano soltanto le registrazioni lette.");
            for (int i = 0; i < names.Length; i++)
            {
                facts.Append(' ').Append(names[i]).Append('=').Append(Count(counts[i], complete));
                details.Append(labels[i]).Append("  ").AppendLine(!complete && counts[i] == 0 ? "n.d." : counts[i].ToString(Inv));
            }
            facts.Append(" complete=").Append(complete ? "1" : "0");
            if (recent.Length > 0) details.AppendLine().AppendLine("Segnalazioni più recenti, ora locale").Append(recent);
            details.Append("Sono voci di cronologia. Confronta gli orari con il sintomo e gli eventi di Windows prima di attribuire una causa.");
            string summary = complete ? "Cronologia affidabilità negli ultimi sette giorni. " : "Cronologia affidabilità parziale. ";
            summary += "Registrazioni lette · " + valid.Count.ToString(Inv) + ".";
            return new Evidence("reliability", shown > 0 ? "warning" : "info", summary, details.ToString(), facts.ToString());
        }
    }
}
