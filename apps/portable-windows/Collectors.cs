using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace KernAid.Portable
{
    // The host runs one collector per disposable child with a wall-clock limit.
    // Details stay local. Only literals and typed counters enter SafeFacts.
    internal static class Collectors
    {
        private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
        private static readonly CultureInfo It = CultureInfo.GetCultureInfo("it-IT");
        private const long GiB = 1073741824L;

        public static Evidence Run(string id)
        {
            try
            {
                switch (id)
                {
                    case "system": return SystemInfo();
                    case "devices": return Devices();
                    case "drivers": return Drivers();
                    case "updates": return Updates();
                    case "network": return Network();
                    case "events": return Events();
                    case "storage": return Storage();
                    case "performance": return Performance();
                    case "services": return Services();
                    default: return new Evidence("unknown", "error", "Controllo non disponibile.", "", "unsupported");
                }
            }
            catch (Exception)
            {
                // Exception messages can contain usernames, paths and device data.
                return new Evidence(id, "unknown", "Dati non disponibili.",
                    "Windows non ha restituito dati sufficienti. Verifica le autorizzazioni e riprova.", "unavailable");
            }
        }

        // The extra row distinguishes a complete inventory from a bounded sample.
        private static bool Query(string select, int limit, Action<ManagementBaseObject> read)
        {
            var options = new EnumerationOptions {
                Rewindable = false, ReturnImmediately = true, BlockSize = 32, Timeout = TimeSpan.FromSeconds(5)
            };
            using (var search = new ManagementObjectSearcher(@"root\cimv2", select, options))
            using (var result = search.Get())
            {
                int count = 0;
                foreach (ManagementBaseObject row in result)
                using (row)
                {
                    if (++count > limit) return false;
                    read(row);
                }
                return true;
            }
        }

        private static string Local(object value)
        {
            string raw = Convert.ToString(value, Inv);
            if (String.IsNullOrWhiteSpace(raw)) return "n.d.";
            var output = new StringBuilder();
            foreach (char c in raw)
            {
                if (output.Length >= 100) { output.Append('…'); break; }
                if (Char.IsControl(c) || Char.IsWhiteSpace(c)) output.Append(' ');
                else if (Char.GetUnicodeCategory(c) != UnicodeCategory.Format && !Char.IsSurrogate(c)) output.Append(c);
            }
            return output.ToString().Trim();
        }

        private static long Number(object value)
        {
            long n;
            return Int64.TryParse(Convert.ToString(value, Inv), NumberStyles.None, Inv, out n) ? n : -1;
        }

        private static string N(long n) { return n < 0 ? "nd" : n.ToString(Inv); }
        private static string Flag(bool b) { return b ? "1" : "0"; }
        private static string Size(long bytes) { return bytes < 0 ? "n.d." : (bytes / (double)GiB).ToString("N1", It) + " GiB"; }

        private static Evidence SystemInfo()
        {
            var lines = new StringBuilder();
            long ram = -1, uptime = -1, build = -1;
            Query("SELECT Caption, Version, BuildNumber, OSArchitecture, LastBootUpTime, TotalVisibleMemorySize FROM Win32_OperatingSystem", 1, row => {
                lines.AppendLine(Local(row["Caption"]) + "  ·  " + Local(row["OSArchitecture"]));
                build = Number(row["BuildNumber"]);
                if (build > Int32.MaxValue) build = -1;
                lines.AppendLine("Versione " + Local(row["Version"]) + "  ·  Build " + N(build));
                ram = checked(Number(row["TotalVisibleMemorySize"]) * 1024);
                lines.AppendLine("Memoria visibile a Windows  " + Size(ram));
                string boot = row["LastBootUpTime"] as string;
                if (!String.IsNullOrEmpty(boot))
                {
                    DateTime start = ManagementDateTimeConverter.ToDateTime(boot);
                    uptime = (long)(DateTime.UtcNow - start.ToUniversalTime()).TotalHours;
                    lines.AppendLine("Avvio del kernel  " + start.ToString("g", It));
                }
            });
            if (lines.Length == 0) throw new InvalidDataException();
            Query("SELECT Manufacturer, Model FROM Win32_ComputerSystem", 1, row =>
                lines.AppendLine("Computer  " + Local(row["Manufacturer"]) + "  ·  " + Local(row["Model"])));
            Query("SELECT Name, NumberOfCores, NumberOfLogicalProcessors FROM Win32_Processor", 16, row =>
                lines.AppendLine("CPU  " + Local(row["Name"]) + "  ·  " + Local(row["NumberOfCores"]) +
                    " core, " + Local(row["NumberOfLogicalProcessors"]) + " processori logici"));
            int threads = Environment.ProcessorCount;
            return new Evidence("system", "info", Size(ram) + " di RAM visibile, " + threads + " processori logici disponibili.",
                lines.ToString(), "os=windows build=" + N(build) + " os64=" + Flag(Environment.Is64BitOperatingSystem) +
                " logical_cpu=" + N(threads) + " ram_mib=" + (ram < 0 ? "nd" : N(ram / 1048576)) + " uptime_h=" + N(uptime));
        }

        private static string Problem(long code)
        {
            switch (code)
            {
                case 10: return "avvio non riuscito";
                case 12: return "risorse insufficienti";
                case 14: return "riavvio richiesto";
                case 18: return "Windows richiede la reinstallazione del driver";
                case 19: return "configurazione incompleta o danneggiata";
                case 22: return "disabilitato, anche per scelta dell'utente";
                case 28: return "driver assente";
                case 31: return "impossibile caricare il driver";
                case 39: return "driver non caricabile";
                case 43: return "il dispositivo ha segnalato un problema";
                case 52: return "firma non verificabile da Windows";
                default: return "consultare Gestione dispositivi";
            }
        }

        private static Evidence Devices()
        {
            int count = 0, faults = 0, missing = 0, disabled = 0, unknown = 0;
            // Only defined Configuration Manager code slots can become fact names.
            int[] codes = new int[58];
            int other = 0;
            var presentByClass = new DriverClasses();
            var faultsByClass = new DriverClasses();
            var missingByClass = new DriverClasses();
            var lines = new StringBuilder();
            bool complete = Query("SELECT Name, PNPClass, ConfigManagerErrorCode FROM Win32_PnPEntity WHERE Present=True", 2048, row => {
                count++;
                string category = row["PNPClass"] as string;
                presentByClass.Add(category);
                long code = Number(row["ConfigManagerErrorCode"]);
                if (code < 0) { unknown++; return; }
                if (code == 0) return;
                if (code < codes.Length) codes[code]++; else other++;
                if (code == 22) disabled++;
                else { faults++; faultsByClass.Add(category); }
                if (code == 28) { missing++; missingByClass.Add(category); }
                if (faults + disabled <= 100)
                    lines.AppendLine(Local(row["Name"]) + "  ·  " + Local(row["PNPClass"]) +
                        "  ·  Codice " + (code < codes.Length ? N(code) : "n.d.") + " (" + Problem(code) + ")");
            });
            if (!complete) lines.AppendLine("Inventario parziale. Limite di 2048 dispositivi.");
            if (faults + disabled > 100) lines.AppendLine("Sono mostrate le prime 100 segnalazioni.");
            lines.AppendLine("Dispositivi presenti esaminati  " + count + "  ·  Stato non disponibile  " + unknown);
            lines.AppendLine("Disabilitati  " + disabled + "  ·  Driver assenti  " + missing);
            lines.AppendLine(presentByClass.Overview());
            string state = faults > 0 ? "warning" : count == 0 || !complete || unknown > 0 ? "unknown" : disabled > 0 ? "info" : "ok";
            var byCode = new StringBuilder();
            for (int i = 1; i < codes.Length; i++)
                if (codes[i] != 0) byCode.Append(" cm" + N(i) + "=" + N(codes[i]));
            if (other != 0) byCode.Append(" cm_other=" + N(other));
            return new Evidence("devices", state, count == 0 ? "Inventario non disponibile." :
                faults + " problemi rilevati, " + disabled + " dispositivi disabilitati.",
                lines.ToString(), "present=" + N(count) + " faults=" + N(faults) + " disabled=" + N(disabled) +
                " missing_drivers=" + N(missing) + " unknown=" + N(unknown) + " complete=" + Flag(complete && count > 0) + byCode +
                presentByClass.Facts("class") + faultsByClass.Facts("fault") + missingByClass.Facts("missing"));
        }

        private static Evidence Drivers()
        {
            int signed = 0, unsigned = 0, unknown = 0, noVersion = 0;
            var items = new List<string>();
            var byClass = new DriverClasses();
            bool complete = Query("SELECT DeviceName, DeviceClass, DriverProviderName, DriverVersion, DriverDate, IsSigned FROM Win32_PnPSignedDriver", 2048, row => {
                byClass.Add(row["DeviceClass"] as string);
                bool? sign = row["IsSigned"] as bool?;
                if (!sign.HasValue) unknown++;
                else if (sign.Value) signed++;
                else unsigned++;
                DateTime date;
                string raw = row["DriverDate"] as string;
                string stamp = raw != null && raw.Length >= 8 && DateTime.TryParseExact(raw.Substring(0, 8), "yyyyMMdd",
                    Inv, DateTimeStyles.None, out date) ? date.ToString("dd/MM/yyyy", It) : "n.d.";
                string version = Local(row["DriverVersion"]);
                if (version == "n.d.") noVersion++;
                string signature = !sign.HasValue ? "Firma n.d." : sign.Value ? "Firmato" : "Senza firma";
                // Prefix used only for sorting. Keep missing signatures at the top.
                items.Add((sign == false ? "0" : sign == null ? "1" : "2") + Local(row["DeviceClass"]) +
                    "  ·  " + Local(row["DeviceName"]) + "\r\n    " + Local(row["DriverProviderName"]) +
                    "  ·  v. " + version + "  ·  " + stamp + "  ·  " + signature);
            });
            items.Sort(StringComparer.OrdinalIgnoreCase);
            var lines = new StringBuilder();
            lines.AppendLine("Firma secondo Windows. La data del pacchetto da sola non indica se esista un aggiornamento.");
            lines.AppendLine(byClass.Overview());
            lines.AppendLine("Firmati  " + signed + "  ·  Senza firma  " + unsigned + "  ·  Firma n.d.  " + unknown +
                "  ·  Versione n.d.  " + noVersion);
            if (!complete) lines.AppendLine("Campione limitato alle prime 2048 voci.");
            foreach (string item in items)
            {
                if (lines.Length + item.Length > 120000) { lines.AppendLine("Elenco visualizzato parziale."); break; }
                lines.AppendLine().AppendLine(item.Substring(1));
            }
            string state = unsigned > 0 ? "warning" : items.Count == 0 || !complete ? "unknown" : "info";
            return new Evidence("drivers", state, items.Count == 0 ? "Elenco driver non disponibile." :
                items.Count + " voci, " + unsigned + " senza firma dichiarata.", lines.ToString(),
                "drivers=" + N(items.Count) + " signed=" + N(signed) + " unsigned=" + N(unsigned) +
                " signature_unknown=" + N(unknown) + " version_unknown=" + N(noVersion) + " complete=" + Flag(complete && items.Count > 0) +
                byClass.Facts("class"));
        }

        private static bool KeyExists(RegistryKey root, string path)
        {
            using (var key = root.OpenSubKey(path, false)) return key != null;
        }

        // Read only recorded event metadata. Never format messages or enumerate payload properties.
        private static bool History(string channel, string filter, int limit, Action<EventRecord> consume)
        {
            var query = new EventLogQuery(channel, PathType.LogName, filter) { ReverseDirection = true };
            using (var reader = new EventLogReader(query))
            {
                for (int i = 0; i <= limit; i++)
                using (EventRecord record = reader.ReadEvent())
                {
                    if (record == null) return true;
                    if (i == limit) break;
                    consume(record);
                }
                return false;
            }
        }

        private static string TimeOf(EventRecord record)
        {
            return record.TimeCreated.HasValue ? record.TimeCreated.Value.ToString("g", It) : "n.d.";
        }

        private static Evidence Updates()
        {
            var lines = new StringBuilder();
            bool? reboot = null;
            try
            {
                using (var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                    reboot = KeyExists(root, @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") ||
                        KeyExists(root, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
            }
            catch (Exception) { lines.AppendLine("Indicatori di riavvio non leggibili."); }
            if (reboot.HasValue) lines.AppendLine(reboot.Value ? "Riavvio in sospeso per Windows Update o manutenzione." :
                "Nessun riavvio segnalato dai due indicatori di manutenzione.");
            bool? disabled = null;
            try
            {
                Query("SELECT State, StartMode FROM Win32_Service WHERE Name='wuauserv'", 1, row => {
                    lines.AppendLine("Windows Update  " + ServiceState(row));
                    if (row["StartMode"] != null) disabled = (string)row["StartMode"] == "Disabled";
                });
            }
            catch (Exception) { lines.AppendLine("Stato del servizio non disponibile."); }
            int ok = 0, failed = 0;
            bool history = false, complete = false;
            lines.AppendLine("Installazioni registrate negli ultimi 30 giorni (massimo 100).");
            try
            {
                complete = History("System",
                    "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and (EventID=19 or EventID=20) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]",
                    100, record => {
                        if (record.Id == 20) failed++; else ok++;
                        if (ok + failed <= 12) lines.AppendLine(TimeOf(record) + "  ·  " +
                            (record.Id == 20 ? "Installazione fallita" : "Installazione completata"));
                    });
                history = true;
                if (!complete) lines.AppendLine("Cronologia parziale.");
            }
            catch (Exception) { lines.AppendLine("Cronologia non disponibile."); }
            lines.AppendLine("Un tentativo fallito può essere stato risolto in seguito. Nessuna ricerca online eseguita.");
            string state = failed > 0 || reboot == true || disabled == true ? "warning" :
                !history || !disabled.HasValue || !reboot.HasValue ? "unknown" : "info";
            return new Evidence("updates", state, (reboot == true ? "Riavvio richiesto. " : "") +
                (history ? ok + " installazioni riuscite, " + failed + " tentativi falliti nel campione." : "Cronologia non disponibile."),
                lines.ToString(), "reboot=" + (reboot.HasValue ? Flag(reboot.Value) : "nd") +
                " disabled=" + (disabled.HasValue ? Flag(disabled.Value) : "nd") + " history=" + Flag(history) +
                " complete=" + Flag(complete) + " days=30 success=" + (history ? N(ok) : "nd") + " failed=" + (history ? N(failed) : "nd"));
        }

        private static Evidence Events()
        {
            var lines = new StringBuilder();
            int critical = 0, errors = 0, power = 0, whea = 0, crashes = 0, read = 0;
            bool complete = true;
            foreach (string name in new[] { "System", "Application" })
            {
                int shown = 0;
                lines.AppendLine(name + "  ·  Ultimi 7 giorni, fino a 512 errori o eventi critici");
                try
                {
                    bool full = History(name, "*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= 604800000]]]",
                        512, record => {
                            string source = record.ProviderName;
                            if (record.Level == 1) critical++; else errors++;
                            if (source == "Microsoft-Windows-Kernel-Power" && record.Id == 41) power++;
                            if (source == "Microsoft-Windows-WHEA-Logger") whea++;
                            if ((source == "Application Error" && record.Id == 1000) ||
                                (source == "Application Hang" && record.Id == 1002)) crashes++;
                            if (++shown <= 12) lines.AppendLine(TimeOf(record) + "  ·  " +
                                (record.Level == 1 ? "Critico" : "Errore") + "  ·  " + Local(source) + "  ·  ID " + record.Id);
                        });
                    if (!full) { complete = false; lines.AppendLine("Campione parziale."); }
                    read++;
                }
                catch (Exception) { lines.AppendLine("Registro non accessibile."); complete = false; }
            }
            lines.AppendLine("Riavvii anomali  " + power + "  ·  Segnalazioni WHEA  " + whea + "  ·  Errori o blocchi applicativi  " + crashes);
            lines.AppendLine("Un evento Kernel-Power 41 indica un arresto imprevisto. La causa richiede ulteriori verifiche.");
            string state = critical + power + whea > 0 ? "warning" : !complete ? "unknown" : errors > 0 ? "info" : "ok";
            return new Evidence("events", state, read == 0 ? "Registri non disponibili." :
                critical + " eventi critici e " + errors + " errori nel campione di 7 giorni.", lines.ToString(),
                "days=7 logs=" + N(read) + " complete=" + Flag(complete) + " critical=" + N(critical) + " errors=" +
                N(errors) + " unexpected_power=" + N(power) + " whea=" + N(whea) + " app_errors=" + N(crashes));
        }

        private static bool Usable(IPAddress address)
        {
            if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return false;
            if (address.AddressFamily == AddressFamily.InterNetworkV6) return !address.IsIPv6LinkLocal && !address.IsIPv6Multicast;
            byte[] bytes = address.GetAddressBytes();
            return bytes.Length == 4 && !(bytes[0] == 169 && bytes[1] == 254);
        }

        private static Evidence Network()
        {
            int total = 0, active = 0, addressed = 0, gateways = 0, dns = 0, configured = 0, unknown = 0;
            var lines = new StringBuilder();
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                if (total >= 128) { unknown++; break; }
                total++;
                lines.Append(Local(nic.Description) + "  ·  " + nic.NetworkInterfaceType + "  ·  ");
                if (nic.OperationalStatus != OperationalStatus.Up) { lines.AppendLine("non attiva"); continue; }
                active++;
                try
                {
                    IPInterfaceProperties p = nic.GetIPProperties();
                    int v4 = 0, v6 = 0;
                    foreach (UnicastIPAddressInformation a in p.UnicastAddresses)
                    {
                        if (!Usable(a.Address)) continue;
                        if (a.Address.AddressFamily == AddressFamily.InterNetwork) v4++; else v6++;
                    }
                    bool gateway = p.GatewayAddresses.Count > 0, nameserver = p.DnsAddresses.Count > 0;
                    if (v4 + v6 > 0) addressed++;
                    if (gateway) gateways++;
                    if (nameserver) dns++;
                    if (gateway && nameserver && v4 + v6 > 0) configured++;
                    lines.AppendLine("attiva  ·  IPv4 " + v4 + "  ·  IPv6 " + v6 +
                        "  ·  Gateway " + p.GatewayAddresses.Count + "  ·  DNS " + p.DnsAddresses.Count);
                }
                catch (NetworkInformationException) { lines.AppendLine("configurazione non leggibile"); unknown++; }
            }
            lines.AppendLine("Esclusi gli indirizzi locali al collegamento. Nessun pacchetto inviato per provare Internet o DNS.");
            return new Evidence("network", configured > 0 ? "info" : unknown > 0 ? "unknown" : "warning",
                active + " interfacce attive, " + configured + " con indirizzo, gateway e DNS.", lines.ToString(),
                "interfaces=" + N(total) + " up=" + N(active) + " addressed=" + N(addressed) + " gateway=" + N(gateways) +
                " dns=" + N(dns) + " configured=" + N(configured) + " unknown=" + N(unknown));
        }

        private static Evidence Storage()
        {
            string system = Path.GetPathRoot(Environment.SystemDirectory).TrimEnd('\\');
            var lines = new StringBuilder();
            int count = 0, low = 0, unknown = 0;
            long systemFree = -1, percent = -1;
            bool complete = Query("SELECT DeviceID, Size, FreeSpace, FileSystem FROM Win32_LogicalDisk WHERE DriveType=3", 32, row => {
                count++;
                bool isSystem = String.Equals(system, row["DeviceID"] as string, StringComparison.OrdinalIgnoreCase);
                long total = Number(row["Size"]), free = Number(row["FreeSpace"]);
                lines.Append(Local(row["DeviceID"]) + (isSystem ? "  ·  Windows" : "") + "  ·  " + Local(row["FileSystem"]) + "  ·  ");
                if (total <= 0 || free < 0 || free > total) { unknown++; lines.AppendLine("spazio non disponibile"); return; }
                long pct = (long)(100.0 * free / total);
                if (isSystem) { systemFree = free; percent = pct; }
                bool scarce = pct < 10 || (isSystem && free < 10 * GiB);
                if (scarce) low++;
                lines.AppendLine(Size(free) + " liberi su " + Size(total) + " (" + pct + "%)" + (scarce ? "  ·  Spazio ridotto" : ""));
            });
            lines.AppendLine("Soglia di attenzione sotto il 10% libero o 10 GiB per Windows. Lo stato fisico richiede un controllo separato.");
            return new Evidence("storage", low > 0 ? "warning" : !complete || unknown > 0 || percent < 0 ? "unknown" : "ok",
                percent < 0 ? "Spazio del volume Windows non disponibile." : "Windows ha " + Size(systemFree) + " liberi (" + percent + "%).",
                lines.ToString(), "volumes=" + N(count) + " low=" + N(low) + " unknown=" + N(unknown) +
                " system_free_mib=" + (systemFree < 0 ? "nd" : N(systemFree / 1048576)) + " system_free_pct=" + N(percent));
        }

        [DllImport("kernel32.dll")]
        private static extern bool GetSystemTimes(out long idle, out long kernel, out long user);

        private static Evidence Performance()
        {
            long i, k, u, i2, k2, u2, cpu = -1, total = -1, free = -1;
            if (GetSystemTimes(out i, out k, out u))
            {
                Thread.Sleep(750);
                if (GetSystemTimes(out i2, out k2, out u2))
                {
                    long elapsed = k2 - k + u2 - u, idle = i2 - i;
                    if (elapsed > 0 && idle >= 0 && idle <= elapsed) cpu = (long)Math.Round(100.0 * (elapsed - idle) / elapsed);
                }
            }
            Query("SELECT TotalVisibleMemorySize, FreePhysicalMemory FROM Win32_OperatingSystem", 1, row => {
                total = Number(row["TotalVisibleMemorySize"]);
                free = Number(row["FreePhysicalMemory"]);
            });
            long memory = total > 0 && free >= 0 && free <= total ? (long)Math.Round(100.0 * (total - free) / total) : -1;
            string summary = "CPU " + (cpu < 0 ? "n.d." : N(cpu) + "%") + "  ·  RAM in uso " + (memory < 0 ? "n.d." : N(memory) + "%");
            return new Evidence("performance", cpu >= 90 || memory >= 90 ? "warning" : cpu < 0 || memory < 0 ? "unknown" : "info",
                summary, summary + "\r\nRAM disponibile  " + Size(checked(free * 1024)) + " su " + Size(checked(total * 1024)) +
                "\r\nCampione CPU di circa 750 ms. Ripeti il controllo durante il rallentamento. Una singola lettura alta può essere transitoria.",
                "sample_ms=750 cpu_pct=" + N(cpu) + " ram_used_pct=" + N(memory));
        }

        private static string ServiceState(ManagementBaseObject row)
        {
            string mode = row["StartMode"] as string, state = row["State"] as string;
            return (state == "Running" ? "in esecuzione" : state == "Stopped" ? "fermo" : Local(state)) + "  ·  " +
                (mode == "Auto" ? "automatico" : mode == "Manual" ? "manuale" : mode == "Disabled" ? "disabilitato" : Local(mode));
        }

        private static Evidence Services()
        {
            var lines = new StringBuilder();
            int count = 0, running = 0, stoppedAuto = 0, disabled = 0;
            Query("SELECT Name, DisplayName, State, StartMode FROM Win32_Service WHERE Name='EventLog' OR Name='Winmgmt' OR " +
                "Name='RpcSs' OR Name='PlugPlay' OR Name='Dhcp' OR Name='Dnscache' OR Name='WlanSvc' OR Name='wuauserv' OR " +
                "Name='BITS' OR Name='CryptSvc' OR Name='VSS' OR Name='TrustedInstaller'", 12, row => {
                count++;
                string mode = row["StartMode"] as string, state = row["State"] as string;
                if (state == "Running") running++;
                if (mode == "Disabled") disabled++;
                if (mode == "Auto" && state == "Stopped") stoppedAuto++;
                lines.AppendLine(Local(row["DisplayName"]) + " (" + Local(row["Name"]) + ")  ·  " + ServiceState(row));
            });
            lines.AppendLine("I servizi manuali o avviati su richiesta possono essere fermi durante il normale funzionamento.");
            lines.AppendLine("Automatici fermi  " + stoppedAuto + "  ·  Disabilitati  " + disabled);
            return new Evidence("services", stoppedAuto > 0 ? "warning" : count == 0 ? "unknown" : "info",
                running + " in esecuzione su " + count + " servizi di sistema rilevati.", lines.ToString(),
                "selected=" + N(count) + " running=" + N(running) + " disabled=" + N(disabled) + " auto_stopped=" + N(stoppedAuto));
        }
    }
}
