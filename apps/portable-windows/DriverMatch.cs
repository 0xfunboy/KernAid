using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Management;
using System.Text;

namespace KernAid.Portable
{
    // Private, in-memory join. Identifiers are compared as whole strings, never
    // inserted into a query or returned in an Evidence object.
    internal sealed class DriverMatch
    {
        private sealed class Device
        {
            public string Key, Name;
            public string[] Hardware;
            public int Problem, Matched;
        }

        private readonly Dictionary<string, Device> instances = new Dictionary<string, Device>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Device> direct = new Dictionary<string, Device>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Device> compatible = new Dictionary<string, Device>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> versions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        internal bool DevicesComplete = true;
        internal bool DriversComplete = true;

        internal static DriverMatch Read()
        {
            var index = new DriverMatch();
            index.DevicesComplete = Query(
                "SELECT DeviceID, Name, HardwareID, CompatibleID, ConfigManagerErrorCode, Present FROM Win32_PnPEntity WHERE Present=True",
                delegate(ManagementBaseObject row) {
                    if (!true.Equals(row["Present"])) throw new InvalidOperationException();
                    object code = row["ConfigManagerErrorCode"];
                    index.AddDevice((string)row["DeviceID"], (string)row["Name"],
                        (string[])row["HardwareID"], (string[])row["CompatibleID"],
                        code is uint && (uint)code <= 57 ? (int)(uint)code : -1);
                }) && index.DevicesComplete;
            if (index.DevicesComplete)
                index.DriversComplete = Query(
                    "SELECT DeviceID, DeviceName, DriverVersion FROM Win32_PnPSignedDriver",
                    delegate(ManagementBaseObject row) {
                        index.AddDriver((string)row["DeviceID"], (string)row["DeviceName"], (string)row["DriverVersion"]);
                    });
            return index;
        }

        private static bool Query(string select, Action<ManagementBaseObject> read)
        {
            try
            {
                var options = new EnumerationOptions {
                    Rewindable = false, ReturnImmediately = true, BlockSize = 32, Timeout = TimeSpan.FromSeconds(4)
                };
                using (var search = new ManagementObjectSearcher(@"root\cimv2", select, options))
                using (var rows = search.Get())
                {
                    int count = 0;
                    foreach (ManagementBaseObject row in rows)
                    using (row)
                    {
                        if (++count > 4096) return false;
                        read(row);
                    }
                    return count != 0;
                }
            }
            catch (Exception) { return false; }
        }

        private static bool Valid(string key)
        {
            return key != null && key.Length <= 512 && !String.IsNullOrWhiteSpace(key) &&
                key == key.Trim() && !key.Any(c => Char.IsControl(c) || Char.IsSurrogate(c));
        }

        internal void AddDevice(string key, string name, string[] hardware, string[] alternatives, int problem = -1)
        {
            if (!Valid(key) || instances.ContainsKey(key)) { DevicesComplete = false; return; }
            var device = new Device { Key = key, Name = DriverOffers.Local(name, 100, key),
                Hardware = hardware ?? new string[0], Problem = problem >= 0 && problem <= 57 ? problem : -1 };
            instances.Add(key, device);
            Add(direct, hardware, device);
            Add(compatible, alternatives, device);
        }

        private void Add(Dictionary<string, Device> records, string[] ids, Device device)
        {
            if (ids == null) return; // Windows permits a device to have no listed IDs of a given kind.
            if (ids.Length > 128) { DevicesComplete = false; return; }
            foreach (string id in ids)
            {
                if (!Valid(id)) { DevicesComplete = false; return; }
                Device previous;
                if (!records.TryGetValue(id, out previous)) records.Add(id, device);
                else if (previous != null && !String.Equals(previous.Key, device.Key, StringComparison.OrdinalIgnoreCase))
                    records[id] = null; // More than one device. Never choose the first.
            }
        }

        internal void AddDriver(string key, string name, string version)
        {
            if (!Valid(key)) return;
            string display = DriverOffers.Local(name, 100, key);
            string value = DriverOffers.Local(version, 48, key);
            Version number;
            string driver = value == version && Version.TryParse(value, out number)
                ? display + "  ·  Versione " + value : null;
            string previous;
            if (versions.TryGetValue(key, out previous) && previous != driver) driver = null;
            versions[key] = driver;
        }

        private int exact, possible, ambiguous, missing, unknown, installed;
        private int faulted, healthy, disabled, unverified;

        internal void BeginCatalog()
        {
            exact = possible = ambiguous = missing = unknown = installed = 0;
            faulted = healthy = disabled = unverified = 0;
            foreach (Device d in instances.Values) d.Matched = 0;
        }

        private static bool Fault(Device d) { return d.Problem > 0 && d.Problem != 22; }

        private bool Complete
        {
            get { return DevicesComplete && DriversComplete && instances.Count > 0 &&
                instances.Count <= 4096 && instances.Values.All(d => d.Problem >= 0); }
        }

        private static string Status(Device d)
        {
            if (d.Problem < 0) return "Stato della periferica non verificato.";
            if (d.Problem == 0) return "Nessun errore PnP segnalato per questa periferica.";
            return "Codice " + d.Problem.ToString(CultureInfo.InvariantCulture) + " · " + Collectors.Problem(d.Problem) + ".";
        }

        // Keep the offer counts separate from the number of affected devices.
        // Multiple offers can point to the same instance and none may be suitable.
        internal string Findings(bool partial)
        {
            var text = new StringBuilder();
            if (!Complete) text.AppendLine("Dati PnP o inventario driver incompleti. Il confronto non può confermare un ripristino.");
            if (!DevicesComplete) return text.ToString();
            int count = 0;
            foreach (var device in instances.Values.Where(Fault))
            {
                if (++count > 20) continue;
                text.AppendLine().Append(device.Name).Append("  ·  ").AppendLine(Status(device));
                string driver;
                text.AppendLine(DriversComplete && versions.TryGetValue(device.Key, out driver) && driver != null
                    ? "   Driver installato  " + driver : "   Versione installata non verificabile.");
                if (device.Matched > 0) text.Append("   Offerte dirette per questa istanza · ").AppendLine(device.Matched.ToString(CultureInfo.InvariantCulture));
                else text.AppendLine(partial ? "   Nessuna offerta diretta tra i risultati parziali." :
                    "   Nessuna offerta diretta per questa istanza tra quelle esaminate.");
            }
            if (count > 20) text.AppendLine("Sono mostrate le prime 20 periferiche in errore.");
            return text.ToString();
        }

        internal string Summary()
        {
            if (!Complete || !instances.Values.Any(Fault)) return "";
            return " Offerte dirette su periferiche in errore · " + faulted.ToString(CultureInfo.InvariantCulture) +
                ". Su periferiche senza errore PnP · " + healthy.ToString(CultureInfo.InvariantCulture) + ".";
        }

        // The signed driver inventory is a local reading, independent of
        // the WUA catalog, which can be unavailable or explicitly partial.
        internal Evidence Inventory()
        {
            if(!Complete)return Evidence.Missing("pnp","Identità PnP o versioni dei driver incomplete.");
            int errors=instances.Values.Count(Fault), disabled=instances.Values.Count(d=>d.Problem==22);
            var facts=String.Format(CultureInfo.InvariantCulture,
                "pnp_complete=1 pnp_present={0} pnp_faults={1} pnp_disabled={2}",instances.Count,errors,disabled);
            return new Evidence("pnp",errors>0?"warning":"info",
                instances.Count+" dispositivi confrontabili, "+errors+" in errore e "+disabled+" disabilitati.",
                "Inventario locale delle istanze presenti e dei driver. Il confronto non usa il catalogo di Windows Update.",
                facts){LocalState=Snapshot()};
        }

        internal string Snapshot()
        {
            if (!Complete) return "";
            return DriverDiagnosis.Encode(instances.Values.Select(d =>
                new DriverDiagnosis.Row(d.Key, d.Hardware, d.Problem, versions.ContainsKey(d.Key) && versions[d.Key] != null)));
        }

        internal string Describe(string id)
        {
            if (!Valid(id) || !DevicesComplete)
            {
                unknown++;
                return !DevicesComplete ? "Associazione incerta. Inventario dei dispositivi incompleto."
                    : "Associazione sconosciuta. Dati hardware dell’offerta insufficienti.";
            }
            Device hit, alternative;
            bool hardware = direct.TryGetValue(id, out hit);
            bool other = compatible.TryGetValue(id, out alternative);
            if ((hardware && hit == null) || (other && alternative == null) ||
                (hardware && other && !String.Equals(hit.Key, alternative.Key, StringComparison.OrdinalIgnoreCase)))
            {
                ambiguous++;
                return "Associazione ambigua. Più dispositivi presenti corrispondono all’offerta.";
            }
            if (hardware)
            {
                exact++;
                hit.Matched++;
                if (hit.Problem < 0) unverified++;
                else if (hit.Problem == 0) healthy++;
                else if (hit.Problem == 22) disabled++;
                else faulted++;
                string line = "Corrispondenza hardware diretta con un solo dispositivo presente. " + hit.Name +
                    Environment.NewLine + "   " + Status(hit);
                string driver;
                if (DriversComplete && versions.TryGetValue(hit.Key, out driver) && driver != null)
                {
                    installed++;
                    return line + Environment.NewLine + "   Driver installato  " + driver;
                }
                return line + Environment.NewLine + "   Versione installata non verificabile.";
            }
            if (other)
            {
                possible++;
                return "Solo compatibilità generica. Dispositivo possibile  " + alternative.Name;
            }
            missing++;
            return "Nessuna corrispondenza fra i dispositivi presenti nell’inventario.";
        }

        internal string Facts()
        {
            return String.Format(CultureInfo.InvariantCulture,
                " match_direct={0} match_compatible={1} match_ambiguous={2} match_none={3} match_unknown={4} match_installed={5}" +
                " match_faulted={6} match_healthy={7} match_disabled={8} match_unverified={9}" +
                " pnp_complete={10} pnp_present={11} pnp_faults={12} pnp_disabled={13}",
                exact, possible, ambiguous, missing, unknown, installed,
                faulted, healthy, disabled, unverified, Complete ? 1 : 0, instances.Count,
                instances.Values.Count(Fault), instances.Values.Count(d => d.Problem == 22));
        }
    }
}
