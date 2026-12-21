using System;
using System.Collections.Generic;
using System.Globalization;
using System.Management;

namespace KernAid.Portable
{
    // Private, in-memory join. Identifiers are compared as whole strings, never
    // inserted into a query or returned in an Evidence object.
    internal sealed class DriverMatch
    {
        private sealed class Device
        {
            public string Key, Name;
        }

        private readonly Dictionary<string, Device> direct = new Dictionary<string, Device>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Device> compatible = new Dictionary<string, Device>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> versions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        internal bool DevicesComplete = true;
        internal bool DriversComplete = true;

        internal static DriverMatch Read()
        {
            var index = new DriverMatch();
            index.DevicesComplete = Query(
                "SELECT DeviceID, Name, HardwareID, CompatibleID, Present FROM Win32_PnPEntity WHERE Present=True",
                delegate(ManagementBaseObject row) {
                    if (!true.Equals(row["Present"])) throw new InvalidOperationException();
                    index.AddDevice((string)row["DeviceID"], (string)row["Name"],
                        (string[])row["HardwareID"], (string[])row["CompatibleID"]);
                }) && index.DevicesComplete;
            if (index.DevicesComplete && index.direct.Count > 0)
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
            return key != null && key.Length <= 512 && !String.IsNullOrWhiteSpace(key);
        }

        internal void AddDevice(string key, string name, string[] hardware, string[] alternatives)
        {
            if (!Valid(key)) { DevicesComplete = false; return; }
            var device = new Device { Key = key, Name = DriverOffers.Local(name, 100, key) };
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
            string driver = value == "n.d." ? null : display + "  ·  Versione " + value;
            string previous;
            if (versions.TryGetValue(key, out previous) && previous != driver) driver = null;
            versions[key] = driver;
        }

        private int exact, possible, ambiguous, missing, unknown, installed;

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
                string line = "Corrispondenza hardware diretta con un solo dispositivo presente. " + hit.Name;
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
                " match_direct={0} match_compatible={1} match_ambiguous={2} match_none={3} match_unknown={4} match_installed={5}",
                exact, possible, ambiguous, missing, unknown, installed);
        }
    }
}
