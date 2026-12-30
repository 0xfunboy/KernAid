using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace KernAid.Portable
{
    // This state travels only between the local worker and the case. Its
    // fingerprints are pseudonyms, never authority to select/install a package.
    // The calling case must independently pin the machine and verify function.
    internal static class DriverDiagnosis
    {
        private const string Prefix = "pnp1:";
        private const int DigestBytes = 32, RowBytes = DigestBytes + 2, MaxRows = 4096;

        internal sealed class Row
        {
            public readonly string Identity;
            public readonly int Code;
            public readonly bool Hardware, Version;
            public bool Fault { get { return Code != 0 && Code != 22; } }

            public Row(string instance, string[] hardware, int code, bool version)
            {
                // Driver updates can rename a device or reorder its hardware IDs.
                // Keep the entire normalized hardware set and the exact instance.
                var ids = hardware.Select(x => x.ToUpperInvariant()).Distinct(StringComparer.Ordinal)
                    .OrderBy(x => x, StringComparer.Ordinal);
                string text = instance.ToUpperInvariant() + "\0" + String.Join("\0", ids);
                using (var sha = SHA256.Create())
                    Identity = Convert.ToBase64String(sha.ComputeHash(Encoding.UTF8.GetBytes(text)));
                Code = code;
                Hardware = hardware.Length != 0;
                Version = version;
            }

            public Row(byte[] data, int offset)
            {
                Identity = Convert.ToBase64String(data, offset, DigestBytes);
                Code = data[offset + DigestBytes];
                byte flags = data[offset + DigestBytes + 1];
                Hardware = (flags & 1) != 0;
                Version = (flags & 2) != 0;
            }
        }

        internal static string Encode(IEnumerable<Row> rows)
        {
            using (var buffer = new MemoryStream())
            {
                foreach (var row in rows.OrderBy(r => r.Identity, StringComparer.Ordinal))
                {
                    buffer.Write(Convert.FromBase64String(row.Identity), 0, DigestBytes);
                    buffer.WriteByte((byte)row.Code);
                    buffer.WriteByte((byte)((row.Hardware ? 1 : 0) | (row.Version ? 2 : 0)));
                }
                // Detect truncated or corrupted transfers. Authentication of
                // saved cases is separate from this local consistency check.
                using (var sha = SHA256.Create())
                    buffer.Write(sha.ComputeHash(buffer.ToArray()), 0, DigestBytes);
                return Prefix + Convert.ToBase64String(buffer.ToArray());
            }
        }

        private static Dictionary<string, Row> Decode(string state)
        {
            if (String.IsNullOrEmpty(state) || state.Length > 196608 ||
                !state.StartsWith(Prefix, StringComparison.Ordinal)) return null;
            byte[] data;
            try { data = Convert.FromBase64String(state.Substring(Prefix.Length)); }
            catch (FormatException) { return null; }
            int size = data.Length - DigestBytes;
            if (size <= 0 || size > MaxRows * RowBytes || size % RowBytes != 0 ||
                Prefix + Convert.ToBase64String(data) != state) return null;
            using (var sha = SHA256.Create())
                if (!sha.ComputeHash(data, 0, size).SequenceEqual(data.Skip(size))) return null;
            var result = new Dictionary<string, Row>(StringComparer.Ordinal);
            string previous = null;
            for (int i = 0; i < size; i += RowBytes)
            {
                var row = new Row(data, i);
                if (row.Code > 57 || data[i + DigestBytes + 1] > 3 ||
                    String.CompareOrdinal(previous, row.Identity) >= 0) return null;
                result.Add(row.Identity, row);
                previous = row.Identity;
            }
            return result;
        }

        public static bool ValidState(string state) { return Decode(state) != null; }
        public static bool ValidEvidence(Evidence item) { return Read(item) != null; }

        internal static Dictionary<string, Row> Read(Evidence item)
        {
            if (item == null || !item.Comparable || (item.Id != "driver_cache" && item.Id != "driver_online" && item.Id!="pnp") ||
                String.IsNullOrEmpty(item.SafeFacts) || item.SafeFacts.Length > 2400) return null;
            var rows = Decode(item.LocalState);
            if (rows == null) return null;
            var required = new Dictionary<string,string> {
                { "pnp_complete", "1" }, { "pnp_present", rows.Count.ToString(CultureInfo.InvariantCulture) },
                { "pnp_faults", rows.Values.Count(r => r.Fault).ToString(CultureInfo.InvariantCulture) },
                { "pnp_disabled", rows.Values.Count(r => r.Code == 22).ToString(CultureInfo.InvariantCulture) }
            };
            if(item.Id!="pnp") {
                required.Add("source",item.Id=="driver_cache"?"cache":"online");
                required.Add("result","complete");
            }
            var seen = new HashSet<string>();
            foreach (string token in item.SafeFacts.Split(' '))
            {
                var parts = token.Split('=');
                if (parts.Length != 2 || !seen.Add(parts[0])) return null;
                if(item.Id=="pnp" && !required.ContainsKey(parts[0]))return null;
                string value;
                if (required.TryGetValue(parts[0], out value) && parts[1] != value) return null;
            }
            return required.Keys.All(seen.Contains) ? rows : null;
        }

        public static bool Recovered(Evidence before, Evidence after)
        {
            bool recovered;
            Assess(before, after, out recovered);
            return recovered;
        }

        public static string Compare(Evidence before, Evidence after)
        {
            bool recovered;
            return Assess(before, after, out recovered);
        }

        private static string Assess(Evidence before, Evidence after, out bool recovered)
        {
            recovered = false;
            var prior = Read(before);
            var latest = Read(after);
            if (prior == null || latest == null)
                return "Confronto PnP non conclusivo. Occorrono due rilevamenti completi delle stesse istanze.";

            int affected = 0, missing = 0, remaining = 0, unverified = 0, newFaults = 0, disabled = 0;
            foreach (var original in prior.Values.Where(r => r.Fault))
            {
                affected++;
                Row current;
                if (!latest.TryGetValue(original.Identity, out current)) missing++;
                else if (current.Fault) remaining++;
                else if (!current.Hardware || !current.Version) unverified++;
            }
            foreach (var current in latest.Values)
            {
                Row original;
                bool exists = prior.TryGetValue(current.Identity, out original);
                if (current.Fault && (!exists || !original.Fault)) newFaults++;
                if (current.Code == 22 && (!exists || original.Code != 22)) disabled++;
            }
            var results = new List<string>();
            if (missing > 0) results.Add("Istanze in errore ora assenti o con identità hardware cambiata · " + missing);
            if (remaining > 0) results.Add("Istanze ancora in errore · " + remaining);
            if (disabled > 0) results.Add("Nuove periferiche disabilitate · " + disabled);
            if (newFaults > 0) results.Add("Nuove periferiche in errore · " + newFaults);
            if (unverified > 0) results.Add("Identità hardware o versione driver non verificabile · " + unverified);
            if (results.Count != 0) return String.Join("\n", results) + "\nRipristino PnP non confermato.";
            if (affected == 0) return "Nessun errore PnP iniziale da ricontrollare sulle istanze.";
            recovered = true;
            return "Codici PnP rientrati sulle stesse istanze · " + affected +
                ". Versioni driver leggibili. Verifica ora il funzionamento delle periferiche.";
        }
    }
}
