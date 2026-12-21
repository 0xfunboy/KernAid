// Build with Collectors.cs, Evidence.cs, DriverClasses.cs and DriverOffers.cs. This smoke test
// reads only the nine local snapshots and never calls the update searcher.
using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace KernAid.Portable
{
    internal static class CollectorTests
    {
        private static readonly Dictionary<string, string> Fields = new Dictionary<string, string> {
            {"system", "os build os64 logical_cpu ram_mib uptime_h"},
            {"devices", "present faults disabled missing_drivers unknown complete"},
            {"drivers", "drivers signed unsigned signature_unknown version_unknown complete"},
            {"updates", "reboot disabled history complete days success failed"},
            {"network", "interfaces up addressed gateway dns configured unknown"},
            {"events", "days logs complete critical errors unexpected_power whea app_errors"},
            {"storage", "volumes low unknown system_free_mib system_free_pct"},
            {"performance", "sample_ms cpu_pct ram_used_pct"},
            {"services", "selected running disabled auto_stopped"}
        };

        private static bool Valid(string id, string facts)
        {
            var required = new HashSet<string>(Fields[id].Split(' '));
            var seen = new HashSet<string>();
            foreach (string token in facts.Split(' '))
            {
                string[] pair = token.Split('=');
                if (pair.Length != 2 || !seen.Add(pair[0])) return false;
                bool cm = id == "devices" && Regex.IsMatch(pair[0], @"\Acm(?:[1-9]|[1-4][0-9]|5[0-7]|_other)\z");
                bool family = (id == "devices" || id == "drivers" && pair[0].StartsWith("class_", StringComparison.Ordinal))
                    && Regex.IsMatch(pair[0], @"\A(?:class|fault|missing)_(?:display|monitor|network|media|bluetooth|printer|camera|storage|usb|keyboard|mouse|other)\z")
                    && Regex.IsMatch(pair[1], @"\A[0-9]+\z");
                if (!required.Remove(pair[0]) && !cm && !family) return false;
                if (pair[0] == "os" ? pair[1] != "windows" : !Regex.IsMatch(pair[1], @"\A(?:[0-9]+|nd)\z"))
                    return false;
            }
            return required.Count == 0;
        }

        public static bool AggregateTests()
        {
            const string sample = "present=2 faults=2 disabled=0 missing_drivers=1 unknown=0 complete=1 cm28=1 cm43=1";
            var groups = new DriverClasses();
            groups.Add("DISPLAY");
            groups.Add(@"PCI\VEN_1234&DEV_5678");
            string facts = sample + groups.Facts("class") + groups.Facts("fault") + " missing_display=1";
            return Valid("devices", facts) && facts.Contains(" class_display=1 ") && facts.Contains(" fault_other=1 ")
                && !facts.Contains("VEN_") && !Valid("devices", sample + " class_arbitrary=2")
                && !Valid("devices", sample + " class_network=nd") && !Valid("devices", sample + " cm999=1")
                && !Valid("devices", sample + " device=1") && !Valid("devices", sample.Replace("faults=2", "faults=abc"));
        }

        public static int Main()
        {
            if (Collectors.Run("other").Status != "error" || !AggregateTests()) return 1;
            int measured = 0;
            foreach (string id in Fields.Keys)
            {
                Evidence e = Collectors.Run(id);
                if (e.Id != id || String.IsNullOrWhiteSpace(e.Summary) || e.Details.Length > 185000 ||
                    e.SafeFacts.Length > 2400 || !Regex.IsMatch(e.Status, @"\A(?:ok|warning|info|unknown)\z")) return 1;
                if (e.Status != "unknown" || e.SafeFacts != "unavailable")
                {
                    if (!Valid(id, e.SafeFacts)) return 1;
                    measured++;
                }
                Console.WriteLine("{0} status={1} characters={2}", id, e.Status, e.Details.Length);
            }
            Console.WriteLine("Local snapshots with validated aggregate fields: {0}/9", measured);
            return measured == 0 ? 1 : 0;
        }
    }
}
