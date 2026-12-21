using System;
using System.Collections.Generic;

namespace KernAid.Portable
{
    // All searches here (including the online branch) target a fake in memory.
    internal static class DriverOfferTests
    {
        private class Entry
        {
            public int Type { get; set; }
            public bool IsInstalled { get; set; }
            public bool IsHidden { get; set; }
            public bool BrowseOnly { get; set; }
            public string Title { get; set; }
            public string DriverModel { get { return "Model-A"; } }
            public string DriverManufacturer { get { return "Vendor-A"; } }
            public string DriverProvider { get { return "Supplier-A"; } }
            public string DriverClass { get; set; }
            public string DriverHardwareID { get; set; }
            public DateTime DriverVerDate { get { return new DateTime(2026, 3, 5); } }
            public object Identity { get; set; }

            public Entry(Guid id, int revision)
            {
                Type = 2;
                DriverClass = "Net";
                Title = "Fixture";
                Identity = new { UpdateID = id.ToString(), RevisionNumber = revision };
            }
        }

        private sealed class Searcher
        {
            private bool online;
            public bool IgnoreOffline { get; set; }
            public bool Online { get { return IgnoreOffline || online; } set { online = value; } }
            public bool CanAutomaticallyUpgradeService { get; set; }
            public int Code { get; set; }
            public string Criteria { get; private set; }
            public List<Entry> Entries = new List<Entry>();
            public List<int> Warnings = new List<int>();

            public Searcher() { Code = 2; CanAutomaticallyUpgradeService = true; Online = true; }

            public object Search(string criteria)
            {
                Criteria = criteria;
                if (Code == -1) throw new InvalidOperationException("Private metadata");
                return new { ResultCode = Code, Updates = Entries, Warnings = Warnings };
            }
        }

        private static void Check(bool success, string test)
        {
            if (!success) throw new InvalidOperationException("DriverOffers " + test);
        }

        public static void Run()
        {
            var fake = new Searcher();
            Evidence e = DriverOffers.Scan(fake, false);
            Check(!fake.Online && !fake.CanAutomaticallyUpgradeService, "cache-only mode");
            Check(fake.Criteria == "Type='Driver' AND IsInstalled=0 AND IsHidden=0", "fixed query");
            Check(e.Id == "driver_cache" && e.Status == "info" && e.Details.Contains("cache locale"), "cache caveat");

            e = DriverOffers.Scan(fake, true);
            Check(fake.Online && e.Id == "driver_online" && e.Status == "ok", "online mode");
            fake = new Searcher { IgnoreOffline = true };
            e = DriverOffers.Scan(fake, false);
            Check(fake.Criteria == null && e.Status == "unknown", "fail closed when mode is wrong");

            fake = new Searcher();
            Guid id = Guid.NewGuid();
            var update = new Entry(id, 3) { Title = "New\r\n\u202Eoffer", BrowseOnly = true };
            var old = new Entry(id, 2) { Title = "Obsolete" };
            fake.Entries.Add(old);
            fake.Entries.Add(update);
            fake.Entries.Add(old);
            fake.Entries.Add(new Entry(Guid.NewGuid(), 1));
            e = DriverOffers.Scan(fake, false);
            Check(e.Status == "info" && e.SafeFacts.StartsWith("source=cache result=complete offers=2 marked_optional=1 ", StringComparison.Ordinal)
                && e.SafeFacts.Contains(" class_network=2 ") && !e.SafeFacts.Contains("Vendor-A"),
                "deduplicated counts, aggregate facts only");
            Check(!e.Details.Contains("Obsolete") && e.Details.Contains("facoltativo"), "newest revision");
            Check(!e.Details.Contains("\u202E") && !e.Details.Contains("New\r\n"), "single-line display");
            foreach (string field in new[] { "05/03/2026", "Net", "Vendor-A", "Supplier-A", "Model-A" })
                Check(e.Details.Contains(field), "driver metadata");

            string scope = DriverClasses.Scope("Quale driver della scheda video?");
            Check(scope == "display" && DriverClasses.Scope("tastiera e mouse") == ""
                && DriverClasses.Scope("driver Wi-Fi") == "network", "unambiguous question scope");
            fake = new Searcher();
            fake.Entries.Add(new Entry(Guid.NewGuid(), 1) { Title = "Driver video", DriverClass = "Printer" });
            fake.Entries.Add(new Entry(Guid.NewGuid(), 1) { DriverClass = @"PCI\VEN_1234&DEV_5678" });
            e = DriverOffers.Scan(fake, false);
            Check(e.SafeFacts.Contains(" class_" + scope + "=0 ") && e.SafeFacts.Contains(" class_printer=1 ")
                && e.SafeFacts.EndsWith(" class_other=1", StringComparison.Ordinal)
                && !e.SafeFacts.Contains("VEN_") && !e.Details.Contains("VEN_") && e.SafeFacts.Contains("match_unknown=2 "),
                "unrelated offers and unknown IDs do not identify a target device");

            var index = new DriverMatch();
            index.AddDevice(@"private\a", "Device A", new[] { @"HW\one", @"HW\one", @"HW\shared" }, new[] { @"HW\family" });
            index.AddDevice(@"private\b", "Device B", new[] { @"HW\shared" }, null);
            index.AddDriver(@"PRIVATE\A", "Local driver", "1.2.3");
            index.AddDriver(@"private\b", "Other driver", "9.8.7");
            fake = new Searcher();
            foreach (string key in new[] { @"hw\ONE", @"HW\family", @"HW\shared", @"HW\on", null })
                fake.Entries.Add(new Entry(Guid.NewGuid(), 1) { DriverHardwareID = key });
            e = DriverOffers.Scan(fake, false, () => index);
            Check(e.SafeFacts.Contains("match_direct=1 match_compatible=1 match_ambiguous=1 match_none=1 match_unknown=1 match_installed=1 "),
                "one-to-one, compatible, duplicate, no prefix match and missing hardware ID");
            Check(e.Details.Contains("Device A") && e.Details.Contains("Local driver") && e.Details.Contains("1.2.3") &&
                !e.Details.Contains("9.8.7") && !e.Details.Contains("\\") && !e.SafeFacts.Contains("\\") &&
                !e.SafeFacts.Contains("Device A") && !e.SafeFacts.Contains("1.2.3"), "local-only driver details");
            index = new DriverMatch { DevicesComplete = false };
            index.AddDevice("private", "Device", new[] { @"HW\one" }, null);
            e = DriverOffers.Scan(fake, false, () => index);
            Check(e.SafeFacts.Contains("match_unknown=5 ") && e.SafeFacts.Contains("match_direct=0 "), "incomplete devices");
            index = new DriverMatch { DriversComplete = false };
            index.AddDevice("private", "Device", new[] { @"HW\one" }, null);
            index.AddDriver("private", "Driver", "4.5.6");
            e = DriverOffers.Scan(fake, false, () => index);
            Check(e.SafeFacts.Contains("match_installed=0 ") && !e.Details.Contains("4.5.6"), "incomplete drivers");

            fake = new Searcher();
            fake.Entries.Add(new Entry(id, 1) { Type = 1 });
            fake.Entries.Add(new Entry(id, 2) { IsInstalled = true });
            fake.Entries.Add(new Entry(id, 3) { IsHidden = true });
            fake.Entries.Add(new Entry(Guid.Empty, 4));
            fake.Entries.Add(null);
            e = DriverOffers.Scan(fake, true);
            Check(e.Status == "warning" && !e.Details.Contains("Fixture") && e.SafeFacts.Contains("partial offers=0"),
                "reject malformed, non-driver, installed and hidden results");

            fake = new Searcher { Code = 3 };
            Check(DriverOffers.Scan(fake, false).Status == "warning", "partial search");
            fake.Code = 2;
            fake.Warnings.Add(1);
            Check(DriverOffers.Scan(fake, true).Status == "warning", "warnings collection");
            foreach (int code in new[] { -1, 0, 1, 4, 5 })
            {
                fake.Code = code;
                e = DriverOffers.Scan(fake, false);
                Check(e.Status == "unknown" && e.SafeFacts == "source=cache result=unavailable" &&
                    !e.Details.Contains("Private metadata"), "failed or incomplete search");
            }

            fake = new Searcher();
            for (int i = 0; i < 257; i++) fake.Entries.Add(new Entry(Guid.NewGuid(), 1));
            e = DriverOffers.Scan(fake, true);
            Check(e.Status == "warning" && e.SafeFacts.Contains("partial offers=256 ") &&
                e.Details.Contains("20. Fixture") && !e.Details.Contains("21. Fixture"), "bounded result set");
        }
    }
}
