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

        private static DriverMatch Pair(int first, int second, string key = @"PRIVATE\A", string hardware = @"HW\A",
            string version = "1.2.3")
        {
            var index = new DriverMatch();
            if (key != null)
            {
                index.AddDevice(key, first == 0 ? "Renamed adapter" : "Private adapter",
                    hardware == null ? null : new[] { hardware }, null, first);
                if (version != null) index.AddDriver(key, "Private driver", version);
            }
            index.AddDevice(@"private\b", "Second adapter", new[] { @"HW\B" }, null, second);
            index.AddDriver(@"PRIVATE\B", "Second driver", "9.8.7");
            return index;
        }

        private static Evidence Recheck(DriverMatch devices)
        {
            return DriverOffers.Scan(new Searcher(), true, () => devices);
        }

        private static void InstanceCases()
        {
            var catalog = new Searcher();
            catalog.Entries.Add(new Entry(Guid.NewGuid(), 1) { DriverHardwareID = @"HW\B" });
            var initial = Pair(28, 0, version: null);
            Evidence before = DriverOffers.Scan(catalog, false, () => initial);
            Check(before.SafeFacts.Contains("match_faulted=0 match_healthy=1 match_disabled=0 match_unverified=0") &&
                before.SafeFacts.Contains("pnp_complete=1 pnp_present=2 pnp_faults=1 pnp_disabled=0") &&
                before.Details.Contains("Codice 28") && before.Details.Contains("Nessuna offerta diretta per questa istanza") &&
                before.Details.Contains("Nessun errore PnP") && before.Details.Contains("9.8.7"),
                "healthy adapter offer cannot be assigned to a different failing device");
            Check(DriverDiagnosis.ValidState(before.LocalState) && !before.LocalState.Contains("\\") &&
                !before.Details.Contains("\\"), "local state contains no device paths");
            var c = new CaseFile { Topic = "drivers", Question = "Verifica driver" };
            c.Items.Add(before);
            string payload = Agent.Input(c, null, new string[0], DecisionIssue.None);
            foreach (string field in new[] { "pnp1:", "PRIVATE", "Private adapter", "Second driver", "9.8.7", "Vendor-A" })
                Check(!payload.Contains(field) && !before.SafeFacts.Contains(field), "provider receives aggregate counts only");

            catalog.Entries.Add(new Entry(Guid.NewGuid(), 1) { DriverHardwareID = @"hw\a" });
            catalog.Entries.Add(new Entry(Guid.NewGuid(), 1) { DriverHardwareID = @"HW\A" });
            Evidence direct = DriverOffers.Scan(catalog, false, () => initial);
            Check(direct.SafeFacts.Contains("match_faulted=2 match_healthy=1") && direct.SafeFacts.Contains("pnp_faults=1") &&
                direct.Details.Contains("Offerte dirette per questa istanza · 2"), "offers counted separately from devices");
            var ambiguous = Pair(28, 0);
            ambiguous.AddDevice(@"PRIVATE\C", "Third adapter", null, new[] { @"HW\A" }, 0);
            Evidence mixed = DriverOffers.Scan(catalog, false, () => ambiguous);
            Check(mixed.SafeFacts.Contains("match_ambiguous=2") && mixed.SafeFacts.Contains("match_faulted=0"),
                "an alternative on another device prevents assignment");
            Check(DriverOffers.Scan(catalog, false, () => Pair(22, -1)).SafeFacts.Contains(
                "match_faulted=0 match_healthy=0 match_disabled=2 match_unverified=1"), "disabled and unknown are not healthy");

            Evidence after = Recheck(Pair(0, 0, @"private\a", @"hw\a"));
            after = Wire.Json().Deserialize<Evidence>(Wire.Json().Serialize(after));
            var priorCase=new CaseFile {Topic="drivers",ObservedUtc=DateTime.UtcNow.AddSeconds(-1)};
            var newCase=new CaseFile {Topic="drivers",CaseId=priorCase.CaseId};
            priorCase.Items.Add(DriverOffers.Scan(new Searcher(),false,()=>Pair(0,0)));
            newCase.Items.Add(DriverOffers.Scan(new Searcher(),false,()=>Pair(0,0)));
            foreach(var reading in new[]{priorCase,newCase}) {
                reading.Items.Add(Pair(0,0).Inventory());
                reading.Items.Add(new Evidence("devices","info","","","complete=1 present=2 unknown=0 disabled=0 faults=0"));
                reading.Items.Add(new Evidence("drivers","info","","","complete=1 drivers=2"));
            }
            Check(GuestDriverTests.Exercise(priorCase,newCase)==0,"fault simulation with two test inventories");
            newCase.Items[0]=DriverOffers.Scan(new Searcher(),false,()=>Pair(0,0,hardware:@"HW\C"));
            Check(GuestDriverTests.Exercise(priorCase,newCase)==46,"catalog and device inventory disagree");
            newCase.Items[1]=Pair(0,0,hardware:@"HW\C").Inventory();
            Check(GuestDriverTests.Exercise(priorCase,newCase)==33,"insufficient shared hardware for simulation");
            newCase.ObservedUtc=priorCase.ObservedUtc;
            Check(GuestDriverTests.Exercise(priorCase,newCase)==31,"stale second reading");
            Check(DriverDiagnosis.Recovered(before, after) && DriverDiagnosis.Compare(before, after).Contains("stesse istanze") &&
                !DriverDiagnosis.Recovered(after, after), "recheck named differently, exact instance, version and no new faults");
            Check(DriverDiagnosis.Recovered(Recheck(Pair(28, 43)), after) &&
                !DriverDiagnosis.Recovered(Recheck(Pair(28, 43)), Recheck(Pair(0, 43))), "all initial faults must clear");
            var missing = Recheck(Pair(0, 0, key: null));
            Check(!DriverDiagnosis.Recovered(before, missing) && DriverDiagnosis.Compare(before, missing).Contains("assenti"),
                "vanished device is not recovered");
            foreach (var devices in new[] { Pair(0, 0, @"private\c"), Pair(0, 0, hardware: @"HW\C"),
                Pair(0, 43), Pair(43, 0), Pair(0, 22), Pair(22, 0), Pair(-1, 0),
                Pair(0, 0, version: null), Pair(0, 0, version: "unreadable") })
                Check(!DriverDiagnosis.Recovered(before, Recheck(devices)), "replacement, new problem or unreadable version");
            Check(!DriverDiagnosis.Recovered(Recheck(Pair(28, 0, hardware: null)), Recheck(Pair(0, 0, hardware: null))),
                "instance alone without hardware identity does not qualify");
            var duplicate = Pair(0, 0);
            duplicate.AddDriver(@"private\a", "Other version", "4.5.6");
            Check(!DriverDiagnosis.Recovered(before, Recheck(duplicate)), "conflicting driver versions");
            duplicate.AddDevice(@"private\a", "Both devices", new[] { @"HW\C" }, null, 0);
            Check(!DriverDiagnosis.ValidState(Recheck(duplicate).LocalState), "duplicate instance invalidates inventory");
            var incomplete = Pair(0, 0);
            incomplete.DriversComplete = false;
            Check(!DriverDiagnosis.Recovered(before, Recheck(incomplete)), "incomplete driver query");
            incomplete = Pair(0, 0);
            incomplete.DevicesComplete = false;
            Check(!DriverDiagnosis.Recovered(before, Recheck(incomplete)) &&
                !DriverDiagnosis.Recovered(before, DriverOffers.Scan(new Searcher { Code = 3 }, true, () => Pair(0, 0))),
                "partial device or catalog query");
            after.SafeFacts += " pnp_faults=0";
            Check(!DriverDiagnosis.Recovered(before, after), "duplicate counters");
            after = Recheck(Pair(0, 0));
            after.SafeFacts = after.SafeFacts.Replace("pnp_faults=0", "pnp_faults=1");
            Check(!DriverDiagnosis.Recovered(before, after), "inconsistent inventory counters");
            after = Recheck(Pair(0, 0));
            string state = after.LocalState;
            foreach (var malformed in new[] { null, "", "pnp1:bad!", state.Substring(0, state.Length - 2),
                state.Substring(0, 5) + (state[5] == 'A' ? "B" : "A") + state.Substring(6) })
            {
                after.LocalState = malformed;
                Check(!DriverDiagnosis.ValidState(malformed) && !DriverDiagnosis.Recovered(before, after),
                    "missing or corrupt inventory is inconclusive");
            }
            Console.WriteLine("PASS same-device driver diagnosis, local privacy and recovery evidence");
        }

        public static void Run()
        {
            InstanceCases();
            var local=new Searcher();
            local.Entries.Add(new Entry(Guid.NewGuid(),1));
            var prior=new CaseFile { Topic="drivers" };
            prior.Items.Add(DriverOffers.Scan(local,false));
            var online=new CaseFile { Topic="drivers" };
            online.Items.Add(DriverOffers.Scan(new Searcher(),true));
            string diff=Triage.Difference(prior,online);
            Check(Triage.CompleteOffers(prior,false)==1 && Triage.CompleteOffers(online,true)==0 &&
                diff.Contains("precedente   1") && diff.Contains("attuali   0") && !diff.Contains("1 → 0") &&
                Triage.Local(online).Contains("Nessun pacchetto da valutare"),"different catalog sources are not a driver change");
            online.Items[0]=DriverOffers.Scan(new Searcher{Code=3},true);
            Check(Triage.CompleteOffers(online,true)<0 && Triage.Difference(prior,online).Contains("non disponibile") &&
                Triage.Local(online).Contains("non conclusiva"),"partial online observation never equals zero");
            online.Items[0]=DriverOffers.Scan(local,true);
            Check(Triage.CompleteOffers(online,true)==1 && Triage.Local(online).Contains("Apri il risultato"),
                "review a nonempty online result");
            Console.WriteLine("PASS different, incomplete and matching cache and online driver searches");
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
