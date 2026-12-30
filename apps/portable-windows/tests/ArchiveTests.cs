using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace KernAid.Portable
{
    internal static class ArchiveTests
    {
        private const string Private = "SYNTHETIC_DETAIL_NEVER_ARCHIVE";
        private const string Initial = "interfaces=1 up=1 addressed=0 gateway=0 dns=0 configured=0 unknown=0";
        private const string Current = "interfaces=1 up=1 addressed=1 gateway=1 dns=1 configured=1 unknown=0";
        private static readonly string Adapter = new string('a', 64);

        private static void Check(bool success, string label)
        {
            if (!success) throw new InvalidOperationException("Archive test failed · " + label);
        }

        private static void Reject(Action action, string label)
        {
            try { action(); }
            catch (InvalidDataException) { return; }
            catch (IOException) { return; }
            throw new InvalidOperationException("Expected rejection · " + label);
        }

        private static CaseFile Turn(string id, bool initial)
        {
            var c = new CaseFile {
                CaseId = id, Question = Private, Topic = "network", Notice = Private,
                Reply = Private, Scope = Private, Difference = Private, Plan = Private, Outcome = Private,
                Code = Private, Consulted = true, Citations = new[] { Private },
                Verified = !initial, Functional = !initial, Receipt = initial ? "" : "Applied",
                ObservedUtc = new DateTime(2026, 12, 12, initial ? 11 : 12, 0, 0, DateTimeKind.Utc)
            };
            c.Validation.Add(Private);
            c.Activity.Add(Private);
            c.Items.Add(new Evidence("network", initial ? "warning" : "info", Private, Private,
                initial ? Initial : Current) { LocalState = Adapter });
            c.Items.Add(new Evidence("web", "info", Private, Private, Private));
            c.Items.Add(new Evidence("knowledge", "info", Private, Private, Private));
            return c;
        }

        // Check the actual projection inside our own synthetic test archive.
        // An assertion on encrypted bytes alone cannot detect accidental fields.
        private static void InspectProjection(byte[] file, string id)
        {
            string raw = Encoding.ASCII.GetString(file);
            Check(!raw.Contains(id) && !raw.Contains("interfaces=") && !raw.Contains(Private) &&
                !raw.Contains(Adapter), "no plain identifying or aggregate fields on disk");
            byte[] local = ProtectedData.Unprotect(file.Skip(8).ToArray(),
                Encoding.ASCII.GetBytes("KernAid.KAC1.user"), DataProtectionScope.CurrentUser);
            byte[] body = ProtectedData.Unprotect(local,
                Encoding.ASCII.GetBytes("KernAid.KAC1.local"), DataProtectionScope.LocalMachine);
            string projection = Encoding.UTF8.GetString(body);
            Check(projection.Contains(id) && projection.Contains(Current) && projection.Contains(Initial) &&
                projection.Contains(Adapter) && !projection.Contains(Private) && !projection.Contains("Applied"),
                "aggregate projection only, no free text or approval");
        }

        private static void Reports(List<CaseFile> cases)
        {
            string tech = CaseArchive.Report(cases, false);
            string customer = CaseArchive.Report(cases, true);
            Check(tech.Contains(Initial) && tech.Contains(Current) && tech.Contains(cases[0].CaseId) &&
                tech.Contains("Modifica applicata.") && tech.Contains("confermato dall'operatore"),
                "technical comparison, receipt and functional result");
            Check(!customer.Contains("interfaces=") && !customer.Contains(cases[0].CaseId) &&
                !customer.Contains("Modifica applicata.") && customer.Contains("confermato dall'operatore"),
                "readable customer result");
            foreach (string report in new[] { tech, customer })
                Check(!report.Contains(Private) && !report.Contains(Adapter), "no arbitrary text or local state in reports");
            CaseFile last = cases.Last();
            last.Receipt = Private;
            last.Verified = false;
            tech = CaseArchive.Report(cases, false);
            Check(!tech.Contains(Private) && !tech.Contains("confermato dall'operatore"), "no unverified functional result");
            last.Verified = true;
            last.Receipt = "Applied";
        }

        private static void Reopen(string path, List<CaseFile> cases)
        {
            List<CaseFile> copy = CaseArchive.Load(path);
            CaseFile latest = copy.Last();
            Check(copy.Count == 2 && latest.Baseline != null && latest.Find("network").SafeFacts == Current &&
                latest.Baseline.Find("network").SafeFacts == Initial &&
                latest.ObservedUtc == cases.Last().ObservedUtc && latest.ObservedUtc.Kind == DateTimeKind.Utc &&
                latest.Baseline.ObservedUtc == cases.First().ObservedUtc, "history and original observation");
            foreach (CaseFile c in copy.Concat(new[] { latest.Baseline })) {
                Check(c.CaseId == cases[0].CaseId && c.Topic == "network" && c.Items.Count == 1 &&
                    c.Items[0].LocalState == Adapter && c.Items[0].Details == "", "typed observations only");
                Check(c.Archived && !c.Verified && !c.Functional && !c.Consulted && c.Code == "" && c.Scope == "" &&
                    c.Receipt == "" && c.Citations.Length == 0 && c.Activity.Count == 0 && c.Validation.Count == 0 &&
                    c.Requests.Count == 0 && !c.Reply.Contains(Private) && c.Question == Triage.Labels[c.Topic],
                    "reopening invalidates every active result and decision");
            }
            latest.Functional = latest.Verified = true;
            latest.Receipt = "Applied";
            string report = CaseArchive.Report(copy, false);
            Check(report.Contains("Misure storiche") && !report.Contains("Modifica applicata.") &&
                !report.Contains("superato") && !report.Contains("confermato dall'operatore"),
                "archived data cannot be presented as a fresh result");
        }

        private static void Corruptions(string path, byte[] original)
        {
            var damaged = (byte[])original.Clone();
            damaged[damaged.Length / 2] ^= 1;
            foreach (byte[] bytes in new[] {
                damaged, original.Take(original.Length - 1).ToArray(), original.Concat(new byte[] { 0 }).ToArray(),
                new byte[8], new byte[5 * 1024 * 1024 + 9]
            }) {
                File.WriteAllBytes(path, bytes);
                Reject(() => CaseArchive.Load(path), "modified, incomplete or oversized archive");
            }
            File.Delete(path);
        }

        private static void InvalidInput(string path, string id)
        {
            var c = Turn(id, false);
            Action save = () => CaseArchive.Save(path, new[] { c });
            Evidence e = c.Items[0];
            foreach (string bad in new[] { Current + " name=1", Current + " dns=1", Current + " " + Private,
                Current.Replace("dns=1", "dns=" + Private), Current + "\r\n", Current.Replace("interfaces=1", "interfaces=2") }) {
                e.SafeFacts = bad;
                Reject(save, "invalid, duplicate or untrusted fields");
            }
            e.SafeFacts = Current;
            e.LocalState = Private;
            Reject(save, "untyped adapter identity");
            e.LocalState = Adapter;
            c.Items.Add(e);
            Reject(save, "duplicate worker");
            c.Items.RemoveAt(c.Items.Count - 1);
            c.Baseline = Turn(Guid.NewGuid().ToString("N"), true);
            Reject(save, "unrelated practice");
            c.Baseline.CaseId = id;
            c.Baseline.Topic = "performance";
            Reject(save, "wrong topic reference");
            c.Baseline = null;
            Reject(() => CaseArchive.Save(path, Enumerable.Repeat(c, 11).ToList()), "too many turns");
            Reject(() => CaseArchive.Save(path, new CaseFile[0]), "empty practice");
            c.CaseId = Private;
            Reject(save, "invalid practice id");
            Check(!File.Exists(path), "validate before creating file");
        }

        private static void DriverAndPerformance(string path, string id)
        {
            var driver = new CaseFile { Topic = "drivers", CaseId = id, Scope = "network" };
            var row = new DriverDiagnosis.Row("synthetic", new[] { "unit" }, 28, false);
            string snapshot = DriverDiagnosis.Encode(new[] { row });
            var catalog = new Evidence("driver_cache", "info", Private, Private,
                "source=cache result=complete offers=0 pnp_complete=1 pnp_present=1 pnp_faults=1 pnp_disabled=0") {
                LocalState = "pnp1:" + Private
            };
            driver.Items.Add(catalog);
            driver.Items.Add(new Evidence("devices", "warning", Private, Private,
                "present=1 faults=1 disabled=0 missing_drivers=1 unknown=0 complete=1 cm28=1 class_network=1 fault_network=1 missing_network=1"));
            Reject(() => CaseArchive.Save(path, new[] { driver }), "invalid PnP snapshot");
            catalog.LocalState = snapshot;
            string facts = catalog.SafeFacts;
            catalog.SafeFacts = facts.Replace("pnp_faults=1", "pnp_faults=0");
            Reject(() => CaseArchive.Save(path, new[] { driver }), "PnP snapshot inconsistent with aggregates");
            catalog.SafeFacts = facts;
            driver.Baseline = new CaseFile { Topic = "drivers", CaseId = id, Scope = "printer" };
            Reject(() => CaseArchive.Save(path, new[] { driver }), "different driver class");
            driver.Baseline = null;
            var perf = new CaseFile { Topic = "performance", CaseId = id };
            perf.Items.Add(new Evidence("performance", "warning", Private, Private,
                "sample_ms=3760 cpu_pct=96 ram_used_pct=30 samples=5 cpu_peak_pct=98 cpu_high_samples=5 ram_peak_pct=35 ram_high_samples=0 complete=1"));
            perf.Items.Add(Evidence.Missing("storage", Private));
            var cases = new[] { driver, perf };
            CaseArchive.Save(path, cases);
            var loaded = CaseArchive.Load(path);
            Check(loaded.First().Scope == "network" && loaded.First().Find("driver_cache").LocalState == snapshot &&
                loaded.Last().Count("performance", "cpu_pct") == 96 && loaded.Last().Find("storage").Status == "unknown" &&
                !CaseArchive.Report(cases, false).Contains(snapshot), "typed device and performance observations");
        }

        private static void Offline(string path, string id)
        {
            var disks = new CaseFile { CaseId = id, Topic = "storage" };
            disks.Items.Add(new Evidence("physical", "warning", Private, Private,
                "disks=1 health_warning=nd unhealthy=nd health_unknown=1 counters=nd uncorrected_disks=nd max_temp_c=nd max_wear_pct=nd complete=0"));
            disks.Items.Add(Evidence.Missing("storage", Private));
            var events = new CaseFile { CaseId = id, Topic = "crashes" };
            events.Items.Add(new Evidence("reliability", "unknown", Private, Private,
                "days=7 records=nd app_errors=nd app_hangs=nd unexpected_shutdown=nd failed_updates=nd other=nd complete=0"));
            var offline = new CaseFile { CaseId = id, Topic = "drivers" };
            offline.Items.Add(new Evidence("driver_online", "unknown", Private, Private,
                "source=online result=unavailable"));
            offline.Items.Add(Evidence.Missing("web", Private));
            CaseArchive.Save(path, new[] { disks, events, offline });
            List<CaseFile> loaded = CaseArchive.Load(path);
            Check(loaded.Count == 3 && !loaded[0].Find("physical").Comparable &&
                loaded[0].Count("physical", "unhealthy") < 0 && !loaded[1].Find("reliability").Comparable &&
                loaded[1].Count("reliability", "app_hangs") < 0 && !loaded[2].Find("driver_online").Comparable &&
                loaded[2].Find("web") == null, "partial and offline evidence cannot turn into zero counts");
            string tech = CaseArchive.Report(loaded, false), customer = CaseArchive.Report(loaded, true);
            Check(tech.Contains("max_wear_pct=nd") && tech.Contains("app_hangs=nd") &&
                tech.Contains("source=online result=unavailable") && !tech.Contains(Private) &&
                customer.Contains("dati incompleti o non disponibili") && !customer.Contains(" · 0.") &&
                !customer.Contains("superato") && !customer.Contains(Private), "no false reassurance when offline");
        }

        public static void Run()
        {
            string folder = Path.Combine(Path.GetTempPath(), "KernAid-archive-" + Guid.NewGuid().ToString("N"));
            string file = Path.Combine(folder, "first.kac"), next = Path.Combine(folder, "next.kac");
            string id = Guid.NewGuid().ToString("N");
            Directory.CreateDirectory(folder);
            try {
                CaseFile first = Turn(id, true), last = Turn(id, false);
                last.Baseline = first;
                var cases = new List<CaseFile> { first, last };
                Reports(cases);
                CaseArchive.Save(next, cases);
                List<CaseFile> closed = CaseArchive.Load(next);
                Check(closed.Count == 2 && closed.Last().Baseline == null && !closed.Last().Functional &&
                    !closed.Last().Verified, "closed incident cannot be reused as a reference");
                File.Delete(next);
                last.Functional = false;
                CaseArchive.Save(file, cases);
                byte[] original = File.ReadAllBytes(file);
                InspectProjection(original, id);
                Reject(() => CaseArchive.Save(file, cases), "existing file");
                Check(original.SequenceEqual(File.ReadAllBytes(file)), "no replacement");
                Reopen(file, cases);
                CaseArchive.Save(next, CaseArchive.Load(file));
                Reopen(next, cases);
                File.Delete(next);
                Corruptions(next, original);
                InvalidInput(next, id);
                DriverAndPerformance(next, id);
                File.Delete(next);
                Offline(next, id);
            } finally {
                File.Delete(file);
                File.Delete(next);
                Directory.Delete(folder, false);
            }
        }
    }
}
