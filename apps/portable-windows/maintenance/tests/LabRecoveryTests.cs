using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace KernAid.Maintenance
{
    // Engine, journal, package copying, manifest hashes and device classification
    // are real. Two small files stand in for the binding and PnP observations.
    // No driver installation, signature validation, hardware access or elevation.
    internal static class LabRecoveryTests
    {
        const string Inf = "lab.inf", Cat = "lab.cat";
        const string Old = "1.0", Next = "2.0";
        enum Case { Repair, Unhealthy, ExternalChange, DamagedBackup }

        static void Assert(bool ok, string detail)
        {
            if (!ok) throw new InvalidOperationException("LabRecoveryTests: " + detail);
        }

        static byte[] Profile(string version, string problem)
        {
            return Encoding.ASCII.GetBytes("[Lab]\r\nVersion=" + version + "\r\nProblem=" + problem + "\r\n");
        }

        static byte[] Catalog(string version)
        {
            return Encoding.ASCII.GetBytes("synthetic catalog " + version);
        }

        static Hardware Device(string folder)
        {
            string data = Encoding.ASCII.GetString(Store.Read(Path.Combine(folder, Inf)));
            var m = Regex.Match(data, @"\A\[Lab\]\r\nVersion=([12]\.0)\r\nProblem=(0|10|43)\r\n\z");
            Assert(m.Success, "unexpected synthetic device record");
            return new Hardware {
                Instance = "lab-audio", ClassGuid = "4d36e96c-e325-11ce-bfc1-08002be10318",
                Ids = new[] { "lab-only" }, Inf = "oem1.inf", Signed = true, Version = m.Groups[1].Value,
                Problem = Int32.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture)
            };
        }

        static void Replace(string path, byte[] bytes)
        {
            Store.Plain(Path.GetDirectoryName(path));
            Store.Plain(path);
            Store.Durable(path + ".next", bytes);
            File.Replace(path + ".next", path, null);
            Assert(Store.Read(path).SequenceEqual(bytes), "replacement bytes differ");
        }

        sealed class Binding : IOperation, IRebootAware
        {
            readonly Journal log;
            readonly string live, backup, candidate;
            public Binding(Journal journal)
            {
                log = journal;
                live = Path.Combine(log.Folder, "Live");
                backup = Path.Combine(log.Folder, "Backup");
                candidate = Path.Combine(log.Folder, "Candidate");
            }

            public string BootIdentity() { return "lab-boot"; }

            public Observation Observe()
            {
                return DriverOperation.Classify(log.Item, Device(live), Packages.Hash(Path.Combine(live, Inf)),
                    Packages.Hash(Path.Combine(live, Cat)), log.Last == Stage.Ready);
            }

            public void CheckBackup()
            {
                Check.Require(Packages.Inspect(backup, false).Tree == log.Item.BackupTree, "Changed lab backup");
                if (DriverOperation.RequiresCandidate(log.Last))
                    Check.Require(Packages.Inspect(candidate, false).Tree == log.Item.CandidateTree, "Changed lab candidate");
            }

            void Bind(string source)
            {
                foreach (string file in new[] { Inf, Cat })
                    Replace(Path.Combine(live, file), Store.Read(Path.Combine(source, file)));
            }

            public string Apply(Action beforeChange, out bool reboot)
            {
                Assert(Journal.Load(log.Folder).Last == Stage.Importing, "missing import record");
                CheckBackup();
                beforeChange();
                Assert(Journal.Load(log.Folder).Last == Stage.Pending, "write before durable intent");
                Assert(Observe().Position == Position.Original, "target changed before apply");
                Bind(candidate);
                reboot = false;
                return Observe().Token;
            }

            public bool Restore(string expectedCurrentToken)
            {
                var disk = Journal.Load(log.Folder);
                Assert(disk.Last == Stage.Restoring && disk.Token == expectedCurrentToken, "missing restore intent");
                var state = Observe();
                Assert(state.Position == Position.Candidate && state.Token == expectedCurrentToken, "foreign target");
                CheckBackup();
                Bind(backup);
                return false;
            }
        }

        static Journal Prepare(string root, string problem)
        {
            string live = Path.Combine(root, "Live"), backup = Path.Combine(root, "Backup");
            string candidate = Path.Combine(root, "Candidate");
            foreach (string dir in new[] { live, backup, candidate }) Directory.CreateDirectory(dir);
            Store.Durable(Path.Combine(live, Inf), Profile(Old, "10"));
            Store.Durable(Path.Combine(live, Cat), Catalog(Old));
            Packages.CopyLocal(Path.Combine(live, Inf), backup);
            Store.Durable(Path.Combine(candidate, Inf), Profile(Next, problem));
            Store.Durable(Path.Combine(candidate, Cat), Catalog(Next));
            var old = Packages.Inspect(backup, false);
            var next = Packages.Inspect(candidate, true);
            Assert(old.Tree == Packages.Inspect(live, false).Tree, "backup does not match initial files");
            var h = Device(live);
            string catalog = Packages.Hash(Path.Combine(candidate, Cat));
            return Journal.Prepare(root, new Plan {
                Id = Path.GetFileName(root), Kind = Plan.Driver, Title = "Synthetic audio driver recovery",
                Target = h.Instance, Before = h.Before, Hardware = h.Ids[0], Config = h.Config, ClassGuid = h.ClassGuid,
                OriginalProblem = "10", OldVersion = Old, NewVersion = Next, OldInf = Inf, NewInf = Inf,
                OldHash = old.InfHash, NewHash = next.InfHash, BackupTree = old.Tree, CandidateTree = next.Tree,
                OldCatalog = Packages.Hash(Path.Combine(backup, Cat)), NewCatalog = catalog,
                Desired = Check.Join(h.Config, next.InfHash, Next, catalog), Origin = "Disposable fixture",
                Evidence = "Simulated PnP code 10", Risk = "New binding may fail to start",
                Preconditions = "Same synthetic device and package", Backup = "Checked copy of both files",
                Validation = "Match package and require code 0", Rollback = "Restore both original files"
            });
        }

        static void Expect(string root, string stage, byte[] profile, byte[] catalog)
        {
            var disk = Journal.Load(root);
            Assert(disk.Last == stage, "expected " + stage + ", got " + disk.Last);
            Assert(Store.Read(Path.Combine(root, "Live", Inf)).SequenceEqual(profile), "incorrect profile at " + stage);
            Assert(Store.Read(Path.Combine(root, "Live", Cat)).SequenceEqual(catalog), "incorrect catalog at " + stage);
        }

        static void Exercise(string root, Case scenario)
        {
            var j = Prepare(root, scenario == Case.Unhealthy ? "43" : "0");
            Expect(root, Stage.Ready, Profile(Old, "10"), Catalog(Old));
            var op = new Binding(j);
            Assert(!op.Observe().Healthy, "initial fault missing");
            Engine.Apply(j, op, new Approval(j, false));
            if (scenario == Case.Unhealthy) {
                // A package can match the approved identity and still fail its health check.
                Expect(root, Stage.Restored, Profile(Old, "10"), Catalog(Old));
                return;
            }
            Expect(root, Stage.Verified, Profile(Next, "0"), Catalog(Next));
            j = Journal.Load(root);
            op = new Binding(j);
            Assert(op.Observe().Healthy, "repair did not survive reopen");
            if (scenario == Case.Repair) {
                Engine.Undo(j, op, new Approval(j, true));
                Expect(root, Stage.Restored, Profile(Old, "10"), Catalog(Old));
                return;
            }
            // Same length, unchanged version and problem code. File contents decide ownership.
            bool external = scenario == Case.ExternalChange;
            Replace(Path.Combine(root, external ? "Live" : "Backup", Cat), Catalog("9.0"));
            if (external) Engine.Reconcile(j, op);
            string hash = j.LastHash;
            bool blocked = false;
            try { Engine.Undo(j, op, new Approval(j, true)); }
            catch (Refusal) { blocked = true; }
            Assert(blocked && Journal.Load(root).LastHash == hash, "unsafe rollback was not blocked before intent");
            Expect(root, external ? Stage.Conflict : Stage.Verified, Profile(Next, "0"), Catalog(external ? "9.0" : Next));
            if (external)
            {
                // A third party restores the exact candidate bytes after its own change.
                Replace(Path.Combine(root, "Live", Cat), Catalog(Next));
                j = Journal.Load(root);
                op = new Binding(j);
                Assert(op.Observe().Token == j.Item.Desired, "expected exact candidate match");
                blocked = false;
                try { Engine.Undo(j, op, new Approval(j, true)); }
                catch (Refusal) { blocked = true; }
                Assert(blocked && Journal.Load(root).LastHash == hash, "external reinstall was rolled back");
                Expect(root, Stage.Conflict, Profile(Next, "0"), Catalog(Next));
            }
        }

        static void Cleanup(string folder, string allowed)
        {
            if (!Directory.Exists(folder)) return;
            Store.Plain(folder);
            foreach (string file in Directory.GetFiles(folder)) {
                Assert(Regex.IsMatch(Path.GetFileName(file), @"\A(?:" + allowed + @")(?:\.[0-9a-f]{32}\.tmp)?\z"),
                    "unexpected disposable file");
                Store.Plain(file);
                File.Delete(file);
            }
            Directory.Delete(folder, false);
        }

        public static void Run()
        {
            foreach (Case scenario in Enum.GetValues(typeof(Case))) {
                string root = Path.GetFullPath(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")));
                Assert(!Directory.Exists(root) && !File.Exists(root) &&
                    !root.StartsWith(Store.Home + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase),
                    "expected disposable transaction");
                Directory.CreateDirectory(root);
                try { Exercise(root, scenario); }
                finally {
                    Store.Plain(root);
                    foreach (string dir in new[] { "Live", "Backup", "Candidate" })
                        Cleanup(Path.Combine(root, dir), @"lab\.(?:inf|cat)(?:\.next)?");
                    Cleanup(root, @"Plan\.bin|[0-9]{3}\.(?:event|seal)");
                }
                Console.WriteLine("PASS file-backed synthetic audio binding, {0}", scenario);
            }
        }
    }
}
