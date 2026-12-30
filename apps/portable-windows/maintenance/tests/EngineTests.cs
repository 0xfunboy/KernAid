using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace KernAid.Maintenance
{
    // Real journal serialization and durable writes, simulated target only.
    // No calls to Store.Lock, Journal.History or any device or service API.
    internal static class EngineTests
    {
        private sealed class Injected : Exception { }

        private static void Assert(bool condition, string message)
        {
            if (!condition) throw new Exception("EngineTests: " + message);
        }

        private static void Throws<T>(Action action) where T : Exception
        {
            try { action(); }
            catch (T) { return; }
            throw new Exception("EngineTests: expected " + typeof(T).Name);
        }

        private sealed class Fake : IOperation, IRebootAware
        {
            public Journal Log;
            public Observation Live;
            public bool BackupGood = true, Reboot, RestoreReboot, Unreadable;
            public int Writes, Restores;
            public Action<Fake> BeforeBind, AfterApply, BeforeRestore, AfterRestore;
            public string Captured;
            public string Boot = "boot-1";
            public string BootIdentity() { return Boot; }

            public Fake(string path, Plan plan)
            {
                Log = Journal.Prepare(path, plan);
                Original();
                Captured = plan.Kind == Plan.Driver ? plan.Desired : "running:process-1";
            }

            public void Original() { Live = new Observation(Position.Original, Log.Item.Before, true); }
            public void Candidate() { Live = new Observation(Position.Candidate, Captured, true); }
            public void Third() { Live = new Observation(Position.Other, "external", true); }

            public void CheckBackup() { Check.Require(BackupGood, "Unverified test backup."); }
            public Observation Observe()
            {
                if (Unreadable) throw new Injected();
                return Live;
            }
            public string Apply(Action beforeChange, out bool reboot)
            {
                if (Log.Item.Kind == Plan.Driver)
                    Assert(Journal.Load(Log.Folder).Last == Stage.Importing, "missing publication intent");
                if (BeforeBind != null) BeforeBind(this);
                beforeChange();
                Assert(Journal.Load(Log.Folder).Last == Stage.Pending, "durable intent before apply");
                Assert(BackupGood && Live.Position == Position.Original && Live.Token == Log.Item.Before,
                    "stale target or backup reached apply");
                Writes++;
                Candidate();
                if (AfterApply != null) AfterApply(this);
                reboot = Reboot;
                return Captured;
            }
            public bool Restore(string expectedCurrentToken)
            {
                var disk = Journal.Load(Log.Folder);
                Assert(disk.Last == Stage.Restoring && disk.Token == expectedCurrentToken,
                    "durable intent before restore");
                if (BeforeRestore != null) BeforeRestore(this);
                Assert(BackupGood && Live.Position == Position.Candidate && expectedCurrentToken == Live.Token
                    && expectedCurrentToken == Captured, "restore over third state or with unverified backup");
                Restores++;
                Original();
                if (AfterRestore != null) AfterRestore(this);
                return RestoreReboot;
            }
            public void Commit() { Engine.Apply(Log, this, new Approval(Log, false)); }
            public void Undo() { Engine.Undo(Log, this, new Approval(Log, true)); }
            public void Reopen()
            {
                int before = Writes + Restores;
                Log = Journal.Load(Log.Folder);
                Engine.Reconcile(Log, this);
                Assert(Writes + Restores == before, "recovery modified a target");
            }
            public void Expect(string stage, int writes, int restores)
            {
                Log.Fresh();
                Assert(Log.Last == stage, "expected " + stage + ", got " + Log.Last);
                Assert(Writes == writes && Restores == restores, "unexpected target operation count at " + stage);
            }
            public void BlockedReopen()
            {
                string hash = Log.LastHash;
                int writes = Writes, restores = Restores;
                Throws<Refusal>(Reopen);
                Log.Fresh();
                Assert(Log.LastHash == hash && Writes == writes && Restores == restores,
                    "blocked recovery changed an operation or its journal");
            }
        }

        private static int completed;
        private static void Scenario(Action<Fake> test, string kind = Plan.Driver)
        {
            string id = Guid.NewGuid().ToString("N");
            string root = Path.GetFullPath(Path.GetTempPath());
            string folder = Path.GetFullPath(Path.Combine(root, id));
            Assert(folder == Path.Combine(root, id) && !Directory.Exists(folder) && !File.Exists(folder)
                && !folder.StartsWith(Store.Home + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase),
                "expected new disposable folder");
            Directory.CreateDirectory(folder);
            try
            {
                var plan = new Plan {
                    Id = id, Kind = kind, Title = "Fixture", Target = "fake", Before = "before",
                    Config = "config", Desired = "after", Evidence = "evidence", Risk = "risk",
                    Preconditions = "preconditions", Backup = "backup", Validation = "validation",
                    Rollback = "rollback", Hardware = "hardware", ClassGuid = Guid.NewGuid().ToString("D"),
                    OldVersion = "1.0", NewVersion = "2.0", OldInf = "old.inf", NewInf = "new.inf",
                    OldCatalog=Check.Join("cat_a"), NewCatalog=Check.Join("cat_b"), OriginalProblem="0",
                    OldHash = Check.Join("old"), NewHash = Check.Join("new"), Origin = "fixture",
                    BackupTree = Check.Join("backup"), CandidateTree = Check.Join("candidate")
                };
                test(new Fake(folder, plan));
                completed++;
            }
            finally
            {
                // Never recurse, even in a failing test. Only this fixture's journal files are ours.
                Store.Plain(folder);
                foreach (string file in Directory.GetFiles(folder))
                {
                    Assert(Path.GetDirectoryName(file) == folder &&
                        Regex.IsMatch(Path.GetFileName(file), @"\A(?:Plan\.bin|[0-9]{3}\.(?:event|seal))(?:\.[a-f0-9]{32}\.tmp)?\z"),
                        "unexpected test artifact");
                    Store.Plain(file);
                    File.Delete(file);
                }
                Directory.Delete(folder, false);
            }
        }

        public static void Run()
        {
            completed=0;
            Approvals();
            Failures();
            Recovery();
            UnattributedDriver();
            LostBinding();
            Reboots();
            Integrity();
            Console.WriteLine("PASS {0} disposable transaction journals exercised",completed);
        }

        private static void Approvals()
        {
            Scenario(f => {
                f.Expect(Stage.Ready, 0, 0);
                var staleUndo = new Approval(f.Log, true);
                Throws<Refusal>(() => Engine.Apply(f.Log, f, new Approval(f.Log, true)));
                var expired = new Approval(f.Log, false);
                // Advance only this test permission's age, never the system clock.
                typeof(Approval).GetField("at", BindingFlags.NonPublic | BindingFlags.Instance)
                    .SetValue(expired, DateTime.UtcNow.AddMinutes(-3).Ticks);
                Throws<Refusal>(() => Engine.Apply(f.Log, f, expired));
                var rejected = new Approval(f.Log, false);
                f.BackupGood = false;
                Throws<Refusal>(() => Engine.Apply(f.Log, f, rejected));
                f.BackupGood = true;
                Throws<Refusal>(() => Engine.Apply(f.Log, f, rejected));
                f.Live.Token = "changed";
                Throws<Refusal>(f.Commit);
                f.Expect(Stage.Ready, 0, 0);
                f.Original();
                f.Commit();
                f.Expect(Stage.Verified, 1, 0);
                Throws<Refusal>(() => Engine.Undo(f.Log, f, staleUndo));
                Throws<Refusal>(f.Commit);
                f.BackupGood = false;
                Throws<Refusal>(f.Undo);
                f.Expect(Stage.Verified, 1, 0);
                f.BackupGood = true;
                f.Undo();
                f.Expect(Stage.Restored, 1, 1);
                Throws<Refusal>(f.Undo);
                f.Reopen();
                f.Expect(Stage.Restored, 1, 1);
            });
            Scenario(f => Scenario(other => {
                var permission = new Approval(f.Log, false);
                Throws<Refusal>(() => Engine.Apply(other.Log, other, permission));
                Throws<Refusal>(() => Engine.Apply(f.Log, f, permission));
                other.Expect(Stage.Ready, 0, 0);
                f.Expect(Stage.Ready, 0, 0);
            }));
            Scenario(f => {
                f.Log.Append(Stage.Cancelled, "");
                Throws<Refusal>(f.Commit);
                Throws<Refusal>(f.Undo);
                f.Expect(Stage.Cancelled, 0, 0);
            });
        }

        private static void Failures()
        {
            // Another actor selects the same driver during publication, before
            // this operation ever reaches the device binding API.
            Scenario(f => {
                f.BeforeBind = x => { x.Candidate(); throw new Injected(); };
                Throws<Injected>(f.Commit);
                f.Expect(Stage.ImportOnly, 0, 0);
                Throws<Refusal>(f.Undo);
                f.Reopen();
                f.Expect(Stage.ImportOnly, 0, 0);
            });
            Scenario(f => {
                f.Log.Append(Stage.Importing, "", f.Boot);
                f.Candidate();
                f.Reopen();
                f.Expect(Stage.ImportOnly, 0, 0);
                Throws<Refusal>(f.Undo);
            });
            Scenario(f => {
                f.AfterApply = x => x.Live.Healthy = false;
                f.Commit();
                f.Expect(Stage.Restored, 1, 1);
            });
            Scenario(f => {
                f.AfterApply = x => { throw new Injected(); };
                Throws<Injected>(f.Commit);
                f.Expect(Stage.Restored, 1, 1);
            });
            Scenario(f => {
                f.AfterApply = x => { x.Original(); throw new Injected(); };
                Throws<Injected>(f.Commit);
                f.Expect(Stage.Unchanged, 1, 0);
            });
            Scenario(f => {
                f.AfterApply = x => { x.Third(); throw new Injected(); };
                Throws<Injected>(f.Commit);
                f.Expect(Stage.Conflict, 1, 0);
                Throws<Refusal>(f.Undo);
                Assert(f.Live.Token == "external", "third state overwritten");
            });
            Scenario(f => {
                f.Captured = "not-the-approved-driver";
                f.Commit();
                f.Expect(Stage.Conflict, 1, 0);
                Throws<Refusal>(f.Undo);
                f.Expect(Stage.Conflict, 1, 0);
            });
            Scenario(f => {
                f.AfterApply = x => { x.Live.Healthy = false; x.BackupGood = false; };
                Throws<Refusal>(f.Commit);
                f.Expect(Stage.Applied, 1, 0);
                Throws<Refusal>(f.Reopen);
                f.BackupGood = true;
                f.Reopen();
                f.Expect(Stage.Conflict, 1, 0);
                f.Undo();
                f.Expect(Stage.Restored, 1, 1);
            });
            Scenario(f => {
                f.Commit();
                f.AfterRestore = x => x.Third();
                f.Undo();
                f.Expect(Stage.Conflict, 1, 1);
                Throws<Refusal>(f.Undo);
                f.Reopen();
                f.Expect(Stage.Conflict, 1, 1);
            });
            Scenario(f => {
                f.Commit();
                f.AfterRestore = x => { throw new Injected(); };
                Throws<Injected>(f.Undo);
                f.Expect(Stage.Restoring, 1, 1);
                f.BlockedReopen();
                f.Boot = "boot-2";
                f.Reopen();
                f.Expect(Stage.Restored, 1, 1);
            });
        }

        private static void Recovery()
        {
            Scenario(f => {
                f.Log.Append(Stage.Pending, "", f.Boot);
                f.Boot = "boot-2";
                f.Reopen();
                f.Expect(Stage.Unchanged, 0, 0);
            });
            Scenario(f => {
                f.Log.Append(Stage.Pending, "", f.Boot);
                f.Candidate();
                f.Boot = "boot-2";
                f.Reopen();
                f.Expect(Stage.Verified, 0, 0);
                f.Undo();
                f.Expect(Stage.Restored, 0, 1);
            });
            Scenario(f => {
                f.Log.Append(Stage.Pending, "", f.Boot);
                f.Third();
                f.Boot = "boot-2";
                f.Reopen();
                f.Expect(Stage.Conflict, 0, 0);
                Throws<Refusal>(f.Undo);
                f.Candidate();
                f.Live.Token = "not-ours";
                Throws<Refusal>(f.Undo);
                f.Expect(Stage.Conflict, 0, 0);
            });
            Scenario(f => {
                f.Log.Append(Stage.Pending, "");
                f.Candidate();
                f.Reopen();
                f.Expect(Stage.Conflict, 0, 0);
                Throws<Refusal>(f.Undo); // Service process identity was never captured.
            }, Plan.Service);
            Scenario(f => {
                f.Commit();
                f.Live.Token = "running:process-2";
                f.Reopen();
                f.Expect(Stage.Conflict, 1, 0);
                Throws<Refusal>(f.Undo);
            }, Plan.Service);
            Scenario(f => {
                f.AfterApply = x => x.Unreadable = true;
                Throws<Injected>(f.Commit);
                f.Expect(Stage.Applied, 1, 0);
                f.Unreadable = false;
                f.Reopen();
                f.Expect(Stage.Verified, 1, 0);
            });
            Scenario(f => {
                f.Log.Append(Stage.Pending, "", f.Boot);
                f.Live.Token = "different-original";
                f.Boot = "boot-2";
                f.Reopen();
                f.Expect(Stage.Conflict, 0, 0);
            });
            Scenario(f => {
                f.Commit();
                f.AfterRestore = x => x.Live.Token = "different-original";
                f.Undo();
                f.Expect(Stage.Conflict, 1, 1);
            });
        }

        private static void UnattributedDriver()
        {
            foreach (bool interrupted in new[] { false, true })
            {
                Scenario(f => {
                    if (interrupted)
                    {
                        f.Log.Append(Stage.Pending, "", f.Boot);
                        f.Third();
                        f.Boot = "boot-2";
                        f.Reopen();
                    }
                    else
                    {
                        f.AfterApply = x => { x.Third(); throw new Injected(); };
                        Throws<Injected>(f.Commit);
                    }
                    int writes = interrupted ? 0 : 1;
                    f.Expect(Stage.Conflict, writes, 0);
                    Assert(f.Log.Token == "", "a third state cannot establish ownership");

                    // Someone else later installs the exact package in the plan.
                    // Neither a fresh review nor approval can attribute that change to us.
                    f.Candidate();
                    f.Reopen();
                    string hash = f.Log.LastHash;
                    Throws<Refusal>(f.Undo);
                    f.Expect(Stage.Conflict, writes, 0);
                    Assert(f.Log.LastHash == hash && f.Live.Token == f.Captured, "external binding changed");

                    f.Original();
                    f.Reopen();
                    f.Expect(Stage.Unchanged, writes, 0);
                });
            }
        }

        private static void LostBinding()
        {
            foreach (bool manual in new[] { false, true })
            foreach (bool unhealthy in new[] { false, true })
            {
                Scenario(f => {
                    f.Commit();
                    if (unhealthy)
                    {
                        f.Live.Healthy = false;
                        f.Reopen();
                        f.Expect(Stage.Conflict, 1, 0);
                        Assert(f.Log.Token == f.Captured, "health failure lost attributable binding");
                    }
                    f.Third();
                    if (manual) Throws<Refusal>(f.Undo);
                    else f.Reopen();
                    AssertLost(f, 0);
                });
            }
            Scenario(f => {
                f.AfterApply = x => x.Third();
                f.Commit();
                AssertLost(f, 0);
            });
            Scenario(f => {
                f.Commit();
                f.BeforeRestore = x => {
                    x.Third();
                    Engine.RequireRestoreOwner(x.Log, x.Observe());
                };
                Throws<Refusal>(f.Undo);
                f.BeforeRestore = null;
                AssertLost(f, 0);
            });
            foreach (bool restore in new[] { false, true })
            {
                Scenario(f => {
                    // The observer encountered a foreign package but by the time
                    // the caller handles the error the approved bytes are back.
                    Action<Fake> changed = x => { x.Candidate(); throw new BindingChanged(); };
                    if (restore)
                    {
                        f.Commit();
                        f.AfterRestore = changed;
                        Throws<Refusal>(f.Undo);
                    }
                    else
                    {
                        f.AfterApply = changed;
                        Throws<Refusal>(f.Commit);
                    }
                    AssertLost(f, restore ? 1 : 0);
                });
            }
            Scenario(f => {
                f.Commit();
                f.AfterRestore = x => x.Third();
                f.Undo();
                AssertLost(f, 1);
            });
            Scenario(f => {
                f.Commit();
                f.AfterRestore = x => { x.Candidate(); x.Live.Healthy = false; };
                f.Undo();
                f.Expect(Stage.Conflict, 1, 1);
                f.Reopen();
                f.AfterRestore = null;
                f.Undo();
                f.Expect(Stage.Restored, 1, 2);
            });
        }

        private static void AssertLost(Fake f, int restores)
        {
            // A second installer now binds the identical package. Persisting
            // the first observation must prevent approval after process loss.
            f.Candidate();
            f.Log = Journal.Load(f.Log.Folder);
            string hash = f.Log.LastHash;
            f.Reopen();
            Throws<Refusal>(f.Undo);
            f.Expect(Stage.Conflict, 1, restores);
            Assert(f.Log.Token == "" && f.Log.LastHash == hash && f.Live.Token == f.Captured,
                "re-attributed an external binding");
            Throws<Refusal>(() => f.Log.Append(Stage.Conflict, f.Captured));
            Throws<Refusal>(() => f.Log.Append(Stage.Conflict, ""));
            f.Original();
            f.Reopen();
            f.Expect(Stage.Unchanged, 1, restores);
        }

        private static void Reboots()
        {
            foreach (bool restore in new[] { false, true })
            {
                Scenario(f => {
                    // Interrupt the outcome record *after* the operation reports a required reboot.
                    FileStream held = null;
                    Action<Fake> interrupt = x => held = File.Open(Path.Combine(x.Log.Folder, "Plan.bin"),
                        FileMode.Open, FileAccess.Read, FileShare.None);
                    if (restore)
                    {
                        f.Commit();
                        f.Boot = "before-restore"; // The apply stamp cannot stand in for the restore stamp.
                        f.RestoreReboot = true;
                        f.AfterRestore = interrupt;
                    }
                    else
                    {
                        f.Reboot = true;
                        f.AfterApply = interrupt;
                    }
                    try { Throws<IOException>(restore ? (Action)f.Undo : f.Commit); }
                    finally { if (held != null) held.Dispose(); }
                    f.Expect(restore ? Stage.Restoring : Stage.Pending, 1, restore ? 1 : 0);
                    Assert(Journal.Load(f.Log.Folder).BootStamp == f.Boot, "durable boot stamp before mutation");
                    f.BlockedReopen();
                    f.Boot = "";
                    f.BlockedReopen();
                    f.Boot = "after-interruption";
                    f.Reopen();
                    f.Expect(restore ? Stage.Restored : Stage.Verified, 1, restore ? 1 : 0);
                });
                foreach (string missing in new string[] { null, "" })
                {
                    Scenario(f => {
                        // Without an earlier identity even a valid current boot cannot prove a restart.
                        f.Log.Append(Stage.Pending, "", missing);
                        if (restore)
                        {
                            f.Log.Append(Stage.Applied, f.Captured);
                            f.Log.Append(Stage.Restoring, f.Captured, missing);
                        }
                        else f.Candidate();
                        f.BlockedReopen();
                        f.Boot = "different-boot";
                        f.BlockedReopen();
                        f.Expect(restore ? Stage.Restoring : Stage.Pending, 0, 0);
                    });
                }
            }
            Scenario(f => {
                foreach (string invalidBoot in new[] { "", "  ", new string('b', 129) })
                {
                    f.Boot = invalidBoot;
                    Throws<Refusal>(f.Commit);
                    f.Expect(Stage.Ready, 0, 0);
                }
            });
            Scenario(f => {
                f.Reboot = f.RestoreReboot = true;
                f.Commit();
                f.Expect(Stage.Reboot, 1, 0);
                Throws<Refusal>(f.Undo);
                Throws<Refusal>(f.Reopen);
                f.Boot = null;
                Throws<Refusal>(f.Reopen);
                f.Expect(Stage.Reboot, 1, 0);
                f.Boot = "boot-2";
                f.Reopen();
                f.Expect(Stage.Verified, 1, 0);
                f.Undo();
                f.Expect(Stage.RestoreReboot, 1, 1);
                Throws<Refusal>(f.Undo);
                Throws<Refusal>(f.Reopen);
                f.Expect(Stage.RestoreReboot, 1, 1);
                f.Boot = "boot-3";
                f.Reopen();
                f.Expect(Stage.Restored, 1, 1);
            });
            Scenario(f => {
                f.Reboot = f.RestoreReboot = true;
                f.Commit();
                f.Live.Healthy = false;
                f.Boot = "boot-2";
                f.Reopen();
                f.Expect(Stage.Conflict, 1, 0);
                f.Undo();
                f.Third();
                f.Boot = "boot-3";
                f.Reopen();
                f.Expect(Stage.Conflict, 1, 1);
                Throws<Refusal>(f.Undo);
            });
        }

        private static void Integrity()
        {
            foreach (bool full in new[] { false, true })
            {
                Scenario(f => {
                    f.Candidate();
                    f.Log.Append(Stage.Pending, "");
                    if (full) f.Log.Append(Stage.Applied, f.Captured);
                    f.Log.Append(Stage.Conflict, f.Captured);
                    for (int i = 0; i < 13; i++)
                    {
                        f.Log.Append(Stage.Restoring, f.Captured);
                        f.Log.Append(Stage.Conflict, f.Captured);
                    }
                    f.RestoreReboot = true;
                    if (full)
                    {
                        // 30 records. Refuse before invoking restore, even if a reboot might be unnecessary.
                        Throws<Refusal>(f.Undo);
                        f.Expect(Stage.Conflict, 0, 0);
                    }
                    else
                    {
                        // 29 records. The remaining three slots must suffice through reboot verification.
                        f.Undo();
                        f.Expect(Stage.RestoreReboot, 0, 1);
                        f.Boot = "boot-2";
                        f.Reopen();
                        f.Expect(Stage.Restored, 0, 1);
                    }
                });
            }
            Scenario(f => {
                var plan = f.Log.Item;
                string hash = plan.Digest();
                foreach (var field in typeof(Plan).GetFields(BindingFlags.Instance | BindingFlags.Public))
                {
                    object old = field.GetValue(plan);
                    object changed = old is long ? (object)((long)old + 1) : old + "!";
                    field.SetValue(plan, changed);
                    Assert(plan.Digest() != hash, "unbound plan field " + field.Name);
                    field.SetValue(plan, old);
                }
                plan.Risk = "";
                Throws<Refusal>(plan.Validate);
                plan.Risk = "altered";
                Throws<Refusal>(f.Commit);
                plan.NewVersion = plan.OldVersion;
                Throws<Refusal>(plan.Validate);
                f.Log = Journal.Load(f.Log.Folder);
                f.Expect(Stage.Ready, 0, 0);
            });
            Scenario(f => {
                Throws<Refusal>(() => f.Log.Append(Stage.Verified, ""));
                Throws<Refusal>(() => f.Log.Append(Stage.Pending, new string('x', 257)));
                f.Expect(Stage.Ready, 0, 0);
            });
            Scenario(f => {
                var stale = Journal.Load(f.Log.Folder);
                f.Log.Append(Stage.Pending, "");
                Throws<Refusal>(stale.Fresh);
                File.Delete(Path.Combine(f.Log.Folder, "001.event"));
                Throws<Refusal>(f.Log.Fresh);
                Throws<Refusal>(() => Journal.Load(f.Log.Folder)); // A fresh process has no in-memory head.
            });
            Scenario(f => {
                f.Log.Append(Stage.Pending, "", f.Boot);
                File.Delete(Path.Combine(f.Log.Folder, "001.seal"));
                Throws<Refusal>(() => Journal.Load(f.Log.Folder));
            });
            Scenario(f => {
                f.Log.Append(Stage.Pending, "", f.Boot);
                File.Copy(Path.Combine(f.Log.Folder, "000.seal"), Path.Combine(f.Log.Folder, "001.seal"), true);
                Throws<Refusal>(() => Journal.Load(f.Log.Folder));
            });
            Scenario(f => {
                f.Log.Append(Stage.Pending, "");
                File.Copy(Path.Combine(f.Log.Folder, "000.event"), Path.Combine(f.Log.Folder, "001.event"), true);
                Throws<Refusal>(f.Reopen);
            });
            Scenario(f => {
                // Both records are genuine and transitions legal. Only the hash of
                // the predecessor distinguishes the two branches of this test log.
                f.Log.Append(Stage.Pending, "");
                f.Log.Append(Stage.Applied, f.Captured);
                string path = Path.Combine(f.Log.Folder, "002.event");
                string anchor = Path.Combine(f.Log.Folder, "002.seal");
                byte[] stale = File.ReadAllBytes(path);
                byte[] staleAnchor = File.ReadAllBytes(anchor);
                File.Delete(path);
                File.Delete(anchor);
                File.Delete(Path.Combine(f.Log.Folder, "001.event"));
                File.Delete(Path.Combine(f.Log.Folder, "001.seal"));
                f.Log = Journal.Load(f.Log.Folder);
                f.Log.Append(Stage.Pending, "");
                File.WriteAllBytes(path, stale);
                File.WriteAllBytes(anchor, staleAnchor);
                Throws<Refusal>(f.Reopen);
            });
            Scenario(f => {
                string path = Path.Combine(f.Log.Folder, "Plan.bin");
                byte[] blob = File.ReadAllBytes(path);
                blob[blob.Length - 1] ^= 1;
                File.WriteAllBytes(path, blob);
                Throws<CryptographicException>(f.Commit);
                Assert(f.Writes == 0 && f.Restores == 0, "tampered plan reached target");
            });
        }
    }
}
