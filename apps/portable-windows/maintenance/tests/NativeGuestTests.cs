using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.Principal;

namespace KernAid.Maintenance
{
    // Compiled into MaintenanceTests.exe only. Use the same SetupAPI checks as
    // binding, without opening any INF, building driver lists or invoking Find.
    internal static partial class DriverBinding
    {
        internal static void CheckPresentIdentity(string instance, Guid deviceClass, string hardware)
        {
            using (var device = new Device(instance)) device.Validate(deviceClass, hardware);
        }
    }

    internal static class NativeGuestTests
    {
        const string ExpectedBios = "06946421-77db-4b33-9942-639e7ffd9aeb";

        static ManagementObjectSearcher Query(string query)
        {
            return new ManagementObjectSearcher(@"root\cimv2", query, new EnumerationOptions {
                Rewindable = false, ReturnImmediately = true, Timeout = TimeSpan.FromSeconds(7)
            });
        }

        static bool ExpectedGuest()
        {
            using (var search = Query("SELECT UUID FROM Win32_ComputerSystemProduct"))
            using (var rows = search.Get())
            {
                int count = 0;
                foreach (ManagementObject row in rows) using (row)
                {
                    if (!String.Equals(ExpectedBios, row["UUID"] as string, StringComparison.OrdinalIgnoreCase))
                        return false;
                    ++count;
                }
                return count == 1;
            }
        }

        static bool Digest(string value)
        {
            return value != null && value.Length == 64 && value.All(c => "0123456789abcdef".Contains(c));
        }

        static bool ValidProfiles(List<ServiceRepair> rows)
        {
            var expected = new HashSet<string> { "Audiosrv", "StiSvc", "WSearch" };
            foreach (var row in rows)
            {
                if (!expected.Remove(row.Name) || String.IsNullOrWhiteSpace(row.Summary) ||
                    (row.Running && row.Stopped) || (row.CanStart && (!row.Stopped || row.CleanStop)))
                    return false;
                // SCM can expose running status but deny access to the process.
                // A partial observation must never grant a transaction identity.
                if (row.Fingerprint == "" && row.ConfigId == "")
                {
                    if (row.CanStart || row.Stopped || row.CleanStop) return false;
                }
                else if (!Digest(row.Fingerprint) || !Digest(row.ConfigId)) return false;
            }
            return expected.Count == 0;
        }

        static bool ConfirmServiceStatus(List<ServiceRepair> profiles)
        {
            // Corroborate a real SCM observation independently. Three fallback
            // rows produced by caught exceptions are not a successful check.
            int matches = 0;
            using (var search = Query("SELECT Name, State FROM Win32_Service WHERE " +
                "Name='Audiosrv' OR Name='StiSvc' OR Name='WSearch'"))
            using (var rows = search.Get())
            {
                foreach (ManagementObject row in rows) using (row)
                {
                    var service = profiles.Single(p => String.Equals(p.Name, row["Name"] as string,
                        StringComparison.OrdinalIgnoreCase));
                    string state = row["State"] as string;
                    if (service.Running && state == "Running" || service.Stopped && state == "Stopped")
                        ++matches;
                }
            }
            return matches > 0;
        }

        static bool Testable(Hardware h)
        {
            Guid id;
            return h.Problem == 0 && h.Signed && !String.IsNullOrWhiteSpace(h.Inf) &&
                Guid.TryParseExact(h.ClassGuid, "D", out id) && id != Guid.Empty &&
                h.Ids.Length > 0 && !String.IsNullOrWhiteSpace(h.Ids[0]);
        }

        static int CheckCandidates(List<Hardware> present)
        {
            // Exercise the product matcher on a real excluded device, using
            // only its observed class and ID. Never enter plan preparation.
            var excluded = present.FirstOrDefault(h => !h.Eligible && h.Ids.Length > 0 &&
                !String.IsNullOrWhiteSpace(h.Ids[0]));
            if (excluded != null && Hardware.Match(present, new DriverSource {
                Category = excluded.Category, HardwareId = excluded.Ids[0]
            }) != null) return 72;

            var eligible = present.Where(h => h.Eligible).ToList();
            int direct = 0;
            var screened = new HashSet<Hardware>();
            foreach (var h in eligible)
            {
                string id = h.Ids.FirstOrDefault(value => Hardware.Direct(present, h, value));
                if (id == null) continue;
                ++direct;
                if (Hardware.Match(present, new DriverSource { Category = h.Category, HardwareId = id }) != h)
                    return 73;
                try { h.CheckNetwork(); }
                catch (Refusal) { continue; }
                DriverBinding.CheckPresentIdentity(h.Instance, new Guid(h.ClassGuid), id);
                screened.Add(h);
            }

            // These are preflight counts, not proof of exportability or an
            // installable update. An unavailable cache is distinct from zero.
            List<DriverSource> offers = null;
            try { offers = DriverSource.Discover(false); }
            catch (InvalidOperationException) { }
            int matched = offers == null ? -1 : offers.Count(o => screened.Contains(Hardware.Match(present, o)));
            // The local Esiti.txt accepts diagnostic lines. Keep the existing
            // controller's 20-field summary and its UI PnP counters unchanged.
            Console.WriteLine(String.Format(CultureInfo.InvariantCulture,
                "QA Driver present={0} eligible={1} direct={2} screened={3} cached={4} matched={5}",
                present.Count, eligible.Count, direct, screened.Count, offers == null ? -1 : offers.Count, matched));
            return 0;
        }

        public static int RunIfGuest()
        {
            int stage = 61;
            try
            {
                string path = typeof(NativeGuestTests).Assembly.Location;
                string root = Path.GetPathRoot(path);
                var drive = new DriveInfo(root);
                if (drive.DriveType == DriveType.Fixed) return 0;
                if (drive.DriveType != DriveType.CDRom || drive.VolumeLabel != "KERNAID_QA" ||
                    !String.Equals(path, Path.Combine(root, @"QA\MaintenanceTests.exe"), StringComparison.OrdinalIgnoreCase))
                    return stage;
                stage = 62;
                using (var process = Process.GetCurrentProcess())
                using (var user = WindowsIdentity.GetCurrent())
                {
                    if (!Environment.UserInteractive || !Environment.Is64BitProcess || process.SessionId == 0 ||
                        !String.Equals(path, process.MainModule.FileName, StringComparison.OrdinalIgnoreCase) ||
                        new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator))
                        return stage;
                }
                stage = 63;
                if (!ExpectedGuest()) return stage;

                stage = 64;
                var profiles = ServiceRepair.Inspect();
                if (!ValidProfiles(profiles)) return stage;
                stage = 65;
                if (!ConfirmServiceStatus(profiles)) return stage;

                stage = 66;
                var present = Hardware.Read();
                if (present.Count == 0) return stage;
                stage = 67;
                // Prefer stable virtual hardware. Inbox drivers are sufficient.
                var sample = present.Where(Testable)
                    .OrderByDescending(h => h.Instance.StartsWith(@"VMBUS\", StringComparison.OrdinalIgnoreCase))
                    .ThenBy(h => h.Instance, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
                if (sample == null) return stage;
                var expected = new Guid(sample.ClassGuid);
                string hardware = sample.Ids[0];
                stage = 68;
                DriverBinding.CheckPresentIdentity(sample.Instance, expected, hardware);
                stage = 69;
                try { DriverBinding.CheckPresentIdentity(sample.Instance, Guid.NewGuid(), hardware); return stage; }
                catch (InvalidOperationException) { }
                stage = 70;
                try { DriverBinding.CheckPresentIdentity(sample.Instance, expected, @"KERNQA\ABSENT"); return stage; }
                catch (InvalidOperationException) { }
                stage = 71;
                DriverBinding.CheckPresentIdentity(sample.Instance, expected, hardware);
                stage = 74;
                return CheckCandidates(present);
            }
            catch (Exception) { return stage; } // Never log device, process or service data.
        }
    }
}
