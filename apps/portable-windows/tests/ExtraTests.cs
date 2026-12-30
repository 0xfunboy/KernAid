using System;
using System.Collections.Generic;
using Disk = KernAid.Portable.ExtraCollectors.Disk;
using Counter = KernAid.Portable.ExtraCollectors.Counter;
using Record = KernAid.Portable.ExtraCollectors.Record;

namespace KernAid.Portable
{
    // Synthetic rows only. Neither provider is opened here.
    internal static class ExtraTests
    {
        private static void Check(bool success, string reason)
        {
            if (!success) throw new InvalidOperationException("ExtraCollectors " + reason);
        }

        private static bool Fact(Evidence e, string token)
        {
            return (" " + e.SafeFacts + " ").Contains(" " + token + " ");
        }

        private static void Disks()
        {
            var first = new Disk { Id = "PrivateId", Health = 0, Size = 500000000000UL, Media = 4,
                Metrics = new Counter { Id = "privateid", Reads = 0, Writes = 0, Temperature = 32, Wear = 5 } };
            var second = new Disk { Id = "1", Health = 0,
                Metrics = new Counter { Id = "1", Reads = 0, Writes = 0, Temperature = 45, Wear = 0 } };
            Disk[] sample = { first, second };
            Evidence e = ExtraCollectors.AssessDisks(sample, true);
            Check(e.Comparable && e.Status == "ok" && Fact(e, "disks=2") && Fact(e, "uncorrected_disks=0") &&
                Fact(e, "max_wear_pct=5") && Fact(e, "max_temp_c=45") && Fact(e, "counters=2") &&
                !(e.SafeFacts + e.Summary + e.Details).Contains("PrivateId"), "complete storage sample, no identifiers");
            second.Health = 2;
            first.Health = 1;
            first.Metrics.Reads = 65537;
            first.Metrics.Writes = 4;
            e = ExtraCollectors.AssessDisks(sample, true);
            Check(e.Status == "warning" && Fact(e, "health_warning=1") && Fact(e, "unhealthy=1") &&
                Fact(e, "uncorrected_disks=1") && !e.SafeFacts.Contains("65537"), "count disks, not raw errors");
            second.Health = first.Health = 0;
            first.Metrics.Reads = first.Metrics.Writes = 0;
            first.Metrics.Wear = 100;
            Check(ExtraCollectors.AssessDisks(sample, true).Status == "warning", "wear limit independent of health status");
            first.Metrics.Id = "1";
            e = ExtraCollectors.AssessDisks(sample, true);
            Check(!e.Comparable && Fact(e, "uncorrected_disks=nd") && Fact(e, "counters=1") &&
                Fact(e, "max_wear_pct=nd") && !e.Details.Contains("100%"), "unrelated counters never attributed");
            first.Metrics = null;
            second.Metrics.Reads = UInt64.MaxValue;
            second.Metrics.Temperature = 0;
            second.Metrics.Wear = Byte.MaxValue;
            second.Health = 5;
            e = ExtraCollectors.AssessDisks(sample, true);
            Check(!e.Comparable && e.Status != "ok" && Fact(e, "health_unknown=1") && Fact(e, "unhealthy=nd") &&
                Fact(e, "counters=nd") && Fact(e, "max_temp_c=nd") && Fact(e, "max_wear_pct=nd") &&
                Fact(e, "uncorrected_disks=nd"), "missing and sentinel values do not become zero");
            second.Metrics.Writes = 1;
            e = ExtraCollectors.AssessDisks(sample, false);
            Check(!e.Comparable && e.Status == "warning" && Fact(e, "uncorrected_disks=1"),
                "positive finding survives partial data");
            second.Id = "PRIVATEID";
            Check(ExtraCollectors.AssessDisks(sample, true).Status == "unknown" &&
                ExtraCollectors.AssessDisks(new Disk[0], true).Status == "unknown", "duplicate or empty inventory");
        }

        private static readonly DateTime Now = new DateTime(2026, 12, 20, 13, 45, 0, DateTimeKind.Utc);

        private static Record Event(uint number, string log, string source, uint code)
        {
            return new Record { Number = number, Log = log, Source = source, Identifier = code, Utc = Now.AddMinutes(-number) };
        }

        private static void Records()
        {
            var events = new List<Record> {
                Event(1, "Application", "Application Error", 1000),
                Event(2, "Application", "APPLICATION HANG", 1002),
                Event(3, "System", "EventLog", 6008),
                Event(4, "System", "Microsoft-Windows-WindowsUpdateClient", 20),
                Event(5, "Application", "PrivateSource", 1000),
                Event(6, "System", "Application Error", 1000),
                Event(7, "System", "Microsoft-Windows-WindowsUpdateClient", 19)
            };
            Evidence e = ExtraCollectors.AssessRecords(events, true, Now);
            Check(e.Status == "warning" && e.Comparable && Fact(e, "days=7") && Fact(e, "records=7") &&
                Fact(e, "app_errors=1") && Fact(e, "app_hangs=1") && Fact(e, "unexpected_shutdown=1") &&
                Fact(e, "failed_updates=1") && Fact(e, "other=3") &&
                !(e.Details + e.Summary + e.SafeFacts).Contains("PrivateSource"), "classify exact source, log and id only");
            var partial = new List<Record> { events[0], events[0], events[1], events[2], events[3] };
            partial[2].Utc = Now.AddDays(-7).AddTicks(-1);
            partial[3].Utc = Now.AddMinutes(1);
            partial[4].Number = null;
            e = ExtraCollectors.AssessRecords(partial, true, Now);
            Check(!e.Comparable && Fact(e, "records=1") && Fact(e, "app_errors=1") && Fact(e, "app_hangs=nd") &&
                Fact(e, "unexpected_shutdown=nd") && Fact(e, "failed_updates=nd"), "deduplicate records and reject invalid times");
            events[6].Utc = Now.AddDays(-7);
            e = ExtraCollectors.AssessRecords(new[] { events[6] }, false, Now);
            Check(!e.Comparable && Fact(e, "other=1") && Fact(e, "app_errors=nd"), "truncated enumeration");
            Check(ExtraCollectors.AssessRecords(new Record[0], true, Now).Status == "unknown" &&
                ExtraCollectors.AssessRecords(new[] { new Record() }, false, Now).Status == "unknown",
                "empty and unavailable history do not establish good health");
        }

        public static void Run()
        {
            Disks();
            Records();
            Console.WriteLine("PASS physical storage and reliability history under missing, partial and conflicting data");
        }
    }
}
