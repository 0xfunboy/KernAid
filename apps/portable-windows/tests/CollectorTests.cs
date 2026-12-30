// The smoke test reads only the local snapshots and never calls the update searcher.
using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Threading;
using SoundDevice = KernAid.Portable.ExtraCollectors.SoundDevice;
using PrintCounters = KernAid.Portable.ExtraCollectors.PrintCounters;

namespace KernAid.Portable
{
    internal static class CollectorTests
    {
        private static readonly Dictionary<string, string> Fields = new Dictionary<string, string> {
            {"system", "os build os64 logical_cpu ram_mib uptime_h"},
            {"boot_history", "days boots boot_last_ms boot_median_ms boot_peak_ms boot_complete bugchecks crash_complete complete"},
            {"sound", "devices faults disabled missing_driver status_errors unknown complete"},
            {"printing", "jobs spooling job_errors not_ready_errors paper_errors complete"},
            {"devices", "present faults disabled missing_drivers unknown complete"},
            {"drivers", "drivers signed unsigned signature_unknown version_unknown complete"},
            {"pnp", "pnp_complete pnp_present pnp_faults pnp_disabled"},
            {"updates", "reboot disabled history complete days success failed"},
            {"connectivity","nic_disabled nic_found proxy_stale"},
            {"antivirus","health clam_bundle complete"},
            {"network", "interfaces up addressed gateway dns configured unknown"},
            {"events", "days logs complete critical errors unexpected_power whea app_errors"},
            {"storage", "volumes low unknown system_free_mib system_free_pct"},
            {"physical", "disks health_warning unhealthy health_unknown counters uncorrected_disks max_temp_c max_wear_pct complete"},
            {"reliability", "days records app_errors app_hangs unexpected_shutdown failed_updates other complete"},
            {"performance", "sample_ms cpu_pct ram_used_pct samples cpu_peak_pct cpu_high_samples ram_peak_pct ram_high_samples complete"},
            {"services", "selected running disabled auto_stopped spooler_running audiosrv_running stisvc_running wsearch_running audiosrv_failed stisvc_failed wsearch_failed wsearch_clean audiosrv_clean spooler_failed spooler_clean"
#if KERNAID_CHAT_TRIAL
                +" trial_running trial_failed trial_exit trial_detail"
#endif
            }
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

        static void Require(bool condition,string reason)
        {
            if (!condition) throw new InvalidOperationException(reason);
        }

        public static void SnapshotTests()
        {
            Require(Workers.HostTool("sound") && Workers.HostTool("printing"),"collectors not in worker registry");
            var ok=new SoundDevice { Code=0,Status="OK" };
            var sound=ExtraCollectors.AssessSound(new[]{ok,new SoundDevice { Code=28,Status="Error" },
                new SoundDevice { Code=22,Status="OK" },new SoundDevice { Code=0,Status="Degraded" }},true);
            Require(sound.Comparable && sound.Status=="warning" && Valid("sound",sound.SafeFacts) &&
                sound.SafeFacts=="devices=4 faults=3 disabled=1 missing_driver=1 status_errors=2 unknown=0 complete=1",
                "count an anomalous device only once");
            sound=ExtraCollectors.AssessSound(new[]{new SoundDevice { Code=0,Status="PRIVATE STATUS" }},true);
            Require(!sound.Comparable && sound.SafeFacts.Contains("faults=nd") && sound.SafeFacts.Contains("unknown=1") &&
                !(sound.SafeFacts+sound.Summary+sound.Details).Contains("PRIVATE"),"ignore arbitrary provider status text");
            sound=ExtraCollectors.AssessSound(new[]{new SoundDevice { Code=null,Status="Error" }},true);
            Require(!sound.Comparable && sound.Status=="warning" && sound.SafeFacts.Contains("faults=1") &&
                sound.SafeFacts.Contains("disabled=nd"),"status-only evidence lost");
            Require(!ExtraCollectors.AssessSound(new[]{ok},false).Comparable &&
                ExtraCollectors.AssessSound(new SoundDevice[0],true).Status=="unknown" &&
                ExtraCollectors.AssessSound(new[]{ok},true).Status=="ok","empty, partial or healthy audio inventory");
            var counts=new PrintCounters { Jobs=4,Spooling=0,Errors=3,NotReady=2,OutOfPaper=1 };
            var queue=ExtraCollectors.AssessPrinting(new[]{counts},true);
            Require(queue.Comparable && queue.Status=="info" && Valid("printing",queue.SafeFacts) &&
                queue.SafeFacts=="jobs=4 spooling=0 job_errors=3 not_ready_errors=2 paper_errors=1 complete=1",
                "past errors and a queue snapshot cannot establish a current printer fault");
            counts.Jobs=0;counts.OutOfPaper=null;
            queue=ExtraCollectors.AssessPrinting(new[]{counts},true);
            Require(!queue.Comparable && queue.SafeFacts.Contains("jobs=0") && queue.SafeFacts.Contains("paper_errors=nd"),
                "partial counters turned into healthy readings");
            Require(!ExtraCollectors.AssessPrinting(new[]{counts},false).Usable &&
                !ExtraCollectors.AssessPrinting(new[]{counts,counts},true).Usable &&
                !ExtraCollectors.AssessPrinting(new PrintCounters[0],true).Usable &&
                !ExtraCollectors.AssessPrinting(new[]{new PrintCounters()},true).Usable,"missing or ambiguous aggregate");
        }

        public static int Main(string[] args)
        {
            if (args.Length!=0)
                return args.Length==2 && (args[1]=="sound" || args[1]=="printing" || args[1]=="antivirus") ? Workers.Child(args) : 2;
            SnapshotTests();
            if (Collectors.Run("other").Status != "error" || !AggregateTests()) return 1;
            int measured = 0;
            foreach (string id in Fields.Keys)
            {
                Evidence e = id=="sound" || id=="printing" || id=="antivirus" ?
                    Workers.Run(id,false,CancellationToken.None) : Collectors.Run(id);
                if (e.Id != id || String.IsNullOrWhiteSpace(e.Summary) || e.Details.Length > 185000 ||
                    e.SafeFacts.Length > 2400 || !Regex.IsMatch(e.Status, @"\A(?:ok|warning|info|unknown)\z")) return 1;
                if (id=="antivirus" && !e.Usable)return 1;
                if (e.Status != "unknown" || e.SafeFacts != "unavailable")
                {
                    if (!Valid(id, e.SafeFacts)) return 1;
                    measured++;
                }
                Console.WriteLine("{0} status={1} characters={2}", id, e.Status, e.Details.Length);
            }
            Console.WriteLine("Local snapshots with validated aggregate fields: {0}/{1}", measured, Fields.Count);
            return measured == 0 ? 1 : 0;
        }
    }
}
