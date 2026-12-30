using System;
using System.Collections.Generic;
using System.Linq;

namespace KernAid.Portable
{
    // Synthetic intervals only. Calling these tests never starts a collector.
    internal static class PerformanceTests
    {
        static void Check(bool success,string label)
        {
            if(!success) throw new InvalidOperationException("Performance test failed: "+label);
        }
        static int[] All(int n) { return Enumerable.Repeat(n,5).ToArray(); }
        static Evidence Sample(int[] cpu,int[] ram)
        {
            return PerformanceDiagnosis.Summarize(3760,cpu,ram,true);
        }
        static Evidence Changed(Evidence original,string oldValue,string newValue)
        {
            string facts=original.SafeFacts.Replace(oldValue,newValue);
            if(facts==original.SafeFacts) throw new InvalidOperationException("Invalid test mutation");
            return new Evidence("performance",original.Status,"","",facts);
        }

        static void Measure()
        {
            Check(PerformanceDiagnosis.CpuPercent(80,90,10)==20 &&
                PerformanceDiagnosis.CpuPercent(0,0,32)==100 &&
                PerformanceDiagnosis.CpuPercent(50,50,0)==0,"idle is part of kernel time");
            Check(PerformanceDiagnosis.CpuPercent(1,0,10)==-1 &&
                PerformanceDiagnosis.CpuPercent(-1,15,12)==-1 &&
                PerformanceDiagnosis.CpuPercent(0,0,0)==-1 &&
                PerformanceDiagnosis.CpuPercent(1,Int64.MaxValue,1)==-1,"reject invalid counters");

            var spike=Sample(new[]{100,35,90,20,91},All(30));
            var cpu=Sample(new[]{92,90,65,91,99},All(51));
            var ram=Sample(All(41),All(93));
            var both=Sample(All(98),All(96));
            var normal=Sample(All(22),All(56));
            Check(!PerformanceDiagnosis.Sustained(spike) && spike.Status=="info" &&
                PerformanceDiagnosis.Assess(spike).Contains("Picchi") &&
                !PerformanceDiagnosis.Recovered(spike,normal),"transient spike is not a failure or a fix");
            Check(cpu.Status=="warning" && PerformanceDiagnosis.Sustained(cpu) &&
                cpu.SafeFacts.Contains("cpu_high_samples=4") && cpu.SafeFacts.Contains("cpu_pct=87 ") &&
                PerformanceDiagnosis.Assess(cpu).Contains("CPU"),"four high intervals with one dip");
            Check(PerformanceDiagnosis.Sustained(ram) && PerformanceDiagnosis.Assess(ram).Contains("RAM") &&
                PerformanceDiagnosis.Assess(both).Contains("CPU e RAM"),"memory and combined loads");
            foreach(var high in new[]{cpu,ram,both}) {
                Check(PerformanceDiagnosis.Recovered(high,normal) &&
                    PerformanceDiagnosis.Compare(high,normal).Contains("Prova di nuovo"),"repeat functional test after measured recovery");
                Check(!PerformanceDiagnosis.Recovered(high,high) &&
                    !PerformanceDiagnosis.Recovered(high,Sample(All(15),All(85))) &&
                    !PerformanceDiagnosis.Recovered(high,Sample(All(86),All(36))),"other resource still pressured");
            }
            Check(!PerformanceDiagnosis.Recovered(cpu,Sample(All(80),All(60))) &&
                !PerformanceDiagnosis.Recovered(normal,cpu) && !PerformanceDiagnosis.Recovered(normal,normal),
                "small change, regression and healthy baseline");
            for(int n=0;n<=100;n++) {
                var test=Sample(All(n),All(20));
                Check(PerformanceDiagnosis.Sustained(test)==(n>=90),"threshold "+n);
            }
            // The guest protocol reserves "PASS CPU" for the controlled load
            // measurement. These are isolated tests of the scoring algorithm.
            Console.WriteLine("PASS PerformanceDiagnosis CPU and RAM series, spikes, pressure and repeat measurement");
        }

        static void Incomplete()
        {
            var high=Sample(All(98),All(50));
            var normal=Sample(All(20),All(40));
            var partial=Sample(new[]{50,20,-1,50,55},All(40));
            Check(!partial.Comparable && partial.Status=="unknown" && partial.SafeFacts.Contains("cpu_pct=nd") &&
                partial.SafeFacts.Contains("ram_used_pct=40"),"retain available metric without inventing values");
            foreach(var invalid in new[] {
                partial,Sample(All(12),All(101)),Sample(new[]{15,15},All(22)),
                PerformanceDiagnosis.Summarize(3750,All(20),All(40),false),
                PerformanceDiagnosis.Summarize(5500,All(20),All(40),true),
                Changed(normal,"samples=5 ","samples=3 "),
                Changed(normal,"cpu_pct=20","cpu_pct=1"),
                Changed(normal,"cpu_peak_pct=20","cpu_peak_pct=91"),
                Changed(normal,"ram_high_samples=0","ram_high_samples=1"),
                Changed(normal,"complete=1","complete=1 cpu_pct=20"),
                Changed(normal,"ram_peak_pct=40","ram_peak_pct=39"),
                Changed(normal,"sample_ms=3760","sample_ms=2147483647"),
                Changed(normal,"cpu_pct=20","cpu_pct=020"),
                new Evidence("performance","warning","","",normal.SafeFacts),
                new Evidence("network","info","","",normal.SafeFacts),
                Evidence.Missing("performance","incompleto")
            }) {
                Check(!PerformanceDiagnosis.Recovered(high,invalid) && !PerformanceDiagnosis.Sustained(invalid) &&
                    PerformanceDiagnosis.Compare(high,invalid).Contains("non disponibile"),
                    "invalid or partial window cannot prove recovery");
            }
            Check(!PerformanceDiagnosis.Recovered(high,PerformanceDiagnosis.Summarize(4900,All(20),All(40),true)),
                "different sampling windows");
            Check(!PerformanceDiagnosis.Recovered(null,normal) && !PerformanceDiagnosis.Recovered(high,null) &&
                !PerformanceDiagnosis.Sustained(null),"missing observations");
            Console.WriteLine("PASS incomplete and inconsistent performance evidence remains inconclusive");
        }

        static PerformanceDiagnosis.ProcessSample Row(string stamp,long ticks,long size)
        {
            return new PerformanceDiagnosis.ProcessSample { Created=stamp,Kernel=ticks, User=0,
                ReadBytes=size,WrittenBytes=0,WorkingSet=size };
        }
        static void ProcessIdentity()
        {
            var before=new Dictionary<int,PerformanceDiagnosis.ProcessSample> {
                {120,Row("same",30,10)}, {121,Row("same",20,10)}, {122,Row("old",30,10)},
                {123,Row("ended",30,10)}
            };
            var after=new Dictionary<int,PerformanceDiagnosis.ProcessSample> {
                {120,Row("same",40,8388608)}, {121,Row("same",70,4194304)},
                {122,Row("new",500,99999999)}, {124,Row("other",600,99999999)}
            };
            var details=PerformanceDiagnosis.LocalRanking(before,after);
            Check(details.Contains("PID 121   ·   PID 120") && details.Contains("PID 120 (8,0 MiB)") &&
                !details.Contains("PID 122") && !details.Contains("PID 123") && !details.Contains("PID 124") &&
                !details.Contains("same"),"CPU ranking, new processes and reused PIDs");
            after[120]=Row("same",0,0);
            after[121]=Row("same",0,0);
            Check(!PerformanceDiagnosis.LocalRanking(before,after).Contains("PID") &&
                !PerformanceDiagnosis.LocalRanking(null,after).Contains("PID"),"regressed counters and missing process snapshots");
            var evidence=Sample(All(95),All(25));
            evidence.Details+=details;
            Check(!evidence.SafeFacts.Contains("PID") && !evidence.Summary.Contains("PID"),"process details stay local");
            Console.WriteLine("PASS local process ranking excludes reused IDs and regressed counters");
        }

        public static void Run()
        {
            Measure();
            Incomplete();
            ProcessIdentity();
        }
    }
}
