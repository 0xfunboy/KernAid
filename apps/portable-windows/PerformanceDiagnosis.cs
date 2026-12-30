using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace KernAid.Portable
{
    // The global counters are independent of the optional local process ranking.
    // Neither PIDs nor application names belong in the model or the report.
    internal static class PerformanceDiagnosis
    {
        const int Samples=5, IntervalMs=750, High=90;
        static readonly CultureInfo Inv=CultureInfo.InvariantCulture;

        internal static bool FrameRate(string question)
        {
            return Regex.IsMatch(question??"", @"\b(?:\d*\s*fps|frame[ -]?(?:rate|time)|stutter\w*|(?:fotogrammi|frame)\s+(?:al|per)\s+secondo)\b",
                RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
        }

        // Windows load counters do not measure frame delivery in a game.
        // Report the observed resource pressure, never an inferred FPS gain.
        internal static string FrameAssessment(Evidence sample)
        {
            var r=Read(sample);
            if(r==null)return "Misure incomplete. Ripeti il controllo durante la scena in cui calano gli FPS. Serve il contatore del gioco per misurare gli FPS.";
            string values="Nel campione la CPU ha una media del "+r.Cpu.Average+"% e la RAM del "+r.Ram.Average+"%. ";
            return values+(r.HighLoad ?
                "Carico persistente su "+(r.Cpu.Sustained?(r.Ram.Sustained?"CPU e RAM":"CPU"):"RAM")+". In «Carico e memoria» controlla quali processi sono attivi mentre giochi. " :
                "Nessun carico persistente su CPU o RAM durante la misura. ")+
                "KernAid non misura direttamente FPS o uso della GPU. Confronta gli FPS nella stessa scena con il contatore del gioco. Riduci solo la risoluzione di rendering, riprova e ripristina il valore iniziale.";
        }

        [StructLayout(LayoutKind.Sequential)]
        struct MemoryStatus
        {
            public uint Length, Load;
            public ulong Physical, Available, PageFile, AvailablePageFile, Virtual, AvailableVirtual, Extended;
        }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("kernel32.dll",ExactSpelling=true)]
        static extern bool GlobalMemoryStatusEx(ref MemoryStatus status);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("kernel32.dll",ExactSpelling=true)]
        static extern bool GetSystemTimes(out long idle,out long kernel,out long user);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("kernel32.dll",ExactSpelling=true)]
        static extern ushort GetActiveProcessorGroupCount();

        internal static int CpuPercent(long idle,long kernel,long user)
        {
            // Windows counts idle time in the kernel counter.
            if(idle<0 || kernel<idle || user<0 || kernel>Int64.MaxValue-user) return -1;
            long total=kernel+user;
            return total==0 ? -1 : (int)(100m*(total-idle)/total);
        }

        internal static Evidence Collect()
        {
            var start=Processes();
            var cpu=new int[Samples];
            var ram=new int[Samples];
            // On multi-group systems GetSystemTimes can cover only one group.
            bool oneGroup=GetActiveProcessorGroupCount()==1;
            long idle,kernel,user;
            bool previous=GetSystemTimes(out idle,out kernel,out user);
            var memory=new MemoryStatus { Length=(uint)Marshal.SizeOf(typeof(MemoryStatus)) };
            var timer=Stopwatch.StartNew();
            long ms=0;
            bool regular=true;
            for(int i=0;i<Samples;i++) {
                Thread.Sleep(IntervalMs);
                long nextIdle,nextKernel,nextUser;
                bool current=GetSystemTimes(out nextIdle,out nextKernel,out nextUser);
                long now=timer.ElapsedMilliseconds;
                if(now-ms<700 || now-ms>1000) regular=false;
                ms=now;
                cpu[i]=oneGroup && previous && current && idle>=0 && kernel>=0 && user>=0 &&
                    nextIdle>=idle && nextKernel>=kernel && nextUser>=user
                    ? CpuPercent(nextIdle-idle,nextKernel-kernel,nextUser-user) : -1;
                previous=current; idle=nextIdle; kernel=nextKernel; user=nextUser;
                ram[i]=GlobalMemoryStatusEx(ref memory) && memory.Physical>0 && memory.Available<=memory.Physical
                    ? (int)(100m*(memory.Physical-memory.Available)/memory.Physical) : -1;
            }
            Evidence result=Summarize(ms,cpu,ram,regular);
            if(!oneGroup) result.Details+="\r\nCPU globale non verificabile su più gruppi di processori.";
            result.Details+="\r\n\r\n"+LocalRanking(start,start==null ? null : Processes());
            return result;
        }

        sealed class Metric
        {
            internal int Average=-1, Peak=-1, HighCount=-1;
            internal bool Sustained { get {return HighCount>=4;} }
            internal Metric(int[] values)
            {
                if(values.Length!=Samples || values.Any(n=>n<0 || n>100)) return;
                Average=values.Sum()/Samples;
                Peak=values.Max();
                HighCount=values.Count(n=>n>=High);
            }
            internal Metric(int average,int peak,int highCount)
            {
                Average=average; Peak=peak; HighCount=highCount;
            }
            internal bool Consistent()
            {
                if(Average<0 || Average>Peak || Peak>100 || HighCount<0 || HighCount>Samples ||
                    (Peak>=High)!=(HighCount>0)) return false;
                // There must exist a sum that would give this rounded-down mean,
                // the observed maximum and exactly this many high readings.
                int min=Peak+Math.Max(0,HighCount-1)*High;
                int max=HighCount*Peak+(Samples-HighCount)*Math.Min(Peak,High-1);
                return Average*Samples<=max && (Average+1)*Samples>min;
            }
            public string Describe(string label)
            {
                return label+"  ·  "+(Average<0 ? "misura incompleta" :
                    "media "+Average+"%, picco "+Peak+"%, almeno "+High+"% in "+HighCount+" intervalli su "+Samples);
            }
        }

        static string Number(long value) { return value<0 ? "nd" : value.ToString(Inv); }
        static string Percent(int value) { return value<0 ? "n.d." : Number(value)+"%"; }

        internal static Evidence Summarize(long ms,int[] cpu,int[] ram,bool regular)
        {
            var c=new Metric(cpu);
            var r=new Metric(ram);
            bool complete=regular && ms>=3500 && ms<=5000 && c.Consistent() && r.Consistent();
            string status=!complete ? "unknown" : c.Sustained || r.Sustained ? "warning" : "info";
            string summary="CPU media "+Percent(c.Average)+"  ·  RAM media "+Percent(r.Average)+
                (!complete ? "  ·  Controllo incompleto" : c.Sustained || r.Sustained ? "  ·  Carico persistente" : "");
            var lines=new StringBuilder();
            lines.AppendLine("Durata rilevamento  "+ms+" ms");
            lines.AppendLine(c.Describe("CPU"));
            lines.AppendLine(r.Describe("RAM in uso"));
            for(int i=0;i<Math.Min(Samples,Math.Min(cpu.Length,ram.Length));i++)
                lines.AppendLine((i+1)+"  ·  CPU "+Percent(cpu[i])+"  ·  RAM "+Percent(ram[i]));
            if(!complete) lines.AppendLine("Dati mancanti o intervalli irregolari. Ripeti il controllo.");
            lines.Append("La soglia di attenzione è il 90% in almeno quattro intervalli su cinque. Ripeti la stessa operazione per confrontare i carichi.");
            return new Evidence("performance",status,summary,lines.ToString(),
                "sample_ms="+Number(ms)+" cpu_pct="+Number(c.Average)+" ram_used_pct="+Number(r.Average)+
                " samples="+Number(Math.Min(cpu.Length,ram.Length))+" cpu_peak_pct="+Number(c.Peak)+
                " cpu_high_samples="+Number(c.HighCount)+" ram_peak_pct="+Number(r.Peak)+
                " ram_high_samples="+Number(r.HighCount)+" complete="+(complete?"1":"0"));
        }

        sealed class Reading
        {
            internal int Ms;
            internal Metric Cpu,Ram;
            internal bool HighLoad { get {return Cpu.Sustained || Ram.Sustained;} }
        }

        static Reading Read(Evidence sample)
        {
            if(sample==null || sample.Id!="performance" || !sample.Comparable || sample.SafeFacts.Length>512) return null;
            string[] names={"sample_ms","cpu_pct","ram_used_pct","samples","cpu_peak_pct","cpu_high_samples",
                "ram_peak_pct","ram_high_samples","complete"};
            var data=new Dictionary<string,int>(StringComparer.Ordinal);
            foreach(string item in sample.SafeFacts.Split(' ')) {
                var pair=item.Split('=');
                int n;
                if(pair.Length!=2 || !names.Contains(pair[0]) || data.ContainsKey(pair[0]) ||
                    !Int32.TryParse(pair[1],NumberStyles.None,Inv,out n) || Number(n)!=pair[1]) return null;
                data.Add(pair[0],n);
            }
            if(data.Count!=names.Length || data["complete"]!=1 || data["samples"]!=Samples ||
                data["sample_ms"]<3500 || data["sample_ms"]>5000) return null;
            var result=new Reading { Ms=data["sample_ms"],
                Cpu=new Metric(data["cpu_pct"],data["cpu_peak_pct"],data["cpu_high_samples"]),
                Ram=new Metric(data["ram_used_pct"],data["ram_peak_pct"],data["ram_high_samples"]) };
            return result.Cpu.Consistent() && result.Ram.Consistent() &&
                sample.Status==(result.HighLoad ? "warning" : "info") ? result : null;
        }

        public static bool Sustained(Evidence sample)
        {
            var r=Read(sample);
            return r!=null && r.HighLoad;
        }

        public static string Assess(Evidence sample)
        {
            var r=Read(sample);
            if(r==null) return "Campionamento incompleto o incoerente. Ripeti «PC lento» mentre si manifesta il problema.";
            if(r.HighLoad) {
                string resource=r.Cpu.Sustained ? r.Ram.Sustained ? "CPU e RAM" : "CPU" : "RAM";
                return "Carico persistente su "+resource+" durante il controllo. Apri «Carico e memoria» e confronta i PID con la scheda Dettagli di Gestione attività. Verifica se il carico coincide con il rallentamento prima di intervenire.";
            }
            if(r.Cpu.Peak>=High || r.Ram.Peak>=High)
                return "Picchi brevi nel campione. Ripeti «PC lento» durante il rallentamento e verifica se il fenomeno si ripresenta.";
            return "Nel campione non emerge un carico persistente su CPU o RAM. Riproduci il rallentamento, controlla il disco e confronta gli eventi alla stessa ora.";
        }

        static bool Comparable(Reading a,Reading b)
        {
            return a!=null && b!=null && Math.Max(a.Ms,b.Ms)*4<=Math.Min(a.Ms,b.Ms)*5;
        }
        static bool Improved(Reading a,Reading b)
        {
            return Comparable(a,b) && a.HighLoad && b.Cpu.Peak<85 && b.Ram.Peak<85 &&
                (!a.Cpu.Sustained || a.Cpu.Average-b.Cpu.Average>=10) &&
                (!a.Ram.Sustained || a.Ram.Average-b.Ram.Average>=10);
        }
        public static bool Recovered(Evidence before,Evidence after)
        {
            return Improved(Read(before),Read(after));
        }
        public static string Compare(Evidence before,Evidence after)
        {
            if(before==null || after==null) return "";
            var a=Read(before);
            var b=Read(after);
            if(!Comparable(a,b)) return "Confronto prestazioni non disponibile. Servono due rilevamenti completi di durata simile.";
            return "CPU media   "+a.Cpu.Average+"% → "+b.Cpu.Average+"%   ·   RAM media   "+a.Ram.Average+"% → "+b.Ram.Average+"%"+
                (Improved(a,b) ? "\nCarico rientrato durante il controllo. Prova di nuovo l’operazione che risultava lenta prima di chiudere il caso." :
                 b.HighLoad ? "\nIl campione attuale mostra un carico persistente." : "\nIl confronto non conferma la risoluzione. Ripeti la stessa operazione.");
        }

        // PID alone is not an identity. Compare monotonically increasing counters
        // only across a matching creation time. No path, owner or command line.
        internal sealed class ProcessSample
        {
            internal string Created;
            internal long Kernel,User,ReadBytes,WrittenBytes,WorkingSet;
        }

        static long Counter(object value)
        {
            long result;
            return Int64.TryParse(Convert.ToString(value,Inv),NumberStyles.None,Inv,out result) ? result : -1;
        }

        static Dictionary<int,ProcessSample> Processes()
        {
            var task=Task.Run(()=> {
                try {
                    var data=new Dictionary<int,ProcessSample>();
                    var options=new EnumerationOptions { Rewindable=false, ReturnImmediately=true,
                        BlockSize=64, Timeout=TimeSpan.FromSeconds(1) };
                    const string query="SELECT ProcessId,CreationDate,KernelModeTime,UserModeTime,ReadTransferCount,WriteTransferCount,WorkingSetSize FROM Win32_Process";
                    using(var search=new ManagementObjectSearcher(@"root\cimv2",query,options))
                    using(var rows=search.Get()) {
                        int count=0;
                        foreach(ManagementBaseObject row in rows)
                        using(row) {
                            if(++count>2048) return null;
                            long pid=Counter(row["ProcessId"]);
                            string stamp=row["CreationDate"] as string;
                            if(pid<=0 || pid>Int32.MaxValue || String.IsNullOrWhiteSpace(stamp) || stamp.Contains("*")) continue;
                            if(data.ContainsKey((int)pid)) return null;
                            data.Add((int)pid,new ProcessSample {Created=stamp,Kernel=Counter(row["KernelModeTime"]),
                                User=Counter(row["UserModeTime"]),ReadBytes=Counter(row["ReadTransferCount"]),
                                WrittenBytes=Counter(row["WriteTransferCount"]),WorkingSet=Counter(row["WorkingSetSize"])});
                        }
                    }
                    return data;
                } catch { return null; }
            });
            // A slow optional WMI query must not consume the collector deadline.
            return task.Wait(1200) ? task.Result : null;
        }

        static long Delta(long a,long b,long c,long d)
        {
            if(a<0 || c<0 || b<a || d<c || b-a>Int64.MaxValue-(d-c)) return -1;
            return b-a+(d-c);
        }
        static string Top(List<KeyValuePair<int,long>> values,bool size)
        {
            if(values.Count==0) return "n.d.";
            string[] rows=values.Where(x=>x.Value>0).OrderByDescending(x=>x.Value).ThenBy(x=>x.Key).Take(3)
                .Select(x=>"PID "+x.Key+(size ? " ("+(x.Value/1048576d).ToString("N1",CultureInfo.GetCultureInfo("it-IT"))+" MiB)" : "")).ToArray();
            return rows.Length==0 ? "nessun incremento rilevato" : String.Join("   ·   ", rows);
        }
        internal static string LocalRanking(Dictionary<int,ProcessSample> before,Dictionary<int,ProcessSample> after)
        {
            const string missing="Dettaglio processi non disponibile. Controlla Gestione attività durante il rallentamento.";
            if(before==null || after==null) return missing;
            var cpu=new List<KeyValuePair<int,long>>();
            var io=new List<KeyValuePair<int,long>>();
            var ram=new List<KeyValuePair<int,long>>();
            foreach(var pair in after) {
                int id=pair.Key;
                var b=pair.Value;
                ProcessSample a;
                if(!before.TryGetValue(id,out a) || String.IsNullOrEmpty(a.Created) || a.Created!=b.Created) continue;
                long busy=Delta(a.Kernel,b.Kernel,a.User,b.User);
                long bytes=Delta(a.ReadBytes,b.ReadBytes,a.WrittenBytes,b.WrittenBytes);
                if(busy>=0) cpu.Add(new KeyValuePair<int,long>(id,busy));
                if(bytes>=0) io.Add(new KeyValuePair<int,long>(id,bytes));
                if(b.WorkingSet>0) ram.Add(new KeyValuePair<int,long>(id,b.WorkingSet));
            }
            if(cpu.Count+io.Count+ram.Count==0) return missing;
            return "Processi in ordine di consumo  ·  solo quelli misurabili e presenti in entrambe le letture locali"+
                "\r\nTempo CPU accumulato  ·  "+Top(cpu,false)+
                "\r\nRAM residente alla fine  ·  "+Top(ram,true)+
                "\r\nI/O letto e scritto tra le letture  ·  "+Top(io,true)+
                "\r\nL’I/O può includere scambi in rete. Il volume dei dati non misura la latenza del disco. I PID possono cambiare dopo la rilevazione.";
        }
    }
}
