using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Threading.Tasks;

namespace KernAid.Portable
{
    internal static class BootHistory
    {
        const string BootProvider="Microsoft-Windows-Diagnostics-Performance";
        const string BootLog=BootProvider+"/Operational";
        const string CrashProvider="Microsoft-Windows-WER-SystemErrorReporting";
        const int Limit=128;
        static readonly CultureInfo Inv=CultureInfo.InvariantCulture;

        // A time window belongs to exactly one channel. Only a successful read
        // through EOF can yield a zero. Partial positive counts are lower bounds.
        internal sealed class Window
        {
            readonly bool boot;
            readonly DateTime end;
            readonly HashSet<long> ids=new HashSet<long>();
            readonly List<int> times=new List<int>();
            bool invalid,ended;
            long latestId;
            DateTime latest;
            int last;
            internal Window(bool bootTimes,DateTime endUtc) { boot=bootTimes; end=endUtc; }
            internal bool Complete { get { return ended && !invalid; } }
            internal bool HasRecords { get { return ids.Count>0; } }
            internal string Count { get { return Complete || HasRecords ? ids.Count.ToString(Inv) : "nd"; } }
            internal string Flag { get { return Complete ? "1" : "0"; } }
            internal string LastUtc { get { return Complete && HasRecords ? latest.ToString("dd/MM/yyyy HH:mm:ss 'UTC'",Inv) : "n.d."; } }

            internal void End() { ended=true; }
            internal void Add(string log,string provider,int id,long? recordId,DateTime? utc,object milliseconds)
            {
                if(ended || ids.Count>=Limit || log!=(boot ? BootLog : "System") ||
                   provider!=(boot ? BootProvider : CrashProvider) || id!=(boot ? 100 : 1001) ||
                   !recordId.HasValue || recordId.Value<=0 || !utc.HasValue || utc.Value.Kind!=DateTimeKind.Utc ||
                   utc.Value>end || utc.Value<end.AddDays(-7) || !ids.Add(recordId.Value)) {
                    invalid=true;
                    return;
                }
                int duration=0;
                if(boot) {
                    if(!(milliseconds is uint || milliseconds is int || milliseconds is long ||
                         milliseconds is ulong || milliseconds is string) ||
                       !Int32.TryParse(Convert.ToString(milliseconds,Inv),NumberStyles.None,Inv,out duration) ||
                       duration<=0 || duration>604800000) {
                        invalid=true;
                        return;
                    }
                    times.Add(duration);
                }
                if(utc.Value>latest || (utc.Value==latest && recordId.Value>latestId)) {
                    latest=utc.Value;
                    latestId=recordId.Value;
                    last=duration;
                }
            }

            internal void Durations(out string recent,out string median,out string peak)
            {
                recent=median=peak="nd";
                if(!Complete || times.Count==0) return;
                times.Sort();
                recent=last.ToString(Inv);
                median=((times[(times.Count-1)/2]+(long)times[times.Count/2])/2).ToString(Inv);
                peak=times[times.Count-1].ToString(Inv);
            }
        }

        static Window Read(bool boot,DateTime now)
        {
            var result=new Window(boot,now);
            string channel=boot ? BootLog : "System";
            string provider=boot ? BootProvider : CrashProvider;
            string id=boot ? "100" : "1001";
            const string stamp="yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'";
            string filter="*[System[Provider[@Name='"+provider+"'] and EventID="+id+
                " and TimeCreated[@SystemTime >= '"+now.AddDays(-7).ToString(stamp,Inv)+
                "' and @SystemTime <= '"+now.ToString(stamp,Inv)+"']]]";
            try {
                using(var config=new EventLogConfiguration(channel)) if(!config.IsEnabled) return result;
                var query=new EventLogQuery(channel,PathType.LogName,filter) {
                    ReverseDirection=true, TolerateQueryErrors=false
                };
                // Never format messages, enumerate WER parameters or open dumps.
                using(var selector=boot ? new EventLogPropertySelector(new[]{"Event/EventData/Data[@Name='BootTime']"}) : null)
                using(var reader=new EventLogReader(query) { BatchSize=16 }) {
                    for(int i=0;i<=Limit;i++)
                    using(var row=reader.ReadEvent()) {
                        if(row==null) { result.End(); break; }
                        if(i==Limit) break;
                        object duration=null;
                        if(boot) {
                            var values=((EventLogRecord)row).GetPropertyValues(selector);
                            if(values.Count==1) duration=values[0];
                        }
                        var time=row.TimeCreated;
                        result.Add(row.LogName,row.ProviderName,row.Id,row.RecordId,
                            time.HasValue ? time.Value.ToUniversalTime() : (DateTime?)null,duration);
                    }
                }
            } catch(Exception) { /* Access denied or failed query. Never relay exception text. */ }
            return result;
        }

        internal static Evidence Collect()
        {
            DateTime now=DateTime.UtcNow;
            var boot=Task.Run(()=>Read(true,now));
            var crashes=Task.Run(()=>Read(false,now));
            // Workers already have a process deadline. Bound the combined wait
            // here too so one stalled log cannot discard the other observation.
            Task.WaitAll(new Task[]{boot,crashes},4500);
            return Summarize(boot.IsCompleted ? boot.Result : new Window(true,now),
                crashes.IsCompleted ? crashes.Result : new Window(false,now));
        }

        static string Display(string value) { return value=="nd" ? "n.d." : value+" ms"; }
        static string CountText(Window window)
        {
            return window.Complete ? window.Count : window.HasRecords ? "almeno "+window.Count : "n.d.";
        }

        internal static Evidence Summarize(Window boots,Window crashes)
        {
            string recent,median,peak;
            boots.Durations(out recent,out median,out peak);
            bool complete=boots.Complete && crashes.Complete;
            string facts="days=7 boots="+boots.Count+" boot_last_ms="+recent+" boot_median_ms="+median+
                " boot_peak_ms="+peak+" boot_complete="+boots.Flag+" bugchecks="+crashes.Count+
                " crash_complete="+crashes.Flag+" complete="+(complete ? "1" : "0");
            string summary="Ultimi 7 giorni · Avvii registrati "+CountText(boots)+" · Ultima durata "+Display(recent)+
                " · Arresti con bugcheck "+CountText(crashes)+(complete ? "" : " · Lettura parziale");
            string details="Diagnostica prestazioni Windows, evento 100 · "+CountText(boots)+" registrazioni"+
                "\r\nUltima registrazione · "+boots.LastUtc+" · Durata "+Display(recent)+
                "\r\nMediana "+Display(median)+" · Massimo "+Display(peak)+
                "\r\nLa durata misurata da Windows può includere attività successive all’accesso."+
                "\r\n\r\nSistema, evento WER 1001 · "+CountText(crashes)+" segnalazioni di bugcheck"+
                "\r\nUltima segnalazione · "+crashes.LastUtc+
                "\r\nUn riavvio inatteso da solo non conferma un bugcheck. Confronta gli orari con il sintomo."+
                "\r\nI conteggi riguardano gli eventi conservati. Uno zero non esclude eventi mancanti."+
                (complete ? "" : "\r\nLettura incompleta o registro non disponibile. I conteggi parziali sono minimi.");
            string status=crashes.HasRecords ? "warning" : !boots.Complete && !crashes.Complete ? "unknown" : "info";
            return new Evidence("boot_history",status,summary,details,facts);
        }
    }
}
