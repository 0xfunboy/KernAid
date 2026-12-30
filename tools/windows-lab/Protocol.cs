using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace KernAid.Lab
{
    // This is a fixed QA vocabulary, never a command line or a file path.
    internal static class Protocol
    {
        internal const string JobKey="KernAid.Lab.v1.Job", ResultKey="KernAid.Lab.v1.Result";
        private static readonly Regex Job=new Regex(@"\Av1\|[a-f0-9]{32}\|(probe|suite|network|stop)\|[A-F0-9]{64}\z");
        private static readonly Regex Result=new Regex(@"\Av1\|[a-f0-9]{32}\|(READY|RUNNING|WAIT_NET|DONE|FAILED|STOPPED)\|[0-9]{1,10}\|(?:-|[0-9]{1,10}(?:,[0-9]{1,10}){0,19})\z");
        internal static bool ValidJob(string line)
        {
            if(line==null || line.Length>120 || !Job.IsMatch(line))return false;
            var parts=line.Split('|');
            return (parts[2]=="probe" || parts[2]=="stop") == (parts[3]==new string('0',64));
        }
        internal static bool ValidReply(string job,string line)
        {
            if(!ValidJob(job) || line==null || line.Length>300 || !Result.IsMatch(line))return false;
            var req=job.Split('|');var fields=line.Split('|');
            if(fields[1]!=req[1])return false;
            uint n;
            if(!UInt32.TryParse(fields[3],NumberStyles.None,CultureInfo.InvariantCulture,out n))return false;
            if(fields[2]=="FAILED")return n>0;
            if(n!=0)return false;
            if(req[2]=="probe")return fields[2]=="READY" && fields[4]=="-";
            if(req[2]=="stop")return fields[2]=="STOPPED" && fields[4]=="-";
            if(fields[2]=="RUNNING")return fields[4]=="-" || Regex.IsMatch(fields[4],@"\A[1-8]\z");
            if(fields[2]=="WAIT_NET")return req[2]=="network" && fields[4]=="1,0,0,1,110";
            if(fields[2]!="DONE")return false;
            var stats=fields[4].Split(',');
            if(req[2]=="network")return stats.Length==7 && stats[0]=="0" && stats[1]=="1" && stats[3]=="1" && stats[4]=="1" && stats[5]=="1" && stats[6]=="0";
            if(stats.Length!=20)return false;
            for(int i=0;i<8;i++)if(stats[i]!="0")return false;
            return true;
        }
        internal static string Reply(string job,string state,int code,string stats)
        {
            if(!ValidJob(job))throw new InvalidDataException();
            string line="v1|"+job.Split('|')[1]+"|"+state+"|"+code.ToString(CultureInfo.InvariantCulture)+"|"+stats;
            if(!ValidReply(job,line))throw new InvalidDataException();
            return line;
        }
        internal static void Send(Stream pipe,string data)
        {
            if(data==null || data.Length<1 || data.Length>360)throw new InvalidDataException();
            byte[] bytes=Encoding.ASCII.GetBytes(data+"\n");
            pipe.Write(bytes,0,bytes.Length);
            pipe.Flush();
        }
        internal static string Receive(Stream pipe)
        {
            var text=new StringBuilder();
            while(text.Length<=360) {
                int next=pipe.ReadByte();
                if(next==10 && text.Length!=0)return text.ToString();
                if(next<33 || next>126)throw new InvalidDataException();
                text.Append((char)next);
            }
            throw new InvalidDataException();
        }
    }

    // Only a probe can arm a fresh instance. One outstanding job at a time.
    // Disconnect cancels the running test. Replies never survive nonce changes.
    internal sealed class Session
    {
        readonly HashSet<string> seen=new HashSet<string>(StringComparer.Ordinal);
        string current;
        bool armed;
        internal bool Take(string job)
        {
            if(!Protocol.ValidJob(job) || job==current)return false;
            var fields=job.Split('|');
            if(seen.Count>=256 || !seen.Add(fields[1]))return false;
            if(!armed && fields[2]!="probe" && fields[2]!="stop")return false;
            current=job;
            armed=true;
            return true;
        }
    }
}
