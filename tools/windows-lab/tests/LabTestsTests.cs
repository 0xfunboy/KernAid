using System;
using System.IO;
using System.Linq;
using System.Threading;

namespace KernAid.Lab
{
    // Synthetic stdout and report data only. No process, disc, VM or KVP access.
    internal static class LabTestsTests
    {
        const string Sample=@"KernAid 0.3.0 / prova P2 GemRouter / Windows 10.0.26300.0 / 2026-12-22T00:00:00.0000000Z
AgentTests code=0
PASS CPU and RAM series, spikes, pressure and repeat measurement
PASS cancellation
KnowledgeTests code=0
OfflineWindowTests code=0
MaintenanceTests code=0
CollectorTests code=0
DesktopTests code=0
UI PnP complete=1 count=79 faults=0 offers=1
PackageTests code=0
GuestFaultTests code=0
PASS CPU code=0 avg=98/11 high=5 own=91 ms=3756/3758 peak=15 ram=44
Gruppi di test falliti 0";
        const string Net="PASS NET code=0 configured=0/1 polls=18 same=1 fresh=1 verified=1 functional=0";

        static void Check(bool ok)
        {
            if(!ok)throw new Exception("Test failed");
        }

        static void Reject(Action run)
        {
            try {run();} catch(InvalidDataException){return;}
            throw new Exception("Accepted unverified report");
        }

        public static int Main(string[] args)
        {
            Check(LabTests.Suite(Sample,0)=="0,0,0,0,0,0,0,0,98,11,5,91,3756,3758,15,44,1,79,0,1");
            Check(LabTests.Suite(Sample.Replace("GuestFaultTests code=0","GuestFaultTests code=60")
                .Replace("PASS CPU code=0 avg=98/11 high=5 own=91 ms=3756/3758 peak=15 ram=44","FAIL CPU code=60")
                .Replace("falliti 0","falliti 1"),1)=="0,0,0,0,0,0,0,60,"+String.Join(",",Enumerable.Repeat("9999999999",8))+",1,79,0,1");
            Check(LabTests.Suite(Sample.Replace("AgentTests code=0","AgentTests code=-1").Replace("falliti 0","falliti 1"),1)
                .StartsWith("4294967295,",StringComparison.Ordinal));
            Reject(()=>LabTests.Suite(Sample.Replace("DesktopTests","CollectorTests"),0));
            Reject(()=>LabTests.Suite(Sample.Replace("high=5","high=2"),0));
            Reject(()=>LabTests.Suite(Sample.Replace("peak=15","peak=93"),0));
            Reject(()=>LabTests.Suite(Sample.Replace("PASS CPU code=0","PASS CPU series"),0));
            Reject(()=>LabTests.Suite(Sample.Replace("PASS CPU code=0","PASS CPU code=1"),0));
            Reject(()=>LabTests.Suite(Sample.Replace("PASS CPU code=0","PASS CPU code=0 avg=98/11 high=5 own=91 ms=3756/3758 peak=15 ram=44\nPASS CPU code=0"),0));
            Reject(()=>LabTests.Suite(Sample.Replace("PASS CPU code=0 avg=98/11 high=5 own=91 ms=3756/3758 peak=15 ram=44",""),0));
            Reject(()=>LabTests.Suite(Sample.Replace("avg=98/11","avg=98/92"),0));
            Reject(()=>LabTests.Suite(Sample.Replace("faults=0","faults=9999"),0));
            Reject(()=>LabTests.Suite(Sample.Replace("offers=1","offers=1\nUI PnP complete=0 count=-1 faults=-1 offers=-1"),0));
            Reject(()=>LabTests.Suite(Sample.Replace("offers=1","offers=1|extra"),0));
            Reject(()=>LabTests.Suite(Sample.Replace("falliti 0","falliti 1"),0));
            Reject(()=>LabTests.Suite(Sample.Replace("Gruppi di test falliti 0",""),0));
            Reject(()=>LabTests.Suite(Sample,1));
            Reject(()=>LabTests.Suite(Sample+"\ntrailing data",0));
            Check(LabTests.Network(Net,true,0)=="0,1,18,1,1,1,0");
            Check(LabTests.Network("FAIL NET code=40 configured=0/-1 polls=75 same=0 fresh=0 verified=0 functional=0",true,40)
                =="0,9999999999,75,0,0,0,0");
            Check(LabTests.Network("FAIL NET code=60",false,60)=="-");
            Reject(()=>LabTests.Network(Net,false,0));
            Reject(()=>LabTests.Network(Net,true,52));
            Reject(()=>LabTests.Network(Net.Replace("same=1","same=0"),true,0));
            Reject(()=>LabTests.Network(Net.Replace("fresh=1","fresh=0"),true,0));
            Reject(()=>LabTests.Network(Net.Replace("functional=0","functional=1"),true,0));
            Reject(()=>LabTests.Network(Net.Replace("polls=18","polls=0"),true,0));
            Reject(()=>LabTests.Network(Net.Replace("0/1","1/1"),true,0));
            Reject(()=>LabTests.Network(Net+"|unexpected",true,0));

            const string dir=@"C:\fixture\KernAid-Lab";
            string id=Guid.NewGuid().ToString("N");
            const string prefix="Risultati locali in ";
            Check(LabTests.ResultPath(prefix+Path.Combine(dir,id),dir)==Path.Combine(dir,id,"Esiti.txt"));
            foreach(string path in new[]{@"\\other\share\"+id,Path.Combine(dir,"..",id),Path.Combine(dir,id+":stream"),
                Path.Combine(dir,Guid.Empty.ToString("N")),Path.Combine(dir,"other",id)})
                Reject(()=>LabTests.ResultPath(prefix+path,dir));

            int refusals=0;
            Action<string,int,string> refused=(state,code,stats)=>{
                Check(state=="FAILED" && (code==900 || code==907) && stats=="-");
                refusals++;
            };
            LabTests.Run("other",new string('A',64),refused,CancellationToken.None);
            LabTests.Run("suite",new string('a',64),refused,CancellationToken.None);
            LabTests.Run("network",new string('0',64),refused,CancellationToken.None);
            LabTests.Run("network",new string('A',64),refused,new CancellationToken(true));
            Check(refusals==4);
            Console.WriteLine("PASS lab results, CPU and PnP validation, network proof, missing data, path containment, command refusal and pre-cancel");
            return 0;
        }
    }
}
