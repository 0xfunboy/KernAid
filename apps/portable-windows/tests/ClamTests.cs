using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace KernAid.Portable
{
    internal static class ClamTests
    {
        static void Check(bool success){if(!success)throw new InvalidOperationException("ClamAV checks failed");}
        internal static void Run()
        {
            Check(ClamScanner.EligibleFinding("Example.Test-123-0 FOUND"));
            foreach(string name in new[]{null,"","OK","Test SAMPLE FOUND","FAKE\r\nOther FOUND",
                "PUA.Test FOUND","Heuristics.Encrypted.Zip FOUND","Heuristics.Limits.Exceeded.MaxFileSize FOUND",
                "Example.Test.UNOFFICIAL FOUND","BC.Heuristics.Test FOUND"})
                Check(!ClamScanner.EligibleFinding(name));
            foreach(bool discard in new[]{true,false}){
                using(var stream=new MemoryStream(new byte[1024*1024]))
                using(var reader=new StreamReader(stream)){
                    bool rejected=false;
                    try {Check(ClamScanner.ReadOutput(reader,discard)=="" && stream.Position==stream.Length);}
                    catch(InvalidDataException){rejected=true;}
                    Check(rejected!=discard);
                }
            }
            var now=new DateTime(2026,12,29,0,0,0,DateTimeKind.Utc);
            Check(ClamScanner.FreshEnough(now.AddDays(-7),now));
            Check(!ClamScanner.FreshEnough(now.AddDays(-7).AddTicks(-1),now));
            Check(!ClamScanner.FreshEnough(now.AddMinutes(6),now));
            Check(!ClamScanner.FreshEnough(DateTime.SpecifyKind(now,DateTimeKind.Unspecified),now));
            Check(!ClamScanner.ShouldUpdate(false,false,DateTime.MinValue,now));
            Check(!ClamScanner.ShouldUpdate(false,true,now.AddDays(-8),now));
            Check(ClamScanner.ShouldUpdate(true,false,DateTime.MinValue,now));
            Check(ClamScanner.ShouldUpdate(true,true,now.AddHours(-24),now));
            Check(!ClamScanner.ShouldUpdate(true,true,now.AddHours(-24).AddTicks(1),now));
            var fresh=new ClamResult {DailyVersion=32100,DailyCreatedUtc=now.AddDays(-7)};
            Check(ClamScanner.RefreshAge(fresh,now) && fresh.AgeHours==168);
            Check(!ClamScanner.RefreshAge(fresh,now.AddTicks(1)));
            Check(!ClamScanner.RefreshAge(new ClamResult {DailyVersion=32100},now));
            foreach(var path in new[]{null,"","..\\x","file.exe",@"\\server\share\x",@"\\.\CON",@"\\?\C:\x",
                @"C:\foo\..\file",@"C:\file:alternate",@"C:\nul",@"C:\file.",@"C:\x\aux.txt",@"C:\file "})
                Check(!ClamScanner.Local(path));
            const string clean="stdin: OK\r\nKnown viruses: 3152345\r\nEngine version: 1.5.5\r\nScanned files: 1\r\nInfected files: 0\r\n";
            Check(ClamScanner.Outcome(0,clean,"")=="clean");
            Check(ClamScanner.Outcome(0,null,"")=="incomplete");
            Check(ClamScanner.Outcome(0,clean+"Scanned files: 0\r\n","")=="incomplete");
            foreach(string extra in new[]{"stdin: ERROR","WARNING: ignored","stdin: Test.Synthetic FOUND"})
                Check(ClamScanner.Outcome(0,clean+extra,"")!="clean");
            Check(ClamScanner.Outcome(0,clean,"WARNING")!="clean");
            Check(ClamScanner.Outcome(0,clean.Replace("files: 1","files: 0"),"")!="clean");
            Check(ClamScanner.Outcome(0,clean.Replace("3152345","0"),"")!="clean");
            Check(ClamScanner.Outcome(1,"stdin: Test.Synthetic FOUND\r\n","")=="detected");
            string positive=clean.Replace("stdin: OK","stdin: Test.Synthetic FOUND").Replace("Infected files: 0","Infected files: 1");
            Check(ClamScanner.ConfirmedDetection(positive,""));
            Check(!ClamScanner.ConfirmedDetection(positive,"warning"));
            Check(!ClamScanner.ConfirmedDetection("stdin: Test.Synthetic FOUND\r\n",""));
            Check(ClamScanner.Outcome(1,"stdin: Heuristics.Encrypted.Zip FOUND\r\n","")=="incomplete");
            Check(ClamScanner.Outcome(1,"stdin: Heuristics.Limits.Exceeded.MaxFileSize FOUND\r\n","")=="incomplete");
            Check(ClamScanner.Outcome(2,clean,"")=="incomplete");
            var stopped=ClamScanner.Scan("invalid",true,new CancellationToken(true));
            Check(stopped.Status=="cancelled" && stopped.Partial && stopped.Summary.Contains("Durata "));
            stopped=ClamScanner.ScanAll(true,new CancellationToken(true),null);
            Check(stopped.Status=="cancelled" && stopped.Partial && stopped.Summary.Contains("Durata "));
            Check(ClamScanner.ScanFolder(null,false,CancellationToken.None,null).Status=="unavailable");
            foreach(var unsafeName in new[]{@"C:\Users\someone\.codex\profile", @"D:\Gemrouter.private",
                @"C:\profile\login data",@"C:\.claude\settings.json",@"C:\short~1\control", "a\r\nb", "a\u202eb"})
                Check(!ClamScanner.AllowedSelection(unsafeName));
            Check(ClamScanner.AllowedSelection(@"D:\Città\controllo normale.xlsx"));
            const string sweep="Known viruses: 3628216\r\nEngine version: 1.5.5\r\nScanned directories: 0\r\n"+
                "Scanned files: 4\r\nInfected files: 1\r\n";
            Check(ClamScanner.ValidSweepSummary(sweep,4,1));
            Check(!ClamScanner.ValidSweepSummary(sweep,4,0));
            Check(!ClamScanner.ValidSweepSummary(sweep,5,1));
            Check(!ClamScanner.ValidSweepSummary(sweep+"WARNING: incomplete scan",4,1));
            Check(!ClamScanner.ValidSweepSummary(sweep+"Infected files: 0\r\n",4,1));
            var totals=new ClamResult{Roots=1};
            Check(ClamScanner.SweepStatus(totals,true,false)=="incomplete");
            totals.Scanned=17;
            Check(ClamScanner.SweepStatus(totals,true,false)=="clean" && !totals.Partial);
            Check(ClamScanner.SweepStatus(totals,false,false)=="incomplete");
            totals.Skipped=1;
            Check(ClamScanner.SweepStatus(totals,true,false)=="incomplete");
            totals.Detected=1;
            Check(ClamScanner.SweepStatus(totals,false,true)=="detected" && totals.Partial);
            Accounting();
            Hardlinks();
            EngineWaits();
            Console.WriteLine("PASS ClamAV sweep accounting, sensitive paths, summary consistency, cancellation");
            Console.WriteLine("PASS ClamAV read-only file selection, no deceptive clean verdicts, limits, cancellation");
        }

        static void EngineWaits()
        {
            var pending=new TaskCompletionSource<int>();
            bool expired=false,stopped=false;
            try{ClamScanner.AwaitSweep(pending.Task,CancellationToken.None,30,()=>{});}
            catch(TimeoutException){expired=true;}
            Check(expired && !pending.Task.IsCompleted);
            int pulses=0;
            using(var cancel=new CancellationTokenSource()){
                try{ClamScanner.AwaitSweep(pending.Task,cancel.Token,3000,()=>{pulses++;cancel.Cancel();});}
                catch(OperationCanceledException){stopped=true;}
                Check(stopped && pulses==1 && !pending.Task.IsCompleted);
            }
            ClamScanner.AwaitSweep(pending.Task,CancellationToken.None,3000,()=>{pulses++;pending.SetResult(1);});
            Check(pulses==2 && pending.Task.Result==1);
            // Even a ready verdict must not override a simultaneous Stop.
            stopped=false;
            try{ClamScanner.AwaitSweep(pending.Task,new CancellationToken(true),3000,()=>{});}
            catch(OperationCanceledException){stopped=true;}
            Check(stopped);
            var partial=new ClamResult{Roots=1,Scanned=3};
            partial.Skip(ClamSkip.EngineTimeout);
            Check(ClamScanner.SweepStatus(partial,false,false)=="incomplete" && partial.Partial &&
                ClamScanner.Counters(partial,true).Contains("tempo massimo"));
            partial.Detected=1;
            Check(ClamScanner.SweepStatus(partial,false,false)=="detected" && partial.Partial);
            Console.WriteLine("PASS ClamAV pending worker, deadline, heartbeat, cancellation and partial evidence");
        }

        static void Accounting()
        {
            const string sample=@"D:\Dati\NomeCliente.txt";
            Check(ClamScanner.Inside(@"D:\app\Antivirus\Engine",@"D:\APP\Antivirus"));
            Check(!ClamScanner.Inside(@"D:\app\Antivirus2",@"D:\app\Antivirus"));
            Check(ClamScanner.ExcludedAttributes(0x10)==null);
            Check(ClamScanner.ExcludedAttributes(0x400)==ClamSkip.Links);
            foreach(uint mask in new uint[]{0x1000,0x4000,0x40000,0x400000,0x1400})
                Check(ClamScanner.ExcludedAttributes(mask)==ClamSkip.Placeholder);
            int alerts=0;
            var r=new ClamResult{Roots=1,ElapsedSeconds=3772};
            Check(ClamScanner.AccountVerdict(r,sample,"OK",ref alerts));
            Check(ClamScanner.AccountVerdict(r,sample,"Test.Synthetic FOUND",ref alerts));
            Check(ClamScanner.SweepStatus(r,true,false)=="detected" && !r.Partial);
            Check(ClamScanner.AccountVerdict(r,sample,"Heuristics.Limits.Exceeded.MaxFileSize FOUND",ref alerts));
            Check(ClamScanner.AccountVerdict(r,sample,"Heuristics.Encrypted.Zip FOUND",ref alerts));
            Check(!ClamScanner.AccountVerdict(r,sample,"no result",ref alerts));
            Check(r.Scanned==2 && r.Detected==1 && alerts==3 && r.Skipped==3 &&
                r.Count(ClamSkip.EngineLimit)==1 && r.Count(ClamSkip.Encrypted)==1 && r.Count(ClamSkip.EngineError)==1);
            Check(ClamScanner.SweepStatus(r,true,false)=="detected" && r.Partial);
            r.Skip(ClamSkip.Interrupted);
            r.Skip(ClamSkip.Sensitive);
            r.Skip(ClamSkip.Sensitive);
            r.Skip(ClamSkip.Workspace);
            int sum=0;
            foreach(ClamSkip reason in Enum.GetValues(typeof(ClamSkip)))sum+=r.Count(reason);
            string line=ClamScanner.Counters(r,true);
            Check(sum==r.Skipped && sum==7 && r.Count(ClamSkip.Sensitive)==2 && line.Contains("nomi sensibili 2") &&
                line.Contains("Durata 01:02:52") && !line.Contains("Test.Synthetic") &&
                r.LocalFindings==sample+Environment.NewLine+"Firma ClamAV · Test.Synthetic"+Environment.NewLine &&
                !line.Contains("NomeCliente") && !ClamScanner.Counters(r).Contains("NomeCliente"));
            int count=0;
            var unexpected=new ClamResult();
            Check(ClamScanner.AccountVerdict(unexpected,sample,"Test.\r\nuntrusted FOUND",ref count));
            Check(unexpected.Detected==1 && unexpected.LocalFindings==sample+Environment.NewLine &&
                !ClamScanner.EligibleFinding("Test.\r\nuntrusted FOUND"));
        }

        static void Hardlinks()
        {
            const string root=@"D:\Bench",bundle=@"D:\Bench\Antivirus",work=@"D:\Bench\Scratch";
            Check(ClamScanner.AliasPolicy(root,@"D:\Bench\Città\copia.bin",bundle,work)==null);
            Check(ClamScanner.AliasPolicy(@"D:\",@"D:\WinSxS\file.dll",bundle,work)==null);
            foreach(string path in new[]{@"D:\Bench2\file",@"C:\Bench\file",@"D:\Other\file",@"D:\bench\file"})
                Check(ClamScanner.AliasPolicy(root,path,bundle,work)==ClamSkip.Links);
            foreach(string path in new[]{@"D:\Bench\password.txt",@"D:\Bench\.codex\documento",
                @"D:\Bench\CARTEL~1\documento",@"D:\Bench\area\LOGIN DATA",@"D:\Bench\Gemrouter.private"})
                Check(ClamScanner.AliasPolicy(root,path,bundle,work)==ClamSkip.Sensitive);
            Check(ClamScanner.AliasPolicy(root,bundle+@"\db.bin",bundle,work)==ClamSkip.Workspace);
            Check(ClamScanner.AliasPolicy(root,work+@"\file",bundle,work)==ClamSkip.Workspace);
            Check(ClamScanner.AliasPolicy(root,root+"\\"+new string('x',245),bundle,work)==ClamSkip.Path);
            Check(ClamScanner.AliasPolicy(root,root+new string('x',97).Replace("x","\\x")+"\\file",bundle,work)==ClamSkip.Path);
            Check(ClamScanner.AllowedSelection("Windows-Component~31bf3856ad364e35~amd64~1.0.mum"));
            Check(!ClamScanner.AllowedSelection("DOCUME~1.TXT"));
            var sample=new ClamScanner.Info {Links=2,Volume=7,IdHi=3,IdLo=12,WriteLo=9,CreatedLo=8,SizeLo=2048};
            Check(ClamScanner.SameLinks(sample,sample));
            var other=sample;other.AccessLo++;
            Check(ClamScanner.SameLinks(sample,other));
            other=sample;other.Links=16;
            Check(ClamScanner.AdmissibleLinks(other) && !ClamScanner.SameLinks(sample,other));
            foreach(uint count in new uint[]{0,1,17,UInt32.MaxValue}) {
                other=sample;other.Links=count;
                Check(!ClamScanner.AdmissibleLinks(other));
            }
            other=sample;other.IdHi=other.IdLo=0;
            Check(!ClamScanner.AdmissibleLinks(other));
            foreach(uint attr in new uint[]{16,0x400,0x1000,0x4000,0x40000,0x400000}) {
                other=sample;other.Attributes=attr;
                Check(!ClamScanner.AdmissibleLinks(other));
            }
            other=sample;other.Volume++;Check(!ClamScanner.SameLinks(sample,other));
            other=sample;other.IdLo++;Check(!ClamScanner.SameLinks(sample,other));
            other=sample;other.IdHi++;Check(!ClamScanner.SameLinks(sample,other));
            other=sample;other.SizeLo++;Check(!ClamScanner.SameLinks(sample,other));
            other=sample;other.CreatedHi++;Check(!ClamScanner.SameLinks(sample,other));
            other=sample;other.WriteLo++;Check(!ClamScanner.SameLinks(sample,other));
            other=sample;other.Attributes++;Check(!ClamScanner.SameLinks(sample,other));
            var r=new ClamResult {Roots=1,Scanned=1,HardlinkDuplicates=3};
            var coverage=new ClamScanner.LinkIdentities(2);
            coverage.Record(sample,r);
            Check(ClamScanner.SweepStatus(r,true,false)=="clean" && r.Scanned==1 && r.Skipped==0 &&
                ClamScanner.Counters(r,true).Contains("sullo stesso file 3"));
            coverage.Record(other,r);
            Check(r.HardlinkIdentities==1 && r.HardlinkScanned==2);
            other=sample;other.Volume++;
            coverage.Record(other,r);
            coverage.Record(sample,r);
            Check(r.HardlinkIdentities==2 && !r.HardlinkIdentitiesLimited && r.HardlinkScanned==4);
            other.IdHi++;
            coverage.Record(other,r);
            Check(r.HardlinkIdentities==2 && r.HardlinkIdentitiesLimited && r.HardlinkScanned==5 &&
                ClamScanner.Counters(r,true).Contains("almeno 2"));
            r.Skip(ClamSkip.Links);
            Check(ClamScanner.SweepStatus(r,true,false)=="incomplete");
            Console.WriteLine("PASS ClamAV NTFS link identity, scope, exclusions, counts and metadata changes");
        }
    }
}
