using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Maintenance
{
    // Synthetic service snapshots, disposable journals and handles to this
    // test binary only. No local service start or control request.
    internal static class ServiceRepairTests
    {
        private static void Assert(bool condition,string message)
        {
            if(!condition) throw new Exception("ServiceRepair: "+message);
        }

        private static void Refuses(Action operation,string message)
        {
            try { operation(); }
            catch(Refusal) { return; }
            throw new Exception("ServiceRepair accepted "+message);
        }

        private static void RejectsStop(ServiceRepair expected,ServiceRepair fresh,string message)
        {
            try { ServiceRepair.Authorize(expected,fresh,true); }
            catch(ServiceStateChanged) { return; }
            throw new Exception("ServiceRepair accepted "+message);
        }

        [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
        private static extern SafeProcessHandle OpenProcess(uint rights,bool inherit,uint pid);

        private static void ProcessLifetime()
        {
            using(var current=Process.GetCurrentProcess()) {
                ServiceRepair.RequireLiveProcess(current.SafeHandle);
                // Open only our own process with the minimal grant. A regular
                // process wait is not available on this handle.
                using(var limited=OpenProcess(0x1000,false,(uint)current.Id)) {
                    Assert(!limited.IsInvalid,"limited query handle");
                    Refuses(()=>ServiceRepair.RequireLiveProcess(limited),"wait without synchronize");
                    ServiceRepair.RequireLiveProcess(limited,true);
                }
            }
            using(var invalid=new SafeProcessHandle(IntPtr.Zero,false))
                foreach(bool limited in new[]{false,true})
                    Refuses(()=>ServiceRepair.RequireLiveProcess(invalid,limited),"invalid process handle");

            // The test runner exits with code 1 before any test when invoked
            // without its fixture folder. Retain the handle across termination.
            var assembly=typeof(IsolatedTests).Assembly;
            Assert(assembly.EntryPoint.DeclaringType==typeof(IsolatedTests),"unexpected test entry point");
            using(var child=Process.Start(new ProcessStartInfo {
                FileName=assembly.Location,UseShellExecute=false,CreateNoWindow=true
            })) {
                var handle=child.SafeHandle;
                Assert(child.WaitForExit(15000) && child.ExitCode==1,"unexpected child exit");
                Refuses(()=>ServiceRepair.RequireLiveProcess(handle),"terminated process");
                Refuses(()=>ServiceRepair.RequireLiveProcess(handle,true),"terminated process with limited query");
            }
        }

        private sealed class RecoveryObservation : IOperation
        {
            public Journal Log;
            public ServiceRepair Current,BeforeStop;
            public int StopChecks;
            public void CheckBackup() {new ServiceOperation(Log).CheckBackup();}
            public Observation Observe() {return ServiceOperation.Classify(Log.Item,Log.Last,Current);}
            public string Apply(Action beforeChange,out bool reboot) {throw new Exception("Unexpected service start");}
            public bool Restore(string token)
            {
                if(BeforeStop!=null) {
                    Log.Fresh();
                    Assert(Log.Last==Stage.Restoring && token==Log.Token,"missing durable rollback intent");
                    ++StopChecks;
                    ServiceRepair.Authorize(Current,BeforeStop,true);
                }
                throw new Exception("Unexpected service stop");
            }
        }

        private static void WithServiceJournal(ServiceRepair before,Action<Journal> run)
        {
            string id=Guid.NewGuid().ToString("N");
            string dir=Path.Combine(Path.GetFullPath(Path.GetTempPath()),id);
            Assert(!Directory.Exists(dir) && !File.Exists(dir) &&
                !dir.StartsWith(Store.Home+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase),
                "expected disposable service folder");
            Directory.CreateDirectory(dir);
            try {
                var plan=new Plan { Id=id,Kind=Plan.Service,Target=before.Name,Config=before.ConfigId,
                    Before=before.Fingerprint,Desired="Running",Title="Fixture",Evidence=before.Summary,
                    Preconditions="fixture",Risk="fixture",Backup="fixture",Validation="fixture",Rollback="fixture" };
                run(Journal.Prepare(dir,plan));
            } finally {
                Store.Plain(dir);
                foreach(string file in Directory.GetFiles(dir)) {
                    Assert(Path.GetDirectoryName(file)==dir && System.Text.RegularExpressions.Regex.IsMatch(
                        Path.GetFileName(file),@"\A(?:Plan\.bin|[0-9]{3}\.(?:event|seal))(?:\.[a-f0-9]{32}\.tmp)?\z"),
                        "unexpected service fixture contents");
                    Store.Plain(file);
                    File.Delete(file);
                }
                Directory.Delete(dir,false);
            }
        }

        private static Journal Reopen(Journal log,ServiceRepair current,string expected,string token)
        {
            var reader=new RecoveryObservation {Log=Journal.Load(log.Folder),Current=current};
            Engine.Reconcile(reader.Log,reader);
            var result=Journal.Load(log.Folder);
            Assert(result.Last==expected && result.Token==token,
                "recovery from "+log.Last+" expected "+expected+", got "+result.Last);
            return result;
        }

        private static void InterruptedRestore(ServiceRepair before,ServiceRepair running,
            ServiceRepair current,string expected)
        {
            WithServiceJournal(before,log=>{
                log.Append(Stage.Pending,"");
                log.Append(Stage.Applied,running.Fingerprint);
                log.Append(Stage.Verified,running.Fingerprint);
                log.Append(Stage.Restoring,running.Fingerprint);
                var result=Reopen(log,current,expected,"");
                Assert(Reopen(result,current,expected,"").LastHash==result.LastHash,
                    "unchanged observation rewrote the rollback outcome");
            });
        }

        // Stop between the two public renames. Only the original verified seal
        // can complete this fixture. A stale in-memory head cannot authorize undo.
        private static Journal InterruptedPublication(Journal log,string stage,string token)
        {
            var type=typeof(Journal);
            const BindingFlags shared=BindingFlags.NonPublic|BindingFlags.Static;
            type.GetMethod("WriteEvent",BindingFlags.NonPublic|BindingFlags.Instance)
                .Invoke(log,new object[]{stage,token,null});
            Refuses(()=>Journal.Load(log.Folder),"unpaired "+stage);
            Refuses(log.Fresh,"stale head before sealing "+stage);
            object[] args={log.Folder,null};
            type.GetMethod("Inspect",shared).Invoke(null,args);
            var preview=(Journal.InterruptedSeal)args[1];
            Assert(preview!=null && preview.Stage==stage && preview.Id==log.Item.Id,"wrong split preview");
            type.GetMethod("PublishInterrupted",shared).Invoke(null,new object[]{log.Folder,preview});
            Refuses(log.Fresh,"stale head after sealing "+stage);
            var loaded=Journal.Load(log.Folder);
            Assert(loaded.Last==stage && loaded.Token==token && loaded.LastHash==preview.Digest,
                "publication changed the instance evidence");
            return loaded;
        }

        private static void LostOwnership(ServiceRepair before,ServiceRepair running,ServiceRepair replacement,
            ServiceRepair stoppedCleanly)
        {
            WithServiceJournal(before,log=>{
                var reader=new RecoveryObservation {Log=log,Current=stoppedCleanly};
                Refuses(()=>Engine.Apply(log,reader,new Approval(log,false)),"changed initial stop");
                log.Fresh();
                Assert(log.Last==Stage.Ready,"invalidated plan advanced to intent");
                log.Append(Stage.Pending,"");
                Reopen(log,before,Stage.Unchanged,"");
            });
            WithServiceJournal(before,log=>{
                // A running process observed after a bare intent is unattributed.
                var pending=InterruptedPublication(log,Stage.Pending,"");
                var conflict=Reopen(pending,running,Stage.Conflict,"");
                var reader=new RecoveryObservation {Log=conflict,Current=running};
                Refuses(()=>Engine.Undo(conflict,reader,new Approval(conflict,true)),"unattributed process");
                conflict.Fresh();
            });
            WithServiceJournal(before,log=>{
                log.Append(Stage.Pending,"");
                var applied=InterruptedPublication(log,Stage.Applied,running.Fingerprint);
                var stale=new Approval(applied,true);
                var verified=Reopen(applied,running,Stage.Verified,running.Fingerprint);
                var reader=new RecoveryObservation {Log=verified,Current=running};
                Refuses(()=>Engine.Undo(verified,reader,stale),"approval before verification");
                var restoring=InterruptedPublication(verified,Stage.Restoring,running.Fingerprint);
                var same=Reopen(restoring,running,Stage.Conflict,running.Fingerprint);
                // A reused PID revokes the token even if the original snapshot
                // appears again after another restart of the maintenance app.
                var lost=Reopen(same,replacement,Stage.Conflict,"");
                var again=Reopen(lost,running,Stage.Conflict,"");
                Assert(again.LastHash==lost.LastHash,"revoked instance regained ownership");
                reader.Log=again;
                Refuses(()=>Engine.Undo(again,reader,new Approval(again,true)),"revoked instance");
                again.Fresh();
            });
            foreach(bool verified in new[]{false,true}) {
                WithServiceJournal(before,log=>{
                    log.Append(Stage.Pending,"");
                    log.Append(Stage.Applied,running.Fingerprint);
                    if(verified) log.Append(Stage.Verified,running.Fingerprint);
                    var lost=Reopen(log,before,Stage.Conflict,"");
                    Assert(Reopen(lost,before,Stage.Conflict,"").LastHash==lost.LastHash,
                        "repeat of the archived failure cleared the conflict");
                });
            }
        }

        private static void BlockedRollback(ServiceRepair before,ServiceRepair running,ServiceRepair changed)
        {
            Assert(changed.Running && !changed.CanRestore,"expected unsafe running service");
            Refuses(()=>ServiceRepair.ValidateStart(before,changed,499,501),"start without a safe rollback");
            WithServiceJournal(before,log=>{
                log.Append(Stage.Pending,"");
                log.Append(Stage.Applied,changed.Fingerprint);
                var conflict=Reopen(log,changed,Stage.Conflict,"");
                Assert(Reopen(conflict,running,Stage.Conflict,"").LastHash==conflict.LastHash,
                    "restored controls regranted ownership");
            });
        }

        private static void ChangedBeforeStop(ServiceRepair before,ServiceRepair running,ServiceRepair changed)
        {
            WithServiceJournal(before,log=>{
                log.Append(Stage.Pending,"");
                log.Append(Stage.Applied,running.Fingerprint);
                log.Append(Stage.Verified,running.Fingerprint);
                var op=new RecoveryObservation {Log=log,Current=running,BeforeStop=changed};
                Refuses(()=>Engine.Undo(log,op,new Approval(log,true)),"state changed just before STOP");
                Assert(op.StopChecks==1,"did not exercise the final SCM check");
                var disk=Journal.Load(log.Folder);
                Assert(disk.Last==Stage.Conflict && disk.Token=="","rollback mismatch retained stale authority");
                var reopened=Reopen(disk,running,Stage.Conflict,"");
                op.Log=reopened;
                Refuses(()=>Engine.Undo(reopened,op,new Approval(reopened,true)),"unowned stop after reopening");
                Assert(op.StopChecks==1 && reopened.LastHash==disk.LastHash,"rollback replayed");
            });
        }

        static void PrintService()
        {
            const string standard=@"%SystemRoot%\System32\spool\PRINTERS";
            SpoolGuard.RequireDirectory(standard,false);
            SpoolGuard.RequireDirectory("",true);
            Assert(SpoolGuard.MatchesLibrary("USBMON.DLL","usbmon.dll",false) &&
                SpoolGuard.MatchesLibrary(@"%SystemRoot%\System32\usbmon.dll","usbmon.dll",false) &&
                SpoolGuard.MatchesLibrary(@"%SystemRoot%\System32\spool\prtprocs\x64\winprint.dll","winprint.dll",true),
                "standard Windows component paths");
            foreach(string path in new[]{@"\\server\usbmon.dll",@"D:\USBMON.DLL",@"%TEMP%\usbmon.dll",
                @"..\usbmon.dll","usbmon.dll ",@"%SystemRoot%\System32\spool\prtprocs\x64\usbmon.dll"})
                Assert(!SpoolGuard.MatchesLibrary(path,"usbmon.dll",false),"unexpected monitor path");
            foreach(string path in new[]{null,"",standard+" ",standard+@"\..",@"\\server\print",@"D:\spool\PRINTERS"}) {
                Refuses(()=>SpoolGuard.RequireDirectory(path,false),"missing or redirected print directory");
                if(path!="")Refuses(()=>SpoolGuard.RequireDirectory(path,true),"custom queue path");
            }
            SpoolGuard.RequireQueue(512,0);
            SpoolGuard.RequireQueue(576,0);
            SpoolGuard.RequireNoEntries(new string[0]);
            Refuses(()=>SpoolGuard.RequireNoEntries(new[]{"00001.SPL","00001.SHD"}),"empty job count but spool files present");
            Refuses(()=>SpoolGuard.RequireNoEntries(new[]{"unknown"}),"unrecognised spool folder entry");
            foreach(uint flags in new uint[]{0,2,8,16,64,66,72,80,514,520,528,578,584,592})
                Refuses(()=>SpoolGuard.RequireQueue(flags,0),"direct, shared or non-local printer");
            Refuses(()=>SpoolGuard.RequireQueue(576,1),"active print job");
            var clean=new ServiceRepair.Snapshot {
                Name="Spooler",Config="standard",Type=0x110,Start=2,State=1,DependenciesReady=true
            };
            Refuses(()=>ServiceRepair.Evaluate(clean),"queue could not be verified");
            clean.QueueProfile=Check.Join("profile");
            var ordinary=ServiceRepair.Evaluate(clean);
            var expected=ServiceRepair.RequestedSpoolerRow(ServiceRepair.Evaluate(clean));
            Assert(ordinary.CleanStop && !ordinary.CanStart && expected.CanStart && expected.RequestedSpooler,
                "spooler must require explicit review");
            Refuses(()=>ServiceRepair.Authorize(expected,ordinary,false),"missing explicit spooler request");
            Refuses(()=>ServiceRepair.RequestedAudioRow(ordinary),"spooler in audio view");
            Refuses(()=>ServiceRepair.RequestedSearchRow(ordinary),"spooler in search view");
            foreach(uint type in new uint[]{0,16,32,256,272,288,512}) {
                var test=clean;test.Type=type;
                Assert(ServiceRepair.RequestedSpoolerRow(ServiceRepair.Evaluate(test)).CanStart==(type==16 || type==272),
                    "spooler service type "+type);
                test.Name="Audiosrv";
                Assert(ServiceRepair.RequestedAudioRow(ServiceRepair.Evaluate(test)).CanStart==(type==16),
                    "interactive bit cannot leak to audio");
            }
            foreach(string field in new[]{"crash","delayed","detail","manual","dependency","dependent","pid","controls"}) {
                var invalid=clean;
                switch(field) {
                    case "crash":invalid.Exit=1067;break;
                    case "delayed":invalid.Delayed=true;break;
                    case "detail":invalid.Detail=5;break;
                    case "manual":invalid.Start=3;break;
                    case "dependency":invalid.DependenciesReady=false;break;
                    case "dependent":invalid.ActiveDependents=true;break;
                    case "pid":invalid.Pid=1;break;
                    case "controls":invalid.Controls=1;break;
                }
                Assert(!ServiceRepair.Evaluate(invalid).CanStart &&
                    !ServiceRepair.RequestedSpoolerRow(ServiceRepair.Evaluate(invalid)).CanStart,"spooler "+field);
            }
            var changed=clean;changed.QueueProfile=Check.Join("changed");
            Refuses(()=>ServiceRepair.Authorize(expected,ServiceRepair.RequestedSpoolerRow(ServiceRepair.Evaluate(changed)),false),
                "stale queue settings");
            var running=clean;running.State=4;running.Controls=1;running.Pid=9;running.Birth=350;
            var live=ServiceRepair.Evaluate(running);
            ServiceRepair.ValidateStart(expected,live,330,375);
            ServiceRepair.Authorize(live,ServiceRepair.Evaluate(running),true);
            var drift=running;drift.QueueProfile=changed.QueueProfile;
            RejectsStop(live,ServiceRepair.Evaluate(drift),"queue configuration changed before stop");
            drift=running;drift.Birth++;
            RejectsStop(live,ServiceRepair.Evaluate(drift),"spooler PID reused");
            var plan=new ServiceOperation.Preview(expected,"Spooler").Item;
            plan.Validate();
            plan.Origin=Plan.AudioResumeOrigin;
            Refuses(plan.Validate,"wrong spooler origin");
            plan.Origin=Plan.SpoolerResumeOrigin;plan.Before=Check.Join("other state");
            Refuses(plan.Validate,"spooler prior state not a clean stop");
        }

        public static void Run()
        {
            PrintService();
            var stopped=new ServiceRepair.Snapshot {
                Name="Audiosrv",Config="profile A",Type=16,Start=2,State=1,Exit=1067,DependenciesReady=true
            };
            foreach(string name in new[]{"Audiosrv","StiSvc","WSearch"}) {
                var accepted=stopped; accepted.Name=name;
                var row=ServiceRepair.Evaluate(accepted);
                Assert(row.CanStart && row.Stopped && !row.Running,"eligible stopped "+name);
            }
            foreach(string name in new[]{null,"","Spooler ","AudioEndpointBuilder","RpcSs","Audiosrv\0","WSearch "}) {
                var invalid=stopped; invalid.Name=name;
                Refuses(()=>ServiceRepair.Evaluate(invalid),"non-profile name "+name);
            }
            foreach(uint code in new uint[]{0,1066,1069,1077,1223,9999}) {
                var idle=stopped; idle.Exit=code;
                Assert(!ServiceRepair.Evaluate(idle).CanStart,"unsuitable error "+code);
            }
            foreach(uint start in new uint[]{0,1,3,4,99}) {
                var manual=stopped; manual.Start=start;
                Assert(!ServiceRepair.Evaluate(manual).CanStart,"non-automatic start");
            }
            var clean=stopped;clean.Name="WSearch";clean.Exit=0;
            var requested=ServiceRepair.RequestedSearchRow(ServiceRepair.Evaluate(clean));
            Assert(!ServiceRepair.Evaluate(clean).CanStart && requested.CanStart && requested.CleanStop &&
                requested.RequestedSearch,"regular stop requires a distinct local review");
            Refuses(()=>ServiceRepair.RequestedSearchRow(ServiceRepair.Evaluate(stopped)),"audio cannot use the Search review");
            Refuses(()=>ServiceRepair.RequestedAudioRow(ServiceRepair.Evaluate(clean)),"Search cannot use the Audio review");
            var cleanAudio=clean;cleanAudio.Name="Audiosrv";
            var explicitAudio=ServiceRepair.RequestedAudioRow(ServiceRepair.Evaluate(cleanAudio));
            Assert(explicitAudio.RequestedAudio && !explicitAudio.RequestedSearch && explicitAudio.CanStart &&
                !ServiceRepair.Evaluate(cleanAudio).CanStart,"ordinary clean audio stop is not a failure");
            ServiceRepair.Authorize(explicitAudio,ServiceRepair.RequestedAudioRow(ServiceRepair.Evaluate(cleanAudio)),false);
            Refuses(()=>ServiceRepair.Authorize(explicitAudio,ServiceRepair.Evaluate(cleanAudio),false),
                "audio resume cannot proceed without explicit request");
            foreach(var field in new[]{"type","start","dependency","dependent","pid","exit","detail","controls"}) {
                var invalid=cleanAudio;
                switch(field) {
                    case "type":invalid.Type=32;break;
                    case "start":invalid.Start=3;break;
                    case "dependency":invalid.DependenciesReady=false;break;
                    case "dependent":invalid.ActiveDependents=true;break;
                    case "pid":invalid.Pid=99;break;
                    case "exit":invalid.Exit=1067;break;
                    case "detail":invalid.Detail=2;break;
                    case "controls":invalid.Controls=1;break;
                }
                Assert(!ServiceRepair.RequestedAudioRow(ServiceRepair.Evaluate(invalid)).CanStart,
                    "invalid clean Audio resume "+field);
            }
            foreach(uint code in new uint[]{1067,1077,1069,1053}){
                var changed=clean;changed.Exit=code;
                Assert(!ServiceRepair.RequestedSearchRow(ServiceRepair.Evaluate(changed)).CanStart,"changed stop code");
            }
            var blocked=clean;blocked.ActiveDependents=true;
            Assert(!ServiceRepair.RequestedSearchRow(ServiceRepair.Evaluate(blocked)).CanStart,"active dependents block resume");
            foreach(uint state in new uint[]{0,2,3,5,6,7,99}) {
                var changed=stopped; changed.State=state;
                Assert(!ServiceRepair.Evaluate(changed).CanStart,"unstable state");
            }
            var test=stopped; test.Type=32;
            Assert(!ServiceRepair.Evaluate(test).CanStart,"shared process");
            test=stopped; test.DependenciesReady=false;
            Assert(!ServiceRepair.Evaluate(test).CanStart,"recursive dependency start");
            test=stopped; test.ActiveDependents=true;
            Assert(!ServiceRepair.Evaluate(test).CanStart,"dependent service");
            test=stopped; test.Pid=99;
            Assert(!ServiceRepair.Evaluate(test).CanStart,"stale pid");

            var original=ServiceRepair.Evaluate(stopped);
            ServiceRepair.Authorize(original,ServiceRepair.Evaluate(stopped),false);
            test=stopped; test.Config="profile B";
            Refuses(()=>ServiceRepair.Authorize(original,ServiceRepair.Evaluate(test),false),"new config");
            test=stopped; test.Delayed=true;
            Refuses(()=>ServiceRepair.Authorize(original,ServiceRepair.Evaluate(test),false),"changed delayed start");
            test=stopped; test.Exit=1053;
            Refuses(()=>ServiceRepair.Authorize(original,ServiceRepair.Evaluate(test),false),"new failure");
            var live=stopped; live.State=4; live.Exit=0; live.Pid=321; live.Birth=500; live.Controls=1;
            foreach(var name in new[]{"Audiosrv","WSearch"}) {
                var shared=live; shared.Name=name; shared.Type=32;
                var denied=ServiceRepair.Evaluate(shared);
                Assert(!denied.CanRestore && !denied.CanStart,"shared process cannot authorize rollback for "+name);
            }
            var running=ServiceRepair.Evaluate(live);
            Assert(running.Running && !running.CanStart && !running.Stopped,"running state");
            Assert(running.ConfigId==original.ConfigId && running.Fingerprint!=original.Fingerprint,"state token");
            ServiceRepair.ValidateStart(original,running,499,501);
            ServiceRepair.Authorize(running,ServiceRepair.Evaluate(live),true);
            Refuses(()=>ServiceRepair.ValidateStart(original,running,501,502),"earlier instance");
            Refuses(()=>ServiceRepair.ValidateStart(original,running,400,499),"later instance");
            RejectsStop(original,running,"wrong rollback token");
            test=live; test.Config="new binary";
            Refuses(()=>ServiceRepair.ValidateStart(original,ServiceRepair.Evaluate(test),499,501),"changed binary");
            test=live; test.Pid++;
            RejectsStop(running,ServiceRepair.Evaluate(test),"other PID");
            test=live; test.Birth++;
            RejectsStop(running,ServiceRepair.Evaluate(test),"reused PID");
            ChangedBeforeStop(original,running,ServiceRepair.Evaluate(test));
            test=live; test.Birth=0;
            Refuses(()=>ServiceRepair.Evaluate(test),"inaccessible process");
            test=live; test.ActiveDependents=true;
            var busy=ServiceRepair.Evaluate(test);
            RejectsStop(busy,busy,"stop with active dependents");
            BlockedRollback(original,running,busy);
            ChangedBeforeStop(original,running,busy);
            test=live; test.Controls=0;
            var protectedService=ServiceRepair.Evaluate(test);
            RejectsStop(protectedService,protectedService,"stop without STOP");
            BlockedRollback(original,running,protectedService);
            test=live;test.DependenciesReady=false;
            BlockedRollback(original,running,ServiceRepair.Evaluate(test));
            test=stopped; test.Exit=0;
            var restored=ServiceRepair.Evaluate(test);
            Assert(restored.Stopped && restored.CleanStop && !restored.CanStart && restored.ConfigId==original.ConfigId,
                "ordinary rollback restores state and preserves the config");
            Assert(!original.CleanStop,"failure is not a clean stop");
            Assert(ServiceRepair.ObservedStop(running,restored,restored),"two consistent clean stops");
            Assert(!ServiceRepair.ObservedStop(running,original,restored) &&
                !ServiceRepair.ObservedStop(running,restored,running) &&
                !ServiceRepair.ObservedStop(protectedService,restored,restored),"ambiguous closure");
            var changedStop=test;changedStop.Config="other";
            var other=ServiceRepair.Evaluate(changedStop);
            Assert(!ServiceRepair.ObservedStop(running,other,other),"new config after a lost SCM reply");
            Assert(Stage.Closed(Stage.StopObserved) && !Stage.Allows(Stage.Applied,Stage.StopObserved,"current","") &&
                !Stage.Allows(Stage.StopObserved,Stage.Restoring,"","current"),"observation does not authorize STOP");
            int observation=0;
            var ordered=new uint[]{4,3,1};
            ServiceRepair.AwaitStop(()=>ordered[observation++],()=>{});
            Assert(observation==3,"STOP acknowledgement may precede STOP_PENDING");
            observation=0;
            Refuses(()=>ServiceRepair.AwaitStop(()=>observation++==0?3u:4u,()=>{}),"running again after STOP_PENDING");
            Refuses(()=>ServiceRepair.AwaitStop(()=>2,()=>{}),"start-pending after STOP");
            observation=0;
            Refuses(()=>ServiceRepair.AwaitStop(()=>4,()=>{++observation;}),"unbounded wait for stop");
            Assert(observation>0 && observation<=80,"limited stop observations");
            test.Detail=1;
            Assert(!ServiceRepair.Evaluate(test).CleanStop,"inconsistent service exit");

            var plan=new Plan {Target=original.Name,Config=original.ConfigId,Before=original.Fingerprint};
            foreach(string stage in new[]{Stage.Ready,Stage.Pending})
                Assert(ServiceOperation.Classify(plan,stage,original).Position==Position.Original,
                    "the initial failed state must still match in "+stage);
            Assert(ServiceOperation.Classify(plan,Stage.Ready,restored).Position==Position.Other,
                "clean stop before approval must invalidate the plan");
            foreach(string stage in new[]{Stage.Restoring,Stage.RestoreReboot}) {
                var ok=ServiceOperation.Classify(plan,stage,restored);
                Assert(ok.Position==Position.Original && ok.Token==original.Fingerprint,"clean stop not recognized");
                Assert(ServiceOperation.Classify(plan,stage,original).Position==Position.Other,"same failure after stop");
                Assert(ServiceOperation.Classify(plan,stage,ServiceRepair.Evaluate(test)).Position==Position.Other,
                    "inconsistent exit after stop");
            }
            test.Detail=0; test.Config="changed";
            var otherConfig=ServiceRepair.Evaluate(test);
            Assert(otherConfig.CleanStop,"expected clean stop with different configuration");
            InterruptedRestore(original,running,restored,Stage.Restored);
            InterruptedRestore(original,running,original,Stage.Conflict);
            InterruptedRestore(original,running,otherConfig,Stage.Conflict);
            test=live;test.Birth++;
            InterruptedRestore(original,running,ServiceRepair.Evaluate(test),Stage.Conflict);
            LostOwnership(original,running,ServiceRepair.Evaluate(test),restored);
            ProcessLifetime();
            Console.WriteLine("PASS 4 service rollback journal recoveries, live and terminated test process handles");
        }
    }
}
