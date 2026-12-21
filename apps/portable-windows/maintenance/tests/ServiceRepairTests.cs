using System;

namespace KernAid.Maintenance
{
    // Synthetic snapshots only. No local start or control request, even on failure.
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

        public static void Run()
        {
            var stopped=new ServiceRepair.Snapshot {
                Name="Audiosrv",Config="profile A",Type=16,Start=2,State=1,Exit=1067,DependenciesReady=true
            };
            foreach(string name in new[]{"Audiosrv","StiSvc","WSearch"}) {
                var accepted=stopped; accepted.Name=name;
                var row=ServiceRepair.Evaluate(accepted);
                Assert(row.CanStart && row.Stopped && !row.Running,"eligible stopped "+name);
            }
            foreach(string name in new[]{null,"","Spooler","AudioEndpointBuilder","RpcSs","Audiosrv\0","WSearch "}) {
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
            var running=ServiceRepair.Evaluate(live);
            Assert(running.Running && !running.CanStart && !running.Stopped,"running state");
            Assert(running.ConfigId==original.ConfigId && running.Fingerprint!=original.Fingerprint,"state token");
            ServiceRepair.ValidateStart(original,running,499,501);
            ServiceRepair.Authorize(running,ServiceRepair.Evaluate(live),true);
            Refuses(()=>ServiceRepair.ValidateStart(original,running,501,502),"earlier instance");
            Refuses(()=>ServiceRepair.ValidateStart(original,running,400,499),"later instance");
            Refuses(()=>ServiceRepair.Authorize(original,running,true),"wrong rollback token");
            test=live; test.Config="new binary";
            Refuses(()=>ServiceRepair.ValidateStart(original,ServiceRepair.Evaluate(test),499,501),"changed binary");
            test=live; test.Pid++;
            Refuses(()=>ServiceRepair.Authorize(running,ServiceRepair.Evaluate(test),true),"other PID");
            test=live; test.Birth++;
            Refuses(()=>ServiceRepair.Authorize(running,ServiceRepair.Evaluate(test),true),"reused PID");
            test=live; test.Birth=0;
            Refuses(()=>ServiceRepair.Evaluate(test),"inaccessible process");
            test=live; test.ActiveDependents=true;
            var busy=ServiceRepair.Evaluate(test);
            Refuses(()=>ServiceRepair.Authorize(busy,busy,true),"stop with active dependents");
            test=live; test.Controls=0;
            var protectedService=ServiceRepair.Evaluate(test);
            Refuses(()=>ServiceRepair.Authorize(protectedService,protectedService,true),"stop without STOP");
            test=stopped; test.Exit=0;
            var restored=ServiceRepair.Evaluate(test);
            Assert(restored.Stopped && restored.CleanStop && !restored.CanStart && restored.ConfigId==original.ConfigId,
                "ordinary rollback restores state and preserves the config");
            Assert(!original.CleanStop,"failure is not a clean stop");
            test.Detail=1;
            Assert(!ServiceRepair.Evaluate(test).CleanStop,"inconsistent service exit");
        }
    }
}
