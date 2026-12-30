using System;
using System.IO;
using Microsoft.Win32;

namespace KernAid.Maintenance
{
    internal static class TrialTests
    {
        static void Assert(bool value){if(!value)throw new Exception("Unexpected trial result.");}
        static void Refuses(Action f)
        {
            try {f();} catch(Refusal){return;}
            throw new Exception("Expected trial refusal.");
        }
        sealed class MemoryOnly : IOperation
        {
            public Journal Current;
            bool live;
            public int Stops;
            public bool LostReply,Replaced;
            public void CheckBackup(){Current.Fresh();}
            public Observation Observe(){
                if(Stops>0 && Replaced)return new Observation(Position.Other,"replacement",false);
                return live ? new Observation(Position.Candidate,"owned",true) :
                    new Observation(Position.Original,"before",false);
            }
            public string Apply(Action before,out bool reboot){
                before();
                Assert(Journal.Load(Current.Folder).Last==Stage.Pending);
                reboot=false;
                live=true;
                return "owned";
            }
            public bool Restore(string expected){
                Assert(Journal.Load(Current.Folder).Last==Stage.Restoring && live && expected=="owned");
                live=false;Stops++;
                if(LostReply)throw new ObservedServiceStop();
                return false;
            }
        }
        static void Scenario(bool automatic,bool lost=false,bool replaced=false)
        {
            string id=Guid.NewGuid().ToString("N");
            string folder=Path.Combine(Path.GetTempPath(),id);
            Assert(!Directory.Exists(folder));
            Directory.CreateDirectory(folder);
            var j=Journal.Prepare(folder,new Plan{Id=id,Kind=Plan.Service,Title="trial",Target=TrialMedia.ServiceName,
                Before="before",Config="digest",Desired="Running",Evidence="case",Risk="risk",Preconditions="known",
                Backup="backup",Validation="check",Rollback="revert"});
            var op=new MemoryOnly{Current=j,LostReply=lost,Replaced=replaced};
            var injected=new TrialController.HealthFault(j,op);
            var permit=new TrialController.Cycle(j);
            Refuses(()=>permit.End(j));
            var approval=permit.Begin(j);
            Refuses(()=>permit.Begin(j));
            Engine.Apply(j,automatic ? (IOperation)injected : op,approval);
            if(!automatic){
                Assert(j.Last==Stage.Verified);
                op.Current=j=Journal.Load(folder);
                Engine.Reconcile(j,op);
                Engine.Undo(j,op,permit.End(j));
            }
            Refuses(()=>permit.End(j));
            var end=Journal.Load(folder);
            Assert(end.Last==(replaced?Stage.Conflict:lost?Stage.StopObserved:Stage.Restored) &&
                op.Stops==1 && injected.Injected==automatic);
            if(replaced)Assert(String.IsNullOrEmpty(end.Token));
            else {
                Refuses(()=>Engine.Undo(end,op,new Approval(end,true)));
                Assert(op.Stops==1);
            }
        }
        static void ReportChecks()
        {
            const string slot="KernAid.Lab.v1.Repair";
            string session=TrialBuild.Session;
            string old=new string(session[0]=='a'?'b':'a',32);
            string prefix="v1|"+old+"|";
            string complete=prefix+"FINISHED|0|65535";
            Assert(TrialReport.CanOpen(null,session));
            Assert(!TrialReport.CanOpen(null,old.ToUpperInvariant()));
            Assert(!TrialReport.CanOpen(0,session));
            Assert(!TrialReport.CanOpen("unknown",session));
            foreach(string end in new[]{"FINISHED|0|65535","RECONCILED|1|65535","RECONCILED|2|65535","RECONCILED|3|65535",
                "FAILED|110|16447","FAILED|199|65535",
                "FAILED|99999|0","CANCELLED|2|16385"}) {
                Assert(TrialReport.CanOpen(prefix+end,session));
                Assert(!TrialReport.CanOpen("v1|"+session+"|"+end,session));
            }
            foreach(string bad in new[]{"PLAN|0|1","RESTORED|200|57343","finished|0|65535","FINISHED|0|65535\n",
                "FINISHED|1|65535","FAILED|0|65535","FAILED|01|1","FAILED|1|00001","FAILED|100000|1",
                "RECONCILED|0|65535","RECONCILED|4|65535","RECONCILED|1|65534","RECONCILED|02|65535",
                "FAILED|1|65536","CANCELLED|0|1","CANCELLED|2|99999","FAILED|-1|1","FAILED|1|1|1"})
                Assert(!TrialReport.CanOpen(prefix+bad,session));
            for(int bit=0;bit<16;bit++) {
                Assert(!TrialReport.Terminal("FINISHED",0,65535^(1<<bit)));
                for(int mask=1;mask<=3;mask++)Assert(!TrialReport.Terminal("RECONCILED",mask,65535^(1<<bit)));
            }
            Assert(TrialReport.CheckedValue(slot,RegistryValueKind.String,complete)==complete);
            Assert(TrialReport.CheckedValue("KernAid.Lab.v1.Interrupt",RegistryValueKind.String,complete,true)==complete);
            Refuses(()=>TrialReport.CheckedValue(slot,RegistryValueKind.String,complete,true));
            Assert(!TrialReport.CanOpen(prefix+"RECONCILED|1|65535",session,true));
            Refuses(()=>TrialReport.CheckedValue(slot.ToLowerInvariant(),RegistryValueKind.String,complete));
            Refuses(()=>TrialReport.CheckedValue(slot,RegistryValueKind.ExpandString,complete));
            Refuses(()=>TrialReport.CheckedValue(slot,RegistryValueKind.Binary,null));
            Refuses(()=>TrialReport.CheckedValue(slot,RegistryValueKind.String,null));
            string value=null;
            int writes=0;
            TrialReport.WriteVerified(null,complete,()=>value,v=>{writes++;value=v;});
            Assert(value==complete && writes==1);
            Refuses(()=>TrialReport.WriteVerified(null,"new",()=>value,v=>{writes++;value=v;}));
            Assert(value==complete && writes==1);
            Refuses(()=>TrialReport.WriteVerified(complete,"new",()=>value,v=>{writes++;value="third";}));
            Assert(value=="third" && writes==2);
            Refuses(()=>TrialReport.WriteVerified("third","new",()=>value,v=>{writes++;value=null;}));
            Assert(value==null && writes==3);
            Console.WriteLine("PASS prior session, KVP value kind, all 16 completion flags and ownership before and after publication.");
        }
        public static void Main()
        {
            Refuses(()=>TrialMedia.Verify());
            foreach(string name in new[]{"Audiosrv","StiSvc","WSearch","RpcSs","Spooler"})
                Refuses(()=>ServiceRepair.Evaluate(new ServiceRepair.Snapshot{Name=name,Config="test"}));
            var s=new ServiceRepair.Snapshot{Name=TrialMedia.ServiceName,Type=16,Start=3,Config="trial",
                State=1,Exit=1066,Detail=7101,DependenciesReady=true};
            Assert(ServiceRepair.Evaluate(s).CanStart);
            s.Start=2;Assert(!ServiceRepair.Evaluate(s).CanStart);
            ReportChecks();
            Scenario(true);Scenario(false);
            foreach(bool auto in new[]{true,false}) {Scenario(auto,true);Scenario(auto,true,true);}
            Console.WriteLine("PASS separate trial profile, optical media guard, stale results, approval and both rollback branches on isolated journals.");
        }
    }
}
