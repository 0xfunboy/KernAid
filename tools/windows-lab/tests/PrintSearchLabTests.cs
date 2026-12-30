#if KERNAID_PRINT_SEARCH_LAB
using System;

namespace KernAid.Maintenance
{
    // Compile separately with /main:KernAid.Maintenance.PrintSearchLabTests.
    // These are synthetic snapshots only. No native service APIs, filesystem,
    // host identity, Internet, or request to the application's broker.
    internal static class PrintSearchLabTests
    {
        static void Refuses(Action f)
        {
            try {f();} catch(Refusal){return;}
            throw new Exception("Rejected case accepted.");
        }
        static Plan CleanStop(string name,string origin)
        {
            var row=ServiceRepair.Evaluate(new ServiceRepair.Snapshot {
                Name=name,Type=16,Start=2,Config="synthetic",QueueProfile=Check.Join("synthetic printer"),
                State=1,DependenciesReady=true
            });
            if(!row.CleanStop || row.CanStart || row.Running)throw new Exception("Invalid baseline.");
            return new Plan {Kind=Plan.Service,Target=name,Origin=origin,Before=row.Fingerprint,
                Config=row.ConfigId,Desired="Running"};
        }
        static int Main()
        {
            var print=CleanStop("Spooler",Plan.SpoolerResumeOrigin);
            var search=CleanStop("WSearch",Plan.ResumeOrigin);
            var audio=CleanStop("Audiosrv",Plan.AudioResumeOrigin);
            string head=Check.Join("retained records");
            foreach(var selection in new[]{new Plan[0],new[]{search},new[]{print},
                new[]{search,print},new[]{print,search}})
                IndexLab.RequirePairChanges(head,head,selection);
            Refuses(()=>IndexLab.RequirePairChanges(head,Check.Join("different records"),new[]{search,print}));
            Refuses(()=>IndexLab.RequirePairChanges(head,head,new[]{print,print}));
            Refuses(()=>IndexLab.RequirePairChanges(head,head,new[]{search,search}));
            Refuses(()=>IndexLab.RequirePairChanges(head,head,new[]{search,print,print}));
            if(!audio.IsExplicitResume())throw new Exception("Invalid third service fixture.");
            Refuses(()=>IndexLab.RequirePairChanges(head,head,new[]{audio}));
            Refuses(()=>IndexLab.RequirePairChanges(head,head,new[]{CleanStop("Spooler",Plan.ResumeOrigin)}));
            print.Config=Check.Join("other printer");
            Refuses(()=>IndexLab.RequirePairChanges(head,head,new[]{print,search}));
            search.Before=Check.Join("unrelated stopped service");
            Refuses(()=>IndexLab.RequirePairChanges(head,head,new[]{search}));
            Console.WriteLine("PASS 5 allowed subsets and 8 refused history or plan mismatches.");
            return 0;
        }
    }
}
#endif
