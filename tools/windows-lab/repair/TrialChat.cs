#if KERNAID_CHAT_TRIAL && !KERNAID_SCM_TRIAL
using System;
using System.IO;
using KernAid.Maintenance;

namespace KernAid.Portable
{
    // This adapter is linked only to the non-elevated, offline FIX client.
    // The operator's prompt stays here. No arguments, device names, plans
    // or authorization tokens can be passed to the trial controller.
    internal static class TrialChat
    {
        internal static string Name { get {return TrialBuild.Name;} }
        static TrialChatPipe active;
        internal static bool OnDisc()
        {
            var path=typeof(TrialChat).Assembly.Location;
            var drive=new DriveInfo(Path.GetPathRoot(path));
            return drive.DriveType==DriveType.CDRom && drive.VolumeLabel=="KERNAID_FIX" &&
                String.Equals(path,Path.Combine(drive.Name,"KernAid.exe"),StringComparison.OrdinalIgnoreCase);
        }
        internal static MaintenanceLink.Handoff Request()
        {
            try {
                if(active!=null || !OnDisc())throw new InvalidOperationException();
                active=TrialChatPipe.Connect();
                string result=active.Receive();
                if(result!="Applied" && result!="Restored")throw new InvalidDataException();
                return new MaintenanceLink.Handoff(result,true);
            } catch(Exception error) {
                Close();
                return new MaintenanceLink.Handoff(uncertain:true,note:"Esito del collaudo non confermato. "+
                    error.GetType().Name+" "+error.HResult.ToString("X8"));
            }
        }
        internal static string Complete(CaseFile before,CaseFile after)
        {
            bool running=before.Receipt=="Applied";
            bool observed=after!=null && after.Verified==running && !after.Functional &&
                (running || before.Receipt=="Restored") && WorkOrder.Fresh(after,DateTime.UtcNow) &&
                after.Topic=="trial" && after.CaseId==before.CaseId && after.ObservedUtc>before.ObservedUtc &&
                Execution.HealthyMedia(after) && Harness.ServiceState(before)==0 &&
                before.Count("services","trial_failed")==1 && before.Count("services","trial_exit")==1066 &&
                before.Count("services","trial_detail")==7101 && Harness.ServiceState(after)==(running?1:0) &&
                after.Count("services","trial_exit")==0 && after.Count("services","trial_detail")==0;
            if(active==null || !observed)throw new InvalidOperationException();
            active.Confirm(true);
            // The fixture is restored immediately after observation. This
            // snapshot can no longer be used to approve or confirm anything.
            after.Superseded=true;
            after.Verified=false;
            after.Outcome=running ?
                "Nuova misura prima del ripristino di prova · servizio in esecuzione, codice 0." :
                "Nuova misura dopo il rollback automatico · servizio arrestato, codice 0. Guasto non risolto.";
            return Name+" · errore iniziale 1066 / 7101. "+(running?"Avvio verificato.":"Intervento annullato.");
        }
        internal static void Close()
        {
            var channel=active;
            active=null;
            if(channel!=null)channel.Dispose();
        }
    }
}
#endif
