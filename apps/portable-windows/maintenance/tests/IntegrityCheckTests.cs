using System;
using System.Text;
using Probe=KernAid.Maintenance.IntegrityCheck.Probe;
using Finding=KernAid.Maintenance.IntegrityCheck.Finding;

namespace KernAid.Maintenance
{
    internal static class IntegrityCheckTests
    {
        static void Require(bool ok)
        {
            if(!ok)throw new Exception("Integrity probe contract");
        }
        internal static void Run()
        {
            const Probe sfc=Probe.ProtectedFiles,dism=Probe.ComponentStore;
            Require(IntegrityCheck.Arguments(sfc)=="/verifyonly" && IntegrityCheck.Name(sfc)=="sfc.exe");
            Require(IntegrityCheck.Arguments(dism)=="/English /Online /Cleanup-Image /ScanHealth /NoRestart" &&
                IntegrityCheck.Name(dism)=="Dism.exe");
            bool refused=false;
            try{IntegrityCheck.Arguments((Probe)2);}catch(Refusal){refused=true;}
            Require(refused);
            const string clean="Verification 100% complete.\r\nWindows Resource Protection did not find any integrity violations.";
            const string bad="Verification 100% complete.\r\nWindows Resource Protection found integrity violations.";
            const string italian="Verifica completata al 100%.\r\nProtezione risorse di Windows: nessuna violazione di integrità trovata.";
            Require(IntegrityCheck.Classify(sfc,0,clean)==Finding.Healthy);
            Require(IntegrityCheck.Classify(sfc,0,IntegrityCheck.Decode(Encoding.Unicode.GetBytes(italian)))==Finding.Healthy);
            Require(IntegrityCheck.Classify(sfc,0,IntegrityCheck.Decode(Encoding.UTF8.GetBytes(italian)))==Finding.Healthy);
            Require(IntegrityCheck.Decode(new byte[]{1,0,2})==null);
            Require(IntegrityCheck.Classify(sfc,2,bad)==Finding.Damaged);
            // SFC reports a completed check with violations even on exit 0.
            foreach(string prefix in new[]{"","sono state "})foreach(string word in new[]{"di ","dell'","dell’"}){
                string found="Verifica completata al 100%.\r\nProtezione risorse di Windows: "+prefix+"rilevate violazioni "+word+"integrità.\r\nI dettagli sono nel registro.";
                Require(IntegrityCheck.Classify(sfc,0,IntegrityCheck.Decode(Encoding.Unicode.GetBytes(found)))==Finding.Damaged);
                Require(IntegrityCheck.Classify(sfc,0,found+italian)==Finding.Unknown);
                Require(IntegrityCheck.Classify(sfc,0,found.Replace("100%","89%"))==Finding.Unknown);
                Require(IntegrityCheck.Classify(sfc,0,found.Replace("rilevate","escluse"))==Finding.Unknown);
                Require(IntegrityCheck.Classify(sfc,0,found.Replace("integrità.","integrit"))==Finding.Unknown);
            }
            Require(IntegrityCheck.Classify(sfc,0,bad+"\n"+clean)==Finding.Unknown);
            Require(IntegrityCheck.Classify(sfc,0,clean+"\n"+bad)==Finding.Unknown);
            Require(IntegrityCheck.Classify(sfc,0,clean.Replace("100%","99%"))==Finding.Unknown);
            Require(IntegrityCheck.Classify(sfc,0,clean+" new message")==Finding.Unknown);
            Require(IntegrityCheck.Classify(sfc,0,bad+"\0"+clean)==Finding.Unknown);
            Require(IntegrityCheck.Classify(sfc,0,new string('X',1048576)+clean)==Finding.Unknown);
            Require(IntegrityCheck.Classify(sfc,1,clean)==Finding.Unknown);
            Require(IntegrityCheck.Classify(sfc,3010,clean)==Finding.Restart);
            Require(IntegrityCheck.Classify(sfc,0,null)==Finding.Unknown);
            const string done="\r\nThe operation completed successfully.\r\n";
            const string ok="No component store corruption detected.";
            const string damage="The component store is repairable.";
            const string broken="The component store cannot be repaired.";
            Require(IntegrityCheck.Classify(dism,0,ok+done)==Finding.Healthy);
            Require(IntegrityCheck.Classify(dism,0,damage+done)==Finding.Damaged);
            Require(IntegrityCheck.Classify(dism,0,broken+done)==Finding.Unrepairable);
            Require(IntegrityCheck.Classify(dism,0,ok+damage+done)==Finding.Unknown);
            Require(IntegrityCheck.Classify(dism,0,ok)==Finding.Unknown);
            Require(IntegrityCheck.Classify(dism,0,done)==Finding.Unknown);
            Require(IntegrityCheck.Classify(dism,2,ok+done)==Finding.Unknown);
            foreach(Finding verdict in Enum.GetValues(typeof(Finding))){
                int suffix=verdict==Finding.Healthy?1:verdict==Finding.Damaged||verdict==Finding.Unrepairable?2:
                    verdict==Finding.Restart?3:4;
                foreach(Probe p in new[]{sfc,dism}){
                    var result=new IntegrityCheck.Result(p,verdict,0,"",1000);
                    Require(IntegrityCheck.Receipt(result)==(p==sfc?89100:89200)+suffix);
                    Require(result.Summary().Contains("Nessuna riparazione richiesta."));
                }
            }
            Console.WriteLine("PASS SFC and DISM closed commands, localized results, partial and conflicting probes");
        }
    }
}
