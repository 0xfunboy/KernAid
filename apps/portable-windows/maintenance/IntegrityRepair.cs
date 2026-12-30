using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using Probe=KernAid.Maintenance.IntegrityCheck.Probe;
using Finding=KernAid.Maintenance.IntegrityCheck.Finding;

namespace KernAid.Maintenance
{
    // Called with Store.Lock held throughout review, approval and execution.
    // Neither a chat suggestion nor a launch argument can mint a Permit.
    internal sealed class IntegrityRepair
    {
        // The exclusive broker runs a single job. Only the UI polls this hint.
        // Keep it independent of the approval, journal and evidence pipeline.
        internal static volatile string Activity;
        internal enum Scope { Sfc=1, Dism=2, Both=3 }
        const string Drift="Piano scaduto o stato di Windows cambiato. Conserva l’eventuale copia. Non ripetere una riparazione in sospeso.";
        const string Recovery="Conserva il disco e la chiave BitLocker. Riapri Integrità e scegli «Riprendi o ripristina» con lo stesso account per verificare la copia e leggere i passaggi in WinRE.";
        internal sealed class Result
        {
            internal readonly string State,Summary;
            internal readonly int Receipt;
            internal Result(Scope scope,string state,string summary)
            {
                State=state;Summary=summary;Receipt=Code(scope,state);
            }
        }
        internal static int Code(Scope scope,string state)
        {
            int basis;
            switch(scope){
                case Scope.Sfc:basis=89300;break;
                case Scope.Dism:basis=89400;break;
                case Scope.Both:basis=89500;break;
                default:throw new Refusal(Drift);
            }
            switch(state){
                case "Healthy":return basis+1;
                case "Refused":return basis+2;
                case "Interrupted":return basis+3;
                case "RecoveryRequired":return basis+4;
                case "AwaitingColdBoot":return basis+5;
                case "Verified":return basis+6;
                default:throw new Refusal(Drift);
            }
        }
        internal static Probe[] Steps(Scope scope)
        {
            switch(scope){
                case Scope.Sfc:return new[]{Probe.ProtectedFiles};
                case Scope.Dism:return new[]{Probe.ComponentStore};
                case Scope.Both:return new[]{Probe.ComponentStore,Probe.ProtectedFiles};
                default:throw new Refusal(Drift);
            }
        }
        static char Letter(char drive)
        {
            Check.Require((drive>='A' && drive<='Z') || (drive>='a' && drive<='z'),"Indica una sola lettera di unità.");
            return Char.ToUpperInvariant(drive);
        }
        internal static string Exact(Probe target,char media,int index)
        {
            const string dism="/English /Online /Cleanup-Image /RestoreHealth";
            if(target==Probe.ProtectedFiles && media=='-' && index==0)return "/scannow";
            if(target==Probe.ComponentStore) {
                if(media=='-' && index==0)return dism+" /LimitAccess /NoRestart";
                if(index>=1 && index<=64)return dism+@" /Source:WIM:"+Letter(media)+@":\sources\install.wim:"+
                    index.ToString(CultureInfo.InvariantCulture)+" /LimitAccess /NoRestart";
            }
            throw new Refusal(Drift);
        }
        internal static void CheckOutstanding()
        {
            Check.Require(IntegrityRecords.Open()==null,"Riprendi prima il controllo SFC o DISM nella sezione Integrità. Conserva il disco di backup.");
        }
        static string Hash(string text){return Check.Digest(Encoding.UTF8.GetBytes(text));}
        static string Label(Probe p){return p==Probe.ComponentStore?"DISM":"SFC";}
        static string Observation(IntegrityCheck.Result r)
        {
            return Label(r.Target)+" · "+r.State+" · 0x"+r.Exit.ToString("X8",CultureInfo.InvariantCulture)+
                " · SHA-256 "+r.Digest;
        }
        static bool RestartPending()
        {
            try {Hardware.CheckRestart();}
            catch(Refusal){return true;}
            var folder=Path.Combine(Path.GetDirectoryName(Environment.SystemDirectory),"WinSxS");
            Store.Plain(folder);
            return Directory.EnumerateFileSystemEntries(folder,"pending.xml").Any();
        }
        static void Stable(string host,string boot)
        {
            Check.Require(host==Store.Host() && boot==Hardware.Boot(),Drift);
            Check.Require(!RestartPending(),
                "Windows deve completare un’operazione precedente. Controlla Windows Update e riavvia prima di procedere.");
            var windows=Path.GetDirectoryName(Environment.SystemDirectory);
            Check.Require(new DriveInfo(Path.GetPathRoot(windows)).AvailableFreeSpace>=8L*1024*1024*1024,
                "Servono almeno 8 GiB liberi sul disco di sistema.");
        }
        readonly string host,boot,id,mediaHash;
        readonly Scope scope;
        readonly char source;
        readonly int index;
        readonly Dictionary<Probe,string> tools=new Dictionary<Probe,string>();
        readonly HashSet<Probe> damaged=new HashSet<Probe>();
        readonly IntegrityBackup image;
        readonly long prepared;
        internal readonly string Review,Digest;
        internal readonly int Receipt;
        internal bool Ready { get{return Receipt==0 && image!=null;} }
        internal static IntegrityRepair Prepare(Scope scope,char drive,char source='-')
        {
            return new IntegrityRepair(scope,Letter(drive),source=='-'?'-':Letter(source));
        }
        string Arguments(Probe target)
        {
            return target==Probe.ComponentStore?Exact(target,source,index):Exact(target,'-',0);
        }
        IntegrityRepair(Scope selected,char drive,char media)
        {
            Check.Require(media=='-' || (selected!=Scope.Sfc && drive!=media),"Per DISM scegli una sorgente diversa dal disco di backup.");
            scope=selected;source=media;
            var steps=Steps(scope);
            Operations.CheckOutstanding();
            host=Store.Host();boot=Hardware.Boot();id=Guid.NewGuid().ToString("N");
            Stable(host,boot);
            var evidence=new StringBuilder();
            bool unknown=false;
            foreach(var target in steps) {
                using(var tool=new IntegrityCheck.ToolLease(target)) {
                    Activity=Label(target)+" · controllo iniziale";
                    var r=tool.Verify();
                    evidence.AppendLine(Observation(r));
                    tools.Add(target,tool.Hash);
                    if(r.Digest.Length!=64 || (r.State!=Finding.Healthy && r.State!=Finding.Damaged)) {
                        evidence.AppendLine(r.Summary());
                        unknown=true;break;
                    }
                    if(r.State==Finding.Damaged)damaged.Add(target);
                }
            }
            if(unknown || damaged.Count==0){
                Receipt=Code(scope,unknown?"Refused":"Healthy");
                Review=(unknown?"Risultato insufficiente per avviare la riparazione.":"I controlli richiesti non hanno rilevato danni.")+
                    " Nessuna immagine creata e nessuna riparazione avviata.\r\n\r\n"+evidence;
                Digest=Hash(Review);return;
            }
            string description="";
            if(damaged.Contains(Probe.ComponentStore)){
                if(media!='-')Activity="Verifica dell’ISO di Windows e calcolo SHA-256 di install.wim";
                if(media!='-')using(var wim=new IntegrityMedia(media)){
                    mediaHash=wim.Hash;index=wim.Index;description=wim.Description;
                }
                else description="DISM con origine locale, senza contattare Windows Update. Se mancano i file può servire il DVD di Windows.";
            }
            Stable(host,boot);
            Activity="Verifica del disco di backup e di WinRE";
            image=IntegrityBackup.Preview(drive);
            prepared=DateTime.UtcNow.Ticks;
            var text=new StringBuilder();
            text.AppendLine("Intervento sul Windows in esecuzione · "+Environment.SystemDirectory);
            text.AppendLine("Danni misurati da "+String.Join(" e ",steps.Where(damaged.Contains).Select(Label))+".");
            text.AppendLine("Prima creo e rileggo l’immagine. Poi ripeto i controlli. Intervengo solo se il danno è ancora presente.");
            foreach(var target in steps) {
                if(damaged.Contains(target))text.AppendLine(IntegrityCheck.Name(target)+" "+Arguments(target));
                else text.AppendLine(Label(target)+" · solo verifica");
            }
            if(description.Length>0)text.AppendLine(description);
            text.AppendLine("\r\nRischio · Windows può sostituire file protetti e richiedere un riavvio. Non spegnere il PC durante il lavoro.");
            text.AppendLine("Verifica · ripeto i controlli dopo l’intervento e dopo un riavvio manuale. Un esito incerto ferma le operazioni successive.");
            text.AppendLine("Ripristino · usa l’immagine in WinRE solo dopo aver verificato il disco e salvato le modifiche successive. Il ripristino sovrascrive i dati del sistema. KernAid non lo avvia automaticamente.");
            text.AppendLine("\r\nFase 1 · Backup");
            text.AppendLine(image.Review);
            text.AppendLine("\r\nFase 2 · Controlli e riparazioni richieste");
            text.Append(evidence);
            foreach(var target in steps)text.AppendLine(IntegrityCheck.Name(target)+" · SHA-256 "+tools[target]);
            text.AppendLine("Intervento   "+id+" · "+Check.Join(host,boot,image.BackupId,prepared.ToString(CultureInfo.InvariantCulture)));
            Review=text.ToString();Digest=Hash(Review);
        }
        int consumed,armed;
        Probe active;
        IntegrityRecords journal;
        IntegrityMedia retained;
        internal sealed class Permit
        {
            readonly IntegrityRepair plan;
            readonly Probe step;
            readonly string boundary;
            int used;
            internal Permit(IntegrityRepair parent)
            {
                Check.Require(parent!=null && parent.journal!=null && parent.armed==1,Drift);
                plan=parent;step=plan.active;boundary=plan.journal.Last;
            }
            internal string Consume(Probe target,string hash)
            {
                Check.Require(Interlocked.Exchange(ref used,1)==0 && Interlocked.Exchange(ref plan.armed,0)==1 &&
                    step==target && plan.active==target && plan.tools[target]==hash && plan.damaged.Contains(target) &&
                    plan.journal.Last==boundary && plan.journal.ImageId==plan.image.BackupId,Drift);
                Stable(plan.host,plan.boot);
                if(target==Probe.ComponentStore && plan.source!='-'){
                    Check.Require(plan.retained!=null && plan.retained.Hash==plan.mediaHash,Drift);
                    plan.retained.Recheck();
                }
                plan.journal.Recheck();
                plan.image.RecheckForRepair();
                return plan.Arguments(target);
            }
        }
        internal static bool NeedsWrite(bool approved,Finding fresh)
        {
            if(fresh==Finding.Healthy)return false;
            Check.Require(approved && fresh==Finding.Damaged,Drift);
            return true;
        }
        // A successful write and a conclusive readback are separate events.
        // An unavailable check cannot authorize a further write. It can be
        // repeated after reboot without ever replaying the repair.
        internal static Finding Readback(Probe expected,IntegrityCheck.Result result)
        {
            if(result==null || result.Target!=expected)return Finding.Unknown;
            if(result.State==Finding.Interrupted)return Finding.Interrupted;
            if(result.Exit==3010 || result.State==Finding.Restart)return Finding.Restart;
            if(String.IsNullOrEmpty(result.Digest) || result.Digest.Length!=64 ||
                result.Digest.Any(c=>!(c>='0' && c<='9') && !(c>='a' && c<='f')))return Finding.Unknown;
            if(result.Exit==0)return result.State;
            if(expected==Probe.ProtectedFiles && result.State==Finding.Damaged && (result.Exit==1 || result.Exit==2))
                return Finding.Damaged;
            return Finding.Unknown;
        }
        internal static string Disposition(IntegrityCheck.Result repair,IntegrityCheck.Result verify,out bool mayContinue)
        {
            mayContinue=false;
            if(repair.State==Finding.Interrupted)return "Interrupted";
            if(repair.Exit==3010)return "AwaitingColdBoot";
            if(repair.Exit!=0)return "RecoveryRequired";
            var verdict=Readback(repair.Target,verify);
            if(verdict==Finding.Damaged || verdict==Finding.Unrepairable)return "RecoveryRequired";
            mayContinue=verdict==Finding.Healthy;
            return "AwaitingColdBoot";
        }
        static IntegrityCheck.Result ReadOnlyCheck(IntegrityCheck.ToolLease tool,StringBuilder log)
        {
            // Only the read-only subprocess is in this exception boundary.
            // A failed command, invalid journal or missing image must never
            // be converted into a retryable verification.
            try {return tool.Verify();}
            catch(Refusal e){log.AppendLine(Check.Display(e.Message,400));}
            catch(System.ComponentModel.Win32Exception){log.AppendLine("Verifica di Windows non disponibile.");}
            catch(IOException){log.AppendLine("Lettura della verifica incompleta.");}
            catch(AggregateException){log.AppendLine("Esito del controllo non leggibile.");}
            return null;
        }
        string Run(string readable,StringBuilder log,Action checkLive)
        {
            var steps=Steps(scope);
            foreach(var target in steps) {
                if(journal!=null && RestartPending()){
                    log.AppendLine("Windows richiede un riavvio. SFC /scannow non è stato eseguito. La ripresa non lo avvierà.");
                    return "AwaitingColdBoot";
                }
                Stable(host,boot);
                using(var tool=new IntegrityCheck.ToolLease(target)){
                    Check.Require(tool.Hash==tools[target],Drift);
                    Activity=Label(target)+" · nuova verifica del danno";
                    var fresh=ReadOnlyCheck(tool,log);
                    var finding=Readback(target,fresh);
                    if(finding!=Finding.Healthy && finding!=Finding.Damaged){
                        // Only reachable with a journal if the preceding
                        // command completed and was successfully checked.
                        if(journal==null)throw new Refusal(Drift);
                        if(finding==Finding.Unrepairable)return "RecoveryRequired";
                        log.AppendLine("Verifica di "+Label(target)+" incompleta. Nessun altro comando di riparazione avviato.");
                        return "AwaitingColdBoot";
                    }
                    string before=Observation(fresh);
                    log.AppendLine("Prima · "+before);
                    if(!NeedsWrite(damaged.Contains(target),finding))continue;
                    image.RecheckForRepair();
                    if(checkLive!=null)checkLive();
                    if(journal==null)journal=IntegrityRecords.Start(id,host,boot,scope,image.BackupId,
                        Hash(readable),readable.Split('\n')[2],Review);
                    journal.Append(target==Probe.ComponentStore?"dism":"sfc","Pending",log.ToString());
                    Activity=Label(target)+" · riparazione in corso";
                    active=target;armed=1;
                    IntegrityCheck.Result applied;
                    try {applied=tool.Repair(new Permit(this));}
                    finally {armed=0;}
                    log.AppendLine("Esecuzione · "+Label(target)+" · 0x"+applied.Exit.ToString("X8",CultureInfo.InvariantCulture)+
                        " · SHA-256 "+applied.Digest);
                    IntegrityCheck.Result after=null;
                    if(applied.Exit==0 && applied.State!=Finding.Interrupted){
                        Activity=Label(target)+" · controllo dopo la riparazione";
                        after=ReadOnlyCheck(tool,log);
                        if(after!=null)log.AppendLine("Dopo · "+Observation(after));
                    }
                    bool mayContinue;
                    string state=Disposition(applied,after,out mayContinue);
                    if(!mayContinue){
                        if(state=="AwaitingColdBoot"){
                            log.AppendLine(applied.Exit==3010 ? "Windows richiede un riavvio (3010)." :
                                "Controllo immediato incompleto. Riprenderò solo le verifiche dopo il riavvio.");
                        }
                        if(target!=steps.Last())log.AppendLine("SFC /scannow non è stato eseguito. La ripresa non lo avvierà.");
                        return state;
                    }
                    image.RecheckForRepair();
                }
            }
            return journal==null?"Healthy":"AwaitingColdBoot";
        }
        static string Explain(string state)
        {
            switch(state){
                case "Healthy":return "I nuovi controlli non hanno rilevato danni. Nessuna riparazione eseguita.";
                case "AwaitingColdBoot":return "Verifica finale in sospeso. Attendi che Windows termini le attività in corso. Riavvia dal menu Start e riapri Integrità → Riprendi o ripristina. Ripeterò solo i controlli.";
                case "Interrupted":return "Esito incerto. Windows potrebbe essere ancora al lavoro. Non interrompere il PC e non ripetere il comando.";
                case "RecoveryRequired":return "Risultato non convalidato. Verifica i registri CBS e DISM e valuta il ripristino. Nessun altro intervento avviato.";
                case "Verified":return "Il riavvio e i controlli richiesti sono riusciti. Verifica il sintomo iniziale e conserva il backup.";
                default:throw new Refusal(Drift);
            }
        }
        internal Result Apply(string digest,Action checkLive=null)
        {
            long age=DateTime.UtcNow.Ticks-prepared;
            Check.Require(Interlocked.Exchange(ref consumed,1)==0 && Ready && digest==Digest && Hash(Review)==Digest &&
                age>=0 && age<TimeSpan.FromMinutes(10).Ticks,Drift);
            Operations.CheckOutstanding();
            Stable(host,boot);
            var log=new StringBuilder();
            string state=null;
            string description;
            if(mediaHash!=null)Activity="Confronto di install.wim con la sorgente approvata";
            using(var wim=mediaHash==null?null:new IntegrityMedia(source)){
                Check.Require(wim==null || (wim.Hash==mediaHash && wim.Index==index),Drift);
                retained=wim;
                try {
                    if(checkLive!=null)checkLive();
                    description=image.CreateForRepair(readable=>{
                        try {
                            state=Run(readable,log,checkLive);
                            Activity="Controllo finale dell’immagine di backup";
                            image.RecheckForRepair();
                        } catch(Exception e){
                            if(journal==null)throw;
                            state="Interrupted";
                            log.AppendLine(e is Refusal ? Check.Display(e.Message,400) : "Controllo interrotto.");
                        }
                        if(journal!=null)journal.Append("result",state,log.ToString());
                    });
                } finally {retained=null;}
            }
            return new Result(scope,state,Explain(state)+"\r\n\r\n"+description+"\r\n"+Recovery+"\r\n\r\n"+log);
        }
        internal static Result Resume(char drive)
        {
            var record=IntegrityRecords.Open();
            Check.Require(record!=null,"Non c’è una verifica di riparazione in sospeso. Per una copia esistente scegli Verifica immagine.");
            Activity="Rilettura del backup e confronto con la ricevuta";
            string guide=IntegrityBackup.VerifyForRecovery(Letter(drive),record.ImageId,record.ImageDigest);
            record.Recheck();
            string state=record.State;
            string boot=Hardware.Boot();
            var checks=new StringBuilder();
            if(record.CanVerify(boot)){
                var results=new List<IntegrityCheck.Result>();
                if(RestartPending())return new Result(record.Scope,state,Explain(state)+"\r\n\r\n"+guide+"\r\n\r\n"+record.Details);
                foreach(var target in Steps(record.Scope)){
                    using(var tool=new IntegrityCheck.ToolLease(target)){
                        Activity=Label(target)+" · verifica dopo il riavvio";
                        var result=ReadOnlyCheck(tool,checks);
                        if(result!=null)checks.AppendLine(Observation(result));
                        results.Add(result);
                        if(Readback(target,result)!=Finding.Healthy)break;
                    }
                }
                if(RestartPending())return new Result(record.Scope,state,Explain(state)+"\r\n\r\n"+guide+"\r\n\r\n"+record.Details);
                Check.Require(Hardware.Boot()==boot,Drift);
                record.Recheck();
                state=record.PostBootDecision(boot,results);
                if(state=="Interrupted" || state=="AwaitingColdBoot"){
                    string note=state=="Interrupted" ?
                        "Verifica incompleta. Attendi la fine delle attività di Windows e scegli di nuovo «Riprendi o ripristina». Il registro resta aperto. Nessuna riparazione sarà ripetuta." :
                        Explain(state);
                    return new Result(record.Scope,state,note+"\r\n\r\n"+checks+"\r\n"+guide+"\r\n\r\n"+record.Details);
                }
                record.Append(state=="Verified"?"verified":"failed",state,boot+"\n"+checks);
            }
            return new Result(record.Scope,state,Explain(state)+"\r\n\r\n"+guide+"\r\n\r\n"+
                "\r\n"+record.Details+"\r\n"+record.Review);
        }
    }
}
