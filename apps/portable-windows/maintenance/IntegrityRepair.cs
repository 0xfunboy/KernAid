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
        static void Stable(string host,string boot)
        {
            Hardware.CheckRestart();
            Check.Require(host==Store.Host() && boot==Hardware.Boot(),Drift);
            var windows=Path.GetDirectoryName(Environment.SystemDirectory);
            var folder=Path.Combine(windows,"WinSxS");
            Store.Plain(folder);
            Check.Require(!Directory.EnumerateFileSystemEntries(folder,"pending.xml").Any(),
                "Windows deve completare un’operazione precedente. Controlla Windows Update e riavvia prima di procedere.");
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
                if(media!='-')using(var wim=new IntegrityMedia(media)){
                    mediaHash=wim.Hash;index=wim.Index;description=wim.Description;
                }
                else description="DISM con origine locale, senza contattare Windows Update. Se mancano i file può servire il DVD di Windows.";
            }
            Stable(host,boot);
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
        internal static string Disposition(IntegrityCheck.Result repair,bool final,IntegrityCheck.Result verify)
        {
            if(repair.State==Finding.Interrupted)return "Interrupted";
            if(repair.Exit==3010 && final)return "AwaitingColdBoot";
            if(repair.Exit!=0 || verify==null || verify.Target!=repair.Target)return "RecoveryRequired";
            if(verify.State==Finding.Interrupted)return "Interrupted";
            return verify.State==Finding.Healthy && verify.Digest.Length==64 ? "AwaitingColdBoot" : "RecoveryRequired";
        }
        string Run(string readable,StringBuilder log)
        {
            var steps=Steps(scope);
            foreach(var target in steps) {
                Stable(host,boot);
                using(var tool=new IntegrityCheck.ToolLease(target)){
                    Check.Require(tool.Hash==tools[target],Drift);
                    var fresh=tool.Verify();
                    string before=Observation(fresh);
                    log.AppendLine("Prima · "+before);
                    Check.Require(fresh.Digest.Length==64,Drift);
                    if(!NeedsWrite(damaged.Contains(target),fresh.State))continue;
                    image.RecheckForRepair();
                    if(journal==null)journal=IntegrityRecords.Start(id,host,boot,scope,image.BackupId,
                        Hash(readable),readable.Split('\n')[2],Review);
                    journal.Append(target==Probe.ComponentStore?"dism":"sfc","Pending",log.ToString());
                    active=target;armed=1;
                    IntegrityCheck.Result applied;
                    try {applied=tool.Repair(new Permit(this));}
                    finally {armed=0;}
                    log.AppendLine("Esecuzione · "+Label(target)+" · 0x"+applied.Exit.ToString("X8",CultureInfo.InvariantCulture)+
                        " · SHA-256 "+applied.Digest);
                    IntegrityCheck.Result after=null;
                    if(applied.Exit==0 && applied.State!=Finding.Interrupted){
                        after=tool.Verify();
                        log.AppendLine("Dopo · "+Observation(after));
                    }
                    string state=Disposition(applied,target==steps.Last(),after);
                    if(state!="AwaitingColdBoot" || applied.Exit==3010)return state;
                    image.RecheckForRepair();
                }
            }
            return journal==null?"Healthy":"AwaitingColdBoot";
        }
        static string Explain(string state)
        {
            switch(state){
                case "Healthy":return "I nuovi controlli non hanno rilevato danni. Nessuna riparazione eseguita.";
                case "AwaitingColdBoot":return "Verifica finale in sospeso. Riavvia Windows dal menu Start e riapri Integrità → Riprendi o ripristina. Non ripetere l’intervento.";
                case "Interrupted":return "Esito incerto. Windows potrebbe essere ancora al lavoro. Non interrompere il PC e non ripetere il comando.";
                case "RecoveryRequired":return "Risultato non convalidato. Verifica i registri CBS e DISM e valuta il ripristino. Nessun altro intervento avviato.";
                case "Verified":return "Il riavvio e i controlli richiesti sono riusciti. Verifica il sintomo iniziale e conserva il backup.";
                default:throw new Refusal(Drift);
            }
        }
        internal Result Apply(string digest)
        {
            long age=DateTime.UtcNow.Ticks-prepared;
            Check.Require(Interlocked.Exchange(ref consumed,1)==0 && Ready && digest==Digest && Hash(Review)==Digest &&
                age>=0 && age<TimeSpan.FromMinutes(10).Ticks,Drift);
            Operations.CheckOutstanding();
            Stable(host,boot);
            var log=new StringBuilder();
            string state=null;
            string description;
            using(var wim=mediaHash==null?null:new IntegrityMedia(source)){
                Check.Require(wim==null || (wim.Hash==mediaHash && wim.Index==index),Drift);
                retained=wim;
                try {
                    description=image.CreateForRepair(readable=>{
                        try {
                            state=Run(readable,log);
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
            string guide=IntegrityBackup.VerifyForRecovery(Letter(drive),record.ImageId,record.ImageDigest);
            record.Recheck();
            string state=record.State;
            string boot=Hardware.Boot();
            var checks=new StringBuilder();
            if(state=="AwaitingColdBoot" && boot!=record.Boot){
                Hardware.CheckRestart();
                bool healthy=true;
                foreach(var target in Steps(record.Scope)){
                    using(var tool=new IntegrityCheck.ToolLease(target)){
                        var result=tool.Verify();
                        checks.AppendLine(Observation(result));
                        if(result.State!=Finding.Healthy || result.Digest.Length!=64){healthy=false;break;}
                    }
                }
                Hardware.CheckRestart();
                Check.Require(Hardware.Boot()==boot,Drift);
                state=healthy?"Verified":"RecoveryRequired";
                record.Append(healthy?"verified":"failed",state,boot+"\n"+checks);
            }
            return new Result(record.Scope,state,Explain(state)+"\r\n\r\n"+guide+"\r\n\r\n"+
                "\r\n"+record.Details+"\r\n"+record.Review);
        }
    }
}
