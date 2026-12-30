using System;
using System.IO;
using System.Linq;
using System.Threading;

namespace KernAid.Maintenance
{
    internal static class Operations
    {
        public static IOperation From(Journal j)
        {
            if(j.Item.Kind==Plan.Driver) return new DriverOperation(j);
            if(j.Item.IsConnection)return new LinkOperation(j);
            Check.Require(j.Item.Kind==Plan.Service,"Intervento sconosciuto.");
            return new ServiceOperation(j);
        }
        public static string NewFolder()
        {
            return NewFolder(Guid.NewGuid().ToString("N"));
        }
        internal static string NewFolder(string id)
        {
            Guid parsed;
            Check.Require(Guid.TryParseExact(id,"N",out parsed) && parsed.ToString("N")==id,
                "Identità del piano non valida.");
            string path=Path.Combine(Store.Root,id);
            Check.Require(!Directory.Exists(path),"Cartella già presente.");
            Store.Create(path);return path;
        }
        public static void CheckOutstanding(string except=null)
        {
            IntegrityRepair.CheckOutstanding();
            Check.Require(!Journal.History().Any(j=>j.Item.Id!=except && !Stage.Closed(j.Last) && j.Last!=Stage.Verified && j.Last!=Stage.Ready),
                "Risolvi prima l’operazione in sospeso nella scheda Ripristino.");
        }
    }

    internal sealed class ServiceOperation : IOperation
    {
        readonly Journal journal;
        Plan P {get{return journal.Item;}}
        public ServiceOperation(Journal j) {journal=j;}
        public static Journal Prepare(ServiceRepair selected)
        {
            Operations.CheckOutstanding();
            var fresh=ServiceRepair.Read(selected.Name);
            ServiceRepair.Authorize(selected,fresh,false);
            string folder=Operations.NewFolder();
            return Journal.Prepare(folder,Describe(fresh,Path.GetFileName(folder)));
        }
        static Plan Describe(ServiceRepair fresh,string id)
        {
            return new Plan{
                Id=id,Kind=Plan.Service,Title=fresh.RequestedSearch?"Riprendi l’indicizzazione di Windows Search":
                    fresh.RequestedSpooler?"Riprendi lo spooler di stampa":
                    fresh.RequestedAudio?"Riprendi il servizio Audio di Windows":"Riattiva "+fresh.Title,Target=fresh.Name,
                Before=fresh.Fingerprint,Config=fresh.ConfigId,Desired="Running",Evidence=fresh.Summary,
                Origin=fresh.RequestedSearch?Plan.ResumeOrigin:fresh.RequestedAudio?Plan.AudioResumeOrigin:
                    fresh.RequestedSpooler?Plan.SpoolerResumeOrigin:"Gestione servizi di Windows  ·  "+fresh.Name,
#if KERNAID_SCM_TRIAL
                Preconditions="Solo KernAid-LAB. Servizio temporaneo a richiesta fermo per errore, eseguibile verificato su DVD, dipendenze pronte.",
#else
                Preconditions=fresh.RequestedSpooler?
                    "Spooler automatico, arresto regolare, dipendenze pronte e cartella di stampa predefinita vuota. Chiudi le app che inviano stampe.":
                    fresh.RequestedResume?
                    "Arresto regolare di "+fresh.Name+", avvio automatico, configurazione invariata e dipendenze pronte. Nessuna modifica al tipo di avvio.":
                    "Servizio automatico fermo per errore, con processo dedicato e configurazione invariata. Le dipendenze devono essere pronte.",
#endif
                Risk=fresh.RequestedSearch?"La ripresa può aumentare il carico su CPU e disco. Il ripristino ferma il servizio ma conserva le modifiche all’indice.":
                    fresh.RequestedSpooler?"Il servizio può accettare nuovi documenti. Un ripristino non annulla stampe né file prodotti. Non inviare lavori durante la prova.":
                    fresh.RequestedAudio?"Le applicazioni possono riprendere la riproduzione o la registrazione. Il ripristino interrompe il servizio ma non annulla i suoni o le registrazioni già effettuate.":
                    "Il servizio può riprendere attività in sospeso. Gli effetti del lavoro svolto restano anche se il servizio viene fermato.",
                Backup="Registro protetto dello stato Arrestato, del codice Windows e dell’impronta della configurazione. Il tipo di avvio resta invariato.",
                Validation=fresh.RequestedSpooler?
                    "Nuova istanza di spoolsv.exe, configurazione invariata e coda locale vuota riletta con Windows. Prova di stampa separata.":
                    "Verifica stato In esecuzione, processo appena avviato e configurazione originaria.",
                Rollback=fresh.RequestedSpooler?
                    "Arresto ordinario della sola istanza avviata, solo con coda vuota e senza dipendenti attivi. Nessun documento eliminato.":
                    "Arresto ordinario della sola istanza avviata, con controllo dei servizi dipendenti. Il codice di errore storico resta nel registro."
            };
        }
        // The initial intent was durable, but no start token was ever captured.
        // Record the local decision to keep the observed instance, never adopt it.
        internal sealed class ArchiveReview
        {
            internal readonly string Instance,Id,Head,PlanHash;
            internal static ServiceRepair ReadCurrent(Journal j)
            {
                Check.Require(j.CanArchiveResume,"Richiesta di archiviazione non idonea.");
                return ServiceRepair.Read(j.Item.Target);
            }
            readonly long at=DateTime.UtcNow.Ticks;
            int used;
            static string ObserveRunning(Journal j,ServiceRepair s)
            {
                new ServiceOperation(j).CheckBackup();
                Check.Require(j.CanArchiveResume && s.Running && s.CanRestore &&
                    Classify(j.Item,j.Last,s).Position==Position.Candidate,
                    "Il servizio o il registro non corrisponde al piano. Mantieni l’intervento in sospeso.");
                return s.Fingerprint;
            }
            internal ArchiveReview(Journal j,ServiceRepair s)
            {
                Instance=ObserveRunning(j,s);
                Id=j.Item.Id;Head=j.LastHash;PlanHash=j.Item.Digest();
            }
            internal void Accept(Journal j,ServiceRepair fresh)
            {
                Check.Require(Interlocked.Exchange(ref used,1)==0,"Anteprima già usata.");
                string current=ObserveRunning(j,fresh);
                long age=DateTime.UtcNow.Ticks-at;
                Check.Require(age>=0 && age<=TimeSpan.FromMinutes(2).Ticks && Head==j.LastHash &&
                    PlanHash==j.Item.Digest() && Instance==current,
                    "Anteprima scaduta, registro o istanza cambiati. Riapri Ripristino.");
                j.ArchiveResume(Instance);
            }
        }
        static ServiceRepair ReadForPlan(Plan item)
        {
            if(item.Origin!=Plan.ResumeOrigin && item.Origin!=Plan.AudioResumeOrigin && item.Origin!=Plan.SpoolerResumeOrigin)
                return ServiceRepair.Read(item.Target);
            Check.Require(item.IsExplicitResume(),"Piano di ripresa estraneo al servizio o allo stato iniziale.");
            if(item.Target=="Spooler")return ServiceRepair.ReadRequestedSpooler();
            return item.Target=="WSearch"?ServiceRepair.ReadRequestedSearch():ServiceRepair.ReadRequestedAudio();
        }
        // A targeted launch is read-only until the technician approves the
        // displayed plan. Its single-use proof never crosses a process boundary.
        internal sealed class Preview
        {
            internal readonly Plan Item;
            internal readonly string Digest;
            int used;
            internal Preview(ServiceRepair selected,string requiredName)
            {
                Check.Require(selected.Name==requiredName && selected.CanStart && selected.Stopped &&
                    !selected.Running,"Il servizio non è idoneo per questo piano.");
                Item=Describe(selected,Guid.NewGuid().ToString("N"));
                Item.Host=Store.Host();
                Item.Created=DateTime.UtcNow.Ticks;
                Item.Validate();
                Digest=Item.Digest();
            }
            internal void Validate(ServiceRepair fresh,string requiredName)
            {
                long age=DateTime.UtcNow.Ticks-Item.Created;
                Check.Require(age>=0 && age<TimeSpan.FromMinutes(15).Ticks && Item.Digest()==Digest &&
                    Item.Target==requiredName && fresh.Name==requiredName && fresh.CanStart && fresh.Stopped &&
                    !fresh.Running,"Piano scaduto o stato del servizio cambiato.");
                var now=Describe(fresh,Item.Id);
                now.Host=Store.Host();now.Created=Item.Created;
                Check.Require(now.Digest()==Digest,"Configurazione, prova del guasto o piano cambiati.");
            }
            internal void Consume()
            {
                Check.Require(Interlocked.Exchange(ref used,1)==0,"Piano già utilizzato.");
            }
            internal Journal Seal(string requiredName,long grantedAt)
            {
                Consume();
                Check.Require(Item.Digest()==Digest && Item.Target==requiredName,
                    "Il servizio richiesto non corrisponde al piano.");
                Check.Require(!Journal.History().Any(j=>!Stage.Closed(j.Last) && j.Last!=Stage.Verified),
                    "Rivedi il registro prima di approvare un nuovo intervento.");
                Validate(ReadForPlan(Item),requiredName);
                long elapsed=DateTime.UtcNow.Ticks-grantedAt;
                Check.Require(elapsed>=0 && elapsed<=TimeSpan.FromMinutes(2).Ticks,
                    "Approvazione scaduta durante la verifica. Ripeti il controllo.");
                return Journal.PrepareReviewedService(Operations.NewFolder(Item.Id),Item,Digest);
            }
        }
        public void CheckBackup(){journal.Fresh();Check.Require(P.Kind==Plan.Service && P.Desired=="Running","Piano servizio non valido.");}
        public Observation Observe()
        {
            return Classify(P,journal.Last,ServiceRepair.Read(P.Target));
        }
        internal static Observation Classify(Plan plan,string stage,ServiceRepair s)
        {
            if(s.Name!=plan.Target || s.ConfigId!=plan.Config || String.IsNullOrEmpty(s.Fingerprint))
                return new Observation(Position.Other,"",false);
            if(s.Stopped) {
                // Only an untouched plan or an intent without a captured start
                // can still describe the original failure. A later crash can
                // repeat it exactly, including on every reread of a conflict.
                bool initial=stage==Stage.Ready || stage==Stage.Pending;
                if((initial && s.Fingerprint==plan.Before) || (s.CleanStop && stage!=Stage.Ready))
                    return new Observation(Position.Original,plan.Before,false);
                return new Observation(Position.Other,"",false);
            }
            // A running service without safe STOP capability cannot be
            // recorded as a verified, reversible intervention.
            return s.CanRestore ? new Observation(Position.Candidate,s.Fingerprint,true)
                : new Observation(Position.Other,"",false);
        }
        public string Apply(Action beforeChange, out bool reboot)
        {
            reboot=false;
            var s=ReadForPlan(P);
            Check.Require(s.ConfigId==P.Config && s.Fingerprint==P.Before,"Servizio cambiato dopo l’approvazione.");
            beforeChange();
            return ServiceRepair.Start(s).Fingerprint;
        }
        public bool Restore(string expectedCurrentToken)
        {
            Check.Require(journal.Last==Stage.Restoring && journal.Token==expectedCurrentToken,
                "Identità di ripristino non confermata.");
            var s=ServiceRepair.Read(P.Target);
            Engine.RequireRestoreOwner(journal,Classify(P,journal.Last,s));
            ServiceRepair.Restore(s);
            return false;
        }
    }

    internal sealed class DriverOperation : IOperation, IRebootAware
    {
        readonly Journal journal;
        Plan P {get{return journal.Item;}}
        string Backup {get{return Path.Combine(journal.Folder,"Backup");}}
        string Candidate {get{return Path.Combine(journal.Folder,"Candidate");}}
        public DriverOperation(Journal j) {journal=j;}
        public string BootIdentity(){return Hardware.Boot();}

        public static Journal Prepare(Hardware selected,DriverSource source,string localInf)
        {
            Operations.CheckOutstanding();
            Check.Require((source==null) != String.IsNullOrEmpty(localInf),"Scegli una sola origine.");
            Hardware.CheckRestart();
            var rows=Hardware.Read();
            var h=rows.SingleOrDefault(r=>r.Instance==selected.Instance);
            Check.Require(h!=null && h.Eligible && h.Before==selected.Before && (source==null || Hardware.Match(rows,source)==h),
                "L’inventario è cambiato oppure il driver non è idoneo. Ripeti la scansione.");
            h.CheckNetwork();
            string current=h.InstalledHash();
            string originalCat=DriverBinding.CatalogHash(DriverBinding.StoreInf(h.Inf));
            string folder=Operations.NewFolder();
            string backup=Path.Combine(folder,"Backup");
            string candidate=Path.Combine(folder,"Candidate");
            Store.Create(backup); Store.Create(candidate);
            var prior=Packages.Export(h.Inf,backup);
            Check.Require(prior.InfHash==current,"L’esportazione non corrisponde al driver installato.");
            Check.Require(DriverBinding.CatalogHash(Path.Combine(backup,prior.Inf))==originalCat,"Catalogo esportato diverso da quello installato.");
            if(source!=null) DriverSource.Download(source,candidate);
            else Packages.CopyLocal(localInf,candidate);
            var next=Packages.Inspect(candidate,true);
            Check.Require(next.InfHash!=current,"Il pacchetto è già installato.");
            string hardware=null,version=null;
            foreach(string id in source!=null?new[]{source.HardwareId}:h.Ids) {
                if(!Hardware.Direct(rows,h,id))continue;
                try {
                    string old=DriverBinding.Inspect(h.Instance,Path.Combine(backup,prior.Inf),h.ClassGuid,id);
                    if(old!=h.Version) continue;
                    version=DriverBinding.Inspect(h.Instance,Path.Combine(candidate,next.Inf),h.ClassGuid,id);
                    hardware=id;break;
                } catch(InvalidOperationException) { }
            }
            Check.Require(hardware!=null,"Manca una corrispondenza hardware univoca tra il dispositivo e i due pacchetti firmati. Nessuna modifica.");
            string origin=source==null?"Cartella locale del produttore  ·  "+Check.Display(Path.GetFileName(localInf),120):
                "Windows Update  ·  "+Check.Display(source.Title,180)+"  ·  "+source.Id+" rev. "+source.Revision;
            string newCat=DriverBinding.CatalogHash(Path.Combine(candidate,next.Inf));
            var plan=new Plan{
                OldCatalog=originalCat,NewCatalog=newCat,OriginalProblem=h.Problem.ToString(System.Globalization.CultureInfo.InvariantCulture),
                Kind=Plan.Driver,Id=Path.GetFileName(folder),Target=h.Instance,Hardware=hardware,Config=h.Config,
                ClassGuid=h.ClassGuid,Before=h.Before,Desired=Check.Join(h.Config,next.InfHash,version,newCat),
                OldHash=prior.InfHash,NewHash=next.InfHash,OldInf=prior.Inf,NewInf=next.Inf,
                BackupTree=prior.Tree,CandidateTree=next.Tree,OldVersion=h.Version,NewVersion=version,
                Title="Aggiorna "+h.Name+"   ·   "+h.Version+" → "+version,
                Evidence="Dispositivo presente, classe "+h.Category+". Codice Windows "+h.Problem+". INF installato "+h.Inf+
                    ". Entrambi i cataloghi sono firmati e le sezioni INF corrispondono allo stesso hardware.",
                Origin=origin,Preconditions="Un solo dispositivo associato. Nessun riavvio pendente. Collega l’alimentazione e chiudi le applicazioni che usano il dispositivo.",
                Risk="Possibile perdita temporanea della periferica, del video o della connessione. Windows può richiedere un riavvio. Non scollegare il dispositivo.",
                Backup="Esportazione OEM verificata in "+backup+". SHA-256 del manifesto "+prior.Tree+".",
                Validation="Verifica istanza, classe, impronta INF, firma, versione "+version+" e assenza di errori PnP. Verifica anche il funzionamento reale della periferica.",
                Rollback="Riassocia il driver "+h.Version+" dall’esportazione verificata alla sola istanza selezionata. Il nuovo pacchetto può rimanere nell’archivio driver di Windows."
            };
            var j=Journal.Prepare(folder,plan);
            new DriverOperation(j).CheckBackup();
            return j;
        }

        public void CheckBackup()
        {
            journal.Fresh();
            VerifyPackage(Backup,P.OldInf,P.OldHash,P.BackupTree,P.OldCatalog,P.OldVersion);
            // Reconciliation and rollback use the signed live driver and old
            // export. The downloaded payload is unnecessary after binding.
            if(RequiresCandidate(journal.Last))
                VerifyPackage(Candidate,P.NewInf,P.NewHash,P.CandidateTree,P.NewCatalog,P.NewVersion);
        }
        internal static bool RequiresCandidate(string stage)
        {
            return stage==Stage.Ready || stage==Stage.Importing;
        }
        void VerifyPackage(string folder,string inf,string hash,string tree,string catalog,string version)
        {
            Store.Private(folder);
            var contents=Packages.Inspect(folder,false);
            Check.Require(contents.Inf==inf && contents.InfHash==hash && contents.Tree==tree,
                "Backup o pacchetto modificato. Operazione bloccata.");
            string path=Path.Combine(folder,inf);
            Check.Require(DriverBinding.CatalogHash(path)==catalog &&
                DriverBinding.Inspect(P.Target,path,P.ClassGuid,P.Hardware)==version,
                "Il pacchetto non è più verificabile.");
        }
        internal static Observation Classify(Plan p,Hardware h,string hash,string catalog,bool requireExactBefore)
        {
            if(h.Instance!=p.Target || h.Config!=p.Config || h.ClassGuid!=p.ClassGuid || !h.Signed)
                return new Observation(Position.Other,"",false);
            if(h.Version==p.OldVersion && hash==p.OldHash && catalog==p.OldCatalog){
                if(h.Problem!=0 && h.Problem.ToString(System.Globalization.CultureInfo.InvariantCulture)!=p.OriginalProblem)
                    return new Observation(Position.Other,"",false);
                if(requireExactBefore && h.Before!=p.Before)return new Observation(Position.Other,"",false);
                // After a restore Windows may have assigned a different published
                // OEM filename to exactly the same signed package.
                return new Observation(Position.Original,p.Before,h.Problem==0);
            }
            if(h.Version==p.NewVersion && hash==p.NewHash && catalog==p.NewCatalog)
                return new Observation(Position.Candidate,Check.Join(h.Config,hash,h.Version,catalog),h.Problem==0);
            return new Observation(Position.Other,"",false);
        }
        Observation Current(bool exact,bool beforeChange=false)
        {
            var h=Hardware.Unique(P.Target,P.Hardware);
            var observed=Classify(P,h,h.InstalledHash(),DriverBinding.CatalogHash(DriverBinding.StoreInf(h.Inf)),exact);
            if(beforeChange) {
                Hardware.CheckRestart();
                h.CheckNetwork();
            }
            return observed;
        }
        public Observation Observe()
        {
            return Current(journal.Last==Stage.Ready);
        }
        public string Apply(Action beforeChange, out bool reboot)
        {
            Hardware.CheckRestart();
            var h=Hardware.Unique(P.Target,P.Hardware);
            h.CheckNetwork();
            Check.Require(h.Eligible && Classify(P,h,h.InstalledHash(),DriverBinding.CatalogHash(DriverBinding.StoreInf(h.Inf)),true).Position==Position.Original,
                "Il driver è cambiato durante la preparazione.");
            reboot=DriverBinding.Apply(P.Target,Path.Combine(Candidate,P.NewInf),P.ClassGuid,P.Hardware,P.NewVersion,P.NewCatalog,delegate {
                CheckBackup();
                Check.Require(Current(true,true).Position==Position.Original,"Identità iniziale cambiata durante l’importazione.");
                beforeChange();
            });
            if(!reboot)WaitUntil(Position.Candidate);
            return P.Desired;
        }
        void CheckRestoreBinding(string expectedCurrentToken,bool beforeBind)
        {
            Check.Require(journal.Last==Stage.Restoring && journal.Token==expectedCurrentToken && expectedCurrentToken==P.Desired,
                "Identità di ripristino non confermata.");
            var h=Hardware.Unique(P.Target,P.Hardware);
            var v=Classify(P,h,h.InstalledHash(),DriverBinding.CatalogHash(DriverBinding.StoreInf(h.Inf)),false);
            Engine.RequireRestoreOwner(journal,v);
            if(beforeBind)Hardware.CheckRestart();
            h.CheckNetwork();
        }
        public bool Restore(string expectedCurrentToken)
        {
            CheckRestoreBinding(expectedCurrentToken,false);
            bool reboot=DriverBinding.Apply(P.Target,Path.Combine(Backup,P.OldInf),P.ClassGuid,P.Hardware,P.OldVersion,P.OldCatalog,delegate {
                CheckBackup();
                CheckRestoreBinding(expectedCurrentToken,true);
            });
            if(!reboot)WaitUntil(Position.Original);
            return reboot;
        }
        void WaitUntil(Position expected)
        {
            for(int i=0;i<6;i++) {
                Thread.Sleep(700);
                Observation now;
                try { now=Current(false); }
                catch(Exception) { if(i==5) throw; continue; }
                if(now.Position==Position.Other) throw new BindingChanged();
                if(now.Position==expected && (expected==Position.Original||now.Healthy))return;
            }
        }
    }
}
