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
            Check.Require(j.Item.Kind==Plan.Service,"Intervento sconosciuto.");
            return new ServiceOperation(j);
        }
        public static string NewFolder()
        {
            string path=Path.Combine(Store.Root,Guid.NewGuid().ToString("N"));
            Check.Require(!Directory.Exists(path),"Cartella già presente.");
            Store.Create(path);return path;
        }
        public static void CheckOutstanding(string except=null)
        {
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
            var plan=new Plan{
                Id=Path.GetFileName(folder),Kind=Plan.Service,Title="Riattiva "+fresh.Title,Target=fresh.Name,
                Before=fresh.Fingerprint,Config=fresh.ConfigId,Desired="Running",Evidence=fresh.Summary,
                Origin="Gestione servizi di Windows  ·  "+fresh.Name,
                Preconditions="Servizio automatico fermo per errore, con processo dedicato e configurazione invariata. Le dipendenze devono essere pronte.",
                Risk="Il servizio può riprendere attività in sospeso. Gli effetti del lavoro svolto restano anche se il servizio viene fermato.",
                Backup="Registro protetto dello stato Arrestato, dell’errore e dell’impronta della configurazione. Il tipo di avvio resta invariato.",
                Validation="Verifica stato In esecuzione, processo appena avviato e configurazione originaria.",
                Rollback="Arresto ordinario della sola istanza avviata, con controllo dei servizi dipendenti. Il codice di errore storico resta nel registro."
            };
            return Journal.Prepare(folder,plan);
        }
        public void CheckBackup(){journal.Fresh();Check.Require(P.Kind==Plan.Service && P.Desired=="Running","Piano servizio non valido.");}
        public Observation Observe()
        {
            var s=ServiceRepair.Read(P.Target);
            if(s.ConfigId!=P.Config) return new Observation(Position.Other,"",false);
            if(s.Stopped) {
                if(s.Fingerprint==P.Before || (s.CleanStop && journal.Last!=Stage.Ready))
                    return new Observation(Position.Original,P.Before,false);
                return new Observation(Position.Other,"",false);
            }
            return new Observation(s.Running?Position.Candidate:Position.Other,s.Fingerprint,s.Running);
        }
        public string Apply(Action beforeChange, out bool reboot)
        {
            reboot=false;
            var s=ServiceRepair.Read(P.Target);
            Check.Require(s.ConfigId==P.Config && s.Fingerprint==P.Before,"Servizio cambiato dopo l’approvazione.");
            beforeChange();
            return ServiceRepair.Start(s).Fingerprint;
        }
        public bool Restore(string expectedCurrentToken)
        {
            var s=ServiceRepair.Read(P.Target);
            Check.Require(s.ConfigId==P.Config && s.Fingerprint==expectedCurrentToken,"Istanza diversa da quella avviata.");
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
        public bool Restore(string expectedCurrentToken)
        {
            var h=Hardware.Unique(P.Target,P.Hardware);
            h.CheckNetwork();
            var v=Classify(P,h,h.InstalledHash(),DriverBinding.CatalogHash(DriverBinding.StoreInf(h.Inf)),false);
            Check.Require(v.Position==Position.Candidate && v.Token==expectedCurrentToken && v.Token==P.Desired,"Il driver è cambiato. Ripristino sospeso.");
            bool reboot=DriverBinding.Apply(P.Target,Path.Combine(Backup,P.OldInf),P.ClassGuid,P.Hardware,P.OldVersion,P.OldCatalog,delegate {
                CheckBackup();
                var current=Current(false,true);
                Check.Require(current.Position==Position.Candidate && current.Token==expectedCurrentToken,"Stato cambiato durante il ripristino.");
            });
            if(!reboot)WaitUntil(Position.Original);
            return reboot;
        }
        void WaitUntil(Position expected)
        {
            for(int i=0;i<6;i++) {
                Thread.Sleep(700);
                try {var now=Current(false);if(now.Position==expected && (expected==Position.Original||now.Healthy))return;}
                catch(Exception) { if(i==5) throw; }
            }
        }
    }
}
