using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using View = KernAid.Maintenance.ConsoleWindow.View;

namespace KernAid.Maintenance
{
    internal static class IsolatedTests
    {
        static void Assert(bool test,string name)
        {
            if(!test)throw new InvalidOperationException(name);
        }
        static void Reject(Action action)
        {
            try {action();}catch(Refusal){return;}
            throw new Exception("Test expected refusal");
        }
        static Hardware Device(string name)
        {
            return new Hardware {Instance=name,Name="Adattatore audio di prova",Signed=true,Inf="oem123.inf",
                Version="1.0.0.0",ClassGuid="4d36e96c-e325-11ce-bfc1-08002be10318",Category="MEDIA",
                Ids=new[]{@"USB\VID_1001&PID_2002"},Compatible=new string[0],Problem=0};
        }
        static Plan Example(string id)
        {
            var h=Device("fixture");
            return new Plan {Id=id,Kind=Plan.Driver,Title="Adattatore audio di prova   ·   1.0.0.0 → 2.0.0.0",
                Target=h.Instance,Before=h.Before,Config=h.Config,Hardware=h.Ids[0],ClassGuid=h.ClassGuid,
                OriginalProblem="0",OldVersion=h.Version,NewVersion="2.0.0.0",OldInf="old.inf",NewInf="new.inf",
                OldHash=Check.Join("old"),NewHash=Check.Join("new"),OldCatalog=Check.Join("cat_old"),NewCatalog=Check.Join("cat_new"),
                Desired=Check.Join(h.Config,Check.Join("new"),"2.0.0.0",Check.Join("cat_new")),
                Origin="Simulazione isolata",BackupTree=Check.Join("before"),CandidateTree=Check.Join("after"),
                Evidence="Simulazione con dati sintetici. Nessun dispositivo reale verrà modificato.",
                Risk="Possibile perdita temporanea dell’audio. Windows può richiedere un riavvio.",
                Preconditions="Un solo dispositivo associato, alimentazione collegata e nessun riavvio pendente.",
                Backup="Copia del driver precedente con controllo dei file e del catalogo.",
                Validation="Controlla versione, identità del pacchetto e stato del dispositivo.",
                Rollback="Associa nuovamente il driver precedente solo alla stessa periferica."};
        }
        static void Identity()
        {
            foreach(string stage in new[]{Stage.Ready,Stage.Importing})
                Assert(DriverOperation.RequiresCandidate(stage),"candidate required before binding");
            foreach(string stage in new[]{Stage.Verified,Stage.Applied,Stage.Pending,Stage.Reboot,Stage.Conflict,Stage.Restoring,Stage.RestoreReboot})
                Assert(!DriverOperation.RequiresCandidate(stage),"restore depends on downloaded payload");
            var a=Device("fixture");var b=Device("other");var list=new List<Hardware>{a};
            var p=Example(Guid.NewGuid().ToString("N"));
            var source=new DriverSource {HardwareId=a.Ids[0],Category="Sound"};
            Assert(Hardware.Match(list,source)==a,"direct");
            list.Add(b);Assert(Hardware.Match(list,source)==null,"ambiguous direct");
            b.Compatible=b.Ids;b.Ids=new[]{"OTHER"};Assert(Hardware.Match(list,source)==null,"ambiguous compatible");
            list.Remove(b);
            string id=a.Ids[0];
            a.Ids=new[]{"other"};a.Compatible=new[]{id};
            Assert(Hardware.Match(list,source)==null,"compatible only");
            a=Device("fixture");a.Category="Firmware";Assert(!a.Eligible,"firmware");
            a=Device("fixture");a.Signed=false;Assert(!a.Eligible,"unsigned");
            a=Device("fixture");a.Inf="inbox.inf";Assert(!a.Eligible,"inbox");
            a=Device("fixture");a.Problem=22;Assert(!a.Eligible,"disabled by user");
            a=Device("fixture");a.ClassGuid="00000000-0000-0000-0000-000000000000";Assert(!a.Eligible,"class drift");
            a=Device("fixture");
            Assert(DriverOperation.Classify(p,a,p.OldHash,p.OldCatalog,true).Position==Position.Original,"baseline");
            a.Problem=43;Assert(DriverOperation.Classify(p,a,p.OldHash,p.OldCatalog,false).Position==Position.Other,"unhealthy after restore");
            p.OriginalProblem="43";a.Problem=0;
            Assert(DriverOperation.Classify(p,a,p.OldHash,p.OldCatalog,false).Healthy,"improved after restore");
            a.Version=p.NewVersion;
            Assert(DriverOperation.Classify(p,a,p.NewHash,p.NewCatalog,false).Token==p.Desired,"candidate");
            Assert(DriverOperation.Classify(p,a,p.NewHash,p.OldCatalog,false).Position==Position.Other,"wrong catalog");
            a.Problem=10;
            Assert(!DriverOperation.Classify(p,a,p.NewHash,p.NewCatalog,false).Healthy,"post-check problem");
            a.Instance="other";Assert(DriverOperation.Classify(p,a,p.NewHash,p.NewCatalog,false).Position==Position.Other,"identity drift");
            p.NewVersion=p.OldVersion;p.Host="test";Reject(()=>p.Validate());
        }
        static void Manifest(string folder)
        {
            string inf=Path.Combine(folder,"test.inf"),cat=Path.Combine(folder,"test.cat");
            File.WriteAllText(inf,"[Version]\r\nClass=MEDIA\r\n");
            Reject(()=>Packages.Inspect(folder,false));
            File.WriteAllText(cat,"Simulated bytes for file-manifest integrity only");
            string digest=Packages.Inspect(folder,true).Tree;
            Assert(digest==Packages.Inspect(folder,false).Tree,"manifest stability");
            File.AppendAllText(cat,"different");
            Assert(digest!=Packages.Inspect(folder,false).Tree,"altered payload");
            File.AppendAllText(inf,"CopyINF=second.inf\r\n");
            Reject(()=>Packages.Inspect(folder,false));
            File.Delete(inf);File.Delete(cat);
        }
        static void Screenshot(ConsoleWindow view,string target)
        {
            var panel=(FrameworkElement)view.Window.Content;
            panel.Measure(new Size(1080,705)); panel.Arrange(new Rect(0,0,1080,705)); panel.UpdateLayout();
            var img=new RenderTargetBitmap(1080,705,96,96,PixelFormats.Pbgra32);
            RenderTests.Capture(img,panel);
            var enc=new PngBitmapEncoder();enc.Frames.Add(BitmapFrame.Create(img));
            using(var f=File.Create(target))enc.Save(f);
        }
        static void Routing()
        {
            Assert(ConsoleWindow.ParseView(new string[0])==View.History,"unexpected default view");
            Assert(ConsoleWindow.ParseView(new[]{"--review-audio"})==View.Audio &&
                ConsoleWindow.ServiceName(View.Audio)=="Audiosrv","audio route");
            Assert(ConsoleWindow.ParseView(new[]{"--review-scanner"})==View.Scanner &&
                ConsoleWindow.ServiceName(View.Scanner)=="StiSvc","scanner route");
            Assert(ConsoleWindow.ParseView(new[]{"--review-search"})==View.Search &&
                ConsoleWindow.ServiceName(View.Search)=="WSearch","search route");
            Assert(ConsoleWindow.ParseView(new[]{"--review-resume-audio"})==View.ResumeAudio &&
                ConsoleWindow.ServiceName(View.ResumeAudio)=="Audiosrv" && ConsoleWindow.ServiceBase(View.ResumeAudio)==85000,
                "dedicated clean audio resume route");
            Assert(ConsoleWindow.ParseView(new[]{"--review-resume-spooler"})==View.ResumeSpooler &&
                ConsoleWindow.ServiceName(View.ResumeSpooler)=="Spooler" && ConsoleWindow.ServiceBase(View.ResumeSpooler)==86000,
                "dedicated clean spooler resume route");
            Assert(ConsoleWindow.ParseView(new[]{"--review-driver-cache"})==View.DriverCache,"driver cache route");
            Assert(ConsoleWindow.ParseView(new[]{"--review-driver-online"})==View.DriverOnline,"driver online route");
            foreach(var bad in new[]{new[]{""},new[]{"audio"},new[]{"--review-audio "},new[]{"--review-audio","--apply"},
                new[]{"--review-service","WSearch"},new[]{"--review-drivers-online"},new[]{"--review-scanner","--review-audio"},
                new[]{"--review-driver-online","--accept"},new[]{"--review-search","WSearch"},
                new[]{"--review-resume-audio","--apply"},new[]{"--review-resume-audio","Audiosrv"},
                new[]{"--review-spooler"},new[]{"--review-resume-spooler","--apply"},new[]{"--review-resume-spooler "}})
                Assert(ConsoleWindow.ParseView(bad)==View.Invalid,"unexpected route accepted");
            foreach(var view in new[]{View.Audio,View.Scanner,View.Search,View.DriverCache,View.DriverOnline,View.History,View.ResumeAudio,View.ResumeSearch,View.ResumeSpooler}) {
                var settled=new[]{Stage.Verified,Stage.Cancelled,Stage.Restored,Stage.ImportOnly,Stage.StopObserved,Stage.Unchanged,
                    Stage.Retained,Stage.AudioRetained,Stage.SpoolerRetained,Stage.LinkRetained,Stage.ProxyRetained};
                bool service=view!=View.History && view!=View.DriverCache && view!=View.DriverOnline;
                Assert(ConsoleWindow.ServiceView(ConsoleWindow.FirstView(view,0,settled))==service &&
                    !ConsoleWindow.ServiceView(ConsoleWindow.FirstView(view,1,settled)),"validated history must route each service to the correct review");
                Assert(ConsoleWindow.FirstView(view,0,new string[0])==view &&
                    ConsoleWindow.FirstView(view,0,settled)==view,"settled journal lost route");
                Assert(ConsoleWindow.FirstView(view,1,settled)==View.History,"missing interruption review");
                foreach(string stage in new[]{Stage.Ready,Stage.Applied,Stage.Importing,Stage.Pending,Stage.Reboot,
                    Stage.Restoring,Stage.RestoreReboot,Stage.Conflict,"unknown"})
                    Assert(ConsoleWindow.FirstView(view,0,settled.Concat(new[]{stage}))==View.History,"lost journal "+stage);
            }
            Assert(ConsoleWindow.HistoryPriority(Stage.Ready)>ConsoleWindow.HistoryPriority(Stage.Pending) &&
                ConsoleWindow.HistoryPriority(Stage.Ready)<ConsoleWindow.HistoryPriority(Stage.Verified),"journal order");
        }
        static ServiceRepair ServiceFixture(string name,uint exit=1067,string config="fixture")
        {
            return ServiceRepair.Evaluate(new ServiceRepair.Snapshot{Name=name,Type=name=="Spooler"?272U:16U,Start=2,
                QueueProfile=name=="Spooler"?Check.Join("queue"):null,
                State=1,Exit=exit,Config=config,DependenciesReady=true});
        }
        static ServiceRepair ExplicitFixture(string name,string config="fixture")
        {
            var stopped=ServiceFixture(name,0,config);
            if(name=="Spooler")return ServiceRepair.RequestedSpoolerRow(stopped);
            return name=="Audiosrv"?ServiceRepair.RequestedAudioRow(stopped):ServiceRepair.RequestedSearchRow(stopped);
        }
        static void RetainUnattributed(string name)
        {
            string retained=name=="WSearch"?Stage.Retained:name=="Spooler"?Stage.SpoolerRetained:Stage.AudioRetained;
            var snap=new ServiceRepair.Snapshot{Name=name,Type=name=="Spooler"?272U:16U,Start=2,State=4,Config="fixture",
                QueueProfile=name=="Spooler"?Check.Join("queue"):null,
                DependenciesReady=true,Controls=1,Pid=101,Birth=332};
            var live=ServiceRepair.Evaluate(snap);
            foreach(string route in new[]{"failed","lost","unclaimed"}) {
                if(name=="Spooler" && route=="failed")continue; // No generic start for this service.
                var before=route=="failed"?ServiceFixture(name):ExplicitFixture(name);
                var plan=new ServiceOperation.Preview(before,name);
                string dir=Path.Combine(Path.GetTempPath(),plan.Item.Id);
                if(Directory.Exists(dir))throw new IOException();
                Directory.CreateDirectory(dir);
                try {
                    var j=Journal.PrepareReviewedService(dir,plan.Item,plan.Digest);
                    j.Append(Stage.Pending,"");
                    Reject(()=>new ServiceOperation.ArchiveReview(j,live));
                    if(route=="lost")j.Append(Stage.Applied,live.Fingerprint);
                    j.Append(Stage.Conflict,"");
                    j=Journal.Load(dir);
                    Reject(()=>j.Append(retained,""));
                    Reject(()=>j.Append(retained,live.Fingerprint));
                    if(route!="unclaimed") {
                        Reject(()=>new ServiceOperation.ArchiveReview(j,live));
                        Reject(()=>j.ArchiveResume(live.Fingerprint));
                        continue;
                    }
                    Reject(()=>new ServiceOperation.ArchiveReview(j,before));
                    var drift=snap;drift.Config="other";
                    Reject(()=>new ServiceOperation.ArchiveReview(j,ServiceRepair.Evaluate(drift)));
                    var stale=new ServiceOperation.ArchiveReview(j,live);
                    drift=snap;drift.Birth++;
                    Reject(()=>stale.Accept(j,ServiceRepair.Evaluate(drift)));
                    Reject(()=>stale.Accept(j,live));
                    var permission=new ServiceOperation.ArchiveReview(j,live);
                    var other=new ServiceOperation.ArchiveReview(j,live);
                    permission.Accept(j,ServiceRepair.Evaluate(snap));
                    j=Journal.Load(dir);
                    Assert(j.Last==retained && j.Token=="" && j.RetainedInstance==live.Fingerprint &&
                        Stage.Closed(j.Last) && !j.CanArchiveResume,"archival must never grant ownership");
                    Reject(()=>other.Accept(j,live));
                    Reject(()=>j.Append(Stage.Verified,live.Fingerprint));
                    Reject(()=>j.Append(Stage.Restoring,live.Fingerprint));
                } finally { Cleanup(dir); }
            }
        }
        static void AutomaticRequests()
        {
            string key=Guid.NewGuid().ToString("N");
            uint id;
            var args=new[]{"--auto",key,"4321"};
            Assert(AutomaticPipe.Launch(args,out id) && id==4321 && ConsoleWindow.ParseView(args)==View.Invalid,
                "Full Auto launch mixed with the manual entry point");
            foreach(var bad in new[]{new string[0],new[]{"--auto"},new[]{"--review-search",key,"4321"},
                new[]{"--auto",key,"4321","WSearch"},new[]{"--auto",Guid.Empty.ToString("N"),"4321"},
                new[]{"--auto",@"\\server\pipe","4321"},new[]{"--auto",key+" ","4321"},
                new[]{"--auto",key,"04321"},new[]{"--auto",key,"0"},new[]{"--auto",key,"-1"},
                new[]{"--auto",key,"2147483648"},new[]{"--auto",key,"4321 --apply"}})
                Assert(!AutomaticPipe.Launch(bad,out id),"invalid rendezvous");
            var views=new[]{View.Audio,View.Scanner,View.Search,View.ResumeSearch,View.ResumeAudio,
                View.ResumeSpooler,View.Ethernet,View.UpdateProxy};
            string digest=Check.Join("fixed synthetic observation");
            var driver=Example(key);driver.Host=Check.Join("host");driver.Validate();
            for(int i=0;i<256;i++) {
                byte scope=(byte)i;
                var view=ConsoleWindow.AutoView(scope);
                if(i>=91 && i<=93) {
                    Assert(view==new[]{View.IntegritySfc,View.IntegrityDism,View.IntegrityBoth}[i-91] &&
                        AutomaticPipe.Integrity(scope),"wrong integrity endpoint");
                } else if(i<81 || i>88) {
                    Assert(view==View.Invalid,"non-automatic scope");
                    Reject(()=>AutomaticPipe.Frame(scope,digest));
                    continue;
                }
                if(i<=88)Assert(view==views[i-81] && ConsoleWindow.Basis(view)==1000*i,"wrong Full Auto endpoint");
                Reject(()=>ConsoleWindow.VerifyScope(view,driver));
                foreach(string pending in new[]{Stage.Ready,Stage.Pending,Stage.Conflict})
                    Assert(ConsoleWindow.FirstView(view,0,new[]{pending})==View.History,"outstanding automatic plan");
                var frame=AutomaticPipe.Frame(scope,digest);
                Assert(frame.Length==33 && frame[0]==scope && Check.Hex(frame.Skip(1).ToArray())==digest,"digest frame");
                AutomaticPipe.VerifyReply(scope,digest,frame);
                foreach(int offset in Enumerable.Range(0,frame.Length)){
                    var changed=(byte[])frame.Clone();changed[offset]^=1;
                    Reject(()=>AutomaticPipe.VerifyReply(scope,digest,changed));
                }
                Reject(()=>AutomaticPipe.VerifyReply(scope,digest,frame.Take(32).ToArray()));
                Reject(()=>AutomaticPipe.VerifyReply(scope,Check.Join("different plan"),frame));
            }
            Reject(()=>AutomaticPipe.Frame(81,digest+"0"));
            Reject(()=>AutomaticPipe.Frame(81,new string('X',64)));
            using(var unauthenticated=new AutomaticPipe())Reject(()=>unauthenticated.Authorize(81,digest));
        }
        static void GuidedPlan()
        {
            foreach(var view in new[]{View.Audio,View.Scanner,View.Search,View.ResumeAudio,View.ResumeSearch,View.ResumeSpooler}) {
                string name=ConsoleWindow.ServiceName(view);
                bool resume=view==View.ResumeAudio || view==View.ResumeSearch || view==View.ResumeSpooler;
                var other=name=="Audiosrv"?View.Scanner:View.Audio;
                string foreign=ConsoleWindow.ServiceName(other);
                int basis=view==View.Audio?81000:view==View.Scanner?82000:view==View.Search?83000:view==View.ResumeSearch?84000:view==View.ResumeAudio?85000:86000;
                var fault=resume?ExplicitFixture(name):ServiceFixture(name);
                Reject(()=>new ServiceOperation.Preview(ServiceFixture(name,0),name));
                Reject(()=>new ServiceOperation.Preview(fault,foreign));
                var preview=new ServiceOperation.Preview(fault,name);
                preview.Validate(resume?ExplicitFixture(name):ServiceFixture(name),name);
                ConsoleWindow.VerifyScope(view,preview.Item);
                foreach(var wrong in Enum.GetValues(typeof(View)).Cast<View>().Where(v=>v!=view))
                    Reject(()=>ConsoleWindow.VerifyScope(wrong,preview.Item));
                if(resume) {
                    Reject(()=>preview.Validate(ServiceFixture(name),name));
                    Reject(()=>preview.Validate(ExplicitFixture(name,"changed"),name));
                }
                Reject(()=>preview.Validate(ServiceFixture(name,1053),name));
                Reject(()=>preview.Validate(ServiceFixture(name,1067,"changed"),name));
                Reject(()=>preview.Validate(ServiceFixture(foreign),name));
                Reject(()=>preview.Validate(fault,foreign));
                var different=new ServiceOperation.Preview(fault,name);
                different.Item.Risk="modified";
                Reject(()=>different.Validate(fault,name));
                preview.Consume();
                Reject(preview.Consume);
                string dir=Path.Combine(Path.GetTempPath(),preview.Item.Id);
                if(Directory.Exists(dir))throw new IOException();
                Directory.CreateDirectory(dir);
                try {
                    Reject(()=>Journal.PrepareReviewedService(dir,preview.Item,different.Digest));
                    Assert(!Directory.EnumerateFileSystemEntries(dir).Any(),"unapproved plan was saved");
                    var j=Journal.PrepareReviewedService(dir,preview.Item,preview.Digest);
                    Reject(()=>ConsoleWindow.TargetResult(view,preview,j));
                    Reject(()=>new Approval(j,false,DateTime.UtcNow.AddMinutes(-3).Ticks).Consume(j,false));
                    var approval=new Approval(j,false,DateTime.UtcNow.Ticks);
                    approval.Consume(j,false);
                    Reject(()=>approval.Consume(j,false));
                    j.Append(Stage.Pending,"","boot-a");
                    Assert(ConsoleWindow.TargetResult(view,preview,j)==basis+74,"unverified launch");
                    string token=Check.Join("instance");
                    j.Append(Stage.Applied,token);
                    Assert(ConsoleWindow.TargetResult(view,preview,j)==basis+74,"launch without postcheck");
                    j.Append(Stage.Verified,token);
                    Reject(()=>ConsoleWindow.TargetResult(other,preview,j));
                    Reject(()=>ConsoleWindow.TargetResult(view,different,j));
                    Assert(ConsoleWindow.TargetResult(view,preview,j)==basis+71,"wrong confirmed route");
                    if(name=="Audiosrv")Reject(()=>ConsoleWindow.TargetResult(resume?View.Audio:View.ResumeAudio,preview,j));
                    if(name=="WSearch")Reject(()=>ConsoleWindow.TargetResult(resume?View.Search:View.ResumeSearch,preview,j));
                    var stale=Journal.Load(dir);
                    j.Append(Stage.Restoring,token);
                    j.Append(Stage.Restored,"");
                    Reject(()=>ConsoleWindow.TargetResult(view,preview,stale));
                    Assert(ConsoleWindow.TargetResult(view,preview,j)==basis+72,"wrong rollback route");
                } finally { Cleanup(dir); }
            }
        }
        sealed class ConnectionFixture : IOperation
        {
            public Observation State;
            public Observation Observe(){return State;}
            public void CheckBackup(){}
            public string Apply(Action before,out bool reboot){throw new InvalidOperationException("unexpected connection write");}
            public bool Restore(string expected){throw new InvalidOperationException("unexpected connection rollback");}
            // Replace only the reader in an isolated fixture. The real UI
            // always uses LinkOperation.Observe. Neither API can run here.
            public Journal.ConnectionReview Review(Journal journal,int ageSeconds=0)
            {
                var constructor=typeof(Journal.ConnectionReview).GetConstructor(BindingFlags.Instance|BindingFlags.NonPublic,
                    null,new[]{typeof(Journal),typeof(Func<Observation>),typeof(long)},null);
                Assert(constructor!=null,"missing network review boundary");
                try {
                    return (Journal.ConnectionReview)constructor.Invoke(new object[]{journal,
                        new Func<Observation>(Observe),DateTime.UtcNow.AddSeconds(-ageSeconds).Ticks});
                } catch(TargetInvocationException ex){throw ex.InnerException;}
            }
        }
        internal static void RetainConnections()
        {
            foreach(var kind in new[]{Plan.Link,Plan.Proxy})
            foreach(var path in new[]{"interrupted","revoked","restoring","external","split"}) {
                bool link=kind==Plan.Link;
                string host=Store.Host(),id=Guid.NewGuid().ToString("N");
                string before=link?"NIC1|"+host+"|"+Check.Join("synthetic adapter")+"|22":
                    UpdateProxy.Describe(host,3,"127.0.0.1:49149",null);
                string desired=link?LinkOperation.Other(before):UpdateProxy.Fixed(before);
                string retained=link?Stage.LinkRetained:Stage.ProxyRetained;
                var plan=new Plan {Id=id,Kind=kind,Target=link?"Ethernet":"WinHTTP",Title="Rete sintetica",
                    Before=before,Desired=desired,Config=Check.Join(kind,host,before,desired),BackupTree=Check.Join(before,"A"),
                    Evidence="Rilevamento sintetico",Risk="Nessuna operazione reale",Preconditions="Simulazione",
                    Backup="Registro temporaneo",Validation="Verifica sintetica",Rollback="Nessun ripristino reale"};
                string dir=Path.Combine(Path.GetTempPath(),id);
                if(Directory.Exists(dir))throw new IOException();
                Directory.CreateDirectory(dir);
                try {
                    var j=Journal.Prepare(dir,plan);
                    var witness=Check.Join(desired,"generation B","boot A");
                    var live=new Observation(Position.Candidate,witness,true);
                    var op=new ConnectionFixture{State=live};
                    j.Append(Stage.Pending,"");
                    Reject(()=>op.Review(j));
                    if(path=="revoked" || path=="restoring") {
                        j.Append(Stage.Applied,Check.Join("earlier token"));
                        if(path=="restoring")j.Append(Stage.Restoring,j.Token);
                    }
                    Engine.Reconcile(j,op);
                    j=Journal.Load(dir);
                    Assert(j.Last==Stage.Conflict && j.Token=="" && !j.CanArchiveResume,"unattributed connection");
                    if(path=="revoked" || path=="restoring") {
                        Assert(!j.CanArchiveConnection,"revoked ownership became archivable");
                        Reject(()=>op.Review(j));
                        continue;
                    }
                    Assert(j.CanArchiveConnection,"missing explicit closure");
                    Reject(()=>j.Append(retained,""));
                    Reject(()=>j.ArchiveResume(witness));
                    Reject(()=>JournalStep(j,"WriteRecord",new object[]{link?Stage.ProxyRetained:Stage.LinkRetained,"",null,witness}));
                    if(path=="split") {
                        JournalStep(j,"WriteRecord",new object[]{retained,"",null,witness});
                        Reject(()=>Journal.Load(dir));
                        Publish(dir,Preview(dir));
                        j=Journal.Load(dir);
                        Assert(j.Last==retained && j.Token=="" && j.RetainedInstance==witness,"split closure");
                        continue;
                    }
                    foreach(var bad in new[]{new Observation(Position.Other,witness,true),
                        new Observation(Position.Original,before,true),new Observation(Position.Candidate,witness,false),
                        new Observation(Position.Candidate,"",true),new Observation(Position.Candidate,plan.BackupTree,true),
                        new Observation(Position.Candidate,Check.Join(desired,"generation B","boot B"),true),
                        new Observation(Position.Candidate,Check.Join(desired,"generation C","boot A"),true)}) {
                        var review=op.Review(j);
                        op.State=bad;
                        Reject(review.Accept);
                        op.State=live;
                        Reject(review.Accept);
                    }
                    Reject(op.Review(j,125).Accept);
                    var ticket=op.Review(j);
                    if(path=="external") {
                        op.State=new Observation(Position.Original,before,true);
                        Engine.Reconcile(Journal.Load(dir),op);
                        op.State=live;
                        Reject(ticket.Accept);
                        Assert(Journal.Load(dir).Last==Stage.Unchanged,"stale journal overwritten");
                        continue;
                    }
                    var view=new ConsoleWindow();
                    var actions=(WrapPanel)view.Window.FindName("Actions");
                    Func<string[]> labels=()=>actions.Children.OfType<Button>().Select(b=>(string)b.Content).ToArray();
                    try {
                        view.Review(j);
                        Assert(labels().Contains("Esamina chiusura") && !labels().Contains("Ripristina"),"wrong conflict buttons");
                        view.ReviewConnectionArchive(j,ticket);
                        Assert(labels().SequenceEqual(new[]{"Mantieni e archivia","Lascia in sospeso"}) &&
                            ((TextBox)view.Window.FindName("Details")).Text.Contains(witness),"missing archive evidence");
                        ticket.Accept();
                        Reject(ticket.Accept);
                        var closed=Journal.Load(dir);
                        Assert(closed.Last==retained && Stage.Closed(closed.Last) && !closed.CanArchiveConnection &&
                            closed.Token=="" && closed.RetainedInstance==witness,"archive assigned ownership or success");
                        Reject(()=>Engine.Undo(closed,op,new Approval(closed,true)));
                        Reject(()=>closed.Append(Stage.Verified,witness));
                        Reject(()=>closed.Append(Stage.Restoring,witness));
                        view.Review(closed);
                        Assert(labels().SequenceEqual(new[]{"Registro"}),"terminal closure exposed an action");
                    } finally {view.Window.Close();}
                } finally {Cleanup(dir);}
            }
            Console.WriteLine("PASS Ethernet and WinHTTP interrupted intent closure, wrong-state refusal, split, replay and no rollback");
        }
        static void IntegrityReview()
        {
            var view=new ConsoleWindow(View.ImageBackup);
            try {
                var panel=(WrapPanel)view.Window.FindName("Actions");
                var path=(StackPanel)view.Window.FindName("PathBox");
                var body=(TextBox)view.Window.FindName("Details");
                var inf=(TextBox)view.Window.FindName("Inf");
                view.BackupImage();
                var names=new[]{"File protetti · SFC","Archivio componenti · DISM"};
                foreach(string name in names) {
                    var choices=panel.Children.OfType<Button>().ToArray();
                    Assert(path.Visibility==Visibility.Visible &&
                        choices.Select(b=>(string)b.Content).SequenceEqual(names.Concat(new[]{
                        "Controlla destinazione","Verifica immagine esistente","Annulla"})),"ambiguous integrity menu");
                    inf.Text="E";
                    choices.Single(b=>name.Equals(b.Content)).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    var review=panel.Children.OfType<Button>().ToArray();
                    Assert(path.Visibility==Visibility.Collapsed && inf.Text=="" &&
                        body.Text.Contains(name==names[0]?"SFC /verifyonly":"DISM /ScanHealth") &&
                        review.Select(b=>(string)b.Content).SequenceEqual(new[]{"Avvia il controllo","Indietro"}),
                        "unreviewed or unbounded servicing");
                    review.Single(b=>"Indietro".Equals(b.Content)).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                }
                Console.WriteLine("PASS WPF independent SFC and DISM review, no backup target, no program launched");
            }finally{view.Window.Close();}
        }
        static void RenderHistory()
        {
            var view=new ConsoleWindow();
            var entries=(ListBox)view.Window.FindName("Entries");
            var heading=(TextBlock)view.Window.FindName("Heading");
            Func<int,string> summary=index=>((TextBlock)((StackPanel)((ListBoxItem)entries.Items[index]).Content).Children[1]).Text;
            Func<int,string,bool> matches=(index,stage)=>entries.SelectedIndex==index &&
                heading.Text==Stage.Label(stage) && summary(index).StartsWith(heading.Text+"   ·   ",StringComparison.Ordinal);
            var plans=Enumerable.Range(0,2).Select(i=>new ServiceOperation.Preview(
                ServiceRepair.RequestedSearchRow(ServiceFixture("WSearch",0)),"WSearch")).ToArray();
            var dirs=new List<string>();
            try {
                foreach(var p in plans) {
                    string path=Path.Combine(Path.GetTempPath(),p.Item.Id);
                    if(Directory.Exists(path))throw new IOException();
                    Directory.CreateDirectory(path);dirs.Add(path);
                    var journal=Journal.PrepareReviewedService(path,p.Item,p.Digest);
                    journal.Append(Stage.Pending,"");
                    view.HistoryRow(journal);
                }
                entries.SelectedIndex=0;
                string untouched=summary(1);
                Assert(matches(0,Stage.Pending),"initial journal summary");
                var first=Journal.Load(dirs[0]);
                first.Append(Stage.Conflict,"");
                view.Review(first);
                Assert(matches(0,Stage.Conflict) && untouched==summary(1),"stale or unrelated conflict summary");
                var live=ServiceRepair.Evaluate(new ServiceRepair.Snapshot{Name="WSearch",Type=16,Start=2,
                    State=4,Config="fixture",DependenciesReady=true,Controls=1,Pid=101,Birth=332});
                new ServiceOperation.ArchiveReview(first,live).Accept(first,live);
                view.Review(first);
                Assert(matches(0,Stage.Retained) && untouched==summary(1),"stale archive summary");
                entries.SelectedIndex=1;
                var second=Journal.Load(dirs[1]);
                second.Append(Stage.Applied,live.Fingerprint);
                second.Append(Stage.Verified,live.Fingerprint);
                view.Review(second);
                Assert(matches(1,Stage.Verified),"stale verification summary");
                second.Append(Stage.Restoring,live.Fingerprint);
                second.Append(Stage.Restored,"");
                view.Review(second);
                Assert(matches(1,Stage.Restored),"stale rollback summary");
                entries.SelectedIndex=0;
                Assert(matches(0,Stage.Retained),"reselection revived pre-archive record");
                entries.SelectedIndex=1;
                Assert(matches(1,Stage.Restored) &&
                    !((WrapPanel)view.Window.FindName("Actions")).Children.OfType<Button>().Any(b=>(string)b.Content=="Ripristina"),
                    "reselection revived pre-rollback record");
            } finally { view.Window.Close();foreach(string dir in dirs)Cleanup(dir); }
        }
        static void Render(string dir,string screenshot)
        {
            var j=Journal.Prepare(dir,Example(Path.GetFileName(dir)));
            var app=new Application();
            RenderHistory();
            RetainConnections();
            var view=new ConsoleWindow();
            // The test entry point never invokes ConsoleWindow.Main or subscribes
            // to its automatic history load. No button is pressed in this process.
            var guided=new ConsoleWindow(View.Audio);
            Reject(()=>guided.ShowTarget(ServiceFixture("WSearch")));
            guided.ShowTarget(ServiceFixture("Audiosrv"));
            string plan=((TextBox)guided.Window.FindName("Details")).Text;
            Assert(((WrapPanel)guided.Window.FindName("Tabs")).Visibility==Visibility.Collapsed &&
                plan.Contains("Audiosrv") && plan.Contains("SHA-256") && plan.Contains("1067") &&
                ((ListBox)guided.Window.FindName("Entries")).Items.Count==1 &&
                ((WrapPanel)guided.Window.FindName("Actions")).Children.OfType<Button>()
                    .Select(b=>(string)b.Content).SequenceEqual(new[]{"Approva e applica","Annulla"}),
                "guided plan must review one target before preparation");
            guided.Window.Close();
            var stopped=new ConsoleWindow(View.Search);
            stopped.ShowTarget(ServiceFixture("WSearch",0));
            Assert(((WrapPanel)stopped.Window.FindName("Actions")).Children.OfType<Button>()
                .Select(b=>(string)b.Content).SequenceEqual(new[]{"Torna all’assistente"}),
                "deliberately stopped service offered a repair");
            stopped.Window.Close();
            var audio=new ConsoleWindow(View.ResumeAudio);
            Reject(()=>audio.ShowTarget(ServiceFixture("Audiosrv")));
            audio.ShowTarget(ExplicitFixture("Audiosrv"));
            string audioPlan=((TextBox)audio.Window.FindName("Details")).Text;
            Assert(audioPlan.Contains("Audiosrv") && audioPlan.Contains("AudioEndpointBuilder") &&
                !audioPlan.Contains("Windows Search") && ((WrapPanel)audio.Window.FindName("Actions")).Children.OfType<Button>()
                .Select(b=>(string)b.Content).SequenceEqual(new[]{"Approva e applica","Annulla"}),"wrong audio resume review");
            audio.Window.Close();
            var spooler=new ConsoleWindow(View.ResumeSpooler);
            Reject(()=>spooler.ShowTarget(ExplicitFixture("Audiosrv")));
            spooler.ShowTarget(ExplicitFixture("Spooler"));
            string spoolPlan=((TextBox)spooler.Window.FindName("Details")).Text;
            Assert(spoolPlan.Contains("spoolsv.exe") && spoolPlan.Contains("Microsoft Print to PDF") &&
                spoolPlan.Contains("vuota") && !spoolPlan.Contains("Audio di Windows") &&
                ((WrapPanel)spooler.Window.FindName("Actions")).Children.OfType<Button>()
                .Select(b=>(string)b.Content).SequenceEqual(new[]{"Approva e applica","Annulla"}),"wrong spooler resume review");
            spooler.Window.Close();
            var entries=(ListBox)view.Window.FindName("Entries");
            var actions=(WrapPanel)view.Window.FindName("Actions");
            view.ShowServices(new List<ServiceRepair>{
                new ServiceRepair {Name="Audiosrv",Title="Audio",CanStart=true,Summary="Errore simulato"},
                new ServiceRepair {Name="StiSvc",Title="Scanner",Running=true,Summary="Attivo"}
            });
            Assert(entries.SelectedIndex==0 && actions.Children.OfType<Button>().Select(b=>(string)b.Content)
                .SequenceEqual(new[]{"Prepara riparazione"}),"eligible review must stop before preparing");
            entries.SelectedIndex=1;
            Assert(actions.Children.Count==0,"running service exposed a repair");
            entries.Items.Clear();
            entries.Items.Add(new ListBoxItem{Content="Simulazione isolata"});
            entries.SelectedIndex=0;
            view.Review(j);
            var detail=(TextBox)view.Window.FindName("Details");
            string reviewed=detail.Text;
            int confirmations=0;
            Func<string,bool> decline=msg=>{
                ++confirmations;
                Assert(msg.Contains(j.Item.Digest().Substring(0,16)) && msg.Contains(j.Item.Rollback),
                    "rollback needs the original plan identity and recovery text");
                return false;
            };
            Assert(reviewed.Contains(j.Item.Digest()) && reviewed.Contains(j.Item.Risk) &&
                actions.Children.OfType<Button>().Count(b=>(string)b.Content=="Approva e applica")==1 &&
                ConsoleWindow.ConfirmReview(j,false,decline) && confirmations==0 &&
                !ConsoleWindow.ConfirmReview(j,true,decline) && confirmations==0,
                "one exact approval for a ready plan and no early undo");
            view.ApplyPalette(false,false);
            Screenshot(view,screenshot);
            var light=((SolidColorBrush)detail.Background).Color;
            view.ApplyPalette(true,false);
            Screenshot(view,Path.Combine(Path.GetDirectoryName(screenshot),"Maintenance-dark-preview.png"));
            Assert(light.R>200 && ((SolidColorBrush)detail.Background).Color.R<80 &&
                ((SolidColorBrush)detail.Foreground).Color.R>170 && detail.Text==reviewed,
                "switching palettes must retain a readable, identical plan");
            view.ApplyPalette(false,true);
            Assert(((SolidColorBrush)detail.Foreground).Color==SystemColors.WindowTextColor &&
                ((SolidColorBrush)detail.Background).Color==SystemColors.WindowColor,
                "high contrast must follow Windows");
            Assert(actions.Children.Count==3,"ready actions");
            j.Append(Stage.Pending,"","boot-a");j.Append(Stage.Applied,j.Item.Desired);j.Append(Stage.Verified,j.Item.Desired);
            view.Review(j);
            Assert(!ConsoleWindow.ConfirmReview(j,false,decline) && confirmations==0 &&
                !ConsoleWindow.ConfirmReview(j,true,decline) && confirmations==1 && j.Last==Stage.Verified,
                "no reapply or silent undo, cancellation leaves the journal unchanged");
            Assert(actions.Children.OfType<Button>().Any(b=>(string)b.Content=="Ripristina"),"rollback action missing");
            Assert(!actions.Children.OfType<Button>().Any(b=>(string)b.Content=="Approva e applica"),"ready action still enabled");
            JournalStep(j,"WriteEvent",new object[]{Stage.Restoring,j.Item.Desired,null});
            view.ReviewInterrupted(Preview(dir));
            Assert(actions.Children.OfType<Button>().Select(b=>(string)b.Content).SequenceEqual(
                new[]{"Completa registrazione","Rileggi registro"}),"interrupted preview exposed a device action");
            Reject(()=>Journal.Load(dir));
            Publish(dir,Preview(dir));
            j=Journal.Load(dir);
            j.Append(Stage.Conflict,j.Item.Desired);
            view.Review(j);
            Assert(actions.Children.OfType<Button>().Any(b=>(string)b.Content=="Ripristina"),"owned conflict lost rollback");
            j.Append(Stage.Conflict,"");
            view.Review(Journal.Load(dir));
            Assert(actions.Children.OfType<Button>().Select(b=>(string)b.Content).SequenceEqual(
                new[]{"Rileggi e verifica","Registro"}),"revoked conflict exposed a rollback action");
            Assert(((TextBox)view.Window.FindName("Details")).Text.StartsWith("Ripristino bloccato."),
                "missing explanation for revoked rollback");
            view.Window.Close();app.Shutdown();
        }
        // Keep fault injection in the test binary. Invoke the private boundary
        // on a synthetic journal only, never the protected machine store.
        static object JournalStep(Journal journal,string name,object[] args)
        {
            var flags=BindingFlags.NonPublic|(journal==null?BindingFlags.Static:BindingFlags.Instance);
            var method=typeof(Journal).GetMethod(name,flags);
            Assert(method!=null,"missing journal boundary");
            try {return method.Invoke(journal,args);}
            catch(TargetInvocationException ex){throw ex.InnerException;}
        }
        static Journal.InterruptedSeal Preview(string dir)
        {
            object[] args={dir,null};
            JournalStep(null,"Inspect",args);
            return (Journal.InterruptedSeal)args[1];
        }
        static void Publish(string dir,Journal.InterruptedSeal preview)
        {
            JournalStep(null,"PublishInterrupted",new object[]{dir,preview});
        }
        static void Interrupt(string dir,bool split)
        {
            var j=Journal.Prepare(dir,Example(Path.GetFileName(dir)));
            j.Append(Stage.Pending,"","test boot");
            if(split) JournalStep(j,"WriteEvent",new object[]{Stage.Applied,j.Item.Desired,null});
            // Abruptly end only this disposable child, before recording an
            // outcome or exactly between publication of event and mirror.
            Process.GetCurrentProcess().Kill();
        }
        static void Child(string dir,bool split)
        {
            using(var child=Process.Start(new ProcessStartInfo {FileName=typeof(IsolatedTests).Assembly.Location,
                Arguments=(split?"--split-fixture ":"--interrupted-fixture ")+Path.GetFileName(dir),
                UseShellExecute=false,CreateNoWindow=true})){
                Assert(child.WaitForExit(15000) && child.ExitCode!=0,"child did not exit");
            }
        }
        static void SplitJournal(string dir)
        {
            Child(dir,true);
            string entry=Path.Combine(dir,"002.event"),final=Path.Combine(dir,"002.seal");
            string prefix=Path.Combine(dir,"001.seal");
            string temp=Directory.GetFiles(dir,"002.seal.*.tmp").Single();
            byte[] written=Store.Read(entry),prior=Store.Read(prefix);
            Assert(!File.Exists(final) && Store.Read(temp).SequenceEqual(written),"child missed the split publication window");
            Reject(()=>Journal.Load(dir));
            var valid=Preview(dir);
            Assert(valid!=null && valid.Stage==Stage.Applied && valid.Index==2 &&
                valid.Digest==Check.Digest(written) && temp==final+"."+valid.Ticket+".tmp" &&
                !File.Exists(final) && File.Exists(temp),"read-only, exact split preview");
            var changed=new Journal.InterruptedSeal(new Journal.Record {
                Id=valid.Id,Stage=valid.Stage,PlanHash=valid.PlanHash,Ticket=Guid.NewGuid().ToString("N")
            },valid.Digest,valid.Title,valid.Index);
            Reject(()=>Publish(dir,changed));
            var expired=Preview(dir);
            typeof(Journal.InterruptedSeal).GetField("at",BindingFlags.NonPublic|BindingFlags.Instance)
                .SetValue(expired,DateTime.UtcNow.AddMinutes(-3).Ticks);
            Reject(()=>Publish(dir,expired));

            // An earlier hole, another name, or a byte-identical copy cannot
            // substitute for either original NTFS file in the checked pair.
            string hidden=Path.Combine(dir,"005.seal");
            File.Move(prefix,hidden);
            Reject(()=>Publish(dir,valid));
            File.Move(hidden,prefix);
            Reject(()=>Publish(dir,valid)); // A failed attempt consumed this preview.
            foreach(string path in new[]{temp,entry}) {
                var inspected=Preview(dir);
                string alternate=final+"."+Guid.NewGuid().ToString("N")+".tmp";
                File.Move(path,alternate);
                Reject(()=>Publish(dir,inspected));
                File.Copy(alternate,path);
                Reject(()=>Preview(dir));
                File.Delete(path);
                File.Move(alternate,path);
            }
            // A conflicting destination must never be replaced.
            var occupied=Preview(dir);
            File.Copy(prefix,final);
            Reject(()=>Publish(dir,occupied));
            Assert(Store.Read(final).SequenceEqual(prior) && Store.Read(temp).SequenceEqual(written),
                "conflicting destination modified");
            File.Delete(final);
            var approved=Preview(dir);
            Publish(dir,approved);
            Reject(()=>Publish(dir,approved));
            var loaded=Journal.Load(dir);
            Assert(loaded.Last==Stage.Applied && loaded.LastHash==approved.Digest && loaded.Token==loaded.Item.Desired &&
                loaded.BootStamp=="test boot" && !File.Exists(temp) && Store.Read(final).SequenceEqual(written) &&
                Store.Read(prefix).SequenceEqual(prior) && Preview(dir)==null,"exact pair publication without losing prior state");
            loaded.Append(Stage.Verified,loaded.Item.Desired);
            Assert(Journal.Load(dir).Last==Stage.Verified,"chain did not survive explicit publication");
            File.Delete(Path.Combine(dir,"003.seal"));
            Reject(()=>Preview(dir));
            Reject(()=>Journal.Load(dir));
            Assert(!File.Exists(Path.Combine(dir,"003.seal")),"deleted seal was recreated");
        }
        static void PrivateFilePermissions()
        {
            // Exercise the serialized descriptor passed to Windows without opening the machine store.
            var acl=new FileSecurity();
            acl.SetSecurityDescriptorBinaryForm(Store.PrivateFileDescriptor().GetSecurityDescriptorBinaryForm());
            var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
            var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
            Assert(admin.Equals(acl.GetOwner(typeof(SecurityIdentifier))),"protected file owner");
            Assert(acl.AreAccessRulesProtected && acl.AreAccessRulesCanonical,"protected file DACL");
            var rules=acl.GetAccessRules(true,true,typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
            Assert(rules.Length==2 && rules.Any(r=>admin.Equals(r.IdentityReference)) &&
                rules.Any(r=>system.Equals(r.IdentityReference)),"protected file principals");
            Assert(rules.All(r=>!r.IsInherited && r.InheritanceFlags==InheritanceFlags.None &&
                r.PropagationFlags==PropagationFlags.None && r.AccessControlType==AccessControlType.Allow &&
                r.FileSystemRights==FileSystemRights.FullControl),"protected file grants");
        }
        static void LegacyJournal()
        {
            string dir=Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N"));
            if(Directory.Exists(dir)||File.Exists(dir))throw new IOException();
            Directory.CreateDirectory(dir);
            try {
                var plan=Example(Path.GetFileName(dir));
                plan.Host=Store.Host();
                plan.Created=DateTime.UtcNow.Ticks;
                plan.Validate();
                string hash=plan.Digest();
                var legacy=new {Previous=hash,Stage=Stage.Ready,PlanHash=hash,Token="",Id=plan.Id,
                    Boot=(string)null,Time=DateTime.UtcNow.Ticks};
                var original=(byte[])JournalStep(null,"Seal",new object[]{legacy});
                string entry=Path.Combine(dir,"000.event"),mirror=Path.Combine(dir,"000.seal");
                Store.Durable(Path.Combine(dir,"Plan.bin"),(byte[])JournalStep(null,"Seal",new object[]{plan}));
                Store.Durable(entry,original);
                Store.Durable(mirror,original);
                var old=Journal.Load(dir);
                Assert(old.Last==Stage.Ready && old.LastHash==Check.Digest(original),"legacy journal no longer readable");
                string temp=mirror+"."+Guid.NewGuid().ToString("N")+".tmp";
                File.Move(mirror,temp);
                Reject(()=>Preview(dir));
                Reject(()=>Journal.Load(dir));
                Assert(!File.Exists(mirror),"unbound legacy mirror published");
                File.Move(temp,mirror);
                old.Append(Stage.Pending,"","test boot");
                Assert(Journal.Load(dir).Last==Stage.Pending && Store.Read(entry).SequenceEqual(original) &&
                    Store.Read(mirror).SequenceEqual(original),"legacy history changed on append");
            } finally { Cleanup(dir); }
        }
        static void Cleanup(string dir)
        {
            Store.Plain(dir);
            foreach(string path in Directory.GetFiles(dir)) {
                if(!System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(path),@"\A(?:[0-9]{3}\.(?:event|seal)(?:\.[0-9a-f]{32}\.tmp)?|Plan\.bin|test\.inf|test\.cat)\z"))throw new InvalidOperationException();
                Store.Plain(path);File.Delete(path);
            }
            Directory.Delete(dir,false);
        }

        [STAThread]
        public static int Main(string[] args)
        {
            if(args.Length==2 && args[0]=="--file-fixture")return SystemFileTests.Child(args[1]);
            if(args.Length==2 && (args[0]=="--interrupted-fixture" || args[0]=="--split-fixture")) {
                Guid guid;
                if(!Guid.TryParseExact(args[1],"N",out guid))return 2;
                string dir=Path.Combine(Path.GetTempPath(),guid.ToString("N"));
                Store.Plain(dir);
                if(Directory.GetFileSystemEntries(dir).Length!=0)return 3;
                Interrupt(dir,args[0]=="--split-fixture");return 4;
            }
            if(args.Length!=1 || !Directory.Exists(args[0]))return 1;
            SystemFileTests.Run(args[0]);
            UpdateProxyTests.Run();
            LinkOperationTests.Run();
            IntegrityBackupTests.Run();
            UsbSnapshotTests.Run();
            IntegrityCheckTests.Run();
            RenderTests.Initialize();
            IntegrityRepairTests.Run();
            IntegrityReview();
            Routing();Console.WriteLine("PASS closed maintenance view set, interrupted journal precedence and explicit service targets");
            AutomaticRequests();Console.WriteLine("PASS Full Auto typed scopes, fixed handoff, digest binding, no driver or recovery commands");
            GuidedPlan();Console.WriteLine("PASS exact reviewed plan, single use, consent expiry, stale and cross-service receipt refusal");
            RetainUnattributed("WSearch");RetainUnattributed("Audiosrv");RetainUnattributed("Spooler");
            Console.WriteLine("PASS unclaimed Search, Audio and Spooler instances retained without granting rollback or success");
            PrivateFilePermissions();Console.WriteLine("PASS serialized private file owner and explicit Administrator/SYSTEM permissions");
            DriverCabTests.Run();Console.WriteLine("PASS disposable CAB extraction, path, size, structure and duplicate checks");
            DriverSourceTests.Run();Console.WriteLine("PASS WUA offer identity, class, approval, package selection, failure handling (fake COM)");
            DriverBindingTests.Run();Console.WriteLine("PASS INF, catalog, signature-path, driver node checks (synthetic)");
            ServiceRepairTests.Run();Console.WriteLine("PASS SCM profile and start/stop instance rules (synthetic)");
            EngineTests.Run();Console.WriteLine("PASS transaction verification, automatic restore, recovery, reboot and tamper matrix");
            LabRecoveryTests.Run();
            LegacyJournal();Console.WriteLine("PASS legacy history, mixed chain and missing legacy mirror refusal");
            Identity();Console.WriteLine("PASS device correlation, catalog replacement, version and PnP baseline");
            string first=Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N"));
            string second=Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N"));
            string third=Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N"));
            if(Directory.Exists(first)||Directory.Exists(second)||Directory.Exists(third))throw new IOException();
            Directory.CreateDirectory(first);Directory.CreateDirectory(second);Directory.CreateDirectory(third);
            try {
                Manifest(first);
                Console.WriteLine("PASS package manifest roundtrip, missing catalog and changed content");
                Child(second,false);
                Assert(Journal.Load(second).Last==Stage.Pending,"lost durable pending state");
                Console.WriteLine("PASS fresh process detects interrupted fixture transaction");
                SplitJournal(third);
                Console.WriteLine("PASS split publication, exact original mirror only, stale ticket and replacement refused");
                Render(first,Path.Combine(args[0],"Maintenance-preview.png"));
                Console.WriteLine("PASS offscreen WPF plan and rollback controls (no administrative launch)");
            } finally { Cleanup(first);Cleanup(second);Cleanup(third); }
            return NativeGuestTests.RunIfGuest();
        }
    }
}
