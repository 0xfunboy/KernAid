using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Xml;
using Probe=KernAid.Maintenance.IntegrityCheck.Probe;
using Finding=KernAid.Maintenance.IntegrityCheck.Finding;
using Scope=KernAid.Maintenance.IntegrityRepair.Scope;
using View=KernAid.Maintenance.ConsoleWindow.View;

namespace KernAid.Maintenance
{
    internal static class IntegrityRepairTests
    {
        static void Assert(bool test)
        {
            if(!test)throw new Exception("Integrity repair test failed");
        }
        static void Deny(Action op)
        {
            try {op();} catch(Refusal){return;}
            throw new Exception("Invalid integrity operation accepted");
        }
        static void Decisions()
        {
            const Probe sfc=Probe.ProtectedFiles,dism=Probe.ComponentStore;
            Assert(IntegrityRepair.Steps(Scope.Both).SequenceEqual(new[]{dism,sfc}));
            Assert(IntegrityRepair.Steps(Scope.Sfc).SequenceEqual(new[]{sfc}));
            Assert(IntegrityRepair.Steps(Scope.Dism).SequenceEqual(new[]{dism}));
            Deny(()=>IntegrityRepair.Steps((Scope)99));
            Deny(()=>new IntegrityRepair.Permit(null));
            Assert(IntegrityRepair.Exact(sfc,'-',0)=="/scannow");
            const string prefix="/English /Online /Cleanup-Image /RestoreHealth";
            Assert(IntegrityRepair.Exact(dism,'-',0)==prefix+" /LimitAccess /NoRestart");
            Assert(IntegrityRepair.Exact(dism,'d',2)==prefix+@" /Source:WIM:D:\sources\install.wim:2 /LimitAccess /NoRestart");
            Deny(()=>IntegrityRepair.Exact(sfc,'D',1));
            Deny(()=>IntegrityRepair.Exact(dism,'-',1));
            Deny(()=>IntegrityRepair.Exact(dism,'D',0));
            Deny(()=>IntegrityRepair.Exact(dism,'D',65));
            Deny(()=>IntegrityRepair.Exact(dism,'"',1));
            Deny(()=>IntegrityRepair.Exact((Probe)88,'-',0));
            Deny(()=>IntegrityRepair.Prepare(Scope.Dism,'e','E'));
            Deny(()=>IntegrityRepair.Prepare(Scope.Sfc,'e','D'));
            Assert(!IntegrityRepair.NeedsWrite(true,Finding.Healthy) && !IntegrityRepair.NeedsWrite(false,Finding.Healthy));
            Assert(IntegrityRepair.NeedsWrite(true,Finding.Damaged));
            Deny(()=>IntegrityRepair.NeedsWrite(false,Finding.Damaged));
            foreach(var f in new[]{Finding.Unrepairable,Finding.Interrupted,Finding.Restart,Finding.Unknown})
                Deny(()=>IntegrityRepair.NeedsWrite(true,f));
            Func<int,Finding,IntegrityCheck.Result> r=(code,f)=>new IntegrityCheck.Result(sfc,f,code,Check.Join("synthetic"),100);
            var ok=r(0,Finding.Healthy);
            var applied=r(0,Finding.Unknown);
            var restart=r(3010,Finding.Unknown);
            bool next;
            Assert(IntegrityRepair.Disposition(applied,ok,out next)=="AwaitingColdBoot" && next);
            Assert(IntegrityRepair.Disposition(applied,r(0,Finding.Damaged),out next)=="RecoveryRequired" && !next);
            Assert(IntegrityRepair.Disposition(restart,null,out next)=="AwaitingColdBoot" && !next);
            Assert(IntegrityRepair.Disposition(r(-1,Finding.Interrupted),null,out next)=="Interrupted" && !next);
            Assert(IntegrityRepair.Disposition(r(5,Finding.Unknown),ok,out next)=="RecoveryRequired" && !next);
            foreach(var inconclusive in new[]{null,r(-1,Finding.Interrupted),r(0,Finding.Unknown),r(5,Finding.Healthy),
                new IntegrityCheck.Result(dism,Finding.Healthy,0,ok.Digest,1),
                new IntegrityCheck.Result(sfc,Finding.Healthy,0,"",1),restart})
                Assert(IntegrityRepair.Disposition(applied,inconclusive,out next)=="AwaitingColdBoot" && !next);
            var dismNeedsRestart=new IntegrityCheck.Result(dism,Finding.Unknown,3010,ok.Digest,1);
            Assert(IntegrityRepair.Disposition(dismNeedsRestart,null,out next)=="AwaitingColdBoot" && !next);
        }
        static void ReadOnlyResume()
        {
            string id=Guid.NewGuid().ToString("N"),host=Check.Join("host"),boot=Check.Join("boot"),cold=Check.Join("cold");
            string text=IntegrityRecords.Pending(id,host,boot,Scope.Both,Check.Join("image"),Check.Join("receipt"),"03/06/2026-07:30","Both");
            var record=new IntegrityRecords(id,host,text);
            Func<Probe,Finding,int,IntegrityCheck.Result> probe=(target,finding,code)=>
                new IntegrityCheck.Result(target,finding,code,Check.Join("transcript"),1);
            var dism=probe(Probe.ComponentStore,Finding.Healthy,0);
            var sfc=probe(Probe.ProtectedFiles,Finding.Healthy,0);
            var clean=new[]{dism,sfc};
            Deny(()=>record.PostBootDecision(cold,clean));
            record.Advance("dism",record.Last+"\nPending\nDISM evidence");
            Deny(()=>record.PostBootDecision(cold,clean));
            record.Advance("result",record.Last+"\nAwaitingColdBoot\nDISM 3010");
            string previous=record.Last;
            Assert(!record.CanVerify(boot) && !record.CanVerify("") && record.CanVerify(cold));
            Deny(()=>record.PostBootDecision(boot,clean));
            Deny(()=>record.Advance("sfc",record.Last+"\nPending\nreplay"));
            foreach(var check in new[]{null,probe(Probe.ProtectedFiles,Finding.Interrupted,-1),
                probe(Probe.ProtectedFiles,Finding.Unknown,0),probe(Probe.ProtectedFiles,Finding.Healthy,1),
                new IntegrityCheck.Result(Probe.ProtectedFiles,Finding.Healthy,0,"",1),
                new IntegrityCheck.Result(Probe.ProtectedFiles,Finding.Damaged,0,new string('X',64),1),dism})
                Assert(record.PostBootDecision(cold,new[]{dism,check})=="Interrupted");
            Assert(record.PostBootDecision(cold,new[]{sfc,dism})=="Interrupted");
            Assert(record.PostBootDecision(cold,new[]{dism})=="Interrupted");
            Assert(record.PostBootDecision(cold,new[]{dism,sfc,sfc})=="Interrupted");
            Assert(record.PostBootDecision(cold,new[]{probe(Probe.ComponentStore,Finding.Restart,3010)})=="AwaitingColdBoot");
            Assert(record.PostBootDecision(cold,new[]{probe(Probe.ComponentStore,Finding.Unrepairable,0)})=="RecoveryRequired");
            Assert(record.PostBootDecision(cold,new[]{dism,probe(Probe.ProtectedFiles,Finding.Damaged,2)})=="RecoveryRequired");
            Assert(record.Last==previous && record.State=="AwaitingColdBoot");
            Assert(record.PostBootDecision(cold,clean)=="Verified");
            record.Advance("verified",record.Last+"\nVerified\n"+cold+"\nprobes");
            Deny(()=>record.PostBootDecision(cold,clean));
            Deny(()=>record.Advance("sfc",record.Last+"\nPending\nreplay"));
        }
        static void Journal()
        {
            string id=Guid.NewGuid().ToString("N"),host=Check.Join("host"),boot=Check.Join("boot");
            string review="Backup\r\nApproved repair";
            string text=IntegrityRecords.Pending(id,host,boot,Scope.Both,Check.Join("image"),Check.Join("receipt"),"03/06/2026-07:30",review);
            Func<IntegrityRecords> open=()=>new IntegrityRecords(id,host,text);
            var record=open();
            Assert(record.State=="Interrupted" && record.Scope==Scope.Both && record.Review==review);
            Deny(()=>new IntegrityRecords(id,host,text+"!"));
            Deny(()=>new IntegrityRecords(id,Check.Join("other"),text));
            Deny(()=>new IntegrityRecords(id,host,text.Replace("Both","Other")));
            Deny(()=>new IntegrityRecords(Guid.NewGuid().ToString("N"),host,text));
            Deny(()=>record.Advance("result",record.Last+"\nAwaitingColdBoot\nunstarted"));
            Deny(()=>record.Advance("verified",record.Last+"\nVerified\n"+Check.Join("new boot")));
            string boundary=record.Last+"\nPending\nDISM evidence";
            record.Advance("dism",boundary);
            Assert(record.State=="Interrupted");
            Deny(()=>record.Advance("dism",boundary));
            Deny(()=>record.Advance("sfc",boundary));
            record.Advance("sfc",record.Last+"\nPending\nDISM ok and SFC evidence");
            Deny(()=>record.Advance("dism",record.Last+"\nPending\nreplay"));
            record.Advance("result",record.Last+"\nAwaitingColdBoot\nreadback");
            Deny(()=>record.Advance("verified",record.Last+"\nVerified\n"+boot));
            Deny(()=>record.Advance("failed",record.Last+"\nRecoveryRequired\n"+boot));
            record.Advance("verified",record.Last+"\nVerified\n"+Check.Join("new boot")+"\npostcheck");
            Assert(record.State=="Verified");
            Deny(()=>record.Advance("verified",record.Last+"\nVerified\n"+Check.Join("another boot")));
            record=open();
            record.Advance("dism",boundary);
            record.Advance("result",record.Last+"\nAwaitingColdBoot\nreadback");
            record.Advance("failed",record.Last+"\nRecoveryRequired\n"+Check.Join("new boot")+"\npostcheck");
            Assert(record.State=="RecoveryRequired");
            Deny(()=>record.Advance("verified",record.Last+"\nVerified\n"+Check.Join("another boot")));
            foreach(string issue in new[]{"Interrupted","RecoveryRequired"}){
                record=open();
                record.Advance("result",record.Last+"\n"+issue+"\nfailed");
                Deny(()=>record.Advance("verified",record.Last+"\nVerified\n"+Check.Join("boot 2")));
            }
        }
        static MemoryStream Wim(string xml,int count)
        {
            byte[] data=Encoding.Unicode.GetBytes("\ufeff"+xml);
            var stream=new MemoryStream();
            using(var w=new BinaryWriter(stream,Encoding.ASCII,true)){
                w.Write(Encoding.ASCII.GetBytes("MSWIM\0\0\0"));
                stream.Position=40;w.Write(0x00010001);w.Write(count);
                stream.Position=72;w.Write((2L<<56)+data.Length);w.Write(208L);w.Write((long)data.Length);
                stream.Position=208;w.Write(data);
            }
            return stream;
        }
        static void Media()
        {
            string image="<IMAGE INDEX='1'><WINDOWS><ARCH>9</ARCH><PRODUCTTYPE>WinNT</PRODUCTTYPE>"+
                "<INSTALLATIONTYPE>Client</INSTALLATIONTYPE><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR>"+
                "<BUILD>21000</BUILD><SPBUILD>602</SPBUILD></VERSION><EDITIONID>Professional</EDITIONID>"+
                "<LANGUAGES><DEFAULT>it-IT</DEFAULT></LANGUAGES></WINDOWS></IMAGE>";
            Func<string,int> read=xml=>IntegrityMedia.Match(Wim(xml,2),"Professional","it-IT",21000,602);
            string second=image.Replace("'1'","'2'");
            string pair="<WIM>"+image.Replace("Professional","Home")+second+"</WIM>";
            Assert(read(pair)==2);
            foreach(string mismatch in new[]{pair.Replace("Home","Professional"),pair.Replace("it-IT","en-US"),
                pair.Replace("602","601"),pair.Replace(">9<",">0<"),pair.Replace("'2'","'1'"),
                pair.Replace("21000","21001"),pair.Replace("Client","Server"),"<WIM>"+second+"</WIM>"})
                Deny(()=>read(mismatch));
            var truncated=Wim(pair,2);
            truncated.SetLength(truncated.Length-2);
            Deny(()=>IntegrityMedia.Match(truncated,"Professional","it-IT",21000,602));
            try {read("<!DOCTYPE WIM [<!ENTITY x 'test'>]>"+pair);}
            catch(XmlException){return;}
            throw new Exception("DTD accepted");
        }
        static void Gui()
        {
            var screens=new[]{View.IntegritySfc,View.IntegrityDism,View.IntegrityBoth};
            foreach(var scope in new[]{Scope.Sfc,Scope.Dism,Scope.Both}){
                string route="--review-integrity-"+scope.ToString().ToLowerInvariant();
                var screen=ConsoleWindow.ParseView(new[]{route});
                Assert(screen==screens[(int)scope-1] && ConsoleWindow.ParseView(new[]{route,"--apply"})==View.Invalid);
                Assert(ConsoleWindow.ParseView(new[]{route,"F"})==View.Invalid && ConsoleWindow.AutoView(89)==View.Invalid);
                var view=new ConsoleWindow(screen);
                try {
                    view.ReviewRepair(scope);
                    var panel=(WrapPanel)view.Window.FindName("Actions");
                    var input=(TextBox)view.Window.FindName("Inf");
                    var source=(StackPanel)view.Window.FindName("SourceBox");
                    Assert(source.Visibility==(scope==Scope.Sfc ? Visibility.Collapsed : Visibility.Visible));
                    Assert(input.Text=="" && input.MaxLength==1);
                    Assert(panel.Children.OfType<Button>().Select(b=>(string)b.Content)
                        .SequenceEqual(new[]{"Controlla e prepara il piano","Annulla"}));
                    string[] states={"Healthy","Refused","Interrupted","RecoveryRequired","AwaitingColdBoot","Verified"};
                    for(int i=0;i<states.Length;i++)Assert(IntegrityRepair.Code(scope,states[i])==89201+(int)scope*100+i);
                } finally {view.Window.Close();}
            }
            // Show a synthetic interrupted record through the actual recovery
            // page. No tool, host ledger or image volume is opened.
            string id=Guid.NewGuid().ToString("N"),host=Check.Join("host");
            string text=IntegrityRecords.Pending(id,host,Check.Join("boot"),Scope.Both,Check.Join("image"),
                Check.Join("receipt"),"03/06/2026-07:30","Synthetic review");
            var pending=new IntegrityRecords(id,host,text);
            var console=new ConsoleWindow(View.IntegrityDism);
            try {
                console.ReviewRepair(Scope.Dism);
                var previous=(TextBox)console.Window.FindName("Source");
                previous.Text="D";
                typeof(ConsoleWindow).GetMethod("Recovery",BindingFlags.NonPublic|BindingFlags.Instance)
                    .Invoke(console,new object[]{pending});
                string body=((TextBox)console.Window.FindName("Details")).Text;
                var actions=(WrapPanel)console.Window.FindName("Actions");
                Assert(previous.Text=="" && ((StackPanel)console.Window.FindName("SourceBox")).Visibility==Visibility.Collapsed);
                Assert(body.Contains(pending.Version) && body.Contains("WinRE") && body.Contains(pending.Review));
                Assert(actions.Children.OfType<Button>().Select(b=>(string)b.Content)
                    .SequenceEqual(new[]{"Verifica e mostra il ripristino","Torna all’assistente"}));
                Assert((int)typeof(ConsoleWindow).GetField("receipt",BindingFlags.NonPublic|BindingFlags.Instance)
                    .GetValue(console)==89503);
            } finally {console.Window.Close();}
        }
        internal static void Run()
        {
            Decisions();Journal();ReadOnlyResume();Media();Gui();
            Console.WriteLine("PASS 3010 stops combined repair, inconclusive controls remain retryable without minting another write");
            Console.WriteLine("PASS USB servicing scopes, WIM match, journal checkpoints, non-replay, repair verdicts and manual review");
        }
    }
}
