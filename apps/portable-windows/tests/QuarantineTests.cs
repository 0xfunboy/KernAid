#if !KERNAID_DIAGNOSIS_ONLY
using System;
using System.IO;
using System.Linq;
using System.Diagnostics;
using System.Threading;
using System.Security.AccessControl;
using System.Text;
using System.Runtime.InteropServices;

namespace KernAid.Portable
{
    internal static class QuarantineTests
    {
        static void Check(bool value,string label){if(!value)throw new InvalidOperationException(label);}
        internal static void Run()
        {
            const string profile=@"C:\Users\Test", root=profile+@"\Downloads\KernAidProva65";
            Check(ClamQuarantine.Eligible(profile,root,root+@"\file.txt"),"explicit folder");
            foreach(string path in new[]{root+@"2\file.txt",root+@"\..\file.txt",root+@"\.codex\file.txt",
                root+@"\password.txt",root+@"\Apps\Run.ps1",root+@"\Windows\system.exe",root+@"\alt:stream.txt",
                profile+@"\Desktop\file.txt",root+@"\Antivirus\file.exe",root+@"\KernAid.exe"}){
                Check(!ClamQuarantine.Eligible(profile,root,path),"invalid scope");
            }
            Check(!ClamQuarantine.Eligible(profile,profile,root+@"\file.exe"),"profile selection");
            Check(!ClamQuarantine.Eligible(profile,profile+@"\AppData",profile+@"\AppData\data.txt"),"application data");
            Check(ClamQuarantine.Restore("../bad",CancellationToken.None).State=="Conflict","invalid transaction id");
            Check(ClamQuarantine.Isolate(null,CancellationToken.None).State=="Blocked","no live evidence");
            Console.WriteLine("PASS quarantine scope, privacy, live evidence and transaction identifiers");
        }
#if QUARANTINE_TESTS
        static string Home {get{return ClamQuarantine.TestRoot+@"\User";}}
        static string Root {get{return Home+@"\Downloads\KernAidProva65";}}
        static string Vault {get{return Home+@"\AppData\Local\KernAid-Quarantine-v1";}}
        static readonly CancellationToken None=CancellationToken.None;
        static readonly byte[] Sample=Encoding.ASCII.GetBytes("Innocuous fixture, no executable data or antivirus test signature.");
        static string Document(string name){return Root+"\\"+name+".txt";}
        static string Create(string name)
        {
            string path=Document(name);
            using(var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None))f.Write(Sample,0,Sample.Length);
            return path;
        }
        static ClamQuarantine.Ticket Observe(string path,bool confirm=true)
        {
            using(var file=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
                var ticket=ClamQuarantine.Observe(Root,path,file.SafeFileHandle);
                if(confirm)ClamQuarantine.Confirm(ticket);
                return ticket;
            }
        }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool CreateHardLinkW(string name,string existing,IntPtr security);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string path,uint access,uint sharing,IntPtr security,uint mode,uint flags,IntPtr template);
        static void Original(string path)
        {
            Check(File.ReadAllBytes(path).SequenceEqual(Sample),"original payload");
            Check(!File.GetAccessControl(path).AreAccessRulesProtected,"original ACL");
        }
        static void Trial(int step)
        {
            var path=Create("boundary"+step);
            var ticket=Observe(path);
            ClamQuarantine.Interrupt=step;
            var receipt=ClamQuarantine.Isolate(ticket,None);
            if(step>=4)ClamQuarantine.Restore(receipt.Id,None);
            throw new InvalidOperationException("boundary "+step+" missed "+receipt.State);
        }
        static void Tests()
        {
            Directory.CreateDirectory(Root);
            Directory.CreateDirectory(Home+@"\AppData\Local");
            string file=Create("control");
            var ticket=Observe(file,false);
            Check(ticket!=null,"observation");
            Check(ClamQuarantine.Isolate(ticket,None).State=="Blocked","unconfirmed");
            ClamQuarantine.Confirm(ticket);
            var result=ClamQuarantine.Isolate(ticket,None);
            Check(result.State=="Isolated" && result.CanRestore && !File.Exists(file) &&
                !result.Summary.Contains(file),"isolated "+result.State);
            string held=Vault+"\\"+result.Id+".isolated";
            var rules=File.GetAccessControl(held).GetAccessRules(true,true,typeof(System.Security.Principal.SecurityIdentifier));
            Check(rules.Cast<FileSystemAccessRule>().Any(r=>r.AccessControlType==AccessControlType.Deny &&
                (r.FileSystemRights&FileSystemRights.ExecuteFile)!=0),"execute denied");
            Check(ClamQuarantine.Isolate(ticket,None).State=="Blocked","single-use");
            Check(ClamQuarantine.Pending().Single().State=="Isolated","persistent discovery");
            Check(ClamQuarantine.Restore(result.Id,None).State=="Restored","restore");
            Original(file);
            Check(ClamQuarantine.Restore(result.Id,None).State=="Conflict" && ClamQuarantine.Pending().Length==0,"no replay");
            Console.WriteLine("PASS isolate, protected DACL, durable discovery, restore, single-use");
            var changed=Create("changed");
            var stale=Observe(changed);
            File.AppendAllText(changed,"different");
            Check(ClamQuarantine.Isolate(stale,None).State=="Blocked","stale input");
            var ads=Create("streams");
            using(var h=CreateFileW(ads+":other",0x40000000,0,IntPtr.Zero,1,0x200000,IntPtr.Zero))
            using(var stream=new FileStream(h,FileAccess.Write))stream.WriteByte(1);
            Check(Observe(ads)==null,"alternate streams");
            string hard=Create("first");
            Check(CreateHardLinkW(Document("second"),hard,IntPtr.Zero) && Observe(hard)==null,"hardlinks");
            var cancel=Observe(Create("cancel"));
            Check(ClamQuarantine.Isolate(cancel,new CancellationToken(true)).State=="Cancelled","cancellation");
            Original(Document("cancel"));
            for(int step=1;step<=3;step++){
                string name="failure"+step;
                ClamQuarantine.Fail=step;
                Check(ClamQuarantine.Isolate(Observe(Create(name)),None).State=="Blocked","automatic rollback "+step);
                Original(Document(name));
                ClamQuarantine.Fail=0;
            }
            for(int step=4;step<=5;step++){
                string path=Create("failure"+step);
                var stored=ClamQuarantine.Isolate(Observe(path),None);
                ClamQuarantine.Fail=step;
                var retry=ClamQuarantine.Restore(stored.Id,None);
                Check(retry.State=="Isolated" && retry.CanRestore && !File.Exists(path),"reverse rollback "+step);
                ClamQuarantine.Fail=0;
                Check(ClamQuarantine.Restore(stored.Id,None).State=="Restored","retry after rollback");
                Original(path);
            }
            string locked=Create("locked");
            using(File.Open(Vault+"\\operation.lock",FileMode.Open,FileAccess.Read,FileShare.None))
                Check(ClamQuarantine.Isolate(Observe(locked),None).State=="Blocked","exclusive operation lock");
            Original(locked);
            Console.WriteLine("PASS stale evidence, ADS, hardlinks, lock, cancellation and five rollback points");
            for(int step=1;step<=5;step++){
                var info=new ProcessStartInfo(typeof(QuarantineTests).Assembly.Location,step.ToString()){
                    CreateNoWindow=true,UseShellExecute=false};
                using(var child=Process.Start(info))
                    Check(child.WaitForExit(30000) && child.ExitCode==81,"forced exit "+step);
                var pending=ClamQuarantine.Pending().Single();
                Check(pending.CanRestore && ClamQuarantine.Restore(pending.Id,None).State=="Restored","resume "+step);
                Original(Document("boundary"+step));
            }
            Console.WriteLine("PASS process termination and recovery at five journal, ACL and rename boundaries");
            var conflict=ClamQuarantine.Isolate(Observe(Create("collision")),None);
            var collision=Document("collision");
            File.WriteAllText(collision,"new occupant");
            Check(ClamQuarantine.Restore(conflict.Id,None).State=="Conflict" &&
                File.ReadAllText(collision)=="new occupant" && File.Exists(Vault+"\\"+conflict.Id+".isolated"),"collision");
            var corrupt=ClamQuarantine.Isolate(Observe(Create("corrupt")),None);
            using(var journal=File.OpenWrite(Vault+"\\"+corrupt.Id+".seal"))journal.WriteByte(0xff);
            Check(ClamQuarantine.Restore(corrupt.Id,None).State=="Conflict" && !File.Exists(Document("corrupt")),"tampered seal");
            Console.WriteLine("PASS no overwrite and refusal after corruption of protected backup");
        }
        static int Main(string[] args)
        {
            try {
                if(args.Length==1){int n=Int32.Parse(args[0]);Check(n>=1 && n<=5,"stage");Trial(n);}
                else {Check(args.Length==0,"unexpected arguments");Run();Tests();}
                return 0;
            }catch(Exception e){Console.Error.WriteLine(e.GetType().Name+" "+e.Message);return 1;}
        }
#endif
    }
}
#endif
