using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using Vault=KernAid.Maintenance.SystemFileProtection;
using Bench=KernAid.Maintenance.SystemFileBench;

namespace KernAid.Maintenance
{
    internal static class SystemFileTests
    {
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool CreateHardLinkW(string link,string existing,IntPtr security);
        static void Assert(bool ok,string detail)
        {
            if(!ok)throw new InvalidOperationException("SystemFileTests "+detail);
        }
        static void Reject(Action action)
        {
            try {action();}
            catch(Refusal){return;}
            catch(IOException){return;}
            catch(CryptographicException){return;}
            throw new InvalidOperationException("File protection expected a refusal.");
        }
        static Vault.Consent Review(Vault job,bool undo=false){return new Vault.Consent(job.Review(undo));}
        static string NewToken(){return Guid.NewGuid().ToString("N");}
        static void Fixture(Action<Bench,Vault> check)
        {
            string token=NewToken();
            using(var f=new Bench(token,true))check(f,new Vault(f));
            Clean(token);
        }
        // Only disposable files created under the test assembly. Never
        // recursively delete, traverse a link, or purge an unexpected file.
        static void Clean(string token)
        {
            string root=Bench.Location(token);
            using(var f=new Bench(token)) {
                foreach(Vault.Slot slot in Enum.GetValues(typeof(Vault.Slot)))Remove(f.PathOf(slot));
                foreach(Vault.Record stage in Enum.GetValues(typeof(Vault.Record))) {
                    Remove(f.PathOf(stage));Remove(f.SealOf(stage));
                }
                Remove(Path.Combine(root,"other.bin"));
            }
            Store.Plain(root);
            Remove(Path.Combine(root,"lease.bin"));
            Directory.Delete(root,false);
        }
        static void Remove(string path)
        {
            if(!File.Exists(path))return;
            Store.Plain(path);
            using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.None))Store.SingleLink(f);
            File.Delete(path);
        }
        internal static int Child(string token)
        {
            Guid id;
            int cut;
            if(!Guid.TryParseExact(token,"N",out id) || !Int32.TryParse(token.Substring(0,1),out cut) || cut<1 || cut>9)
                return 2;
            using(var f=new Bench(token)) {
                Assert(f.Capture(Vault.Slot.Target).Contents.SequenceEqual(Bench.Old) &&
                    f.Capture(Vault.Slot.Candidate).Contents.SequenceEqual(Bench.New),"foreign fixture");
                var job=new Vault(f);
                f.StopAt=cut;
                job.Apply(Review(job));
                job.Undo(Review(job,true));
            }
            return 3;
        }
        static void Interrupted(int cut)
        {
            string token=cut.ToString(System.Globalization.CultureInfo.InvariantCulture)+NewToken().Substring(1);
            string first,second;
            using(var f=new Bench(token,true)) {
                first=f.Capture(Vault.Slot.Target).Hash;
                second=f.Capture(Vault.Slot.Candidate).Hash;
            }
            var start=new ProcessStartInfo(typeof(SystemFileTests).Assembly.Location,"--file-fixture "+token) {
                UseShellExecute=false,CreateNoWindow=true,WindowStyle=ProcessWindowStyle.Hidden,
                WorkingDirectory=Bench.Location(token)
            };
            start.EnvironmentVariables.Clear();
            foreach(var name in new[]{"SystemRoot","WINDIR","TEMP","TMP","USERPROFILE","APPDATA","LOCALAPPDATA"})
                start.EnvironmentVariables[name]=Environment.GetEnvironmentVariable(name);
            using(var child=Process.Start(start))
                Assert(child.WaitForExit(20000) && child.ExitCode==81,"writer did not stop at boundary "+cut);
            using(var f=new Bench(token)) {
                var job=new Vault(f);
                var state=job.Recover();
                if(cut==5) {
                    Assert(state==Vault.Record.Verified && f.Capture(Vault.Slot.Target).Hash==second,"verified state lost");
                    job.Undo(Review(job,true));
                }
                var expected=cut==1?Vault.Record.Backup:Vault.Record.Restored;
                Assert(new Vault(f).Recover()==expected && f.Capture(Vault.Slot.Target).Hash==first &&
                    f.Capture(Vault.Slot.Candidate).Hash==second && f.Capture(Vault.Slot.Original)==null,
                    "incomplete recovery at boundary "+cut);
            }
            Clean(token);
        }
        static void FileCases()
        {
            Reject(()=>Bench.Location(@"..\other"));
            Fixture((f,j)=>{
                var before=f.Capture(Vault.Slot.Target);var candidate=f.Capture(Vault.Slot.Candidate);
                var ticket=Review(j);
                Reject(()=>j.Apply(new Vault.Consent("other review")));
                Assert(f.Read(Vault.Record.Backup)==null,"unexpected pre-approval action");
                j.Apply(ticket);
                Assert(f.Capture(Vault.Slot.Target).Hash==candidate.Hash && f.Capture(Vault.Slot.Original).Hash==before.Hash &&
                    f.Read(Vault.Record.Backup)!=null && new Vault(f).Recover()==Vault.Record.Verified,"unverified replacement");
                Reject(()=>ticket.Consume(j.Review(true)));
                Reject(()=>j.Undo(new Vault.Consent("other rollback")));
                j.Undo(Review(j,true));
                Assert(f.Capture(Vault.Slot.Target).Hash==before.Hash && new Vault(f).Recover()==Vault.Record.Restored,
                    "original contents, identity, security or dates changed");
                Reject(()=>j.Apply(ticket));
                Reject(()=>j.Review(true));
                Assert(j.Recover()==Vault.Record.Restored,"replayed undo modified journal");
            });
            Fixture((f,j)=>{
                var before=f.Capture(Vault.Slot.Target);
                f.Unhealthy=true;
                Reject(()=>j.Apply(Review(j)));
                Assert(f.Capture(Vault.Slot.Target).Hash==before.Hash && new Vault(f).Recover()==Vault.Record.Restored,
                    "failed validation did not automatically restore");
            });
            Fixture((f,j)=>{
                var ticket=Review(j);
                File.AppendAllText(f.PathOf(Vault.Slot.Target),"changed");
                Reject(()=>j.Apply(ticket));
                Assert(f.Read(Vault.Record.Pending)==null,"stale plan published");
            });
            Fixture((f,j)=>{
                j.Apply(Review(j));
                var ticket=Review(j,true);
                string path=f.PathOf(Vault.Slot.Target),other=Path.Combine(Path.GetDirectoryName(path),"other.bin");
                File.Move(path,other);File.Copy(other,path);
                var foreign=f.Capture(Vault.Slot.Target);
                Reject(()=>j.Undo(ticket));
                Assert(f.Capture(Vault.Slot.Target).Id==foreign.Id && f.Read(Vault.Record.Conflict)!=null,
                    "foreign replacement with identical bytes overwritten");
                File.Move(path,f.PathOf(Vault.Slot.Candidate));
                File.Move(other,path);Remove(f.PathOf(Vault.Slot.Candidate));
                Reject(()=>new Vault(f).Review(true));
            });
            Fixture((f,j)=>{
                j.Apply(Review(j));
                var current=f.Capture(Vault.Slot.Target);
                string backup=f.PathOf(Vault.Record.Backup);
                byte[] blob=File.ReadAllBytes(backup);blob[blob.Length-1]^=1;File.WriteAllBytes(backup,blob);
                File.WriteAllBytes(f.SealOf(Vault.Record.Backup),Encoding.ASCII.GetBytes(Check.Digest(blob)));
                Reject(()=>new Vault(f).Review(true));
                Assert(f.Capture(Vault.Slot.Target).Hash==current.Hash,"damaged backup used");
            });
            Fixture((f,j)=>{
                j.Apply(Review(j));
                var current=f.Capture(Vault.Slot.Target);
                Remove(f.PathOf(Vault.Record.Verified));
                Reject(()=>new Vault(f).Recover());
                Assert(f.Capture(Vault.Slot.Target).Hash==current.Hash && f.Read(Vault.Record.Restoring)==null,
                    "lost verification record triggered an unapproved undo");
            });
            Fixture((f,j)=>{
                j.Apply(Review(j));
                var current=f.Capture(Vault.Slot.Target);
                string path=f.PathOf(Vault.Slot.Original);
                File.Move(path,Path.Combine(Path.GetDirectoryName(path),"other.bin"));
                Reject(()=>new Vault(f).Recover());
                Assert(f.Capture(Vault.Slot.Target).Hash==current.Hash && f.Read(Vault.Record.Conflict)!=null,
                    "missing original failed to block recovery");
            });
            Fixture((f,j)=>{
                var approval=Review(j);
                string path=f.PathOf(Vault.Slot.Target);
                var permissions=File.GetAccessControl(path);
                permissions.SetAccessRuleProtection(true,true);
                File.SetAccessControl(path,permissions);
                Reject(()=>j.Apply(approval));
                Assert(f.Read(Vault.Record.Backup)==null,"ACL drift ignored");
            });
            Fixture((f,j)=>{
                string path=f.PathOf(Vault.Slot.Target);
                using(var lockFile=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.None))Reject(()=>j.Review(false));
                string duplicate=Path.Combine(Path.GetDirectoryName(path),"other.bin");
                Assert(CreateHardLinkW(duplicate,path,IntPtr.Zero),"hard link fixture unavailable");
                Reject(()=>j.Review(false));
                File.Delete(duplicate);
                File.WriteAllBytes(path,new byte[Vault.Limit+1]);
                Reject(()=>j.Review(false));
            });
            string token=NewToken();
            using(var f=new Bench(token,true))
                Reject(()=>{using(var competing=new Bench(token))throw new InvalidOperationException("Second writer");});
            Clean(token);
        }
        internal static void Run(string work)
        {
            SystemFilePolicy.RequireSupported(Plan.Service);
            SystemFilePolicy.RequireSupported(Plan.Driver);
            foreach(string kind in new[]{null,"","sfc /scannow","DISM /Online /Cleanup-Image /RestoreHealth",
                "windows.file.replace.v1","windows.file.delete.v1",Plan.Service+"\0",Plan.Driver+" /quiet"}) {
                try { SystemFilePolicy.RequireSupported(kind); }
                catch(Refusal) { continue; }
                throw new InvalidOperationException("Unbounded servicing action accepted.");
            }
            Console.WriteLine("PASS closed Windows maintenance boundary for unbounded file changes");
            if(!work.StartsWith(@"D:\ailab\",StringComparison.OrdinalIgnoreCase)) {
                Console.WriteLine("SKIP replacement fixtures require the isolated D drive lab.");
                return;
            }
            Assert(String.Equals(Path.GetFullPath(work),Path.GetDirectoryName(typeof(Bench).Assembly.Location),
                StringComparison.OrdinalIgnoreCase),"fixture root differs from test assembly");
            FileCases();
            Console.WriteLine("PASS file backup, NTFS identity and ACL, automatic undo, foreign state and tamper refusal");
            for(int cut=1;cut<=9;cut++)Interrupted(cut);
            Console.WriteLine("PASS recovered 9 interrupted isolated replacement writers from the durable backup and ledger");
        }
    }
}
