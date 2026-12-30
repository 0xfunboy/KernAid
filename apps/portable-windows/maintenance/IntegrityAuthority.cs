// Only the explicitly provisioned controlled build and the RC12 lab
// runner include this operation. Portable maintenance uses the separate
// image-backed IntegrityRepair plan with a local review and approval.
#if KERNAID_INTEGRITY_LAB || KERNAID_INTEGRITY_PRIVATE
using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace KernAid.Maintenance
{
    internal sealed class IntegrityAuthority
    {
        const string Denied="IntegrityAuthorityRejected";
        const string WimPin="45d0a6aa3901230affd7e931c00b6d2251e5541841ae0990b7c42fdfa14d301e";
        const string Source="WIM:install.wim index 1, Windows 11 EnterpriseEval 26300.9457 it-IT amd64";
        readonly string verb,id,boot,binding,source,proof,toolHash,signatureDigest,record,request;
        readonly long issued;
        readonly IntegrityCheck.Probe target;
        int used;
        internal static string ExactArguments(IntegrityCheck.Probe probe,string drive)
        {
            if(probe==IntegrityCheck.Probe.ProtectedFiles && drive=="-")return "/scannow";
            Check.Require(probe==IntegrityCheck.Probe.ComponentStore && Regex.IsMatch(drive??"",@"\A[D-Z]\z"),Denied);
            return @"/English /Online /Cleanup-Image /RestoreHealth /Source:WIM:"+drive+@":\sources\install.wim:1 /LimitAccess /NoRestart";
        }
        internal static string[] Parse(string packet,byte[] signature,byte[] modulus,long now)
        {
            Check.Require(packet!=null && packet.Length<=1024 && signature!=null && signature.Length==384 && modulus!=null && modulus.Length==384,Denied);
            using(var rsa=new RSACng()) {
                rsa.ImportParameters(new RSAParameters{Modulus=modulus,Exponent=new byte[]{1,0,1}});
                Check.Require(rsa.VerifyData(Encoding.UTF8.GetBytes(packet),signature,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1),Denied);
            }
            var p=packet.Split('|');
#if KERNAID_INTEGRITY_PRIVATE
            Check.Require(p.Length==17 && p[0]=="KernAid.Integrity.Portable.v2" &&
                Regex.IsMatch(p[12],@"\A[0-9a-f]{32}\z") && p[12]!=new string('0',32) &&
                p[11]!="-" && (p[1]=="Resume" ? p[16]=="PostBoot" : p[16]=="Damaged"),Denied);
            foreach(int n in new[]{13,14,15})
                Check.Require(Regex.IsMatch(p[n],@"\A[0-9a-f]{64}\z") && p[n]!=new string('0',64),Denied);
#else
            Check.Require(p.Length==12 && p[0]=="KernAid.Integrity.Lab.v1",Denied);
#endif
            Check.Require(
                (p[1]=="Scannow" || p[1]=="RestoreHealth" || p[1]=="Resume") &&
                (p[2]=="ProtectedFiles" || p[2]=="ComponentStore") &&
                (p[1]=="Resume" || (p[1]=="Scannow")== (p[2]=="ProtectedFiles")),Denied);
            foreach(int n in new[]{3,4}) {
                Guid value;
                Check.Require(Guid.TryParseExact(p[n],"N",out value) && value!=Guid.Empty && value.ToString("N")==p[n],Denied);
            }
            foreach(int n in new[]{5,6})Check.Require(Regex.IsMatch(p[n],@"\A[0-9a-f]{64}\z") && p[n]!=new string('0',64),Denied);
            Check.Require(p[2]=="ProtectedFiles" ? (p[7]=="-" && p[8]=="-") :
                Regex.IsMatch(p[7],@"\A[D-Z]\z") && p[8]==WimPin,Denied);
            Check.Require(p[11]=="-" || (Regex.IsMatch(p[11],@"\A[0-9a-f]{64}\z") && p[11]!=new string('0',64)),Denied);
            long time;
            Check.Require(Int64.TryParse(p[9],NumberStyles.None,CultureInfo.InvariantCulture,out time) && time>0 &&
                p[10]=="BootVerified+RecoveryVerified" && time<=now+TimeSpan.FromSeconds(30).Ticks &&
                time>=now-TimeSpan.FromMinutes(10).Ticks,Denied);
#if KERNAID_INTEGRITY_PRIVATE
            Check.Require(now-time<=TimeSpan.FromSeconds(60).Ticks,Denied);
#endif
            return p;
        }
        IntegrityAuthority(string[] p,string tool,string signature)
        {
            verb=p[1];id=p[3];source=p[7];signatureDigest=signature;request=p[11];
            target=p[2]=="ProtectedFiles"?IntegrityCheck.Probe.ProtectedFiles:IntegrityCheck.Probe.ComponentStore;
            boot=Hardware.Boot();toolHash=tool;
#if KERNAID_INTEGRITY_PRIVATE
            proof=Check.Join(p[4],p[5],p[6],p[10],p[13],p[14]);
#else
            proof=Check.Join(p[4],p[5],p[6],p[10]);
#endif
            binding=Check.Join("Integrity.1",id,Store.Host(),proof,p[2],p[7],p[8],toolHash,request);
            issued=long.Parse(p[9],CultureInfo.InvariantCulture);
            record=Path.Combine(DirectoryPath(),id);
        }
        static string DirectoryPath(){return Path.Combine(Store.Home,"IntegrityLab");}
        static string Read(string path)
        {
            Store.Private(path);
            return new UTF8Encoding(false,true).GetString(ProtectedData.Unprotect(Store.Read(path),null,DataProtectionScope.CurrentUser));
        }
        static void Seal(string path,string content)
        {
            Store.Durable(path,ProtectedData.Protect(Encoding.UTF8.GetBytes(content),null,DataProtectionScope.CurrentUser),true);
            Check.Require(Read(path)==content,Denied);
        }
        static void Context()
        {
            IntegritySession.Guest();
            Operations.CheckOutstanding();
            Hardware.CheckRestart();
            Check.Require(!File.Exists(@"C:\Windows\WinSxS\pending.xml") && new DriveInfo(@"C:\").AvailableFreeSpace>=8L*1024*1024*1024,Denied);
            using(var query=new System.Management.ManagementObjectSearcher("SELECT DeviceID, FileSystem, VolumeSerialNumber FROM Win32_LogicalDisk WHERE DriveType=3"))
            using(var rows=query.Get()){
                int n=0;
                foreach(System.Management.ManagementObject row in rows)using(row)Check.Require(++n==1 &&
                    Object.Equals(row["DeviceID"],"C:") && Object.Equals(row["FileSystem"],"NTFS") &&
                    Check.Digest(Encoding.ASCII.GetBytes(row["VolumeSerialNumber"] as string??""))==
                    "a205ff95f72b01dd373abb8fec2067ca7ebcd51cd446401b12af16688a43e165",Denied);
                Check.Require(n==1,Denied);
            }
            using(var query=new System.Management.ManagementObjectSearcher(@"root\cimv2\Security\MicrosoftVolumeEncryption",
                "SELECT * FROM Win32_EncryptableVolume WHERE DriveLetter='C:'"))
            using(var rows=query.Get()){
                int n=0;
                foreach(System.Management.ManagementObject row in rows)using(row){
                    Check.Require(++n==1,Denied);
                    foreach(var name in new[]{"ConversionStatus","LockStatus","ProtectionStatus"})
                    using(var result=row.InvokeMethod("Get"+name,null,null)){
                        Check.Require(Object.Equals(result["ReturnValue"],0U) && Object.Equals(result[name],0U),Denied);
                        if(name=="ConversionStatus")Check.Require(Object.Equals(result["EncryptionPercentage"],0U),Denied);
                    }
                }
                Check.Require(n==1,Denied);
            }
            const string nt=@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
            Check.Require(Object.Equals(Registry.GetValue(nt,"UBR",null),9457) &&
                Object.Equals(Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Nls\Language","InstallLanguage",null),"0410"),Denied);
            foreach(string k in new[]{@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress"}){
                using(var pending=Registry.LocalMachine.OpenSubKey(k,false))Check.Require(pending==null,Denied);
            }
            foreach(string n in new[]{"PendingFileRenameOperations","PendingFileRenameOperations2"}){
                var value=Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager",n,null);
                Check.Require(value==null,Denied);
            }
        }
        FileStream OpenWim()
        {
            if(target==IntegrityCheck.Probe.ProtectedFiles)return null;
            var root=source+@":\";
            var drive=new DriveInfo(root);
            Check.Require(drive.DriveType==DriveType.CDRom && drive.IsReady && drive.DriveFormat=="UDF",Denied);
            var file=Path.Combine(root,@"sources\install.wim");
            Store.Plain(root);Store.Plain(Path.GetDirectoryName(file));Store.Plain(file);
            var lease=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read);
            try {
                using(var sha=SHA256.Create())Check.Require(lease.Length==7261255959L && Check.Hex(sha.ComputeHash(lease))==WimPin,Denied);
                return lease;
            }catch{lease.Dispose();throw;}
        }
        string Pending()
        {
            var pending=Read(Path.Combine(record,"pending"));
            Check.Require(pending.StartsWith(binding+"|",StringComparison.Ordinal) && pending.Split('|').Length==5 &&
                pending.Split('|').All(s=>Regex.IsMatch(s,@"\A[0-9a-f]{64}\z")),Denied);
            return pending;
        }
        internal string Consume(IntegrityCheck.Probe probe,string hash)
        {
            Check.Require(Interlocked.Exchange(ref used,1)==0 && verb!="Resume" && probe==target && hash==toolHash &&
                boot==Hardware.Boot() && DateTime.UtcNow.Ticks>=issued-TimeSpan.FromSeconds(30).Ticks &&
                DateTime.UtcNow.Ticks-issued<=TimeSpan.FromMinutes(10).Ticks,Denied);
            Context();
            var active=Pending().Split('|');
            Check.Require(active[1]==boot && active[2]==proof && active[3]==signatureDigest &&
                active[4]==Check.Join(Read(Path.Combine(record,"plan"))),Denied);
            return ExactArguments(target,source);
        }
        string Result(string state,string prior,int exit,bool started,bool rollback,bool verified)
        {
            return IntegritySession.Encode(new {Action=verb,CaseId=id,State=state,Before=prior,Exit=exit,RepairRequested=started,
                RequiresCheckpointRecovery=rollback,PostBootVerified=verified,Target=target.ToString(),Binding=binding});
        }
        string Begin(IntegrityCheck.ToolLease lease)
        {
            Check.Require(!Directory.Exists(record),Denied);
            var before=lease.Verify();
            if(before.State!=IntegrityCheck.Finding.Damaged || before.Digest.Length!=64){
                // Even a refused plan spends its one-use ticket.
                Store.Create(record);
                Seal(Path.Combine(record,"declined"),Check.Join(binding,boot,signatureDigest,before.State.ToString(),before.Digest));
                return Result("NoChange",before.State.ToString(),before.Exit,false,false,false);
            }
            using(var wim=OpenWim()) {
                Context();
                Check.Require(Hardware.Boot()==boot && !Directory.Exists(record),Denied);
                Store.Create(record);
                var plan=new[]{"KernAid.Integrity.Plan.v1","target="+target,"tool="+toolHash,
                    "request="+request,"source="+(wim==null?"WRP local cache":Source),"evidence="+before.Digest,"backup="+proof,
                    "precondition=isolated guest, verified bootable parent, tested checkpoint and matching WRP tool",
                    "risk=Windows may replace protected files and schedule changes on reboot",
                    "validation=repeat read-only probe, then verify after cold boot",
                    "rollback=stop new writes, preserve partial states, restore the pinned parent checkpoint from Hyper-V"};
                string reviewed=String.Join("\n",plan);
                Seal(Path.Combine(record,"plan"),reviewed);
                string intent=String.Join("|",binding,boot,proof,signatureDigest,Check.Join(reviewed));
                Seal(Path.Combine(record,"pending"),intent);
                var result=lease.Repair(this);
                string state=Classify(result.Exit,result.State);
                Seal(Path.Combine(record,"result"),Check.Join(intent)+"|"+state+"|"+result.Exit.ToString(CultureInfo.InvariantCulture));
                if(state!="Applied")return Result(state,before.State.ToString(),result.Exit,true,state!="RestartRequired",false);
                var after=lease.Verify();
                bool healthy=after.State==IntegrityCheck.Finding.Healthy;
                Seal(Path.Combine(record,"check"),Check.Join(intent)+"|"+after.State+"|"+after.Digest);
                return Result(healthy ? "AwaitingColdBoot" : "RecoveryRequired",before.State.ToString(),result.Exit,true,!healthy,false);
            }
        }
        internal static string Classify(int exit,IntegrityCheck.Finding observed)
        {
            if(observed==IntegrityCheck.Finding.Interrupted)return "Interrupted";
            return exit==0?"Applied":exit==3010?"RestartRequired":"RecoveryRequired";
        }
        string Resume(IntegrityCheck.ToolLease lease)
        {
            Store.Private(record);
            string intent=Pending();
            Check.Require(intent.Split('|')[1]!=boot && intent.Split('|')[2]==proof &&
                intent.Split('|')[4]==Check.Join(Read(Path.Combine(record,"plan"))),Denied);
            string path=Path.Combine(record,"result");
            if(!File.Exists(path))return Result("RecoveryRequired","Interrupted",-1,false,true,false);
            var result=Read(path);
            if(result!=Check.Join(intent)+"|RestartRequired|3010") {
                if(result!=Check.Join(intent)+"|Applied|0")return Result("RecoveryRequired","Interrupted",-1,false,true,false);
                var check=Path.Combine(record,"check");
                if(!File.Exists(check) || !Regex.IsMatch(Read(check),@"\A"+Check.Join(intent)+@"\|Healthy\|[a-f0-9]{64}\z"))
                    return Result("RecoveryRequired","Unverified",-1,false,true,false);
            }
            Check.Require(!File.Exists(Path.Combine(record,"verified")),Denied);
            var after=lease.Verify();
            if(after.State!=IntegrityCheck.Finding.Healthy || after.Digest.Length!=64)
                return Result("RecoveryRequired","Damaged",after.Exit,false,true,false);
            Context();
            Check.Require(boot==Hardware.Boot() && Pending()==intent,Denied);
            Seal(Path.Combine(record,"verified"),Check.Join(intent,boot,signatureDigest,after.Digest));
            return Result("Verified","Damaged",after.Exit,false,false,true);
        }
        public static string Execute(string packet,string signature)
        {
            IntegritySession.Guest();
            byte[] seal=Convert.FromBase64String(signature);
#if KERNAID_INTEGRITY_PRIVATE
            var p=Parse(packet,seal,Convert.FromBase64String(ControllerPin.Modulus),DateTime.UtcNow.Ticks);
#else
            var p=Parse(packet,seal,Convert.FromBase64String(TrialKey.Modulus),DateTime.UtcNow.Ticks);
#endif
            using(var operation=Store.Lock()){
                Context();
                Store.Create(DirectoryPath());
                foreach(var path in Directory.GetDirectories(DirectoryPath())){
                    Store.Private(path);
                    if(p[1]=="Resume" && Path.GetFileName(path)==p[3])continue;
                    var done=Path.Combine(path,"verified");
                    var declined=Path.Combine(path,"declined");
                    if(File.Exists(declined) && Directory.GetFileSystemEntries(path).Length==1)done=declined;
                    Check.Require(File.Exists(done) && Regex.IsMatch(Read(done),@"\A[0-9a-f]{64}\z"),"RecoveryRequired");
                }
                using(var lease=new IntegrityCheck.ToolLease(p[2]=="ProtectedFiles"?IntegrityCheck.Probe.ProtectedFiles:IntegrityCheck.Probe.ComponentStore)){
                    var approval=new IntegrityAuthority(p,lease.Hash,Check.Digest(seal));
                    return approval.verb=="Resume"?approval.Resume(lease):approval.Begin(lease);
                }
            }
        }
    }
}
#endif
