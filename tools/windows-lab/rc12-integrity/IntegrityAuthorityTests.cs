// Deliberately isolated. No VM, privilege checks or actual servicing tools.
#if KERNAID_INTEGRITY_TESTS && KERNAID_INTEGRITY_LAB
using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Probe=KernAid.Maintenance.IntegrityCheck.Probe;
using Finding=KernAid.Maintenance.IntegrityCheck.Finding;

namespace KernAid.Maintenance
{
    internal static class TrialKey {internal const string Modulus="";}

    internal static class IntegrityAuthorityTests
    {
        static void Require(bool ok){if(!ok)throw new Exception("Integrity lab authorization contract");}
        static void Denied(Action operation)
        {
            try{operation();}catch(Refusal){return;}
            throw new Exception("Unsafe lab authorization accepted");
        }
        static readonly string Wim="45d0a6aa3901230affd7e931c00b6d2251e5541841ae0990b7c42fdfa14d301e";
        static byte[] Sign(RSA key,string packet)
        {
            return key.SignData(Encoding.UTF8.GetBytes(packet),HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
        }
        public static void Main()
        {
            IntegrityCheckTests.Run();
            Require(IntegrityAuthority.ExactArguments(Probe.ProtectedFiles,"-")=="/scannow");
            foreach(string drive in new[]{"D","E","F","Z"})Require(
                IntegrityAuthority.ExactArguments(Probe.ComponentStore,drive)==
                @"/English /Online /Cleanup-Image /RestoreHealth /Source:WIM:"+drive+@":\sources\install.wim:1 /LimitAccess /NoRestart");
            foreach(string drive in new[]{"",null,"-","C","a","F:","F\\","F\n","F /Remove","\\\\host\\share"})
                Denied(()=>IntegrityAuthority.ExactArguments(Probe.ComponentStore,drive));
            Denied(()=>IntegrityAuthority.ExactArguments(Probe.ProtectedFiles,"E"));
            Denied(()=>IntegrityAuthority.ExactArguments((Probe)2,"E"));
            Require(IntegrityAuthority.Classify(0,Finding.Unknown)=="Applied");
            Require(IntegrityAuthority.Classify(3010,Finding.Unknown)=="RestartRequired");
            Require(IntegrityAuthority.Classify(1,Finding.Healthy)=="RecoveryRequired");
            Require(IntegrityAuthority.Classify(0,Finding.Interrupted)=="Interrupted");
            var now=DateTime.UtcNow.Ticks;
            var fields=new[]{"KernAid.Integrity.Lab.v1","Scannow","ProtectedFiles",Guid.NewGuid().ToString("N"),
                Guid.NewGuid().ToString("N"),new string('a',64),new string('b',64),"-","-",
                now.ToString(CultureInfo.InvariantCulture),"BootVerified+RecoveryVerified",new string('d',64)};
            using(var key=new RSACng(3072)){
                var modulus=key.ExportParameters(false).Modulus;
                var packet=String.Join("|",fields);
                var signature=Sign(key,packet);
                Require(IntegrityAuthority.Parse(packet,signature,modulus,now)[1]=="Scannow");
                Denied(()=>IntegrityAuthority.Parse(packet+" ",signature,modulus,now));
                Denied(()=>IntegrityAuthority.Parse(packet,signature,modulus,now+TimeSpan.FromMinutes(11).Ticks));
                Denied(()=>IntegrityAuthority.Parse(packet,signature,modulus,now-TimeSpan.FromSeconds(31).Ticks));
                Denied(()=>IntegrityAuthority.Parse(packet,new byte[384],modulus,now));
                Denied(()=>IntegrityAuthority.Parse(packet,new byte[0],modulus,now));
                var invalid=new[]{"wrong","Scannow /x","ComponentStore",Guid.Empty.ToString("N"),"bad",new string('0',64),
                    "no-restore","E",Wim,"never","RestoreDrill","bad chat digest"};
                for(int i=0;i<fields.Length;i++){
                    var bad=(string[])fields.Clone();
                    bad[i]=invalid[i];
                    string forged=String.Join("|",bad);
                    Denied(()=>IntegrityAuthority.Parse(forged,Sign(key,forged),modulus,now));
                }
                fields[1]="RestoreHealth";fields[2]="ComponentStore";fields[7]="F";fields[8]=Wim;
                packet=String.Join("|",fields);
                Require(IntegrityAuthority.Parse(packet,Sign(key,packet),modulus,now)[7]=="F");
                fields[1]="Resume";
                packet=String.Join("|",fields);
                Require(IntegrityAuthority.Parse(packet,Sign(key,packet),modulus,now)[1]=="Resume");
                fields[8]=new string('f',64);
                packet=String.Join("|",fields);
                Denied(()=>IntegrityAuthority.Parse(packet,Sign(key,packet),modulus,now));
            }
            Console.WriteLine("PASS closed repair arguments, RSA plan constraints, source, timeout and restart handling");
        }
    }
}
#endif
