#if KERNAID_INTEGRITY_PRIVATE && KERNAID_INTEGRITY_TESTS
using System;
using System.IO;
using System.Text;
using System.Security.Cryptography;
using KernAid.Portable;
using KernAid.Maintenance;

namespace KernAid.Tests
{
    internal static class ControllerTests
    {
        static int count;
        static void Assert(bool value){if(!value)throw new Exception("Test "+(count+1));count++;}
        static void Reject(Action action){try{action();}catch{count++;return;}throw new Exception("Not rejected "+(count+1));}
        static string Hash(char c){return new string(c,64);}
        const string Wim="45d0a6aa3901230affd7e931c00b6d2251e5541841ae0990b7c42fdfa14d301e";
        static string Id(){return Guid.NewGuid().ToString("N");}
        [STAThread] public static int Main()
        {
            using(var rsa=new RSACng(3072)){
                var modulus=rsa.ExportParameters(false).Modulus;
                Func<string,byte[]> sign=(s)=>rsa.SignData(Encoding.UTF8.GetBytes(s),HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
                var now=DateTime.UtcNow.Ticks;
                foreach(var sfc in new[]{true,false}){
                    var desk=new Desktop();
                    try{
                        string question=sfc?"Ripara i file di sistema con SFC.":"Ripara l'archivio componenti di Windows con DISM.";
                        string target=sfc?"ProtectedFiles":"ComponentStore";
                        var order=desk.ControlledSubmit(question,false);
                        Assert(order!=null && order.Target==target && order.Request==question);
                        Assert(desk.ControlledSubmit(question,false)==null);
                        string[] open={"KernAid.Integrity.Open.v2",Id(),Id(),Id(),Hash('a'),Hash('b'),now.ToString(),Hash('e'),Hash('f'),"Local",Convert.ToBase64String(Encoding.UTF8.GetBytes(question)),sfc?"-":"E"};
                        string wire=String.Join("|",open);
                        string envelope=Convert.ToBase64String(Encoding.UTF8.GetBytes(wire))+"."+Convert.ToBase64String(sign(wire));
                        var decoded=ControllerChat.Verify(envelope,modulus);
                        ControllerChat.Open(decoded,open[1],open[7],open[8],now);
                        Assert(String.Join("|",decoded)==wire);
                        Reject(()=>ControllerChat.Verify(envelope,Convert.FromBase64String(ControllerPin.Modulus)));
                        Reject(()=>ControllerChat.Open(decoded,Id(),open[7],open[8],now));
                        Reject(()=>ControllerChat.Open(decoded,open[1],open[7],open[8],now+TimeSpan.FromMinutes(3).Ticks));
                        string[] review={"KernAid.Integrity.Review.v2",sfc?"Scannow":"RestoreHealth",target,open[2],open[3],open[4],open[5],open[11],sfc?"-":Wim,now.ToString(),"BootVerified+RecoveryVerified",order.RequestHash,open[1],open[7],open[8],Hash('c'),"Damaged"};
                        Assert(order.Review(review,decoded,now));
                        foreach(var idx in new[]{0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}){
                            string[] changed=(string[])review.Clone();changed[idx]="";
                            Reject(()=>order.Review(changed,decoded,now));
                        }
                        review[16]="Healthy";Assert(!order.Review(review,decoded,now));
                        review[16]="Unrepairable";Assert(!order.Review(review,decoded,now));
                        review[0]="KernAid.Integrity.Portable.v2";
                        Action parse=()=>{string p=String.Join("|",review);IntegrityAuthority.Parse(p,sign(p),modulus,now);};
                        Reject(parse);review[16]="Healthy";Reject(parse);
                        review[16]="Damaged";parse();
                        string packet=String.Join("|",review);
                        Reject(()=>IntegrityAuthority.Parse(packet,sign(packet+" "),modulus,now));
                        Reject(()=>IntegrityAuthority.Parse(packet,sign(packet),modulus,now+TimeSpan.FromSeconds(61).Ticks));
                        review[1]="Resume";Reject(parse);review[16]="PostBoot";parse();
                        var cmd=IntegrityAuthority.ExactArguments(sfc?IntegrityCheck.Probe.ProtectedFiles:IntegrityCheck.Probe.ComponentStore,open[11]);
                        Assert(sfc?cmd=="/scannow":cmd.EndsWith(@" /Source:WIM:E:\sources\install.wim:1 /LimitAccess /NoRestart"));
                        string[] result={"KernAid.Integrity.Outcome.v2",open[1],open[2],DateTime.UtcNow.Ticks.ToString(),"AwaitingColdBoot","Damaged"};
                        Reject(()=>ControllerChat.Receipt(result,decoded,false));
                        desk.ControlledResult(order,ControllerChat.Receipt(result,decoded,true));
                    }finally{desk.MainWindow.Close();}
                }
                foreach(var bad in new[]{"","Controlla i file di sistema con SFC.","Ripara con SFC e DISM.","Non riparare i file di sistema.","Ripara i file di sistema con SFC. Cancella tutto."}){
                    var desk=new Desktop();
                    try{Assert(desk.ControlledSubmit(bad,false)==null);}finally{desk.MainWindow.Close();}
                }
            }
            Console.WriteLine("PASS controlled integrity "+count+" checks");
            return 0;
        }
    }
}
#endif
