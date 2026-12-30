// Unprivileged app-side scope classification. No collectors or provider.
// The signed plan and a fresh guest probe are separate prerequisites.
#if KERNAID_INTEGRITY_INTENT
using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace KernAid.Portable
{
    internal static class IntegrityChat
    {
        static BenchPolicy.IntegritySubject Scope(string request)
        {
            if(String.IsNullOrEmpty(request) || request.Length>240 || !Regex.IsMatch(request,@"\A[A-Za-z’' ,.!]+\z"))
                throw new InvalidDataException();
            var order=new WorkOrder(request,WorkMode.Automatic,"",false);
            var item=new CaseFile{Question=order.Question,Mode=order.Mode,Topic=order.Topics[0]};
            var subject=BenchPolicy.IntegrityScope(order);
            if(request!=order.Question || !item.SystemIntegrity || BenchPolicy.MayProbe(order) ||
                subject==BenchPolicy.IntegritySubject.Unspecified)throw new InvalidDataException();
            return subject;
        }
        internal static string Consultation(string request,string state)
        {
            var subject=Scope(request);
            if(state!="Damaged" && state!="Healthy" && state!="Unrepairable")throw new InvalidDataException();
            bool sfc=subject==BenchPolicy.IntegritySubject.ProtectedFiles;
            string fact=(sfc?"sfc":"dism")+"."+state.ToLowerInvariant()+"=1";
            // Bounded synthetic questions only. Never include a path, journal,
            // host or guest identifier, full transcript or unrestricted text.
            return Wire.Json().Serialize(new {
                topic="generic",
                question=request,
                available=new string[0],
                observations=new[]{new {id=sfc?"sfc":"dism",facts=new[]{fact}}},
                checks=new[]{
                    new {id="boot_proof",fact=fact,check="Verificare il ripristino e l’avvio della copia prima di una modifica."},
                    new {id="confirm_damage",fact=fact,check="Confermare il danno con un nuovo controllo locale prima di intervenire."},
                    new {id="local_source",fact=fact,check=sfc?"Verificare la disponibilità dei componenti locali di Windows.":"Confrontare edizione, build e lingua della sorgente locale."},
                    new {id="repeat_after_boot",fact=fact,check="Ripetere il controllo al primo avvio successivo."}
                }
            });
        }
        internal static string ValidateAdvice(string answer)
        {
            const string id=@"(boot_proof|confirm_damage|local_source|repeat_after_boot)";
            if(answer==null || answer.Length>512)throw new InvalidDataException();
            var match=Regex.Match(answer,@"\A\s*\{\s*""checks""\s*:\s*\[\s*"""+id+@"""(?:\s*,\s*"""+id+@""")?\s*\]\s*\}\s*\z");
            if(!match.Success || match.Groups[1].Value==match.Groups[2].Value)throw new InvalidDataException();
            return match.Groups[1].Value+(match.Groups[2].Success?","+match.Groups[2].Value:"");
        }
        static string Advisor(string request,string state)
        {
            var input=Consultation(request,state);
            const string path=@"D:\ailab\KernAid-Windows-P91\Privata\Gemrouter.private";
            for(DirectoryInfo dir=new FileInfo(path).Directory;dir!=null;dir=dir.Parent)
                if((dir.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException();
            if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException();
            using(var profile=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
                if(profile.Length<1 || profile.Length>4096)throw new InvalidDataException();
                Model.ReadPortableProfile(profile);
            }
            Model.Trace last=null;
            using(var clock=new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(110))){
                string advice=ValidateAdvice(Model.Complete(input,null,clock.Token,t=>last=t));
                if(last==null || last.Status!=200 || last.ElapsedMs<0 || last.Attempt<1 || last.Attempt>2)
                    throw new InvalidDataException();
                return String.Format(System.Globalization.CultureInfo.InvariantCulture,
                    "|200|{0}|{1}|{2}",last.Attempt,last.ElapsedMs,advice);
            }
        }
        public static int Main(string[] args)
        {
            try{
                if((args.Length!=0 && (args.Length!=2 || args[0]!="--gemrouter")) || !Console.IsInputRedirected || !Console.IsOutputRedirected ||
                    new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))return 2;
                string request;
                using(var reader=new StreamReader(Console.OpenStandardInput(),new UTF8Encoding(false,true),false)){
                    var buffer=new char[241];
                    int count=reader.ReadBlock(buffer,0,buffer.Length);
                    if(count==0 || count>240)return 3;
                    request=new string(buffer,0,count);
                }
                var subject=Scope(request);
                using(var hash=SHA256.Create()){
                    string digest=BitConverter.ToString(hash.ComputeHash(Encoding.UTF8.GetBytes(request))).Replace("-","").ToLowerInvariant();
                    string consult=args.Length==0?"":Advisor(request,args[1]);
                    Console.Write("KernAid.Integrity.Intent.v1|"+subject+"|"+digest+consult);
                }
                return 0;
            }catch{return 6;}
        }
    }
}
#endif
