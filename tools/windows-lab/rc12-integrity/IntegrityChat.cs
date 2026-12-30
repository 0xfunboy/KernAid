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
        internal static string Consultation(string request,string state){return IntegrityAdvice.Consultation(request,state);}
        internal static string ValidateAdvice(string answer){return IntegrityAdvice.ValidateAdvice(answer);}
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
                var subject=IntegrityAdvice.Scope(request);
                using(var hash=SHA256.Create()){
                    string digest=BitConverter.ToString(hash.ComputeHash(Encoding.UTF8.GetBytes(request))).Replace("-","").ToLowerInvariant();
                    string consult=args.Length==0?"":IntegrityAdvice.Advisor(request,args[1]);
                    Console.Write("KernAid.Integrity.Intent.v1|"+subject+"|"+digest+consult);
                }
                return 0;
            }catch{return 6;}
        }
    }
}
#endif
