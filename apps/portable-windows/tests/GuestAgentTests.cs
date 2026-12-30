using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Threading;

namespace KernAid.Portable
{
    // Compiled exclusively into QA programs. The packaged provider reads
    // its usual private profile inside the test AppDomain. No environment
    // credentials, paths, observations or messages come from the host.
    public sealed class GuestAgentTests : MarshalByRefObject
    {
        static string Folder()
        {
            string here=typeof(GuestAgentTests).Assembly.Location;
            string root=Path.GetPathRoot(here);
            if(!GuestFaultTests.IsLab() || !String.Equals(here,Path.Combine(root,"QA","GuestNetworkTests.exe"),
                StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException();
            return Path.Combine(root,"App");
        }

        internal static int Run()
        {
            string app=Folder();
            var domain=AppDomain.CreateDomain("KernAidGuestCases",null,new AppDomainSetup {
                ApplicationBase=app,DisallowCodeDownload=true,DisallowBindingRedirects=true });
            try {
                var test=(GuestAgentTests)domain.CreateInstanceFromAndUnwrap(
                    typeof(GuestAgentTests).Assembly.Location,typeof(GuestAgentTests).FullName);
                return test.Live();
            } finally {AppDomain.Unload(domain);}
        }

        public int Live()
        {
            string app=Folder();
            if(!String.Equals(app,AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'),StringComparison.OrdinalIgnoreCase))return 81;
            var product=Assembly.LoadFrom(Path.Combine(app,"KernAid.exe"));
            var model=product.GetType("KernAid.Portable.Model",true);
            if(!(bool)model.GetMethod("Configured").Invoke(null,null))return 82;
            var complete=model.GetMethod("Complete");
            ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
            using(var limit=new CancellationTokenSource(105000)) {
                int scenario=-1;
                try {
                    return Cases((request,token)=>{
                        try { return (string)complete.Invoke(null,new object[]{request,null,token,null}); }
                        catch(TargetInvocationException) {
                            token.ThrowIfCancellationRequested();
                            throw new ModelException("Richiesta sintetica non riuscita.");
                        }
                    },limit.Token,index=>scenario=index);
                } catch(OperationCanceledException){return scenario<0 ? 83 : 93+scenario;}
            }
        }

        internal static int Cases(Func<string,CancellationToken,string> ask,CancellationToken token,Action<int> onCase=null)
        {
            string[] questions={"Devi aggiornare tutti i driver dell'OS","Il PC rallenta mentre lavoro. Come posso isolare il problema?",
                "Ethernet non rispondeva. Ho ricollegato il cavo. Cosa resta da verificare?"};
            string[] topics={"drivers","performance","network"};
            for(int i=0;i<topics.Length;i++) {
                if(onCase!=null)onCase(i);
                token.ThrowIfCancellationRequested();
                int calls=0;
                int accepted=0;
                var work=new WorkOrder(questions[i],WorkMode.Automatic,"",false);
                Func<string,bool> unexpectedPreview=prompt=>{throw new InvalidOperationException("Unexpected consent dialog");};
                if(!work.Review(work.Question,unexpectedPreview,Sharing.Automatic))return 97;
                var fake=new Agent { Investigation=true,Team=true,Collect=AgentTests.Fake,CurrentQuestionOnly=true,
                    Approve=input=>!input.Contains("PRIVATE_LOCAL_INVENTORY") && work.Review(input,unexpectedPreview,Sharing.Automatic),
                    Ask=(input,stop)=>{
                        if(input.Contains("PRIVATE_LOCAL_INVENTORY") || Interlocked.Increment(ref calls)>6)
                            throw new InvalidOperationException();
                        string response=ask(input,stop);
                        Interlocked.Increment(ref accepted);
                        return response;
                    }};
                CaseFile prior=null;
                if(i==1)fake.Collect=(id,online,cancel)=>id=="performance" ? PerformanceDiagnosis.Summarize(
                    3750,new[]{93,96,98,97,96},new[]{52,53,52,54,51},true) : AgentTests.Fake(id,online,cancel);
                if(i==2) {
                    var offline=new Agent { Collect=(id,online,cancel)=>id=="network" ?
                        new Evidence("network","warning","","","interfaces=2 up=0 addressed=0 gateway=0 dns=0 configured=0 unknown=0") :
                        AgentTests.Fake(id,online,cancel) };
                    prior=offline.Run("Il PC non si connette a Internet",null,token);
                }
                var sample=fake.Run(questions[i],prior,token);
                if(accepted==0)return 84+i;
                // Preserve stage codes without copying model content to the host.
                if(!sample.Consulted || sample.Citations.Length==0)return 87+i;
                if(sample.Topic!=topics[i])return 101+i;
                if(sample.Verified || sample.Functional)return 104+i;
                if(sample.Find("driver_online")!=null || sample.Find("web")!=null)return 107+i;
                if(sample.Reply.Contains("PRIVATE_LOCAL_INVENTORY"))return 110+i;
                if(i==0 && !sample.Citations.Any(c=>c.StartsWith("devices.",StringComparison.Ordinal)))return 90;
                if(i==1 && !sample.Citations.Any(c=>c.StartsWith("performance.cpu_",StringComparison.Ordinal)))return 91;
                if(i==2 && (sample.CaseId!=prior.CaseId || !sample.Difference.Contains("0 → 1") ||
                    !sample.Citations.Any(c=>c.StartsWith("network.",StringComparison.Ordinal))))return 92;
            }
            return 0;
        }
    }
}
