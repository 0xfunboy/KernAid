// Build and run only with Test-Integrity.ps1. No credential or network.
#if KERNAID_INTEGRITY_INTENT && KERNAID_INTEGRITY_TESTS
using System;
using System.IO;
using System.Text;
using System.Linq;

namespace KernAid.Portable
{
    internal static class IntegrityChatTests
    {
        static void Require(bool ok,[System.Runtime.CompilerServices.CallerLineNumber]int line=0){if(!ok)throw new InvalidOperationException("Chat intent or advisory contract line "+line);}
        static void ValidateProvider(string answer,string finish,string role,bool toolCall,bool acceptable)
        {
            var message=new {role=role,content=answer,tool_calls=toolCall?new string[]{"invalid"}:null};
            var response=Wire.Json().Serialize(new {choices=new[]{new {message=message,finish_reason=finish}}});
            int sent=0,observed=0;
            bool valid=false;
            try{
                var text=Model.Execute(new Model.Gate(()=>0),attempt=>{
                    sent++;
                    attempt.Status=200;
                    // NUL cannot represent a valid credential. No actual
                    // profile, authorization header or HTTP request is used.
                    return Model.ParseResponse(response,"\0");
                },System.Threading.CancellationToken.None,trace=>{
                    if(trace.Status==200 && trace.Attempt==1)observed++;
                });
                valid=IntegrityChat.ValidateAdvice(text)=="confirm_damage,local_source";
            }catch(ModelException){}catch(InvalidDataException){}
            Require(valid==acceptable && sent==1 && observed==1);
        }
        internal static void Main()
        {
            foreach(var pair in new[]{
                new[]{"Ripara i file di sistema con SFC.","ProtectedFiles"},
                new[]{"Con SFC, correggi i file protetti.","ProtectedFiles"},
                new[]{"Verifica e ripristina i file di sistema tramite SFC, grazie!","ProtectedFiles"},
                new[]{"Utilizza SFC per riparare i file di sistema di Windows.","ProtectedFiles"},
                new[]{"Usa DISM per correggere l’archivio dei componenti di Windows.","ComponentStore"},
                new[]{"Con DISM ripristina l'archivio componenti.","ComponentStore"},
                new[]{"Per favore, ripristina i file protetti di Windows con SFC.","ProtectedFiles"},
                new[]{"Ripara l'archivio componenti di Windows con DISM.","ComponentStore"},
                new[]{"Ripristina l’archivio dei componenti con DISM.","ComponentStore"}}){
                var order=new WorkOrder(pair[0],WorkMode.Automatic,"",false);
                var target=BenchPolicy.IntegrityScope(order);
                Require(target.ToString()==pair[1]);
                foreach(var mode in new[]{WorkMode.Assisted,WorkMode.Diagnosis})
                    Require(BenchPolicy.IntegrityScope(new WorkOrder(pair[0],mode,"",false))==BenchPolicy.IntegritySubject.Unspecified);
                foreach(var state in new[]{"Damaged","Healthy","Unrepairable"}){
                    var payload=IntegrityChat.Consultation(pair[0],state);
                    var doc=Wire.Json().Deserialize<System.Collections.Generic.Dictionary<string,object>>(payload);
                    Require((string)doc["question"]==pair[0] && doc.Count==5);
                    Require(payload.Contains("."+state.ToLowerInvariant()+"=1") && !payload.Contains("VHDX") &&
                        !payload.Contains("Sha256") && !payload.Contains("\\\\") && !payload.Contains("CaseId") &&
                        !payload.Contains("Work.vhdx"));
                    var body=Encoding.UTF8.GetString(Model.Body(payload));
                    Require(body.Contains(Model.Name) && body.Contains("checks") && !body.Contains("Gemrouter.private"));
                }
            }
            foreach(string text in new[]{"", "Risolvi.", "Puoi riparare i file di sistema con SFC?",
                "Ripara i file di sistema con SFC e DISM.","Non riparare i file di sistema con SFC.",
                "Copia i file e poi ripara i file di sistema con SFC.", "Ripara i file di sistema con SFC. Poi riavvia.",
                "Ripara i file di sistema con SFC /scannow.", "Ripara l'archivio componenti con DISM da C:\\."}){
                var order=new WorkOrder(text,WorkMode.Automatic,"",false);
                Require(BenchPolicy.IntegrityScope(order)==BenchPolicy.IntegritySubject.Unspecified);
                try{IntegrityChat.Consultation(text,"Damaged");}catch(InvalidDataException){continue;}
                throw new InvalidOperationException("Unbounded prompt");
            }
            Require(IntegrityChat.ValidateAdvice("{\"checks\":[\"boot_proof\"]}")=="boot_proof");
            Require(IntegrityChat.ValidateAdvice(" { \"checks\": [\"confirm_damage\", \"repeat_after_boot\"] } ")=="confirm_damage,repeat_after_boot");
            foreach(string answer in new[]{null,"","{\"checks\":[]}","{\"checks\":[\"scannow\"]}",
                "{\"checks\":[\"confirm_damage\"],\"checks\":[\"boot_proof\"]}","{\"checks\":[\"boot_proof\",\"boot_proof\"]}",
                "{\"checks\":[\"confirm_damage\"],\"command\":\"run\"}","{\"checks\":[\"boot_proof\"]} more"}){
                try{IntegrityChat.ValidateAdvice(answer);}catch(InvalidDataException){continue;}
                throw new InvalidOperationException("Improper model output accepted");
            }
            const string complete="{\"checks\":[\"confirm_damage\",\"local_source\"]}";
            ValidateProvider(complete,"stop","assistant",false,true);
            ValidateProvider(complete,"length","assistant",false,false);
            ValidateProvider(complete,"stop","assistant",true,false);
            ValidateProvider(complete,"stop","user",false,false);
            ValidateProvider("{\"checks\":[\"confirm_damage\"","stop","assistant",false,false);
            ValidateProvider("","stop","assistant",false,false);
            ValidateProvider("{\"tools\":[\"restart\"]}","stop","assistant",false,false);
            Console.WriteLine("PASS synthetic GemRouter response envelope, missing content, partial answer, role and tool call refusal");
            Console.WriteLine("PASS app intent, both scopes, diagnosis and compound refusals, aggregate-only request, closed model response");
        }
    }
}
#endif
