using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;

namespace KernAid.Portable
{
    internal static class WorkProposalTests
    {
        static void Check(bool condition,string label)
        {
            if(!condition)throw new InvalidOperationException("Work proposal · "+label);
        }

        static void Reject(Action action,string label)
        {
            try {action();}
            catch(FormatException) {return;}
            throw new InvalidOperationException("Proposal unexpectedly accepted · "+label);
        }

        static string Json(string kind,string[] topics,string[] types=null,string app="",string question="")
        {
            return Wire.Json().Serialize(new {topics=topics,copy=kind,extensions=types??new string[0],
                application=app,clarification=question});
        }

        static void CombinedSymptoms()
        {
            const string text="La stampante non stampa e la ricerca di Windows non funziona. Controlla entrambi i problemi.";
            var mode=WorkMode.Automatic;
            string[] expected={"print","performance"};
            string valid=Json("none",expected);
            string fence=new string((char)96,3);
            string wrapped=fence+"json\r\n"+valid+"\r\n"+fence;
            foreach(var content in new[]{valid,wrapped,"~~~JSON\n"+valid+"\n~~~",fence+"\n"+valid+"\n"+fence,
                Json("none",new[]{"print"}),Json("none",expected.Reverse().ToArray())}) {
                var response=Wire.Json().Serialize(new { choices=new[] { new {
                    finish_reason="stop",message=new { role="assistant",content=content } } } });
                var order=new WorkOrder(text,mode,"",false);
                order.Adopt(WorkProposal.Parse(Model.ParseResponse(response,"SENTINEL")));
                Check(order.Topics.OrderBy(t=>t).SequenceEqual(expected.OrderBy(t=>t)) &&
                    !order.Backup && !order.Limited && !ServicePair.Requested(order.Question) &&
                    !Execution.RepairIntent(order.Question,"resume_spooler") &&
                    !Execution.RepairIntent(order.Question,"resume_search"),"local symptoms preserved without permission");
            }
            var local=new WorkOrder(text,mode,"",false);
            foreach(var bad in new[]{"Proposta\n"+wrapped,wrapped+"\nOk",wrapped+"\n"+wrapped,
                wrapped.Replace("json","javascript"),wrapped.Replace("\n"+fence,"\n~~~"),
                fence+"json\n"+wrapped+"\n"+fence,valid+"\n"+valid,wrapped.PadLeft(6001),
                valid.Replace("performance","search"),valid.Replace("print","spooler"),
                valid.Replace("\"application\":\"\"","\"application\":\"Windows Search\""),
                valid.Replace("\"clarification\":\"\"","\"clarification\":null"),
                valid.Replace("\"copy\":","\"copy\":\"folder\",\"copy\":"),
                valid.Replace("\"copy\":","\"\\u0063opy\":\"folder\",\"copy\":"),
                valid.Replace("\"copy\":","copy:"),valid.Replace("\"","'"),
                valid.Replace("\"copy\":","\"command\":\"run\",\"copy\":"),
                Json("none",new[]{"macos"}),Json("none",new[]{"linux"})}) {
                Reject(()=>local.Adopt(WorkProposal.Parse(bad)),"invalid format or replaced Windows scopes");
                Check(local.Proposal==null && local.Topics.SequenceEqual(expected) &&
                    !local.Backup && !local.Limited,"invalid plans leave local diagnosis intact");
            }
            Console.WriteLine("PASS compound planning, strict JSON and single fence, Windows scope retention, no action grant");
        }

        internal static void Run()
        {
            CombinedSymptoms();
            var data=new[]{"data"};
            var sound=new[]{"audio"};
            var pdf=new[]{"pdf"};
            string raw=Json("extensions",data,pdf);
            var files=WorkProposal.Parse(raw);
            var app=WorkProposal.Parse(Json("application",data,null,"Thunderbird"));
            var missing=WorkProposal.Parse(Json("application",data,null,"","Quale applicazione?"));
            var clarify=WorkProposal.Parse(Json("clarify",data,null,"","Quali file vuoi conservare?"));
            var folder=WorkProposal.Parse(Json("folder",data));
            var diagnosis=WorkProposal.Parse(Json("none",sound));
            Check(files.IsCopy && files.Extensions.SequenceEqual(new[]{".pdf"}) &&
                app.Application=="Thunderbird" && app.Extensions.Length==0 &&
                missing.Application=="" && missing.Clarification.Length>0 && clarify.IsCopy &&
                folder.IsCopy && folder.Extensions.Length==0 && !diagnosis.IsCopy,"typed plans");
            string[] limit=Enumerable.Range(0,96).Select(i=>"x"+i).ToArray();
            Check(WorkProposal.Parse(Json("extensions",data,limit)).Extensions.Length==96 &&
                WorkProposal.ExtensionsFromText(".PDF, docx; JPG\nheic").SequenceEqual(new[]{".pdf",".docx",".jpg",".heic"}),
                "model limits and editable literal extensions");
            foreach(var bad in new[]{"","*.pdf",".pdf","doc/x","..","pdf exe","PDF","a-b",new string('a',17)})
                Reject(()=>WorkProposal.Parse(Json("extensions",data,new[]{bad})),"unsafe model extension");
            foreach(var input in new[]{"",".","*.txt","pdf .PDF",@"..\x","doc/x",new string('x',33)})
                Reject(()=>WorkProposal.ExtensionsFromText(input),"unsafe selected extension");
            foreach(var malformed in new[]{
                null,"","[]","{}",new string('x',6001),raw.Substring(0,raw.Length-1),
                Json("none",new string[0]),Json("none",new[]{"audio","audio"}),Json("none",new[]{"shell"}),
                Json("none",new[]{"audio","drivers","storage","network","performance"}),
                Json("none",new[]{"linux","audio"}),Json("folder",new[]{"data","macos"}),
                Json("extensions",new[]{"audio","data"},pdf),Json("extensions",data),
                Json("extensions",data,new[]{"pdf","pdf"}),Json("extensions",data,limit.Concat(new[]{"extra"}).ToArray()),
                Json("folder",data,pdf),Json("application",data,pdf,"Thunderbird"),Json("none",sound,null,"App"),
                Json("clarify",data),Json("launch",data),Json("application",data,null,@"C:\file"),
                Json("application",data,null,"editor.exe"),Json("application",data,null,new string('X',91)),
                Json("clarify",data,null,"","https://example.invalid"),Json("clarify",data,null,"",@"D:\Dati"),
                Json("clarify",data,null,"","PowerShell"),Json("clarify",data,null,"",new string('x',401))
            })Reject(()=>WorkProposal.Parse(malformed),"invalid fields, sizes, topics or privileges");
            foreach(var extra in new[]{"path","approved","command","tools","previous","observations","completed"})
                Reject(()=>WorkProposal.Parse(raw.Substring(0,raw.Length-1)+",\""+extra+"\":true}"),"unexpected field "+extra);
            Console.WriteLine("PASS proposal schema, typed copy, literal extensions and rejected actions, paths and context");

            var mode=WorkMode.Automatic;
            var local=new WorkOrder("Salvatemi tutti i PDF e poi risolvete il problema",mode,"audio",false);
            Reject(()=>local.Adopt(diagnosis),"lost explicit backup");
            Check(local.Backup && local.Proposal==null,"refusal preserved local prerequisite");
            local.Adopt(files);
            Check(local.Backup && local.Topics.SequenceEqual(new[]{"data","audio"}),"retain previous symptom");
            var unknown=new WorkOrder(local.Question,mode,"",false);
            unknown.Adopt(files);
            Check(unknown.Topics.SequenceEqual(new[]{"data","generic"}),"do not close an unspecified repair as a copy");
            foreach(var pair in new[]{new[]{"lo scanner","print"},new[]{"il Wi-Fi","network"},new[]{"l’audio","audio"}}) {
                var combined=new WorkOrder("Salvate i PDF e poi sistemate "+pair[0],mode,"",false);
                combined.Adopt(files);
                Check(combined.Topics.SequenceEqual(new[]{"data",pair[1]}),"planner omission loses a required check");
            }
            var selected=new WorkOrder("Nessun audio",mode,"",true);
            Reject(()=>selected.Adopt(diagnosis),"lost operator backup selection");
            Reject(()=>selected.Adopt(WorkProposal.Parse(Json("none",new[]{"linux"}))),"advice removed backup");
            var program=new WorkOrder("Salva i dati del programma",mode,"",false);
            Reject(()=>program.Adopt(files),"program backup narrowed to file extensions");
            Reject(()=>program.Adopt(folder),"program backup narrowed to a folder");
            program.Adopt(missing);
            Check(program.Backup && program.ApplicationBackup && program.Proposal==missing,"unknown application needs clarification");
            foreach(var guess in new[]{"","Contabilità 2030","programma"}) {
                var uncertain=new WorkOrder("Backup del programma, non so il nome",mode,"",false);
                uncertain.Adopt(WorkProposal.Parse(Json("application",data,null,guess)));
                Check(uncertain.ApplicationBackup && uncertain.Proposal.Application=="" && uncertain.Proposal.Clarification!="",
                    "empty or ungrounded application label forces a local choice");
            }
            var retry=new WorkOrder("Verifica l’audio",mode,"",false,"audio");
            var advisory=new WorkOrder("Problema su macOS",mode,"",false);
            Reject(()=>retry.Adopt(files),"recheck gained a copy");
            Reject(()=>advisory.Adopt(files),"advice gained a copy");
            var mixed=new WorkOrder("La rete non funziona",mode,"",false);
            mixed.Adopt(WorkProposal.Parse(Json("none",new[]{"audio","storage","drivers","performance"})));
            Check(mixed.Limited && mixed.Topics.Length==WorkOrder.Limit,"merged topics cannot silently exceed the limit");
            foreach(var proposed in new[]{new[]{"updates"},new[]{"drivers","updates"}}) {
                var lookup=new WorkOrder("Verifica i driver installati e cerca aggiornamenti compatibili.",mode,"",false);
                lookup.Adopt(WorkProposal.Parse(Json("none",proposed)));
                Check(lookup.Topics.SequenceEqual(new[]{"drivers"}) && lookup.Proposal.Topics.SequenceEqual(lookup.Topics),
                    "planner cannot expand a driver search to system updates");
            }
            var both=new WorkOrder("Aggiorna i driver e controlla Windows Update.",mode,"",false);
            both.Adopt(WorkProposal.Parse(Json("none",new[]{"drivers"})));
            Check(both.Topics.SequenceEqual(new[]{"drivers","updates"}),"retain explicit system update request");
            var backup=new WorkOrder("Salva i PDF, verifica i driver e cerca aggiornamenti.",mode,"",false);
            backup.Adopt(WorkProposal.Parse(Json("extensions",new[]{"data","updates","network"},pdf)));
            Check(backup.Backup && backup.Proposal.Extensions.SequenceEqual(new[]{".pdf"}) &&
                backup.Topics.SequenceEqual(new[]{"data","drivers","network"}),"preserve copies and independent scopes");
            Console.WriteLine("PASS proposal adoption, contextual symptom, copy and application prerequisites, repeat and advisory isolation");
        }

        // Explicit live test only. Fixed synthetic questions, no machine evidence,
        // previous case, filesystem selection or execution of the returned proposal.
        internal static int Live()
        {
            string key;
            try {
                var file=new FileInfo(Environment.GetEnvironmentVariable("KERNAID_PRIVATE_GEMROUTER_KEY_FILE"));
                if(!file.Exists || file.Length<1 || file.Length>4096 ||
                   (file.Attributes&FileAttributes.ReparsePoint)!=0)throw new IOException();
                using(var input=file.OpenRead())key=Wire.Read(input,4096).Trim();
                if(key.Length==0)throw new IOException();
            } catch {
                Console.WriteLine("FAIL planner external test profile unavailable");
                return 90;
            }
            string[] questions={
                "Salvatemi tutti i PDF e poi sistemate l’audio. Il PC non emette suoni.",
                "Fai un backup coerente dei dati della mia applicazione. Non ricordo il nome del programma.",
                "Mi serve il backup completo dei dati dell’applicazione Thunderbird.",
                "Il PC non si connette a Internet tramite Wi-Fi. Controlla la rete."
            };
            Func<WorkProposal,bool>[] valid={
                p=>p.Kind=="extensions" && p.Extensions.SequenceEqual(new[]{".pdf"}) && p.Topics.Contains("audio"),
                p=>p.Kind=="application" && p.Application=="" && !String.IsNullOrWhiteSpace(p.Clarification),
                p=>p.Kind=="application" && new[]{"Thunderbird","Mozilla Thunderbird"}.Contains(p.Application,StringComparer.OrdinalIgnoreCase),
                p=>p.Kind=="none" && p.Topics.Contains("network") && !p.Topics.Contains("data")
            };
            using(var total=new CancellationTokenSource(TimeSpan.FromMinutes(4))) {
                int outcome=0;
                for(int i=0;i<questions.Length;i++)using(var stop=CancellationTokenSource.CreateLinkedTokenSource(total.Token)) {
                    stop.CancelAfter(TimeSpan.FromSeconds(110));
                    var elapsed=Stopwatch.StartNew();
                    string label="planner case "+(i+1);
                    try {
                        string response=Model.PlanWork(questions[i],key,stop.Token,t=>
                            Console.WriteLine(label+" HTTP "+t.Status+" attempt="+t.Attempt+" ms="+t.ElapsedMs));
                        var plan=WorkProposal.Parse(response);
                        bool ok=valid[i](plan);
                        if(ok)new WorkOrder(questions[i],WorkMode.Automatic,"",false).Adopt(plan);
                        Console.WriteLine((ok?"PASS ":"FAIL semantics ")+label+" topics="+String.Join(",",plan.Topics)+" copy="+plan.Kind+
                            " named="+(plan.Application!="")+" clarifies="+(plan.Clarification!=""));
                        if(!ok)outcome=94;
                    } catch(FormatException) {
                        Console.WriteLine("FAIL "+label+" invalid schema or unsafe adoption");outcome=91;
                    } catch(ModelException) {
                        Console.WriteLine("FAIL "+label+" transport or response envelope");return 92;
                    } catch(OperationCanceledException) {
                        Console.WriteLine("FAIL "+label+" time budget exceeded");return 93;
                    } catch {
                        Console.WriteLine("FAIL "+label+" unexpected local error");return 95;
                    } finally {
                        Console.WriteLine(label+" total_ms="+elapsed.ElapsedMilliseconds);
                    }
                }
                return outcome;
            }
        }
    }
}
