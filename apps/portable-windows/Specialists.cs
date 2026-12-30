using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace KernAid.Portable
{
    // Each specialist sees only its local subset, and may nominate diagnostic
    // readers from a disjoint list. No answer or free text crosses to another
    // worker. The coordinator receives fresh observations from those readers.
    internal static class Specialists
    {
        sealed class Job
        {
            public string Role,Input;
            public string[] Allowed,Result;
            public Ledger Ledger;
            public DecisionIssue Failure;
        }

        static readonly Dictionary<string,string> Roles=new Dictionary<string,string> {
            {"windows","Verifica correlazioni temporali fra servizi, aggiornamenti ed eventi."},
            {"storage","Cerca indizi di problemi di archiviazione. Dai priorità alla conservazione dei dati."},
            {"hardware","Verifica se il carico, i dispositivi e gli errori hardware possono spiegare il sintomo."},
            {"network","Separa la configurazione della scheda dai problemi di connettività del servizio."},
            {"drivers","Verifica periferiche, classi e versioni. Non scambiare le offerte per guasti."},
            {"apps","Valuta stabilità delle applicazioni e problemi riferiti in più sessioni."}
        };
        public static string Instruction(string role)
        {
            string note;
            return !String.IsNullOrEmpty(role) && Roles.TryGetValue(role,out note) ? note : "";
        }

        static Job[] Select(CaseFile c)
        {
            var jobs=new List<Job>();
            string[] remaining=Triage.Remaining(c);
            var reserved=new HashSet<string>();
            Action<string,string,string> include=(role,observed,tools)=>{
                var selected=tools.Split(' ').Where(id=>remaining.Contains(id) && reserved.Add(id)).ToArray();
                if(selected.Length==0)return;
                var slice=new CaseFile { Topic=c.Topic,Scope=c.Scope,Question=c.Question,Code=c.Code,Difference="" };
                slice.Items.AddRange(c.Items.Where(e=>observed.Split(' ').Contains(e.Id)));
                var doc=(Dictionary<string,object>)Wire.Json().DeserializeObject(Agent.Input(slice,null,selected,DecisionIssue.None));
                doc.Add("specialist",role);
                jobs.Add(new Job {Role=role, Input=Wire.Json().Serialize(doc), Ledger=new Ledger(slice), Allowed=selected});
            };
            switch(c.Topic) {
                case "drivers":
                    if(c.Count("devices","faults")<=0 && c.Count("devices","unknown")==0)break;
                    include("windows","system devices","updates events");
                    include("hardware","system devices drivers","reliability services");
                    break;
                case "performance":
                    include("windows","system performance events reliability","updates services");
                    include("hardware","system performance physical","devices drivers");
                    break;
                case "network":
                    include("drivers","system network devices","drivers driver_cache");
                    include("network","network devices services","events updates");
                    break;
                case "storage": case "data": case "crashes": case "boot":
                    include("storage","system storage physical events","physical storage reliability");
                    include("windows","system events updates","services devices updates");
                    break;
                case "office": case "print": case "display":
                    include("apps","system services events","events reliability performance");
                    include("drivers","system devices network","devices drivers");
                    break;
            }
            return jobs.ToArray();
        }

        public static string[] Nominate(Agent agent,CaseFile c,ProviderBudget budget,CancellationToken stop,out int used)
        {
            used=0;
            var jobs=Select(c);
            if(jobs.Length==0)return new string[0];
            string preview=String.Join("\n\n",jobs.Select(j=>"Specialista · "+j.Role+"\n"+j.Input));
            if(Agent.Sensitive(preview)) {c.Notice="Dati potenzialmente sensibili. Analisi mantenuta sul PC.";return null;}
            stop.ThrowIfCancellationRequested();
            if(!agent.Approve(preview)) {c.Notice="Invio annullato. Mostro la diagnosi locale.";return null;}
            used=jobs.Length;
            agent.Progress("Indagini AI in parallelo · "+String.Join(", ",jobs.Select(j=>j.Role)));
            Parallel.ForEach(jobs,new ParallelOptions { CancellationToken=stop,MaxDegreeOfParallelism=2 },j=>{
                try {
                    string raw=budget.Call(agent.Ask,j.Input,stop,true);
                    stop.ThrowIfCancellationRequested();
                    j.Result=Decision.Parse(raw,j.Allowed,j.Ledger).Tools;
                } catch(ModelException e) { j.Failure=e.Issue; }
            });
            stop.ThrowIfCancellationRequested();
            foreach(var j in jobs) {
                string status=j.Result==null ? "nessuna proposta utilizzabile" :
                    j.Result.Length==0 ? "nessun approfondimento" : String.Join(", ",j.Result.Select(id=>Workers.Titles[id]));
                c.Activity.Add("Specialista "+j.Role+" · "+status);
                if(j.Result==null)c.Validation.Add("Specialista "+j.Role+" · "+(j.Failure==DecisionIssue.None ? "risposta non disponibile" : j.Failure.ToString()));
            }
            if(jobs.All(j=>j.Result==null && j.Failure==DecisionIssue.None)) {
                c.Notice="Specialisti non raggiungibili. Conservo le misure locali.";
                return null;
            }
            return jobs.Where(j=>j.Result!=null).SelectMany(j=>j.Result).Distinct().ToArray();
        }
    }
}
