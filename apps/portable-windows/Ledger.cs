using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace KernAid.Portable
{
    // Rebuilt from the current observation set for each model call. References
    // are exact typed values. Titles, model prose and old results grant nothing.
    internal sealed class Ledger
    {
        readonly Dictionary<string,Evidence> facts = new Dictionary<string,Evidence>(StringComparer.Ordinal);
        readonly bool networkCase;
        readonly bool performanceCase;
        public readonly string[] Primary;
        public readonly object[] Observations;
        public readonly GuidedChecks Checks;

        public Ledger(CaseFile c)
        {
            networkCase = c.Topic=="network";
            performanceCase=c.Topic=="performance" && PerformanceDiagnosis.Sustained(c.Find("performance"));
            var rows = new List<object>();
            var plan = Triage.Plan(c.Topic,false,c.Find("driver_online") != null);
            var anchors = new List<string>();
            var missing = new List<string>();
            foreach (var e in c.Items) {
                bool doc = e.Id == "knowledge" || e.Id == "web";
                var tokens = new List<string>();
                string reference = "";
                string status = e.Status;
                if (doc) {
                    reference = Wire.Text(e.SafeFacts,2100);
                    if (e.Id == "knowledge" || e.Status=="ok" || e.Status=="info") tokens.Add(e.Id + ".source=" + e.Status);
                } else {
                    string data = e.SafeFacts ?? "";
                    if (networkCase && e.Id=="network") {
                        // Keep the model and technician's assessments aligned.
                        // Never cite counts from an inconsistent sample.
                        reference = Triage.NetworkAdvice(c);
                        if (Triage.NetworkStatus(e)==Triage.NetworkState.Unknown) {
                            data = "";
                            status = "unknown";
                        }
                    }
                    if (e.Usable && Regex.IsMatch(data,@"\A(?:[a-z][a-z0-9_]{0,32}=(?:[0-9]{1,14}|windows|nd|cache|online|partial|complete|unavailable)(?: |\z))+\z"))
                        tokens.AddRange(data.Split(new[]{' '},StringSplitOptions.RemoveEmptyEntries).Select(t => e.Id+"."+t));
                    if (tokens.Count == 0 || !e.Usable) tokens.Add(e.Id + ".status=" + status);
                }
                foreach (string t in tokens) facts.Add(t,e);
                rows.Add(new {id=e.Id,status=status,facts=tokens.ToArray(),reference=reference});
                if (Triage.Advisory(c.Topic) ? doc : !doc && e.Id!="system" && plan.Contains(e.Id))
                    (e.Comparable || (e.Id=="physical" && e.Status=="warning") ? anchors : missing).Add(e.Id);
            }
            Primary=c.Topic=="protection" ? new[]{"antivirus"} : c.Topic=="crashes" ? new[]{"events"} :
                networkCase ? new[] {"network"} : performanceCase ? new[] {"performance"} : (anchors.Count > 0 ? anchors : missing).ToArray();
            Observations=rows.ToArray();
            Checks=new GuidedChecks(c,facts);
            if(Checks.CleanService)Primary=new[]{"services"};
        }
        public bool Has(string id) { return facts.Values.Any(e=>e.Id==id); }
        // This is eligibility to *request* an answer, never a positive
        // diagnosis or a repair decision. The exact citations are still
        // verified against the current observations on every response.
        internal bool CanConclude(CaseFile c)
        {
            if(c.MediaWarning || ServiceTarget.Ambiguous(c))return false;
            if(ServiceTarget.For(c)!=null)return Checks.CleanService && Checks.Active;
            if(Checks.Active)return true;
            return networkCase && Triage.NetworkStatus(c.Find("network"))==Triage.NetworkState.Configured &&
                c.Count("connectivity","nic_disabled")!=1 && c.Count("connectivity","proxy_stale")!=1 &&
                (c.Find("web")==null || c.Find("web").Usable);
        }
        public DecisionIssue Check(string[] cites)
        {
            if (cites.Length == 0 || cites.Any(t=>!facts.ContainsKey(t))) return DecisionIssue.UnknownFact;
            if(performanceCase && !cites.Any(t=>Regex.IsMatch(t,@"\Aperformance\.(cpu|ram)_(pct|used_pct|high_samples|peak_pct)=")))return DecisionIssue.MissingPrimary;
            if (!cites.Any(t=>Primary.Contains(facts[t].Id) && (!networkCase ||
                    !t.StartsWith("network.unknown=",StringComparison.Ordinal)))) return DecisionIssue.MissingPrimary;
            return DecisionIssue.None;
        }
        public void Verify(string[] cites)
        {
            if (Check(cites)!=DecisionIssue.None) throw new FormatException();
        }
        public string Summary(string[] cites)
        {
            Verify(cites);
            var rows=cites.Select(t=>facts[t]).Distinct().Select(e=>Workers.Titles[e.Id]+" · "+e.Summary);
            return "Evidenze del controllo\n" + String.Join("\n",rows);
        }
    }
}
