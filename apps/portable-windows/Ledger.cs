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
        public readonly string[] Primary;
        public readonly object[] Observations;

        public Ledger(CaseFile c)
        {
            var rows = new List<object>();
            var plan = Triage.Plan(c.Topic,false,c.Find("driver_online") != null);
            var anchors = new List<string>();
            var missing = new List<string>();
            foreach (var e in c.Items) {
                bool doc = e.Id == "knowledge" || e.Id == "web";
                var tokens = new List<string>();
                string reference = "";
                if (doc) {
                    reference = Wire.Text(e.SafeFacts,2100);
                    if (e.Id == "knowledge" || e.Status=="ok" || e.Status=="info") tokens.Add(e.Id + ".source=" + e.Status);
                } else {
                    string data = e.SafeFacts ?? "";
                    if (e.Usable && Regex.IsMatch(data,@"\A(?:[a-z][a-z0-9_]{0,32}=(?:[0-9]{1,14}|windows|nd|cache|online|partial|complete|unavailable)(?: |\z))+\z"))
                        tokens.AddRange(data.Split(new[]{' '},StringSplitOptions.RemoveEmptyEntries).Select(t => e.Id+"."+t));
                    if (tokens.Count == 0 || !e.Usable) tokens.Add(e.Id + ".status=" + e.Status);
                }
                foreach (string t in tokens) facts.Add(t,e);
                rows.Add(new {id=e.Id,status=e.Status,facts=tokens.ToArray(),reference=reference});
                if (Triage.Advisory(c.Topic) ? doc : !doc && e.Id!="system" && plan.Contains(e.Id))
                    (e.Comparable ? anchors : missing).Add(e.Id);
            }
            Primary=(anchors.Count > 0 ? anchors : missing).ToArray();
            Observations=rows.ToArray();
        }
        public bool Has(string id) { return facts.Values.Any(e=>e.Id==id); }
        public void Verify(string[] cites)
        {
            if (cites.Length == 0 || cites.Any(t=>!facts.ContainsKey(t)) ||
                !cites.Any(t=>Primary.Contains(facts[t].Id))) throw new FormatException();
        }
        public string Summary(string[] cites)
        {
            Verify(cites);
            var rows=cites.Select(t=>facts[t]).Distinct().Select(e=>Workers.Titles[e.Id]+" · "+e.Summary);
            return "Evidenze del controllo\n" + String.Join("\n",rows);
        }
    }
}
