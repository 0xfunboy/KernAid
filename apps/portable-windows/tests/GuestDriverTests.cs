using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace KernAid.Portable
{
    // Test assembly only. Use two readings of real guest hardware. Project
    // two pseudonyms into a private, in-memory case. No device API writes,
    // no exported case, no model call and no operator attestation.
    internal static class GuestDriverTests
    {
        static DriverDiagnosis.Row Change(DriverDiagnosis.Row item,byte code,bool version)
        {
            byte[] data=Convert.FromBase64String(item.Identity).Concat(new[] {
                code,(byte)((item.Hardware?1:0) | (version?2:0)) }).ToArray();
            return new DriverDiagnosis.Row(data,0);
        }

        static CaseFile Review(DateTime time,CaseFile before,params DriverDiagnosis.Row[] rows)
        {
            var c=new CaseFile { Topic="drivers",Scope="",ObservedUtc=time };
            if(before!=null)c.CaseId=before.CaseId;
            string total=rows.Length.ToString(CultureInfo.InvariantCulture);
            string disabled=rows.Count(r=>r.Code==22).ToString(CultureInfo.InvariantCulture);
            string errors=rows.Count(r=>r.Fault).ToString(CultureInfo.InvariantCulture);
            c.Items.Add(new Evidence("devices",errors=="0"?"info":"warning","","",
                "complete=1 present="+total+" unknown=0 disabled="+disabled+" faults="+errors));
            c.Items.Add(new Evidence("drivers","info","","","complete=1 drivers="+rows.Count(r=>r.Version)));
            c.Items.Add(new Evidence("driver_cache","info","","","source=cache result=complete offers=0 pnp_complete=1"+
                " pnp_present="+total+" pnp_disabled="+disabled+" pnp_faults="+errors) {
                    LocalState=DriverDiagnosis.Encode(rows) });
            Harness.Review(c,before);
            return c;
        }

        internal static int Exercise(CaseFile first,CaseFile second)
        {
            if(first.Topic!="drivers" || second.Topic!=first.Topic || first.CaseId!=second.CaseId ||
                first.ObservedUtc>=second.ObservedUtc || first.Consulted || second.Consulted ||
                first.Archived || second.Archived || first.Functional || second.Functional)return 31;
            var a=DriverDiagnosis.Read(first.Find("pnp"));
            var b=DriverDiagnosis.Read(second.Find("pnp"));
            if(a==null || b==null) {
                var invalid=a==null?first:second;
                var cache=invalid.Find("pnp");
                int stage=cache==null?40:!cache.Usable?41:!cache.Comparable?42:
                    invalid.Count("pnp","pnp_complete")!=1?43:String.IsNullOrEmpty(cache.LocalState)?44:45;
                return stage+(a==null?0:10);
            }
            if(!Harness.CrossCheck(first) || !Harness.CrossCheck(second))return 46;
            foreach(var reading in new[]{first,second}) {
                var catalog=reading.Find("driver_cache");
                if(catalog==null || !catalog.Usable)return 47;
                if(!catalog.Comparable && (Triage.CompleteOffers(reading,false)>=0 ||
                    DriverDiagnosis.ValidEvidence(catalog) || !reading.Outcome.Contains("Catalogo incompleto")))return 48;
            }
            var pair=a.Values.Where(r=>r.Code==0 && r.Hardware && r.Version && b.ContainsKey(r.Identity) &&
                b[r.Identity].Code==0 && b[r.Identity].Hardware && b[r.Identity].Version)
                .OrderBy(r=>r.Identity,StringComparer.Ordinal).Take(2).ToArray();
            if(pair.Length!=2)return 33;
            var target=b[pair[0].Identity];
            var other=b[pair[1].Identity];
            var missing=Change(pair[0],28,false);
            var before=Review(first.ObservedUtc,null,missing,pair[1]);
            if(before.Verified || before.Functional)return 34;
            var now=second.ObservedUtc;
            foreach(var bad in new[] {
                Review(now,before,missing,other), Review(now,before,other),
                Review(now,before,Change(target,22,true),other),
                Review(now,before,Change(target,0,false),other),
                Review(now,before,target,Change(other,43,true)) }) {
                if(bad.Baseline!=before || bad.Verified || bad.Functional)return 35;
            }
            var restored=Review(now,before,target,other);
            return restored.Baseline==before && restored.Verified && !restored.Functional ? 0 : 36;
        }
    }
}
