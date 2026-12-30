using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace KernAid.Portable
{
    // Interpretation of the written request only. No path, command, credential,
    // target identity, permission, completion or execution field exists here.
    internal sealed class WorkProposal
    {
        // Only local, fixed reasons reach the interface. The rejected document
        // can contain arbitrary untrusted text, paths or private information.
        internal sealed class Invalid : FormatException
        {
            public readonly string Reason;
            internal Invalid(string reason) : base("Invalid proposal") { Reason=reason; }
        }

        // JavaScriptSerializer accepts unquoted keys, single-quoted strings and
        // silently keeps the last value of duplicate keys. Require a flat JSON
        // object of exactly five members before deserializing. The dictionary
        // check below then proves that each required key appeared exactly once.
        const string Space=@"[ \t\r\n]*";
        const string Scalar=@"""(?:[^""\\\x00-\x1f]|\\(?:[""\\/bfnrt]|u[0-9a-fA-F]{4}))*"""+Space;
        const string ArrayOfStrings=@"\["+Space+"(?:"+Scalar+"(?:,"+Space+Scalar+@")*)?\]"+Space;
        const string Field=@"(?:""(?:topics|extensions)"""+Space+":"+Space+ArrayOfStrings+
            @"|""(?:copy|application|clarification)"""+Space+":"+Space+Scalar+")";
        static readonly Regex Shape=new Regex(@"\A\{"+Space+Field+"(?:,"+Space+Field+@"){4}\}\z",
            RegexOptions.CultureInvariant,TimeSpan.FromMilliseconds(250));

        internal readonly string[] Topics, Extensions;
        internal readonly string Kind, Application, Clarification;
        internal bool IsCopy { get {return Kind!="none";} }

        WorkProposal(string[] topics,string kind,string[] types,string app,string clarification)
        {
            Topics=topics;Kind=kind;Extensions=types;Application=app;Clarification=clarification;
        }

        // Keep the accepted plan aligned with locally resolved driver updates,
        // including a provider that classified the lookup as software only.
        internal WorkProposal GroundDriverUpdates()
        {
            if(!Topics.Contains("updates"))return this;
            var targets=Topics.Select(t=>t=="updates"?"drivers":t).Distinct().ToArray();
            return new WorkProposal(targets,Kind,Extensions,Application,Clarification);
        }

        // A provider cannot nominate a product that the operator never named.
        // Ambiguity is resolved locally, without uploading the application list.
        internal WorkProposal GroundApplication(string question)
        {
            if(Kind!="application")return this;
            string name=Application.Trim();
            if(name.Length>=2 && question.IndexOf(name,StringComparison.OrdinalIgnoreCase)>=0 &&
                !Regex.IsMatch(name,@"(?i)\b(?:applicazion\w*|programm\w*|software|app|gestionale|sconosciut\w*|non specificat\w*)\b"))return this;
            if(name=="" && Application=="" && !String.IsNullOrWhiteSpace(Clarification))return this;
            return new WorkProposal(Topics,Kind,Extensions,"","Quale applicazione vuoi salvare?");
        }

        static void Require(bool ok) {if(!ok)throw new FormatException("Invalid proposal");}
        static string[] Values(object raw,int limit)
        {
            var a=raw as object[];
            Require(a!=null && a.Length<=limit && a.All(x=>x is string));
            var values=a.Cast<string>().ToArray();
            Require(values.Distinct(StringComparer.OrdinalIgnoreCase).Count()==values.Length);
            return values;
        }

        // The technician can correct or replace the proposed set before any
        // directory is selected. Extension matches are literal, never globs.
        internal static string[] ExtensionsFromText(string input)
        {
            Require(input!=null && input.Length<=3200);
            string[] parts=input.Split(new[]{' ',',',';','\t','\n','\r'},StringSplitOptions.RemoveEmptyEntries);
            Require(parts.Length>0 && parts.Length<=96 && parts.All(p=>Regex.IsMatch(p,@"\A\.?[A-Za-z0-9]{1,32}\z")));
            var values=parts.Select(p=>"."+p.TrimStart('.').ToLowerInvariant()).ToArray();
            Require(values.Distinct().Count()==values.Length);
            return values;
        }

        internal static WorkProposal Parse(string raw)
        {
            raw=ProviderJson.Content(raw,6000);
            Dictionary<string,object> message;
            try {
                if(raw==null || !Shape.IsMatch(raw))throw new Invalid("formato del piano non valido");
                var json=Wire.Json();json.RecursionLimit=6;
                message=json.DeserializeObject(raw) as Dictionary<string,object>;
            } catch(RegexMatchTimeoutException) {throw new FormatException();}
              catch(ArgumentException) {throw new FormatException();}
              catch(InvalidOperationException) {throw new FormatException();}
            var keys=new[]{"topics","copy","extensions","application","clarification"};
            Require(message!=null && message.Count==keys.Length && keys.All(message.ContainsKey));
            var topics=Values(message["topics"],WorkOrder.Limit);
            if(topics.Length==0 || !topics.All(Triage.Labels.ContainsKey))
                throw new Invalid("ambito diagnostico non riconosciuto");
            string kind=message["copy"] as string, app=message["application"] as string, clarify=message["clarification"] as string;
            Require(new[]{"none","extensions","folder","application","clarify"}.Contains(kind));
            Require(kind=="none" || topics[0]=="data");
            Require(!topics.Any(Triage.Advisory) || (topics.Length==1 && kind=="none"));
            var types=Values(message["extensions"],96);
            Require((kind=="extensions")== (types.Length>0));
            Require(types.All(t=>Regex.IsMatch(t,@"\A[a-z0-9]{1,16}\z")));
            Require(app!=null && app.Length<=90 && (kind=="application" || app=="") &&
                Regex.IsMatch(app,@"\A[\p{L}\p{N} ()+_.&’'-]*\z"));
            Require(clarify!=null && clarify.Length<=400 && (kind!="clarify" || !String.IsNullOrWhiteSpace(clarify)));
            // Clarifications are never instructions. Render only a local question
            // when the proposal is ambiguous. Never pass model text to tools.
            Require(!Agent.Sensitive(app+" "+clarify) && !Regex.IsMatch(app+clarify,@"[\p{C}\\/:@<>$|]|(?i:www\.|https?\.|\.exe\b|powershell|cmd\.|\.ps1\b)"));
            return new WorkProposal(topics,kind,types.Select(x=>"."+x).ToArray(),app,clarify);
        }
    }
}
