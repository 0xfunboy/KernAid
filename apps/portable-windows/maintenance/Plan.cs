using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace KernAid.Maintenance
{
    internal static class Check
    {
        public static void Require(bool ok, string error)
        {
            if(!ok) throw new Refusal(error);
        }

        public static string Digest(byte[] bytes)
        {
            using(var h=SHA256.Create()) return Hex(h.ComputeHash(bytes));
        }

        public static string Hex(byte[] value) {return BitConverter.ToString(value).Replace("-","").ToLowerInvariant();}
        public static string Join(params string[] fields)
        {
            using(var mem=new MemoryStream())
            using(var w=new BinaryWriter(mem,Encoding.UTF8)) {
                foreach(string s in fields) {Require(s!=null,"Dati incompleti.");w.Write(s);}
                w.Flush();
                return Digest(mem.ToArray());
            }
        }

        public static string Display(string text,int limit)
        {
            string s = Regex.Replace(text??"", @"[\p{C}\p{Zl}\p{Zp}]", " ").Trim();
            return s.Length<=limit ? s : s.Substring(0,limit);
        }
    }

    internal sealed class Refusal : Exception
    {
        public Refusal(string reason) : base(reason) {}
    }

    internal sealed class Plan
    {
        public const string Driver="windows.driver.update.v1";
        public const string Service="windows.service.start.v1";
        public const string Link="windows.ethernet.enable.v1";
        public const string Proxy="windows.update.remove-dead-local-proxy.v1";
        public bool IsConnection {get{return Kind==Link || Kind==Proxy;}}
        internal const string ResumeOrigin="Windows Search · ripresa esplicita dopo arresto regolare";
        internal const string AudioResumeOrigin="Audio di Windows · ripresa esplicita dopo arresto regolare";
        internal const string SpoolerResumeOrigin="Spooler di stampa · ripresa esplicita dopo arresto regolare";
        internal bool IsExplicitResume()
        {
            return Kind==Service && Desired=="Running" &&
                ((Target=="WSearch" && Origin==ResumeOrigin) || (Target=="Audiosrv" && Origin==AudioResumeOrigin) ||
                 (Target=="Spooler" && Origin==SpoolerResumeOrigin)) &&
                Before==Check.Join(Config,"1","0","0","0","0","0","1","0");
        }
        public string Id, Kind, Title, Target, Before, Config, Desired;
        public string Evidence, Risk, Preconditions, Backup, Validation, Rollback;
        public string Hardware="", ClassGuid="", OldVersion="", NewVersion="", OldInf="", NewInf="", OldHash="", NewHash="";
        public string OldCatalog="",NewCatalog="",OriginalProblem="";
        public string Origin="", BackupTree="", CandidateTree="", Host="";
        public long Created;
        public string Digest()
        {
            return Check.Join("KernAid.Windows.1", Id, Kind, Host, Title, Target, Before, Config, Desired,
                Evidence,Risk,Preconditions,Backup,Validation,Rollback,Hardware,ClassGuid,
                OldVersion,NewVersion,OldInf,NewInf,OldHash,NewHash,OldCatalog,NewCatalog,OriginalProblem,Origin,BackupTree,CandidateTree,
                Created.ToString(CultureInfo.InvariantCulture));
        }
        public void Validate()
        {
            SystemFilePolicy.RequireSupported(Kind);
            if(IsConnection)LinkOperation.Validate(this);
            Check.Require(Regex.IsMatch(Id??"",@"\A[a-f0-9]{32}\z"),"Piano non riconosciuto.");
            foreach(string field in new[]{Title,Target,Before,Config,Desired,Evidence,Risk,Preconditions,Backup,Validation,Rollback,Host})
                Check.Require(!String.IsNullOrWhiteSpace(field) && field.Length<=4096,"Metadati del piano incompleti.");
            if(Kind==Service && (String.Equals(Target,"Spooler",StringComparison.OrdinalIgnoreCase) || Origin==SpoolerResumeOrigin))
                Check.Require(Target=="Spooler" && IsExplicitResume(),"Lo spooler richiede un piano dedicato dopo arresto regolare.");
            if(Kind==Driver) {
                foreach(string field in new[]{Hardware,ClassGuid,OldVersion,NewVersion,OldInf,NewInf,OldHash,NewHash,OldCatalog,NewCatalog,OriginalProblem,Origin,BackupTree,CandidateTree})
                    Check.Require(!String.IsNullOrWhiteSpace(field) && field.Length<=1024,"Metadati del pacchetto incompleti.");
                foreach(string field in new[]{OldHash,NewHash,OldCatalog,NewCatalog,BackupTree,CandidateTree})
                    Check.Require(Regex.IsMatch(field,@"\A[a-f0-9]{64}\z"),"Impronta del pacchetto non valida.");
                Check.Require(Regex.IsMatch(OriginalProblem,@"\A(?:0|10|31|39|43)\z"),"Stato PnP iniziale non valido.");
                Version oldV,newV;
                Check.Require(Version.TryParse(OldVersion,out oldV) && Version.TryParse(NewVersion,out newV) && newV>oldV,
                    "La versione proposta non è successiva alla versione installata.");
            }
        }
        public string Review()
        {
            return Title+"\r\n\r\nProve raccolte\r\n"+Evidence+"\r\n\r\nRischio\r\n"+Risk+
                "\r\n\r\nPrima di procedere\r\n"+Preconditions+"\r\n\r\nBackup\r\n"+Backup+
                "\r\n\r\nVerifica\r\n"+Validation+"\r\n\r\nRipristino\r\n"+Rollback+
                "\r\n\r\nOrigine  "+Origin+"\r\nOperazione  "+Id+"\r\nSHA-256 del piano  "+Digest();
        }
    }

    internal enum Position { Original, Candidate, Other }
    internal sealed class Observation
    {
        public Position Position;
        public bool Healthy;
        public string Token;
        public Observation(Position position,string token,bool healthy)
        {
            Position=position;Token=token;Healthy=healthy;
        }
    }

    internal interface IOperation
    {
        // Fresh comparisons refer to this one protected transaction only.
        void CheckBackup();
        Observation Observe();
        string Apply(Action beforeChange, out bool reboot);
        bool Restore(string expectedCurrentToken);
    }

    internal static class Stage
    {
        public const string Ready="Ready",Importing="Importing",ImportOnly="ImportOnly",Pending="Pending",Applied="Applied",Reboot="Reboot",Verified="Verified",
            Restoring="Restoring",Restored="Restored",Unchanged="Unchanged",Conflict="Conflict",
            RestoreReboot="RestoreReboot",Cancelled="Cancelled",StopObserved="StopObserved1061",
            Retained="SearchRetainedWithoutAttribution",AudioRetained="AudioRetainedWithoutAttribution",
            SpoolerRetained="SpoolerRetainedWithoutAttribution",
            LinkRetained="EthernetRetainedWithoutAttribution",ProxyRetained="WinHttpRetainedWithoutAttribution";
        internal static bool IsConnectionRetained(string stage){return stage==LinkRetained || stage==ProxyRetained;}
        internal static bool IsRetained(string stage){
            return stage==Retained || stage==AudioRetained || stage==SpoolerRetained || IsConnectionRetained(stage);
        }
        public static bool Closed(string stage)
        {
            return stage==Restored || stage==StopObserved || stage==Unchanged || stage==Cancelled || stage==ImportOnly || IsRetained(stage);
        }
        public static bool Allows(string from,string to,string previousToken,string nextToken)
        {
            switch(from) {
                case "": return to==Ready;
                case Ready: return to==Importing || to==Pending || to==Cancelled;
                case Importing: return to==Pending || to==ImportOnly;
                case Pending: return to==Applied || to==Unchanged || to==Conflict || to==Reboot;
                case Applied: case Reboot: return to==Verified || to==Restoring || to==Conflict || to==Unchanged;
                case Verified: return to==Restoring || to==Conflict || to==Unchanged;
                case Restoring: return to==Restored || to==RestoreReboot || to==Conflict ||
                    (to==StopObserved && !String.IsNullOrEmpty(previousToken) && nextToken=="");
                case RestoreReboot: return to==Restored || to==Conflict;
                // A still-owned but unhealthy binding may subsequently be
                // replaced. Only a one-way token revocation can repeat Conflict.
                case Conflict: return to==Restored || to==Restoring || to==Unchanged ||
                    (IsRetained(to) && previousToken=="" && nextToken=="") ||
                    (to==Conflict && !String.IsNullOrEmpty(previousToken) && nextToken=="");
                default: return false;
            }
        }
        public static string Label(string stage)
        {
            switch(stage) {
                case Ready: return "Backup verificato, nessuna modifica";
                case Importing: return "Importazione da verificare";
                case ImportOnly: return "Associazione non avviata. Il pacchetto può restare in Windows.";
                case Pending: return "Intervento iniziato, da riconciliare";
                case Applied: return "Controllo finale necessario";
                case Reboot: return "Riavvio richiesto, poi verifica";
                case Verified: return "Modifica verificata";
                case Restoring: return "Ripristino da verificare";
                case RestoreReboot: return "Riavvia per verificare il ripristino";
                case Restored: return "Stato precedente verificato";
                case StopObserved: return "Arresto regolare verificato. Comando non confermato da Windows (1061).";
                case Unchanged: return "Stato iniziale rilevato";
                case Conflict: return "Stato incerto, intervento sospeso";
                case Retained: case AudioRetained: case SpoolerRetained: return "Archiviato senza attribuire l’avvio";
                case LinkRetained: case ProxyRetained: return "Configurazione conservata senza attribuzione";
                case Cancelled: return "Piano annullato";
                default: return "Non disponibile";
            }
        }
    }

    internal sealed class Approval
    {
        string digest;
        readonly long at;
        internal Approval(Journal j,bool rollback) : this(j,rollback,DateTime.UtcNow.Ticks) {}
        // Time spent rechecking and sealing a reviewed service plan counts
        // towards the consent deadline.
        internal Approval(Journal j,bool rollback,long grantedAt)
        {
            digest=Check.Join(j.LastHash,j.Item.Digest(),rollback?"rollback":"apply");
            at=grantedAt;
        }
        public void Consume(Journal j,bool rollback)
        {
            string once=System.Threading.Interlocked.Exchange(ref digest,null);
            long now=DateTime.UtcNow.Ticks;
            Check.Require(once==Check.Join(j.LastHash,j.Item.Digest(),rollback?"rollback":"apply") &&
                now>=at && now-at <= TimeSpan.FromMinutes(2).Ticks, "L’approvazione manca o è scaduta. Rivedi il piano.");
        }
    }
}
