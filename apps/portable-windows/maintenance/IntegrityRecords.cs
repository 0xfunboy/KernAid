using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace KernAid.Maintenance
{
    // One immutable record per boundary. Only published files count. A loss
    // of power before publication leaves a .tmp and the preceding boundary.
    // In particular a pending record can never authorize a second execution.
    internal sealed class IntegrityRecords
    {
        const string Damaged="Registro di integrità incoerente. Conserva l’immagine e verifica il registro prima di procedere.";
        static string Folder {get{return Path.Combine(Store.Home,"IntegrityRepairs");}}
        static readonly UTF8Encoding Utf8=new UTF8Encoding(false,true);
        static readonly string[] Stages={"pending","dism","sfc","result","failed","verified"};
        internal readonly string Id,Boot,ImageId,ImageDigest,Version,Review;
        internal readonly IntegrityRepair.Scope Scope;
        internal string Last {get;private set;}
        internal string State {get;private set;}
        internal string Details {get;private set;}
        static bool Hash(string s){return Regex.IsMatch(s,@"\A[0-9a-f]{64}\z");}
        internal static string Pending(string id,string host,string boot,IntegrityRepair.Scope scope,
            string imageId,string imageDigest,string version,string review)
        {
            return String.Join("\n","KernAid.Integrity.USB.1",id,host,boot,scope.ToString(),imageId,imageDigest,
                version,Check.Digest(Utf8.GetBytes(review)),review);
        }
        internal IntegrityRecords(string id,string host,string pending)
        {
            var p=pending.Split(new[]{'\n'},10);
            Check.Require(p.Length==10 && p[0]=="KernAid.Integrity.USB.1" &&
                Regex.IsMatch(id,@"\A[0-9a-f]{32}\z") && p[1]==id && p[2]==host && Hash(host) && Hash(p[3]) &&
                (p[4]=="Dism" || p[4]=="Sfc" || p[4]=="Both") && Hash(p[5]) && Hash(p[6]) &&
                Regex.IsMatch(p[7],@"\A[0-9]{2}/[0-9]{2}/[0-9]{4}-[0-9]{2}:[0-9]{2}\z") &&
                p[9].Length>0 && p[9].Length<=32768 && p[8]==Check.Digest(Utf8.GetBytes(p[9])),Damaged);
            Id=id;Boot=p[3];Scope=(IntegrityRepair.Scope)Enum.Parse(typeof(IntegrityRepair.Scope),p[4]);
            ImageId=p[5];ImageDigest=p[6];Version=p[7];Review=p[9];
            Last=Check.Join("pending",pending);State="Interrupted";Details="";
        }
        static byte[] Entropy(string path)
        {
            return Utf8.GetBytes("KernAid.Integrity.USB.1/"+Path.GetFileName(path));
        }
        static string Read(string path)
        {
            Store.Private(path);
            // The ACL admits Administrators/SYSTEM only. Machine scope allows
            // another local administrator to see that servicing is pending.
            // Image receipts separately require the original Windows account.
            return Utf8.GetString(ProtectedData.Unprotect(Store.Read(path),Entropy(path),DataProtectionScope.LocalMachine));
        }
        static void Write(string id,string stage,string body)
        {
            var path=Path.Combine(Folder,id+"."+stage);
            Store.Private(Folder);
            Store.Durable(path,ProtectedData.Protect(Utf8.GetBytes(body),Entropy(path),DataProtectionScope.LocalMachine),true);
            Check.Require(Read(path)==body,Damaged);
        }
        internal static IntegrityRecords Start(string id,string host,string boot,IntegrityRepair.Scope scope,
            string imageId,string imageDigest,string version,string review)
        {
            Operations.CheckOutstanding();
            var text=Pending(id,host,boot,scope,imageId,imageDigest,version,review);
            var active=new IntegrityRecords(id,host,text);
            Store.Create(Folder);
            Write(id,"pending",text);
            active.Recheck();
            return active;
        }
        int order;
        internal bool CanVerify(string boot)
        {
            return order==3 && State=="AwaitingColdBoot" && boot!=null && Hash(boot) && boot!=Boot;
        }
        // Only conclusive, correctly ordered evidence can close a journal.
        // Incomplete probes leave the published result intact for another
        // read-only resume. They never mint a second servicing capability.
        internal string PostBootDecision(string boot,IList<IntegrityCheck.Result> results)
        {
            Check.Require(CanVerify(boot),Damaged);
            var steps=IntegrityRepair.Steps(Scope);
            if(results==null || results.Count>steps.Length)return "Interrupted";
            for(int i=0;i<results.Count;i++){
                switch(IntegrityRepair.Readback(steps[i],results[i])){
                    case IntegrityCheck.Finding.Healthy:break;
                    case IntegrityCheck.Finding.Damaged:
                    case IntegrityCheck.Finding.Unrepairable:return "RecoveryRequired";
                    case IntegrityCheck.Finding.Restart:return "AwaitingColdBoot";
                    default:return "Interrupted";
                }
            }
            return results.Count==steps.Length?"Verified":"Interrupted";
        }
        internal void Advance(string stage,string body)
        {
            var parts=body.Split(new[]{'\n'},3);
            int next=Array.IndexOf(Stages,stage);
            Check.Require(parts.Length==3 && parts[0]==Last && next>order && parts[2].Length>0 && parts[2].Length<8192,Damaged);
            switch(stage){
                case "dism":
                    Check.Require(Scope!=IntegrityRepair.Scope.Sfc && parts[1]=="Pending",Damaged);
                    break;
                case "sfc":
                    Check.Require(Scope!=IntegrityRepair.Scope.Dism && parts[1]=="Pending",Damaged);
                    break;
                case "result":
                    Check.Require(parts[1]=="RecoveryRequired" || parts[1]=="Interrupted" ||
                        (parts[1]=="AwaitingColdBoot" && order>0),Damaged);
                    State=parts[1];Details=parts[2];
                    break;
                case "failed":
                case "verified":
                    Check.Require(parts[1]==(stage=="verified"?"Verified":"RecoveryRequired") &&
                        CanVerify(parts[2].Split('\n')[0]),Damaged);
                    State=parts[1];Details+="\r\n"+parts[2];
                    break;
                default:throw new Refusal(Damaged);
            }
            order=next;
            Last=Check.Join(stage,body);
        }
        internal void Append(string stage,string state,string text)
        {
            Recheck();
            string body=Last+"\n"+state+"\n"+text;
            Advance(stage,body);
            Write(Id,stage,body);
            if(stage=="verified")Check.Require(Open()==null,Damaged);
            else Recheck();
        }
        internal void Recheck()
        {
            var active=Open();
            Check.Require(active!=null && active.Id==Id && active.Last==Last,Damaged);
        }
        internal static IntegrityRecords Open()
        {
            if(!Directory.Exists(Folder)){
                // Directory.Exists returns false on ACL and I/O errors too.
                Check.Require(!Directory.EnumerateFileSystemEntries(Store.Home,"IntegrityRepairs").Any(),Damaged);
                return null;
            }
            Store.Private(Folder);
            var files=Directory.GetFileSystemEntries(Folder);
            Check.Require(files.Length<=8192,Damaged);
            var entries=new Dictionary<string,string>(StringComparer.Ordinal);
            foreach(string path in files) {
                var name=Path.GetFileName(path);
                Check.Require(Regex.IsMatch(name,@"\A[0-9a-f]{32}\.(pending|dism|sfc|result|failed|verified)(\.[0-9a-f]{32}\.tmp)?\z"),Damaged);
                if(!name.EndsWith(".tmp",StringComparison.Ordinal))entries.Add(name,path);
            }
            IntegrityRecords active=null;
            string host=Store.Host();
            foreach(string id in entries.Keys.Select(name=>name.Substring(0,32)).Distinct()) {
                string pending;
                Check.Require(entries.TryGetValue(id+".pending",out pending),Damaged);
                var record=new IntegrityRecords(id,host,Read(pending));
                foreach(var stage in Stages.Skip(1)){
                    string path;
                    if(entries.TryGetValue(id+"."+stage,out path))record.Advance(stage,Read(path));
                }
                if(record.State=="Verified")continue;
                Check.Require(active==null,Damaged);
                active=record;
            }
            return active;
        }
    }
}
