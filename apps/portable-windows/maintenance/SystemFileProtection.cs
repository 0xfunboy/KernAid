using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace KernAid.Maintenance
{
    // A verified backup of a named file is not a backup of all Windows
    // servicing resources. A new handler must qualify its recovery boundary
    // here before even a locally restored plan may use it.
    internal static class SystemFilePolicy
    {
        internal static void RequireSupported(string kind)
        {
            switch(kind) {
                case Plan.Service: // The SCM instance is the rollback unit.
                case Plan.Driver:  // Driver binding with its signed package.
                case Plan.Link:
                case Plan.Proxy:
                    return;
                default:
                    throw new Refusal("Intervento non ammesso. SFC e DISM richiedono un’immagine di sistema verificata e una prova di ripristino.");
            }
        }
    }

    // Not a Plan kind. There is deliberately no filesystem adapter for live
    // Windows resources. The only adapter is compiled by the isolated tests.
    // A replacement may touch only two known file identities in one private
    // directory. The caller cannot supply a command, path or deletion action.
    internal sealed class SystemFileProtection
    {
        internal enum Slot { Target, Candidate, Original }
        internal enum Record { Backup, Pending, Verified, Restoring, Restored, Conflict }
        internal enum State { Before, Parked, Applied, Unknown }
        internal const int Limit=1024*1024;
        const string Invalid="Backup o registro dell’intervento non verificabile. Nessun’altra modifica.";
        const string Changed="Identità, dati o autorizzazioni cambiati. Conservare il backup e controllare il file.";
        const string Scope="KernAid.File.Replacement.1";

        internal sealed class Image
        {
            internal readonly string Id;
            internal readonly byte[] Contents,Security;
            readonly long created,written;
            readonly uint attributes;
            internal Image(string id,byte[] content,byte[] security,long creationTime,long writeTime,uint flags)
            {
                Check.Require(id.Length==24 && content.Length>0 && content.Length<=Limit &&
                    security.Length>0 && security.Length<=65536 && creationTime>0 && writeTime>0 &&
                    (flags==32 || flags==128),Invalid);
                Id=id;Contents=content;Security=security;created=creationTime;written=writeTime;attributes=flags;
            }
            internal byte[] Encode()
            {
                using(var output=new MemoryStream())
                using(var b=new BinaryWriter(output)) {
                    b.Write(Id);b.Write(created);b.Write(written);b.Write(attributes);
                    b.Write(Security.Length);b.Write(Security);
                    b.Write(Contents.Length);b.Write(Contents);
                    b.Flush();return output.ToArray();
                }
            }
            internal string Hash {get{return Check.Digest(Encode());}}
        }

        // The adapter must hold the exclusive transaction lease, pin all
        // parents, re-check the source via the same handle used to rename,
        // refuse existing destinations and publish durable records once.
        // Read must distinguish missing, incomplete and inconsistent seals.
        internal interface ILease
        {
            string Binding {get;}
            Image Capture(Slot which);
            void Move(Slot from,Slot to,string expected);
            byte[] Read(Record which);
            void Append(Record which,byte[] bytes);
            bool Functional();
        }

        internal sealed class Consent
        {
            readonly DateTime granted=DateTime.UtcNow;
            string digest;
            internal Consent(string reviewedDigest){digest=reviewedDigest;}
            internal void Consume(string expected)
            {
                var age=DateTime.UtcNow-granted;
                Check.Require(Interlocked.Exchange(ref digest,null)==expected && age>=TimeSpan.Zero &&
                    age<TimeSpan.FromMinutes(2),"È necessaria una nuova approvazione del piano esatto.");
            }
        }

        readonly ILease files;
        readonly string binding;
        string before,after,backupId;
        internal SystemFileProtection(ILease lease)
        {
            files=lease;binding=lease.Binding;
            Check.Require(!String.IsNullOrEmpty(binding),Invalid);
        }
        string PlanDigest(bool undo)
        {
            return Check.Join(Scope,binding,before,after,undo?"Restore":"Apply",
                "I due file identificati hanno contenuti diversi e ACL identiche.",
                "Il nome del file può risultare temporaneamente assente.",
                "Servono una cartella privata, file offline privi di collegamenti e un blocco esclusivo.",
                "Il backup viene sigillato e riletto prima della sostituzione.",
                "Verificare identità NTFS, byte, ACL, date e funzionamento.",
                "Ripristinare l’originale solo se entrambe le identità coincidono.");
        }
        static string Hash(Image file){return file==null?"":file.Hash;}
        State Observe()
        {
            Check.Require(files.Binding==binding,Changed);
            string target=Hash(files.Capture(Slot.Target)),next=Hash(files.Capture(Slot.Candidate)),
                held=Hash(files.Capture(Slot.Original));
            if(target==before && next==after && held=="")return State.Before;
            if(target=="" && next==after && held==before)return State.Parked;
            if(target==after && next=="" && held==before)return State.Applied;
            return State.Unknown;
        }
        byte[] Entropy(Record which)
        {
            return Encoding.ASCII.GetBytes(Check.Join(Scope,binding,which.ToString()));
        }
        byte[] Read(Record which)
        {
            Check.Require(files.Binding==binding,Changed);
            var raw=files.Read(which);
            if(raw==null)return null;
            Check.Require(raw.Length>0 && raw.Length<=Limit+131072,Invalid);
            return ProtectedData.Unprotect(raw,Entropy(which),DataProtectionScope.CurrentUser);
        }
        void Save(Record which,byte[] data)
        {
            Check.Require(files.Binding==binding,Changed);
            files.Append(which,ProtectedData.Protect(data,Entropy(which),DataProtectionScope.CurrentUser));
            var actual=Read(which);
            Check.Require(actual!=null && actual.SequenceEqual(data),Invalid);
        }
        byte[] Receipt(Record which)
        {
            return Encoding.ASCII.GetBytes(Check.Join(PlanDigest(false),backupId,which.ToString()));
        }
        void Save(Record which){Save(which,Receipt(which));}
        bool Seen(Record which)
        {
            byte[] value=Read(which);
            if(value==null)return false;
            Check.Require(value.SequenceEqual(Receipt(which)),Invalid);
            return true;
        }
        void Backup(Image original)
        {
            using(var output=new MemoryStream())
            using(var b=new BinaryWriter(output)) {
                b.Write(PlanDigest(false));b.Write(after);b.Write(original.Encode());b.Flush();
                byte[] payload=output.ToArray();
                backupId=Check.Digest(payload);
                Save(Record.Backup,payload);
            }
        }
        void Load()
        {
            var data=Read(Record.Backup);
            Check.Require(data!=null,Invalid);
            string digest=Check.Digest(data);
            Check.Require(backupId==null || digest==backupId,Invalid);
            backupId=digest;
            using(var b=new BinaryReader(new MemoryStream(data,false))) {
                string plan=b.ReadString();
                after=b.ReadString();
                before=Check.Digest(b.ReadBytes((int)(data.Length-b.BaseStream.Position)));
                Check.Require(after.Length==64 && plan==PlanDigest(false),Invalid);
            }
        }
        void Expect(State state)
        {
            Load();
            Check.Require(Seen(Record.Pending) && !Seen(Record.Conflict),Invalid);
            if(Observe()!=state) {
                Save(Record.Conflict);
                throw new Refusal(Changed);
            }
        }
        Image Inspect()
        {
            foreach(Record entry in Enum.GetValues(typeof(Record)))Check.Require(files.Read(entry)==null,Invalid);
            var original=files.Capture(Slot.Target);
            var staged=files.Capture(Slot.Candidate);
            Check.Require(original!=null && staged!=null && files.Capture(Slot.Original)==null &&
                original.Id!=staged.Id && original.Security.SequenceEqual(staged.Security) &&
                !original.Contents.SequenceEqual(staged.Contents),Changed);
            before=original.Hash;after=staged.Hash;
            return original;
        }
        internal string Review(bool undo)
        {
            if(!undo)Inspect();
            else {
                Load();
                Check.Require(Seen(Record.Verified) && !Seen(Record.Restoring) && !Seen(Record.Restored),Invalid);
                Expect(State.Applied);
            }
            return PlanDigest(undo);
        }
        internal void Apply(Consent permission)
        {
            var original=Inspect();
            permission.Consume(PlanDigest(false));
            Backup(original);
            Load();
            Check.Require(Observe()==State.Before,Changed);
            Save(Record.Pending);
            try {
                Expect(State.Before);
                files.Move(Slot.Target,Slot.Original,before);
                Expect(State.Parked);
                files.Move(Slot.Candidate,Slot.Target,after);
                Expect(State.Applied);
                Check.Require(files.Functional(),"Convalida funzionale fallita.");
                Expect(State.Applied);
                Save(Record.Verified);
            } catch {
                // A failed call may already have moved a file. Never repeat
                // the forward operation or assume ownership from bytes alone.
                Recover();
                throw;
            }
        }
        internal void Undo(Consent permission)
        {
            permission.Consume(Review(true));
            Save(Record.Restoring);
            Recover();
        }
        internal Record Recover()
        {
            Load();
            Check.Require(!Seen(Record.Conflict),Changed);
            bool verified=Seen(Record.Verified),restoring=Seen(Record.Restoring),restored=Seen(Record.Restored);
            if(!Seen(Record.Pending)) {
                Check.Require(!verified && !restoring && !restored && Observe()==State.Before,Invalid);
                return Record.Backup;
            }
            if(restored) {
                Check.Require(restoring,Invalid);
                Expect(State.Before);
                return Record.Restored;
            }
            if(verified && !restoring) {
                Expect(State.Applied);
                return Record.Verified;
            }
            // Pending alone never authorizes publishing a staged candidate.
            if(!restoring)Save(Record.Restoring);
            var state=Observe();
            if(state==State.Applied) {
                Expect(State.Applied);
                files.Move(Slot.Target,Slot.Candidate,after);
                state=State.Parked;
            }
            if(state==State.Parked) {
                Expect(State.Parked);
                files.Move(Slot.Original,Slot.Target,before);
            }
            Expect(State.Before);
            Save(Record.Restored);
            return Record.Restored;
        }
    }
}
