using System;

namespace KernAid.Maintenance
{
    internal interface IRebootAware { string BootIdentity(); }

    // One writer holds Store.Lock across selection, approval, use and verification.
    // No executable, arguments, or paths are accepted from the chat process.
    internal static class Engine
    {
        public static void Apply(Journal j, IOperation op, Approval permission)
        {
            j.Fresh();
            permission.Consume(j,false);
            var age=DateTime.UtcNow.Ticks-j.Item.Created;
            Check.Require(j.Last==Stage.Ready && age>=0 && age<TimeSpan.FromMinutes(15).Ticks,
                "Prepara un nuovo piano. Questa anteprima è scaduta.");
            op.CheckBackup();
            Observation before=op.Observe();
            Check.Require(before.Position==Position.Original && before.Token==j.Item.Before,
                "Stato iniziale cambiato. Nessuna modifica applicata.");
            string boot=Boot(op);
            // Publication into the driver store does not confer ownership of the
            // device. Only the final verified binding can authorize a rollback.
            if(j.Item.Kind==Plan.Driver)j.Append(Stage.Importing,"",boot);
            string captured;
            bool reboot;
            try {
                captured=op.Apply(delegate { j.Append(Stage.Pending,"",boot); },out reboot);
            } catch {
                // A failed API call may already have modified the device.
                if(j.Last==Stage.Importing) j.Append(Stage.ImportOnly,"");
                else if(j.Last==Stage.Pending) AfterFailure(j,op);
                throw;
            }
            if(reboot) {
                j.Append(Stage.Reboot,captured);
                return;
            }
            j.Append(Stage.Applied,captured);
            Verify(j,op,true);
        }

        static string Boot(IOperation op)
        {
            var aware=op as IRebootAware;
            if(aware==null)return "";
            string stamp=aware.BootIdentity();
            Check.Require(!String.IsNullOrWhiteSpace(stamp) && stamp.Length<=128,"Avvio Windows non identificabile.");
            return stamp;
        }

        static bool Owned(Journal j,Observation v)
        {
            return v.Position==Position.Candidate && !String.IsNullOrEmpty(v.Token) &&
                (j.Item.Kind==Plan.Driver ? v.Token==j.Item.Desired && (j.Token.Length==0 || j.Token==v.Token)
                    : j.Token==v.Token);
        }

        static void AfterFailure(Journal j,IOperation op)
        {
            var v=op.Observe();
            if(v.Position==Position.Original && v.Token==j.Item.Before) {j.Append(Stage.Unchanged,"");return;}
            if(!Owned(j,v)) {j.Append(Stage.Conflict,j.Token);return;}
            j.Append(Stage.Applied,v.Token);
            Restore(j,op);
        }

        static void Verify(Journal j,IOperation op,bool autoRollback)
        {
            Observation v=op.Observe();
            if(v.Position==Position.Original && v.Token==j.Item.Before) {j.Append(Stage.Unchanged,"");return;}
            if(!Owned(j,v)) {j.Append(Stage.Conflict,j.Token);return;}
            if(v.Healthy) {j.Append(Stage.Verified,v.Token);return;}
            if(autoRollback) Restore(j,op);
            else j.Append(Stage.Conflict,v.Token);
        }

        static void Restore(Journal j,IOperation op)
        {
            j.Fresh();
            op.CheckBackup();
            var v=op.Observe();
            if(v.Position==Position.Original && v.Token==j.Item.Before) {j.Append(Stage.Unchanged,""); return;}
            Check.Require(Owned(j,v),"Lo stato attuale è diverso da quello registrato. Ripristino bloccato.");
            j.Append(Stage.Restoring,v.Token,Boot(op));
            bool reboot=op.Restore(v.Token);
            if(reboot) {j.Append(Stage.RestoreReboot,v.Token);return;}
            VerifyRestored(j,op);
        }

        static void VerifyRestored(Journal j,IOperation op)
        {
            var v=op.Observe();
            if(v.Position==Position.Original && v.Token==j.Item.Before) j.Append(Stage.Restored,"");
            else j.Append(Stage.Conflict,j.Token);
        }

        public static void Undo(Journal j, IOperation op, Approval permission)
        {
            j.Fresh();
            permission.Consume(j,true);
            Check.Require(j.Last==Stage.Verified || j.Last==Stage.Conflict || j.Last==Stage.Applied,
                "Verifica prima l’esito dell’intervento.");
            Restore(j,op);
        }

        // Reopening never invokes a write against a device. Interrupted changes
        // require fresh local approval before any further mutation.
        public static void Reconcile(Journal j,IOperation op)
        {
            j.Fresh();
            if(j.Last==Stage.Importing) {j.Append(Stage.ImportOnly,"");return;}
            op.CheckBackup();
            bool interruptedDriver=j.Item.Kind==Plan.Driver && (j.Last==Stage.Pending || j.Last==Stage.Restoring);
            if ((j.Last==Stage.Reboot || j.Last==Stage.RestoreReboot || interruptedDriver) && op is IRebootAware)
                Check.Require(!String.IsNullOrEmpty(j.BootStamp) && Boot(op)!=j.BootStamp,
                    "Windows deve ancora essere riavviato. La transazione rimane in sospeso.");
            if (j.Last==Stage.Restoring || j.Last==Stage.RestoreReboot) { VerifyRestored(j,op);return; }
            if (j.Last==Stage.Pending) {
                var v=op.Observe();
                if (v.Position==Position.Original && v.Token==j.Item.Before) {j.Append(Stage.Unchanged,"");return;}
                if (!Owned(j,v)) {j.Append(Stage.Conflict,j.Token);return;}
                j.Append(Stage.Applied,v.Token);
            }
            if (j.Last==Stage.Applied || j.Last==Stage.Reboot) Verify(j,op,false);
            else if(j.Last==Stage.Conflict || j.Last==Stage.Verified) {
                var v=op.Observe();
                if(v.Position==Position.Original && v.Token==j.Item.Before) j.Append(Stage.Unchanged,"");
                else if(j.Last==Stage.Verified && (!Owned(j,v) || !v.Healthy)) j.Append(Stage.Conflict,j.Token);
            }
        }
    }
}
