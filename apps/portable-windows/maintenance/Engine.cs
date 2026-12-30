using System;

namespace KernAid.Maintenance
{
    internal interface IRebootAware { string BootIdentity(); }

    // The device changed during post-bind polling. Re-reading it in a generic
    // error handler could already see a third party's matching installation.
    internal sealed class BindingChanged : Exception { }
    // A definite SCM instance or policy mismatch during rollback, distinct
    // from an unavailable observation or an unacknowledged stop.
    internal sealed class ServiceStateChanged : Exception { }
    // The original process exited cleanly but SCM did not acknowledge STOP.
    internal sealed class ObservedServiceStop : Exception { }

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
            } catch(BindingChanged) {
                Disown(j);
                throw new Refusal("Dispositivo cambiato durante la verifica. Ripristino automatico bloccato.");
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
            // Only the first assessment of a pending bind can use the plan
            // before a token has been recorded. A later match after a conflict
            // may be an independent installation of the very same package.
            return v.Position==Position.Candidate && !String.IsNullOrEmpty(v.Token) &&
                (j.Item.Kind==Plan.Driver ? v.Token==j.Item.Desired &&
                    (j.Token==v.Token || (j.Last==Stage.Pending && j.Token.Length==0))
                    : j.Token==v.Token);
        }

        // A later matching digest cannot undo an observed loss of ownership.
        // Retain the old token in history, but revoke it on the durable head.
        static void Disown(Journal j)
        {
            if(j.Last!=Stage.Conflict || j.Token.Length!=0) j.Append(Stage.Conflict,"");
        }

        internal static void RequireRestoreOwner(Journal j,Observation v)
        {
            if(Owned(j,v)) return;
            Disown(j);
            throw new Refusal("Lo stato attuale è diverso da quello registrato. Ripristino bloccato.");
        }

        static void AfterFailure(Journal j,IOperation op)
        {
            var v=op.Observe();
            if(v.Position==Position.Original && v.Token==j.Item.Before) {j.Append(Stage.Unchanged,"");return;}
            if(!Owned(j,v)) {Disown(j);return;}
            j.Append(Stage.Applied,v.Token);
            Restore(j,op);
        }

        static void Verify(Journal j,IOperation op,bool autoRollback)
        {
            Observation v=op.Observe();
            if(v.Position==Position.Original && v.Token==j.Item.Before) {j.Append(Stage.Unchanged,"");return;}
            if(!Owned(j,v)) {Disown(j);return;}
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
            RequireRestoreOwner(j,v);
            j.Append(Stage.Restoring,v.Token,Boot(op));
            bool reboot;
            try { reboot=op.Restore(v.Token); }
            catch(ObservedServiceStop) {
                if(j.Item.Kind!=Plan.Service)throw;
                j.Fresh();
                op.CheckBackup();
                VerifyRestored(j,op,true);
                return;
            }
            catch(BindingChanged) {
                Disown(j);
                throw new Refusal("Dispositivo cambiato durante il ripristino. Verifica necessaria.");
            }
            catch(ServiceStateChanged) {
                Disown(j);
                throw new Refusal("Istanza o condizioni di arresto cambiate. Ripristino bloccato. Verifica il servizio.");
            }
            if(reboot) {j.Append(Stage.RestoreReboot,v.Token);return;}
            VerifyRestored(j,op);
        }

        static void VerifyRestored(Journal j,IOperation op,bool observedOnly=false)
        {
            var v=op.Observe();
            if(v.Position==Position.Original && v.Token==j.Item.Before) j.Append(observedOnly?Stage.StopObserved:Stage.Restored,"");
            else if(Owned(j,v)) j.Append(Stage.Conflict,j.Token);
            else Disown(j);
        }

        public static void Undo(Journal j, IOperation op, Approval permission)
        {
            j.Fresh();
            permission.Consume(j,true);
            Check.Require(j.Last==Stage.Verified || j.Last==Stage.Conflict || j.Last==Stage.Applied,
                "Verifica prima l’esito dell’intervento.");
            Check.Require(!String.IsNullOrEmpty(j.Token),"Impossibile attribuire lo stato corrente a questo intervento.");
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
                if (!Owned(j,v)) {Disown(j);return;}
                j.Append(Stage.Applied,v.Token);
            }
            if (j.Last==Stage.Applied || j.Last==Stage.Reboot) Verify(j,op,false);
            else if(j.Last==Stage.Conflict || j.Last==Stage.Verified) {
                var v=op.Observe();
                if(v.Position==Position.Original && v.Token==j.Item.Before) j.Append(Stage.Unchanged,"");
                else if(!Owned(j,v)) Disown(j);
                else if(j.Last==Stage.Verified && !v.Healthy) j.Append(Stage.Conflict,j.Token);
            }
        }
    }
}
