using System;
using System.Collections.Generic;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace KernAid.Portable
{
    // WUA is late bound to avoid requiring an interop assembly on the rescue USB.
    // The caller handles consent for an online lookup and bounds the worker lifetime.
    internal static class DriverOffers
    {
        private const string Criteria = "Type='Driver' AND IsInstalled=0 AND IsHidden=0";
        const string ProbeCriteria = "Type='Software' AND IsInstalled=0 AND IsHidden=0";
        private const int InspectLimit = 256;
        private const int DisplayLimit = 20;
        private const BindingFlags Instance = BindingFlags.Public | BindingFlags.Instance;
        private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;

        public static Evidence Run(bool online)
        {
            return WithSearcher(searcher=>Scan(searcher,online,DriverMatch.Read),
                ex=>Unavailable(online,ErrorCode(ex)));
        }

        internal static Evidence RunProbe()
        {
            return WithSearcher(Probe,ex=>ProbeFailure(ErrorCode(ex)));
        }

        static Evidence WithSearcher(Func<object,Evidence> run,Func<Exception,Evidence> failure)
        {
            object session = null, searcher = null;
            try
            {
                session = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session", true));
                searcher = Invoke(session, "CreateUpdateSearcher");
                return run(searcher);
            }
            catch (Exception ex) { return failure(ex); }
            finally
            {
                Release(searcher);
                Release(session);
            }
        }

        static Evidence ProbeFailure(string reason)
        {
            return new Evidence("wu_probe","unknown",reason,
                "Ricerca online non confermata. Controlla rete, criteri aziendali e cronologia di Windows Update.",
                "source=online result=unavailable");
        }

        // Separate local functional check. Use the update source selected by
        // Windows policy. Do not fetch any offer metadata or install packages.
        internal static Evidence Probe(object searcher)
        {
            object result=null,updates=null,warnings=null;
            try {
                Set(searcher,"CanAutomaticallyUpgradeService",false);
                Set(searcher,"Online",true);
                if ((bool)Get(searcher,"CanAutomaticallyUpgradeService") || !(bool)Get(searcher,"Online"))
                    return ProbeFailure("Windows Update non conferma le impostazioni per la prova online.");
                result=Invoke(searcher,"Search",ProbeCriteria);
                int code=(int)Get(result,"ResultCode");
                if (code!=2)
                    return ProbeFailure("Ricerca online incompleta. Codice risultato WUA "+code.ToString(Invariant)+".");
                warnings=Get(result,"Warnings");
                int warningCount=(int)Get(warnings,"Count");
                if (warningCount!=0)
                    return ProbeFailure("Ricerca online non confermata. Avvisi WUA "+warningCount.ToString(Invariant)+".");
                updates=Get(result,"Updates");
                int total=(int)Get(updates,"Count");
                if (total<0)return ProbeFailure("Windows Update ha restituito un conteggio non valido.");
                string count=total.ToString(Invariant);
                return new Evidence("wu_probe","ok",
                    "Windows Update ha completato la ricerca online. Aggiornamenti software disponibili "+count+".",
                    "Catalogo configurato in Windows. Ricerca senza avvisi. Nessun pacchetto scaricato o installato da KernAid.",
                    "source=online result=complete offers="+count);
            }
            catch (Exception ex) { return ProbeFailure(ErrorCode(ex)); }
            finally {
                Release(updates);
                Release(warnings);
                Release(result);
            }
        }

        // Only these fixed searcher properties are set. Keep the service selected by Windows policy.
        internal static Evidence Scan(object searcher, bool online, Func<DriverMatch> buildIndex = null)
        {
            object result = null, updates = null, warnings = null;
            try
            {
                Set(searcher, "CanAutomaticallyUpgradeService", false);
                Set(searcher, "Online", online);
                if ((bool)Get(searcher, "Online") != online)
                    return Unavailable(online, "Impossibile confermare la modalità di ricerca.");

                result = Invoke(searcher, "Search", Criteria);
                int code = (int)Get(result, "ResultCode");
                // OperationResultCode.orcSucceeded / orcSucceededWithErrors
                if (code != 2 && code != 3)
                    return Unavailable(online, "Codice risultato WUA " + code.ToString(Invariant) + ".");

                warnings = Get(result, "Warnings");
                updates = Get(result, "Updates");
                int total = (int)Get(updates, "Count");
                if (total < 0) return Unavailable(online, "Conteggio delle offerte non valido.");
                bool partial = code == 3 || (int)Get(warnings, "Count") != 0 || total > InspectLimit;
                var offers = new Dictionary<Guid, Offer>();
                for (int i = 0; i < Math.Min(total, InspectLimit); i++)
                {
                    object update = null;
                    try
                    {
                        update = Get(updates, "Item", i);
                        if (!ReadOffer(update, offers)) partial = true;
                    }
                    catch (Exception) { partial = true; }
                    finally { Release(update); }
                }
                // A zero-offer search still needs a fresh PnP inventory. A device
                // disappearing from the catalog is not proof of recovery.
                var index = buildIndex != null ? buildIndex() : new DriverMatch();
                return Describe(online, offers.Values, partial, index);
            }
            catch (Exception ex) { return Unavailable(online, ErrorCode(ex)); }
            finally
            {
                Release(updates);
                Release(warnings);
                Release(result);
            }
        }

        private sealed class Offer
        {
            public int Revision;
            public bool Optional;
            public string Text, Category, Hardware;
        }

        private static bool ReadOffer(object update, Dictionary<Guid, Offer> offers)
        {
            if ((int)Get(update, "Type") != 2 || (bool)Get(update, "IsInstalled") ||
                (bool)Get(update, "IsHidden")) return false;

            Guid id;
            int revision;
            object identity = Get(update, "Identity");
            try
            {
                if (!Guid.TryParse((string)Get(identity, "UpdateID"), out id) || id == Guid.Empty)
                    return false;
                revision = (int)Get(identity, "RevisionNumber");
                if (revision < 0) return false;
            }
            finally { Release(identity); }

            Offer previous;
            if (offers.TryGetValue(id, out previous) && previous.Revision >= revision) return true;
            object date = Metadata(update, "DriverVerDate");
            string day = date is DateTime && ((DateTime)date).Year >= 1900
                ? ((DateTime)date).ToString("dd/MM/yyyy", Invariant) : "n.d.";
            bool optional = true.Equals(Metadata(update, "BrowseOnly"));
            string hardware = Metadata(update, "DriverHardwareID") as string;
            string title = Local(Metadata(update, "Title") as string, 128, hardware);
            string model = Local(Metadata(update, "DriverModel") as string, 96, hardware);
            string vendor = Local(Metadata(update, "DriverManufacturer") as string, 60, hardware);
            string provider = Local(Metadata(update, "DriverProvider") as string, 60, hardware);
            string category = Local(Metadata(update, "DriverClass") as string, 48, hardware);
            offers[id] = new Offer {
                Revision = revision, Optional = optional, Category = category, Hardware = hardware,
                Text = title + (optional ? " (facoltativo)" : "") + Environment.NewLine +
                    "   Modello " + model + "  ·  Classe " + category + Environment.NewLine +
                    "   Produttore " + vendor + "  ·  Fornitore " + provider + "  ·  Data driver " + day
            };
            return true;
        }

        private static Evidence Describe(bool online, ICollection<Offer> offers, bool partial, DriverMatch index)
        {
            int shown = 0, optional = 0;
            var byClass = new DriverClasses();
            foreach (Offer offer in offers) byClass.Add(offer.Category);
            var details = new StringBuilder();
            details.AppendLine(online
                ? "Ricerca online tramite il servizio Windows Update configurato sul PC."
                : "Ricerca nella cache locale di Windows Update. I dati possono essere incompleti o superati.");
            details.AppendLine("Sono inclusi solo i driver offerti, visibili e non installati. I criteri aziendali possono limitare il catalogo.");
            details.AppendLine(byClass.Overview());
            if (offers.Count > 0)
                details.AppendLine("Il confronto usa i dati hardware dei dispositivi presenti. Anche una corrispondenza diretta non basta per consigliare l’installazione.");
            details.AppendLine("La presenza di un’offerta non indica un guasto. Prima di scegliere un driver verifica la compatibilità con il modello esatto del PC, anche se la data è più recente.");
            details.AppendLine("Questa ricerca non scarica né installa pacchetti e non accetta licenze.");
            if (partial) details.AppendLine("Risultati parziali. Alcune voci potrebbero mancare.");
            index.BeginCatalog();
            var list = new StringBuilder();
            foreach (Offer offer in offers)
            {
                if (offer.Optional) optional++;
                string match = index.Describe(offer.Hardware);
                if (shown >= DisplayLimit) continue;
                shown++;
                list.AppendLine().Append(shown.ToString(Invariant)).Append(". ").AppendLine(offer.Text);
                list.Append("   ").AppendLine(match);
            }
            details.Append(index.Findings(partial)).Append(list);
            if (shown < offers.Count)
                details.AppendLine().Append("Sono visualizzate le prime ").Append(shown.ToString(Invariant)).AppendLine(" offerte.");

            string count = offers.Count.ToString(Invariant);
            string packages = offers.Count == 1 ? "1 pacchetto driver" : count + " pacchetti driver";
            string summary = partial ? "Ricerca incompleta. Il controllo ha rilevato " + packages + "."
                : offers.Count == 0 ? (online ? "Nessun driver offerto dal catalogo consultato." : "Nessuna offerta driver nella cache locale.")
                : (online ? "Windows Update propone " : "La cache locale segnala ") + packages + ".";
            string status = partial ? "warning" : online && offers.Count == 0 ? "ok" : "info";
            return new Evidence(Id(online), status, summary + index.Summary(), details.ToString().TrimEnd(),
                Source(online) + " result=" + (partial ? "partial" : "complete") +
                " offers=" + count + " marked_optional=" + optional.ToString(Invariant) +
                index.Facts() + byClass.Facts("class")) { LocalState = partial ? "" : index.Snapshot() };
        }

        private static string Id(bool online) { return online ? "driver_online" : "driver_cache"; }
        private static string Source(bool online) { return online ? "source=online" : "source=cache"; }

        private static Evidence Unavailable(bool online, string reason)
        {
            return new Evidence(Id(online), "unknown", "Ricerca driver non disponibile.",
                reason + " Verifica lo stato di Windows Update e gli eventuali criteri aziendali. " +
                "La disponibilità di aggiornamenti resta sconosciuta.", Source(online) + " result=unavailable");
        }

        private static string ErrorCode(Exception ex)
        {
            if (ex is TargetInvocationException && ex.InnerException != null) ex = ex.InnerException;
            return "Errore durante la ricerca Windows Update (0x" + ex.HResult.ToString("X8", Invariant) + ").";
        }

        // Metadata is untrusted. Keep it on a single line in the local UI and out of SafeFacts.
        internal static string Local(string value, int limit, string identifier)
        {
            if (String.IsNullOrWhiteSpace(value) || value.IndexOf('\\') >= 0 ||
                (!String.IsNullOrEmpty(identifier) && value.IndexOf(identifier, StringComparison.OrdinalIgnoreCase) >= 0))
                return "n.d.";
            var clean = new StringBuilder();
            for (int i = 0; i < Math.Min(limit, value.Length); ++i)
            {
                char c = value[i];
                clean.Append(Char.IsControl(c) || Char.IsWhiteSpace(c) || Char.IsSurrogate(c) ||
                    Char.GetUnicodeCategory(c) == UnicodeCategory.Format ? ' ' : c);
            }
            string text = clean.ToString().Trim();
            if (text.Length == 0) return "n.d.";
            return text + (value.Length > limit ? "…" : "");
        }

        private static object Metadata(object update, string name)
        {
            try { return Get(update, name); }
            catch (Exception) { return null; }
        }

        private static object Get(object obj, string name, params object[] args)
        {
            return obj.GetType().InvokeMember(name, Instance | BindingFlags.GetProperty, null, obj, args, Invariant);
        }

        private static void Set(object obj, string name, bool value)
        {
            obj.GetType().InvokeMember(name, Instance | BindingFlags.SetProperty, null, obj, new object[] { value }, Invariant);
        }

        private static object Invoke(object obj, string name, params object[] args)
        {
            return obj.GetType().InvokeMember(name, Instance | BindingFlags.InvokeMethod, null, obj, args, Invariant);
        }

        private static void Release(object obj)
        {
            if (obj != null && Marshal.IsComObject(obj)) Marshal.ReleaseComObject(obj);
        }
    }
}
