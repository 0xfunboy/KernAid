using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace KernAid.Maintenance
{
    // Local broker only. HardwareId may be a compatible ID, so the broker must
    // separately prove a unique direct device match, class GUID and package trust.
    internal sealed class DriverSource
    {
        public string Id, Title, HardwareId, Category, Vendor, Model;
        public int Revision;

        private const string Filter = "Type='Driver' AND IsInstalled=0 AND IsHidden=0";
        private const string Manual = "Usa un pacchetto firmato già estratto del produttore.";
        private const BindingFlags Instance = BindingFlags.Instance | BindingFlags.Public;
        private static readonly HashSet<string> Allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "Sound", "MEDIA", "Camera", "Image", "Monitor", "Printer", "Bluetooth", "Net", "Display"
        };

        public static List<DriverSource> Discover(bool online)
        {
            return WithSession(session => Query(session, online, null, null));
        }

        // The broker has already obtained local approval, created and retained the
        // private transaction. No metadata from a driver determines a file path.
        public static void Download(DriverSource selected, string destination)
        {
            if (selected == null) throw new ArgumentNullException("selected");
            var pin = (DriverSource)selected.MemberwiseClone();
            if (!pin.Valid()) throw new InvalidOperationException("Selezione driver non valida.");
            CheckDestination(destination);
            WithSession(session => Query(session, true, pin, delegate(object update) {
                if (!(bool)Get(update, "IsDownloaded"))
                {
                    object one = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.UpdateColl", true));
                    try { Fetch(session, one, update, pin); }
                    finally { Release(one); }
                }
                if (!(bool)Get(update, "IsDownloaded") || !pin.Same(Read(update)))
                    throw new InvalidOperationException("Impossibile confermare il driver nella cache.");
                CheckDestination(destination);
                // Microsoft documents toExtractCabFiles as reserved. Never assume
                // the requested extraction succeeded or execute a package helper.
                Invoke(update, "CopyFromCache", destination, false);
                CheckContents(destination);
            }));
        }

        private static List<DriverSource> WithSession(Func<object, List<DriverSource>> operation)
        {
            object session = null;
            try
            {
                session = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session", true));
                return operation(session);
            }
            catch (InvalidOperationException) { throw; }
            catch (Exception ex)
            {
                if (ex is TargetInvocationException && ex.InnerException != null) ex = ex.InnerException;
                throw new InvalidOperationException("Windows Update non ha completato l’operazione (0x" +
                    ex.HResult.ToString("X8", CultureInfo.InvariantCulture) + "). " + Manual);
            }
            finally { Release(session); }
        }

        // Tests provide in-memory WUA doubles. A download is allowed only after
        // examining the entire fresh result and rejecting ambiguous identities.
        internal static List<DriverSource> Query(object session, bool online, DriverSource wanted, Action<object> matched)
        {
            if (wanted != null && (!online || matched == null || !wanted.Valid()))
                throw new InvalidOperationException("Selezione driver non verificabile.");
            object search = null, result = null, warnings = null, updates = null, candidate = null;
            try
            {
                search = Invoke(session, "CreateUpdateSearcher");
                Set(search, "CanAutomaticallyUpgradeService", false);
                Set(search, "Online", online);
                if ((bool)Get(search, "Online") != online || (bool)Get(search, "CanAutomaticallyUpgradeService"))
                    throw new InvalidOperationException("Modalità di ricerca Windows Update non confermata.");
                result = Invoke(search, "Search", Filter);
                warnings = Get(result, "Warnings");
                updates = Get(result, "Updates");
                int count = (int)Get(updates, "Count");
                if ((int)Get(result, "ResultCode") != 2 || (int)Get(warnings, "Count") != 0 || count < 0 || count > 256)
                    throw new InvalidOperationException("Risultati di Windows Update incompleti. Riprova la ricerca.");

                var offers = new List<DriverSource>();
                var seen = new HashSet<string>();
                var duplicates = new HashSet<string>();
                for (int i = 0; i < count; ++i)
                {
                    object row = Get(updates, "Item", i);
                    try
                    {
                        string key;
                        DriverSource source = Read(row, out key);
                        // A second row with the same ID is ambiguous even if one
                        // revision cannot itself be offered to the operator.
                        if (key != null && !seen.Add(key)) { duplicates.Add(key); continue; }
                        if (source == null) continue;
                        offers.Add(source);
                        if (wanted != null && wanted.Same(source)) { candidate = row; row = null; }
                    }
                    finally { Release(row); }
                }
                offers.RemoveAll(x => duplicates.Contains(x.Id));
                if (wanted != null)
                {
                    if (candidate == null || duplicates.Contains(wanted.Id) || !wanted.Same(Read(candidate)))
                        throw new InvalidOperationException("Offerta modificata, ambigua o non disponibile. Ripeti la selezione.");
                    matched(candidate);
                }
                return offers;
            }
            finally { Release(candidate); Release(updates); Release(warnings); Release(result); Release(search); }
        }

        private static DriverSource Read(object row)
        {
            string key;
            return Read(row, out key);
        }

        private static DriverSource Read(object row, out string key)
        {
            key = null;
            object identity = Get(row, "Identity");
            int revision;
            try
            {
                Guid id;
                if (!Guid.TryParse(Get(identity, "UpdateID") as string, out id)) return null;
                key = id.ToString("D");
                revision = (int)Get(identity, "RevisionNumber");
            }
            finally { Release(identity); }
            if ((int)Get(row, "Type") != 2 || (bool)Get(row, "IsInstalled") ||
                (bool)Get(row, "IsHidden") || !(bool)Get(row, "EulaAccepted")) return null;
            string category = Get(row, "DriverClass") as string;
            if (!Allowed.Contains(category)) return null;
            object bundled = Get(row, "BundledUpdates");
            try { if (bundled == null || (int)Get(bundled, "Count") != 0) return null; }
            finally { Release(bundled); }
            var item = new DriverSource {
                Id = key, Revision = revision,
                Category = category, HardwareId = Get(row, "DriverHardwareID") as string,
                Vendor = Get(row, "DriverManufacturer") as string, Model = Get(row, "DriverModel") as string,
                Title = Get(row, "Title") as string
            };
            return item.Valid() ? item : null;
        }

        private bool Valid()
        {
            Guid id;
            if (!Guid.TryParseExact(Id, "D", out id) || id == Guid.Empty || Revision < 0 || !Allowed.Contains(Category))
                return false;
            foreach (string value in new[] { Title, HardwareId, Vendor, Model })
                if (String.IsNullOrWhiteSpace(value) || value.Length > 512 ||
                    Regex.IsMatch(value, @"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]|firmware|\b(?:uefi|bios)\b",
                        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)) return false;
            return !HardwareId.StartsWith(@"UEFI\", StringComparison.OrdinalIgnoreCase);
        }

        private bool Same(DriverSource other)
        {
            return other != null && Id == other.Id && Revision == other.Revision && Title == other.Title &&
                HardwareId == other.HardwareId && Category == other.Category && Vendor == other.Vendor && Model == other.Model;
        }

        internal static void Fetch(object session, object one, object update, DriverSource pin)
        {
            object downloader = null, result = null, item = null;
            try
            {
                if (!pin.Same(Read(update)) || (int)Get(one, "Count") != 0 ||
                    (int)Invoke(one, "Add", update) != 0 || (int)Get(one, "Count") != 1)
                    throw new InvalidOperationException("Selezione del driver non univoca.");
                downloader = Invoke(session, "CreateUpdateDownloader");
                Set(downloader, "Updates", one);
                result = Invoke(downloader, "Download");
                item = Invoke(result, "GetUpdateResult", 0);
                foreach (object status in new[] { result, item })
                    if ((int)Get(status, "ResultCode") != 2 || (int)Get(status, "HResult") != 0)
                        throw new InvalidOperationException("Download del driver incompleto. " + Manual);
            }
            finally { Release(item); Release(result); Release(downloader); }
        }

        internal static void CheckDestination(string path)
        {
            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string volume = Path.GetPathRoot(Environment.SystemDirectory);
            string root = Path.Combine(programFiles, "KernAid Maintenance");
            string transactions = Path.Combine(root, "Transactions");
            Guid id;
            if (String.IsNullOrEmpty(path) || !String.Equals(Path.GetPathRoot(programFiles), volume, StringComparison.OrdinalIgnoreCase)
                || !Guid.TryParseExact(Path.GetFileName(Path.GetDirectoryName(path)), "N", out id) || id == Guid.Empty)
                throw new InvalidOperationException("Percorso di preparazione non valido.");
            string folder = Path.Combine(transactions, id.ToString("N"));
            if (!String.Equals(path, Path.Combine(folder, "Candidate"), StringComparison.OrdinalIgnoreCase) ||
                new DriveInfo(volume).DriveType != DriveType.Fixed ||
                (File.GetAttributes(programFiles) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Destinazione non consentita.");
            foreach (string node in new[] { root, transactions, folder, path })
            {
                if ((File.GetAttributes(node) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidOperationException("Collegamento non consentito nella destinazione.");
                var acl = Directory.GetAccessControl(node, AccessControlSections.Owner | AccessControlSections.Access);
                if (!PrivatePrincipal(acl.GetOwner(typeof(SecurityIdentifier))))
                    throw new InvalidOperationException("Proprietario della cartella non consentito.");
                bool system = false, administrators = false;
                foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                {
                    if (rule.AccessControlType != AccessControlType.Allow) continue;
                    if (!PrivatePrincipal(rule.IdentityReference))
                        throw new InvalidOperationException("Autorizzazioni sulla cartella troppo estese.");
                    if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
                    if (((SecurityIdentifier)rule.IdentityReference).IsWellKnown(WellKnownSidType.LocalSystemSid)) system = true;
                    else administrators = true;
                }
                if (!system || !administrators) throw new InvalidOperationException("Cartella privata non verificata.");
            }
            using (var files = Directory.EnumerateFileSystemEntries(path).GetEnumerator())
                if (files.MoveNext()) throw new InvalidOperationException("La cartella di preparazione deve essere vuota.");
        }

        private static bool PrivatePrincipal(IdentityReference identity)
        {
            var sid = identity as SecurityIdentifier;
            return sid != null && (sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                sid.IsWellKnown(WellKnownSidType.LocalSystemSid));
        }

        internal static void CheckContents(string path)
        {
            var pending = new Stack<string>();
            pending.Push(path);
            int entries = 0;
            bool inf = false, cat = false;
            while (pending.Count != 0)
            {
                foreach (string name in Directory.EnumerateFileSystemEntries(pending.Pop()))
                {
                    FileAttributes attributes = File.GetAttributes(name);
                    if (++entries > 4096 || (attributes & FileAttributes.ReparsePoint) != 0)
                        throw new InvalidOperationException("Contenuto del pacchetto non consentito.");
                    if ((attributes & FileAttributes.Directory) != 0) { pending.Push(name); continue; }
                    string extension = Path.GetExtension(name);
                    inf |= extension.Equals(".inf", StringComparison.OrdinalIgnoreCase);
                    cat |= extension.Equals(".cat", StringComparison.OrdinalIgnoreCase);
                }
            }
            if (!inf && !cat && Path.GetFileName(path) == "Candidate")
            {
                DriverCab.ExpandSingle(path);
                CheckContents(Path.Combine(path, "Expanded"));
                return;
            }
            if (!inf || !cat)
                throw new InvalidOperationException("Windows Update non ha estratto i file INF e CAT. " + Manual);
        }

        private static object Get(object obj, string name, params object[] args)
        {
            return obj.GetType().InvokeMember(name, Instance | BindingFlags.GetProperty, null, obj, args, CultureInfo.InvariantCulture);
        }
        private static void Set(object obj, string name, object value)
        {
            obj.GetType().InvokeMember(name, Instance | BindingFlags.SetProperty, null, obj, new[] { value }, CultureInfo.InvariantCulture);
        }
        private static object Invoke(object obj, string name, params object[] args)
        {
            return obj.GetType().InvokeMember(name, Instance | BindingFlags.InvokeMethod, null, obj, args, CultureInfo.InvariantCulture);
        }
        private static void Release(object obj)
        {
            if (obj != null && Marshal.IsComObject(obj)) Marshal.ReleaseComObject(obj);
        }
    }
}
