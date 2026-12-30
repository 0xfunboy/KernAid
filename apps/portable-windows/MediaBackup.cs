using Microsoft.Win32.SafeHandles;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace KernAid.Portable
{
    // Unprivileged, explicit, local file export. Never send paths, the manifest or
    // file hashes to an agent, provider or service. No delete or overwrite path.
    internal static class MediaBackup
    {
        const long Limit = 128L * 1024 * 1024 * 1024;
        const int FileLimit = 2048, DirectoryLimit = 256, EntryLimit = 20000;
        static readonly Encoding Utf8 = new UTF8Encoding(false, true);
        const string Protected = "Possibili credenziali, chiavi o dati riservati. Operazione interrotta. Scegli una cartella di dati già controllati e autorizzati.";

        internal sealed class Refusal : Exception
        {
            internal Refusal(string reason) : base(reason) { }
        }
        static void Require(bool ok, string reason)
        {
            if (!ok) throw new Refusal(reason);
        }

        // The array proposed by the UI is untrusted. Freeze its canonical form
        // before progress callbacks or any access to a source or destination.
        sealed class Selection
        {
            readonly HashSet<string> formats = new HashSet<string>(StringComparer.Ordinal);
            internal readonly bool All;
            internal readonly string Scope;
            internal Selection(string[] extensions, bool all)
            {
                Require(extensions != null && (all ? extensions.Length == 0 : extensions.Length >= 1 && extensions.Length <= 96),
                    "Scegli da 1 a 96 estensioni diverse oppure l’intera cartella senza filtri.");
                All = all;
                foreach (string ext in extensions) {
                    Require(ext != null && Regex.IsMatch(ext, @"\A\.[a-zA-Z0-9]{1,32}\z") && formats.Add(ext.ToLowerInvariant()),
                        "Ogni estensione richiede un punto e da 1 a 32 lettere o cifre ASCII, senza duplicati.");
                    CheckName(ext);
                }
                Scope = All ? "Tutti i file, anche nascosti e senza estensione, e tutte le sottocartelle."
                    : "Estensioni incluse, anche per i file nascosti\n" + String.Join(" ", formats.OrderBy(x => x, StringComparer.Ordinal));
            }
            internal bool Includes(string name)
            {
                string ext = Path.GetExtension(name);
                return All || (Regex.IsMatch(ext, @"\A\.[a-zA-Z0-9]{1,32}\z") && formats.Contains(ext.ToLowerInvariant()));
            }

            internal string[] Missing(IEnumerable<Item> items)
            {
                if (All) return new string[0];
                return formats.Except(items.Select(f => Path.GetExtension(f.Relative).ToLowerInvariant()))
                    .OrderBy(x => x, StringComparer.Ordinal).ToArray();
            }
            internal string Coverage(IEnumerable<Item> items)
            {
                if (All) return "";
                var totals = items.GroupBy(f => Path.GetExtension(f.Relative).ToLowerInvariant())
                    .OrderBy(g => g.Key, StringComparer.Ordinal).ToList();
                var missing = Missing(items);
                return "File trovati per estensione\n" + String.Join("  ·  ", totals.Select(g => g.Key + " (" + g.Count() + ")")) +
                    "\n" + (missing.Length == 0 ? "" : "Nessun file trovato per " + String.Join(" ", missing) + ".\n");
            }
        }

        internal sealed class Plan
        {
            public string Review { get; private set; }
            public string Manifest { get; private set; }
            public string MissingFormats { get; private set; }
            public bool CompleteSelection { get { return MissingFormats.Length == 0; } }
            public string OutputDirectory { get; private set; }
            public string JournalPath { get { return OutputDirectory + ".txt"; } }
            public int Count { get; private set; }
            public long Bytes { get; private set; }
            readonly DateTime prepared;
            readonly string source, destination, identity, seal;
            readonly Selection selection;
            int consumed;

            Plan(Session s, string digest)
            {
                source = s.Source;
                destination = s.Destination;
                identity = s.Identity;
                selection = s.Filter;
                OutputDirectory = Path.Combine(destination, "KernAid-" + Guid.NewGuid().ToString("N"));
                Count = s.Files.Count;
                Bytes = s.Total;
                Manifest = s.Inventory();
                MissingFormats = String.Join(" ", selection.Missing(s.Files));
                seal = Seal(s, digest);
                prepared = DateTime.UtcNow;
                Review = "COPIA LOCALE SPERIMENTALE  ·  Solo su supporti di prova\n" +
                    "Origine e sottocartelle\n" + source + "\nNuova cartella USB  ·  " + s.TargetLabel + "\n" + OutputDirectory +
                    "\nRegistro locale\n" + JournalPath + "\n\n" + Count + " file  ·  " + Bytes +
                    " byte  ·  " + s.Files.Count(f => f.Length == 0) + " file vuoti.\n" + selection.Scope + "\n" +
                    selection.Coverage(s.Files) +
                    (selection.All ? "" : s.Other + " file di altre estensioni o senza estensione esclusi. Le cartelle senza file selezionati saranno omesse.\n") +
                    "Solo dati e percorsi relativi. Nessuna copia di date, attributi, permessi o flussi alternativi NTFS. I file nascosti diventeranno visibili.\n" +
                    "Usa solo dati controllati e privi di credenziali. Il controllo locale può non rilevare dati riservati, in particolare nei documenti compressi. " +
                    "Per le applicazioni seleziona un’esportazione già completata. La copia non verifica la coerenza di un archivio applicativo." +
                    "\n\nControlla la destinazione e l’elenco. Usa un supporto affidabile, con spazio libero e alimentazione stabile. " +
                    "La copia e il registro con i nomi relativi saranno leggibili in chiaro sulla chiavetta. " +
                    "Conferma di essere autorizzato a trasferirli.\nGli originali restano intatti. " +
                    "I file nuovi vengono riletti e confrontati tramite SHA-256. Se il registro non termina con VERIFIED e il sigillo, " +
                    "considera la copia incompleta. Non avviare riparazioni sulla base di una copia incompleta.\n" +
                    "Per annullare, verifica gli originali e rimuovi manualmente solo i nuovi file identificati dal registro. " +
                    "Conserva i file incerti. Nessuna cancellazione automatica.\nSigillo del piano SHA-256\n" + seal;
            }

            string Seal(Session s, string digest)
            {
                return HashText("KernAid.Export.v2\n" + s.Filter.Scope + "\n" + s.Identity + "\n" +
                    OutputDirectory + "\n" + digest + "\n" + s.Inventory());
            }

            internal static Plan Create(string from, string to, string[] extensions, bool allFiles, Action<string> progress, CancellationToken token)
            {
                using (var s = new Session(new Selection(extensions, allFiles), progress, token)) {
                    s.Inspect(LocalPath(from, true), LocalPath(to, false));
                    return new Plan(s, s.Snapshot());
                }
            }

            internal string Execute(Action<string> progress, CancellationToken token)
            {
                Require(Interlocked.Exchange(ref consumed, 1) == 0, "Piano già utilizzato. Ripeti la preparazione.");
                token.ThrowIfCancellationRequested();
                using (var gate = new Mutex(false, @"Global\KernAid.MediaBackup.v1")) {
                    bool acquired = false;
                    try {
                        try { acquired = gate.WaitOne(0); }
                        catch (AbandonedMutexException) { acquired = true; throw new Refusal("Copia precedente interrotta. Verifica prima il registro sulla chiavetta."); }
                        Require(acquired, "Un’altra copia è in corso.");
                        return ExecuteLocked(progress, token);
                    } finally { if (acquired) gate.ReleaseMutex(); }
                }
            }

            string ExecuteLocked(Action<string> progress, CancellationToken token)
            {
                var age = DateTime.UtcNow - prepared;
                Require(age >= TimeSpan.Zero && age < TimeSpan.FromMinutes(15), "Piano scaduto. Ripeti la preparazione.");
                using (var s = new Session(selection, progress, token)) {
                    s.Inspect(source, destination);
                    Require(s.Identity == identity && Seal(s, s.Snapshot()) == seal, "Dati o volume cambiati. Prepara un nuovo piano.");
                    s.Export(Path.GetFileName(OutputDirectory), seal, Manifest);
                }
                return "Copia verificata tramite SHA-256. " + Count + " file, " + Bytes +
                    " byte. Originali conservati. Controlla la copia prima di rimuovere la chiavetta.";
            }
        }

        internal static Plan Prepare(string source, string destination, string[] extensions, bool allFiles,
            Action<string> progress, CancellationToken token)
        {
            return Plan.Create(source, destination, extensions, allFiles, progress, token);
        }

        // The technician chooses the scope, source and destination locally.
        // Full Auto can proceed directly. ExecuteLocked still verifies the seal.
        internal static string Copy(Plan plan, Action<string> progress, CancellationToken token)
        {
            Require(plan != null, "Piano mancante.");
            return plan.Execute(progress, token);
        }

        static string LocalPath(string path, bool source)
        {
            Require(path != null && path.Length <= 200 && Regex.IsMatch(path, @"\A[A-Za-z]:\\") &&
                !path.Contains(@"\\") && !path.Contains('/'), "Scegli una cartella locale con lettera di unità.");
            if (path.Length > 3 && path.EndsWith(@"\", StringComparison.Ordinal)) path = path.Substring(0, path.Length - 1);
            Require(!source || path.Length > 3, "Seleziona una cartella di origine specifica.");
            if (path.Length > 3) foreach (string part in path.Substring(3).Split('\\')) CheckName(part);
            return path;
        }

        // Reject recognizable credential stores by component before opening them,
        // including a store selected directly or reached through a short name.
        static readonly Regex Restricted = new Regex(
            @"(?:\A|[^a-z0-9])(?:codex|claude|gemini|opencode|copilot|openai|antigravity|ssh|gnupg|aws|azure|gcloud|kube|docker|" +
            @"config|netrc|npmrc|pypirc|git|gitconfig|gitcredentials|git-credentials|env|bash_history|zsh_history|consolehost_history|" +
            @"appdata|programdata|windows|system32|system volume information|ntuser|usrclass|sam|security|ntds|protect|vault|wallet|" +
            @"user data|login data|web data|local state|cookies?|logins|signons|key[34]|keychains?|keystores?|cert[89]|secrets?|accounts?|" +
            @"id[_-](?:rsa|dsa|ecdsa|ed25519)|auth|oauth[0-9]*|session[s]?|tokens?|credentials?|credenziali|passwords?|passphrase|" +
            @"private|keys?|pem|pfx|p12|p7b|ppk|jks|kdbx?|asc|gpg|pgp|rdp|ovpn|lnk|url|scf|mscred)(?:[^a-z0-9]|\z)|" +
            @"gemrouter|private[._ -]?key|client[._ -]?secret|api[._ -]?key|access[._ -]?token|refresh[._ -]?token|service[._ -]?account|" +
            @"password|credential|segreti|bitlocker|recovery[._ -]?key|~[0-9]",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        static void CheckName(string part)
        {
            Require(!String.IsNullOrWhiteSpace(part) && part.Length <= 200 && part == part.Trim() &&
                !part.EndsWith(".", StringComparison.Ordinal) && part.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
                !part.Any(c => Char.IsControl(c) || Char.GetUnicodeCategory(c) == UnicodeCategory.Format ||
                    c == '\u2028' || c == '\u2029') &&
                !Regex.IsMatch(part, @"\A(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³]) *(?:\.|\z)",
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), "Nome ambiguo o riservato. Seleziona un’altra cartella.");
            Require(!Restricted.IsMatch(part.Normalize(NormalizationForm.FormKC).ToLowerInvariant()), Protected);
        }

        // Match common, recognizable authentication fields in a stream without
        // materializing text or returning a fragment. Also covers UTF-16 and
        // separators inside a marker, including at a read boundary. This cannot
        // determine whether arbitrary documents are safe to disclose.
        sealed class ContentCheck
        {
            static readonly int[][] Table = Build();
            int current;
            static int[][] Build()
            {
                var nodes = new List<int[]> { new int[26] };
                const string labels = "privatekey password passphrase oauthbearer apikey secretkey clientsecret apisecret " +
                    "refreshtoken accesstoken idtoken authtoken authorizationbearer authorizationbasic gemrouterprivate " +
                    "awssecretaccesskey connectionstring recoverykey bitlockerrecovery accesskey sshprivate";
                foreach (string marker in labels.Split(' ')) {
                    int node = 0;
                    for (int i = 0; i < marker.Length; ++i) {
                        int letter = marker[i] - 'a';
                        if (i == marker.Length - 1) { nodes[node][letter] = -1; break; }
                        if (nodes[node][letter] < 0) break;
                        if (nodes[node][letter] == 0) {
                            nodes[node][letter] = nodes.Count;
                            nodes.Add(new int[26]);
                        }
                        node = nodes[node][letter];
                    }
                }
                var queue = new Queue<int>(nodes[0].Where(x => x > 0));
                var suffix = new int[nodes.Count];
                while (queue.Count > 0) {
                    int parent = queue.Dequeue();
                    for (int i = 0; i < 26; ++i) {
                        int child = nodes[parent][i], fallback = nodes[suffix[parent]][i];
                        if (child == 0 || fallback == -1) nodes[parent][i] = fallback;
                        else if (child > 0) {
                            suffix[child] = fallback;
                            queue.Enqueue(child);
                        }
                    }
                }
                return nodes.ToArray();
            }

            internal void Examine(byte[] bytes, int length, bool first)
            {
                if (first && length >= 8) {
                    uint magic = BitConverter.ToUInt32(bytes, 0);
                    Require(magic != 0x9AA2D903 && magic != 0x66676572 && magic != 0x21726152 &&
                        magic != 0xAFBC7A37 && !(magic == 0x04034B50 && (bytes[6] & 1) != 0), Protected);
                }
                for (int i = 0; i < length; ++i) {
                    int b = bytes[i], letter = (b | 32) - 'a';
                    if ((uint)letter < 26) {
                        current = Table[current][letter];
                        if (current < 0) throw new Refusal(Protected);
                    } else if (b != 0 && b != ' ' && b != '_' && b != '-' && b != '.' && b != ':' &&
                        b != '\t' && b != '"' && b != '\'' && b != '=')
                        current = 0;
                }
            }
        }

        static string Hex(byte[] value) { return BitConverter.ToString(value).Replace("-", ""); }
        static string HashText(string text)
        {
            using (var hash = SHA256.Create()) return Hex(hash.ComputeHash(Utf8.GetBytes(text)));
        }

        sealed class Item
        {
            internal string Relative, Digest, Original;
            internal FileStream Source, Copy;
            internal long Length;
        }

        // Retain every ancestor and file handle until verification finishes. Reads
        // and creates below the volume root are relative to the already pinned parent.
        sealed class Session : IDisposable
        {
            readonly List<IDisposable> leases = new List<IDisposable>();
            readonly StringBuilder ancestors = new StringBuilder();
            readonly Action<string> progress;
            readonly CancellationToken token;
            readonly byte[] buffer = new byte[256 * 1024];
            readonly Dictionary<string, SafeFileHandle> sourceDirs = new Dictionary<string, SafeFileHandle>(StringComparer.OrdinalIgnoreCase);
            readonly Dictionary<string, SafeFileHandle> outputDirs = new Dictionary<string, SafeFileHandle>(StringComparer.OrdinalIgnoreCase);
            internal readonly List<Item> Files = new List<Item>();
            internal readonly Selection Filter;
            internal string Source, Destination, Identity;
            internal long Total;
            internal int Other;
            int entries;
            SafeFileHandle origin, target;
            Volume input, output;
            internal string TargetLabel { get { return "NTFS  ·  volume " + output.Serial.ToString("X8"); } }

            internal Session(Selection selection, Action<string> report, CancellationToken stop)
            {
                Filter = selection;
                progress = report ?? delegate { };
                token = stop;
            }

            T Hold<T>(T resource) where T : IDisposable { leases.Add(resource); return resource; }
            public void Dispose()
            {
                bool failed = false;
                for (int i = leases.Count - 1; i >= 0; --i) {
                    try { leases[i].Dispose(); }
                    catch (IOException) { failed = true; }
                }
                Require(!failed, "Chiusura della copia non riuscita. Controlla il supporto e ripeti la verifica.");
            }
            void Report(string message) { token.ThrowIfCancellationRequested(); progress(message); token.ThrowIfCancellationRequested(); }

            SafeFileHandle Pin(string path, Volume volume)
            {
                var h = Hold(Native.Root(volume.Root));
                ancestors.Append(Native.Check(h, true, volume.Serial)).Append('\n');
                if (path.Length > 3) foreach (var name in path.Substring(3).Split('\\')) {
                    h = Hold(Native.Child(h, name, true, false));
                    ancestors.Append(Native.Check(h, true, volume.Serial)).Append('\n');
                }
                Native.Match(h, volume.Root + path.Substring(3));
                return h;
            }

            internal void Inspect(string from, string to)
            {
                Report("Controllo cartelle, supporti e spazio disponibile…");
                Source = from;
                Destination = to;
                input = Volume.Inspect(from, false);
                output = Volume.Inspect(to, true);
                Require(input.Disk != output.Disk && input.Identity != output.Identity,
                    "La copia richiede un supporto USB separato dal disco di origine.");
                origin = Pin(from, input);
                target = Pin(to, output);
                Identity = IdentityOf(input, output);
            }

            string IdentityOf(Volume a, Volume b)
            {
                return ancestors.ToString() + Source + "\n" + a.Identity + "\n" + Native.Check(origin, true, a.Serial) +
                    "\n" + Destination + "\n" + b.Identity + "\n" + Native.Check(target, true, b.Serial);
            }

            void Recheck()
            {
                Require(IdentityOf(Volume.Inspect(Source, false), Volume.Inspect(Destination, true)) == Identity,
                    "Il supporto selezionato è cambiato o non è più disponibile.");
                Native.Match(origin, input.Root + Source.Substring(3));
                Native.Match(target, output.Root + Destination.Substring(3));
            }

            void Visit(SafeFileHandle dir, string prefix, int depth)
            {
                Require(depth <= 24 && sourceDirs.Count < DirectoryLimit, "Troppe sottocartelle. Scegli una cartella più piccola.");
                sourceDirs.Add(prefix, dir);
                foreach (var entry in Native.Entries(dir)) {
                    token.ThrowIfCancellationRequested();
                    Require(++entries <= EntryLimit, "Oltre 20.000 elementi. Scegli una cartella più piccola.");
                    string relative = Path.Combine(prefix, entry.Key);
                    Require(Destination.Length + relative.Length + 44 < 248, "Percorso troppo lungo. Scegli una cartella più vicina ai file.");
                    if (entry.Value) {
                        var child = Hold(Native.Child(dir, entry.Key, true, false));
                        Native.Check(child, true, input.Serial);
                        Visit(child, relative, depth + 1);
                    } else if (Filter.Includes(entry.Key)) {
                        Require(Files.Count < FileLimit, "Oltre 2.048 file selezionati. Dividi la copia in più cartelle.");
                        var h = Hold(Native.Child(dir, entry.Key, false, false));
                        var id = Native.Check(h, false, input.Serial);
                        var file = Hold(new FileStream(h, FileAccess.Read));
                        Require(file.Length <= Limit - Total, "Copia superiore a 128 GiB.");
                        Total += file.Length;
                        Files.Add(new Item { Relative = relative, Length = file.Length, Source = file, Original = id });
                    } else ++Other;
                }
            }

            internal string Inventory()
            {
                var text = new StringBuilder();
                if (Filter.All) foreach (string dir in sourceDirs.Keys.Where(d => d.Length > 0).OrderBy(d => d, StringComparer.Ordinal))
                    text.Append("DIRECTORY  ").Append(dir).Append("\r\n");
                foreach (var item in Files) text.Append(item.Digest).Append("  ").Append(item.Length.ToString(CultureInfo.InvariantCulture))
                    .Append("  ").Append(item.Relative).Append("\r\n");
                return text.ToString();
            }

            internal string Snapshot()
            {
                Visit(origin, "", 0);
                Require(Files.Count > 0, "Nessun file corrisponde alla selezione nella cartella indicata.");
                Require(Total > 0, "Tutti i file selezionati sono vuoti. Verifica gli originali prima di procedere.");
                output.Space(Total, Files.Count + sourceDirs.Count);
                Files.Sort((a,b) => String.CompareOrdinal(a.Relative, b.Relative));
                var state = new StringBuilder().Append(Filter.Scope).Append('\n').Append(Other).Append('\n');
                foreach (var pair in sourceDirs.OrderBy(p => p.Key, StringComparer.Ordinal))
                    state.Append(pair.Key).Append('\t').Append(Native.Check(pair.Value, true, input.Serial)).Append('\n');
                int n = 0;
                foreach (var item in Files) {
                    Report("Calcolo SHA-256 degli originali  ·  " + (++n) + " di " + Files.Count);
                    item.Digest = Transfer(item.Source, null, item.Length);
                    state.Append(item.Original).Append('\n');
                }
                Recheck();
                return HashText(state.ToString());
            }

            string Transfer(FileStream from, FileStream to, long length)
            {
                from.Position = 0;
                var check = new ContentCheck();
                using (var sha = SHA256.Create()) {
                    long remaining = length;
                    while (remaining > 0) {
                        token.ThrowIfCancellationRequested();
                        int n = from.Read(buffer, 0, (int)Math.Min(remaining, buffer.Length));
                        Require(n > 0, "Lettura incompleta. Controlla il supporto.");
                        check.Examine(buffer, n, remaining == length);
                        sha.TransformBlock(buffer, 0, n, null, 0);
                        if (to != null) to.Write(buffer, 0, n);
                        remaining -= n;
                    }
                    Require(from.ReadByte() == -1, "La dimensione di un file è cambiata.");
                    sha.TransformFinalBlock(buffer, 0, 0);
                    if (to != null) to.Flush(true);
                    return Hex(sha.Hash);
                }
            }

            SafeFileHandle ExportDir(string relative)
            {
                SafeFileHandle h;
                if (outputDirs.TryGetValue(relative, out h)) return h;
                var parent = ExportDir(Path.GetDirectoryName(relative));
                h = Hold(Native.Child(parent, Path.GetFileName(relative), true, true));
                Native.Check(h, true, output.Serial);
                outputDirs.Add(relative, h);
                return h;
            }

            void VerifyTree(Dictionary<string, SafeFileHandle> directories, bool exported)
            {
                var expected = new HashSet<string>(Files.Select(f => f.Relative), StringComparer.Ordinal);
                int remaining = exported ? Files.Count + directories.Count - 1 : entries;
                foreach (var pair in directories) {
                    token.ThrowIfCancellationRequested();
                    Native.Check(pair.Value, true, exported ? output.Serial : input.Serial);
                    foreach (var entry in Native.Entries(pair.Value)) {
                        token.ThrowIfCancellationRequested();
                        Require(--remaining >= 0, "Il contenuto delle cartelle è cambiato.");
                        string name = Path.Combine(pair.Key, entry.Key);
                        if (entry.Value) Require(directories.ContainsKey(name), "Le sottocartelle sono cambiate.");
                        else if (exported || Filter.Includes(name))
                            Require(expected.Remove(name), "I file della cartella sono cambiati.");
                    }
                }
                Require(remaining == 0 && expected.Count == 0, "Mancano file previsti dal piano.");
            }

            void Publish(FileStream stream, string text)
            {
                var bytes = Utf8.GetBytes(text);
                long start = stream.Position;
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(true);
                stream.Position = start;
                Require(TransferRange(stream, bytes), "Registro USB non verificabile.");
            }

            bool TransferRange(FileStream stream, byte[] expected)
            {
                int offset = 0;
                while (offset < expected.Length) {
                    int n = stream.Read(buffer, 0, Math.Min(buffer.Length, expected.Length - offset));
                    if (n <= 0) return false;
                    for (int i = 0; i < n; ++i) if (expected[offset++] != buffer[i]) return false;
                }
                return stream.Length == stream.Position;
            }

            internal void Export(string name, string seal, string inventory)
            {
                Report("Verifico il piano e preparo il registro USB…");
                Recheck();
                VerifyTree(sourceDirs, false);
                output.Space(Total, Files.Count + sourceDirs.Count);
                Native.RequireAbsent(target, name);
                token.ThrowIfCancellationRequested();
                var journal = Hold(Native.Child(target, name + ".txt", false, true));
                Native.Check(journal, false, output.Serial);
                var log = Hold(new FileStream(journal, FileAccess.ReadWrite));
                Publish(log, "PENDING " + seal + "\r\nCartella " + name + "\r\n" + Filter.Scope.Replace("\n", "\r\n") + "\r\n" +
                    Filter.Coverage(Files).Replace("\n", "\r\n") +
                    "Senza la riga finale VERIFIED e lo stesso sigillo la copia è incompleta. Conservare gli originali.\r\n" +
                    "Per annullare verificare gli originali e rimuovere manualmente solo le copie riconosciute. " +
                    "Preservare i file incerti.\r\nSHA-256  byte  percorso relativo\r\n" + inventory);
                Report("Registro scritto. Creo la nuova cartella sulla chiavetta…");
                var root = Hold(Native.Child(target, name, true, true));
                Publish(log, "CREATED " + Native.Check(root, true, output.Serial) + "\r\n");
                outputDirs.Add("", root);
                if (Filter.All) foreach (string relative in sourceDirs.Keys) {
                    token.ThrowIfCancellationRequested();
                    ExportDir(relative);
                }
                int n = 0;
                foreach (var f in Files) {
                    Report("Copio sulla chiavetta  ·  " + (++n) + " di " + Files.Count);
                    Require(Filter.Includes(f.Relative), "File non incluso nella selezione approvata.");
                    var dir = ExportDir(Path.GetDirectoryName(f.Relative));
                    var h = Hold(Native.Child(dir, Path.GetFileName(f.Relative), false, true));
                    Native.Check(h, false, output.Serial);
                    f.Copy = Hold(new FileStream(h, FileAccess.ReadWrite));
                    Require(Transfer(f.Source, f.Copy, f.Length) == f.Digest, "Origine cambiata durante la copia.");
                }
                n = 0;
                foreach (var f in Files) {
                    Report("Rileggo e confronto SHA-256  ·  " + (++n) + " di " + Files.Count);
                    Require(Native.Check(f.Source.SafeFileHandle, false, input.Serial) == f.Original &&
                        Transfer(f.Copy, null, f.Length) == f.Digest, "Copia non verificata. Conserva gli originali.");
                    Native.Check(f.Copy.SafeFileHandle, false, output.Serial);
                }
                VerifyTree(sourceDirs, false);
                VerifyTree(outputDirs, true);
                Recheck();
                token.ThrowIfCancellationRequested();
                Publish(log, "VERIFIED " + seal + "\r\n");
            }
        }

        static void CheckDrive(bool usb, uint kind)
        {
            Require(kind == (usb ? 2u : 3u),
                usb ? "Scegli una chiavetta USB removibile NTFS." : "Scegli una cartella su disco locale fisso NTFS.");
        }

        // VOLUME_DISK_EXTENTS and STORAGE_DEVICE_DESCRIPTOR on Windows x64.
        // A removable drive letter alone is insufficient evidence of USB media.
        internal static uint IdentifyDisk(bool usb, uint kind, byte[] extent, byte[] descriptor)
        {
            CheckDrive(usb, kind);
            Require(extent != null && extent.Length == 32 && BitConverter.ToUInt32(extent, 0) == 1 &&
                BitConverter.ToUInt32(extent, 8) != UInt32.MaxValue && BitConverter.ToInt64(extent, 16) >= 0 &&
                BitConverter.ToInt64(extent, 24) > 0, "Sono ammessi solo volumi su un singolo disco.");
            if (usb) Require(descriptor != null && descriptor.Length >= 36 &&
                BitConverter.ToUInt32(descriptor, 4) <= descriptor.Length && BitConverter.ToUInt32(descriptor, 4) >= 36 &&
                descriptor[10] == 1 && BitConverter.ToUInt32(descriptor, 28) == 7, "Identità USB removibile non confermata.");
            return BitConverter.ToUInt32(extent, 8);
        }

        sealed class Volume
        {
            internal string Root, Identity;
            internal uint Disk, Serial, Cluster;
            internal static Volume Inspect(string path, bool usb)
            {
                string mount = path.Substring(0, 3);
                uint kind;
                byte[] extent, descriptor = null;
#if MEDIA_BACKUP_TESTS
                // This routine only exists in the separately compiled test suite.
                MediaBackupTests.DeviceFixture(path, usb, out kind, out extent, out descriptor);
#else
                kind = Native.GetDriveType(mount);
#endif
                CheckDrive(usb, kind);
                var name = new StringBuilder(128);
                var fileSystem = new StringBuilder(64);
                uint serial, max, flags, sectors, bytes, free, all;
                Require(Native.GetVolumeNameForVolumeMountPoint(mount, name, name.Capacity), "Volume locale non identificabile.");
                Require(Native.GetVolumeInformation(name.ToString(), null, 0, out serial, out max, out flags, fileSystem,
                    fileSystem.Capacity) && fileSystem.ToString() == "NTFS", "Scegli cartelle su volumi NTFS.");
                Require(Native.GetDiskFreeSpace(name.ToString(), out sectors, out bytes, out free, out all) &&
                    sectors > 0 && bytes > 0, "Dimensione dei blocchi non verificabile.");
                var v = new Volume { Root = name.ToString(), Serial = serial, Cluster = checked(sectors * bytes) };
#if !MEDIA_BACKUP_TESTS
                using (var volume = Native.OpenVolume(v.Root.TrimEnd('\\'))) {
                    extent = Native.Control(volume, 0x00560000, null, 32, 32); // IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS
                    if (usb) descriptor = Native.Control(volume, 0x002D1400, new byte[12], 4096, 36); // StorageDeviceProperty
                }
#endif
                v.Disk = IdentifyDisk(usb, kind, extent, descriptor);
                v.Identity = v.Root + ":" + serial + ":" + v.Cluster + ":" + v.Disk + ":" +
                    BitConverter.ToInt64(extent, 16) + ":" + BitConverter.ToInt64(extent, 24) + ":" +
                    (descriptor == null ? "" : HashText(Hex(descriptor)));
                return v;
            }

            internal void Space(long size, int count)
            {
                ulong available, total, free;
                var budget = checked((ulong)size + (ulong)Cluster * (ulong)(count + 2) + 32UL * 1024 * 1024);
                Require(Native.GetDiskFreeSpaceEx(Root, out available, out total, out free) && available >= budget,
                    "Spazio insufficiente per copia, registro e margine di sicurezza.");
            }
        }

        static class Native
        {
            [StructLayout(LayoutKind.Sequential)]
            struct Info
            {
                internal uint Attributes, CreatedLo, CreatedHi, AccessLo, AccessHi, WriteLo, WriteHi,
                    VolumeSerial, SizeHi, SizeLo, Links, IndexHi, IndexLo;
            }
            [StructLayout(LayoutKind.Sequential)]
            struct Unicode
            {
                internal ushort Length, Maximum;
                internal IntPtr Buffer;
            }
            [StructLayout(LayoutKind.Sequential)]
            struct ObjectAttributes
            {
                internal int Length;
                internal IntPtr Root, Name;
                internal uint Attributes;
                internal IntPtr Security, Quality;
            }
            [StructLayout(LayoutKind.Sequential)]
            struct IoStatus { internal IntPtr Status, Information; }

            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
            static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint mode, uint flags, IntPtr template);
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
            internal static extern bool GetVolumeNameForVolumeMountPoint(string mount, StringBuilder name, int capacity);
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
            internal static extern bool GetVolumeInformation(string mount, StringBuilder label, int size, out uint serial,
                out uint max, out uint flags, StringBuilder fileSystem, int capacity);
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
            internal static extern uint GetDriveType(string mount);
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
            internal static extern bool GetDiskFreeSpace(string path, out uint sectors, out uint bytes, out uint free, out uint all);
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
            internal static extern bool GetDiskFreeSpaceEx(string path, out ulong available, out ulong total, out ulong free);
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
            static extern uint GetFinalPathNameByHandle(SafeFileHandle h, StringBuilder name, int capacity, uint flags);
            [DllImport("kernel32.dll")]
            static extern bool GetFileInformationByHandle(SafeFileHandle h, out Info info);
            [DllImport("kernel32.dll", SetLastError = true)]
            static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int kind, [Out] byte[] info, int length);
            [DllImport("kernel32.dll")]
            static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] input, int size, [Out] byte[] output,
                int capacity, out int used, IntPtr overlapped);
            [DllImport("ntdll.dll")]
            static extern uint NtCreateFile(out SafeFileHandle file, uint access, ref ObjectAttributes attrs,
                out IoStatus status, IntPtr size, uint attributes, uint share, uint disposition, uint options,
                IntPtr extended, uint extendedLength);

            internal static SafeFileHandle OpenVolume(string volume)
            {
                // Metadata only. No raw read/write access.
                var h = CreateFile(volume, 0, 7, IntPtr.Zero, 3, 0, IntPtr.Zero);
                Require(!h.IsInvalid, "Impossibile identificare il volume.");
                return h;
            }

            internal static byte[] Control(SafeFileHandle h, uint code, byte[] input, int capacity, int minimum)
            {
                int used;
                var result = new byte[capacity];
                Require(DeviceIoControl(h, code, input, input == null ? 0 : input.Length, result,
                    capacity, out used, IntPtr.Zero) && used >= minimum && used <= capacity, "Identità fisica del supporto non verificabile.");
                return result.Take(used).ToArray();
            }

            internal static SafeFileHandle Root(string volume)
            {
                var h = CreateFile(volume, 0x00100081, 1, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
                Require(!h.IsInvalid, "Volume non disponibile o in uso.");
                return h;
            }

            internal static void Match(SafeFileHandle h, string intended)
            {
                var name = new StringBuilder(512);
                uint count = GetFinalPathNameByHandle(h, name, name.Capacity, 1);
                Require(count > 0 && count < name.Capacity && String.Equals(name.ToString(), intended, StringComparison.Ordinal),
                    "Percorso effettivo diverso da quello scelto.");
            }

            // NT FILE_CREATE fails if a name already exists. Open one validated
            // component relative to a retained parent. Never resolve a reparse point.
            static uint Relative(SafeFileHandle parent, string part, uint access, uint disposition,
                uint options, out SafeFileHandle file)
            {
                CheckName(part);
                var name = new Unicode { Length = (ushort)(part.Length * 2), Maximum = (ushort)(part.Length * 2 + 2) };
                var attrs = new ObjectAttributes { Length = Marshal.SizeOf(typeof(ObjectAttributes)),
                    Root = parent.DangerousGetHandle(), Attributes = 0x1040 }; // OBJ_DONT_REPARSE | OBJ_CASE_INSENSITIVE
                try {
                    name.Buffer = Marshal.StringToHGlobalUni(part);
                    attrs.Name = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Unicode)));
                    Marshal.StructureToPtr(name, attrs.Name, false);
                    IoStatus status;
                    return NtCreateFile(out file, access, ref attrs, out status, IntPtr.Zero, 0, 1, disposition,
                        options | 0x00200020, IntPtr.Zero, 0); // FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT
                } finally {
                    Marshal.FreeHGlobal(name.Buffer);
                    Marshal.FreeHGlobal(attrs.Name);
                    GC.KeepAlive(parent);
                }
            }

            internal static void RequireAbsent(SafeFileHandle dir, string part)
            {
                SafeFileHandle h;
                uint status = Relative(dir, part, 0x00100080, 1, 0, out h);
                if (h != null) h.Dispose();
                Require(status == 0xC0000034, "Il percorso di destinazione non è libero.");
            }

            internal static SafeFileHandle Child(SafeFileHandle dir, string part, bool folder, bool create)
            {
                SafeFileHandle h;
                uint access = folder ? 0x00100081u : create ? 0xC0100000u : 0x80100000u;
                uint status = Relative(dir, part, access, create ? 2u : 1u, folder ? 1u : 0x40u, out h);
                if (status != 0 || h == null || h.IsInvalid) {
                    if (h != null) h.Dispose();
                    throw new Refusal(create ? "Creazione esclusiva non riuscita. Controlla la cartella e il supporto." :
                        "Un elemento è in uso, inaccessibile o cambiato. Chiudi le applicazioni e riprova.");
                }
                return h;
            }

            static void Attributes(uint attributes)
            {
                const uint forbidden = 0x400 | 0x1000 | 0x4000 | 0x40000 | 0x400000;
                Require((attributes & forbidden) == 0,
                    "Collegamenti, cartelle cloud, file EFS o non locali. Scegli una cartella locale senza questi elementi.");
            }

            internal static string Check(SafeFileHandle h, bool folder, uint serial)
            {
                Info i;
                Require(GetFileInformationByHandle(h, out i) && i.VolumeSerial == serial &&
                    (i.IndexLo != 0 || i.IndexHi != 0) && ((i.Attributes & 0x10) != 0) == folder &&
                    (folder || i.Links == 1), "Tipo, identità o numero di collegamenti non verificabile.");
                Attributes(i.Attributes);
                string identity = i.IndexHi + ":" + i.IndexLo + ":" + i.CreatedHi + ":" + i.CreatedLo;
                return folder ? identity : identity + ":" + i.WriteHi + ":" + i.WriteLo + ":" + i.SizeHi + ":" + i.SizeLo;
            }

            // FILE_ID_BOTH_DIR_INFO, x64 only. Enumerating a retained handle avoids
            // reopening the drive letter, directory aliases or paths during traversal.
            internal static IEnumerable<KeyValuePair<string, bool>> Entries(SafeFileHandle h)
            {
                var raw = new byte[65536];
                var strict = new UnicodeEncoding(false, false, true);
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                int kind = 11; // FileIdBothDirectoryRestartInfo
                while (true) {
                    if (!GetFileInformationByHandleEx(h, kind, raw, raw.Length)) {
                        int code = Marshal.GetLastWin32Error();
                        if (code == 18) yield break; // ERROR_NO_MORE_FILES
                        throw new Refusal("Impossibile completare l’elenco dei file locali.");
                    }
                    kind = 10;
                    int at = 0;
                    while (true) {
                        Require(at >= 0 && at <= raw.Length - 104, "Elenco delle cartelle incompleto.");
                        int next = BitConverter.ToInt32(raw, at), length = BitConverter.ToInt32(raw, at + 60);
                        Require(length > 0 && length <= 510 && at + 104 + length <= raw.Length &&
                            (next == 0 || next >= 104 + length), "Nome file non leggibile.");
                        string name = strict.GetString(raw, at + 104, length);
                        if (name != "." && name != "..") {
                            CheckName(name);
                            uint attributes = BitConverter.ToUInt32(raw, at + 56);
                            Attributes(attributes);
                            Require(names.Add(name), "Nomi file ambigui nella stessa cartella.");
                            yield return new KeyValuePair<string, bool>(name, (attributes & 0x10) != 0);
                        }
                        if (next == 0) break;
                        at = checked(at + next);
                    }
                }
            }
        }
    }
}
