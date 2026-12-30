using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace KernAid.Portable
{
    // On-demand, local picker only. Labels are untrusted hints, never commands,
    // backup sources, evidence of a complete inventory or facts for a provider.
    internal static class ApplicationCatalog
    {
        private const int MaxLabel = 160, MaxEntries = 1024, MaxMilliseconds = 2500;
        private const int OpenLink = 8, QueryValue = 1, EnumerateKeys = 8;
        private const int MissingValue = 2, MoreData = 234;
        private static readonly string[] UnsafeFragments =
            { ".exe", ".msi", ".com ", ".cmd", ".bat", ".ps1", ".vbs", ".dll", ".lnk" };
        private static readonly StringComparer ByName = StringComparer.OrdinalIgnoreCase;
        private static readonly string[] Branch = { "Software", "Microsoft", "Windows", "CurrentVersion", "Uninstall" };

        internal static string[] Read(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) return new string[0];
            var labels = new SortedSet<string>(ByName);
            var clock = Stopwatch.StartNew();
            try
            {
                if (Environment.Is64BitOperatingSystem)
                    Scan(RegistryHive.LocalMachine, RegistryView.Registry64, labels, clock, token);
                Scan(RegistryHive.LocalMachine, RegistryView.Registry32, labels, clock, token);
                Scan(RegistryHive.CurrentUser, RegistryView.Default, labels, clock, token);
            }
            catch (DllNotFoundException) { return new string[0]; }
            catch (EntryPointNotFoundException) { return new string[0]; }
            catch (System.Security.SecurityException) { return new string[0]; }
            token.ThrowIfCancellationRequested();
            return new List<string>(labels).ToArray();
        }

        private static void Scan(RegistryHive hive, RegistryView view, SortedSet<string> labels,
            Stopwatch clock, CancellationToken token)
        {
            // Open individual path components, refusing registry links even in HKCU.
            var key = new SafeRegistryHandle(new IntPtr((int)hive), false);
            try
            {
                foreach (string part in Branch)
                {
                    token.ThrowIfCancellationRequested();
                    if (clock.ElapsedMilliseconds >= MaxMilliseconds || labels.Count >= MaxEntries) return;
                    var next = Open(key, part, view, true);
                    if (next == null) return;
                    key.Dispose();
                    key = next;
                }
                var name = new StringBuilder(256);
                var data = new byte[(MaxLabel + 1) * 2];
                for (int i = 0; i < MaxEntries && labels.Count < MaxEntries; i++)
                {
                    token.ThrowIfCancellationRequested();
                    if (clock.ElapsedMilliseconds >= MaxMilliseconds) return;
                    name.Clear();
                    int count = name.Capacity;
                    int rc = RegEnumKeyExW(key, i, name, ref count, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                    if (rc == MoreData) continue;
                    if (rc != 0) break;
                    if (count < 1 || count != name.Length) continue;
                    using (var app = Open(key, name.ToString(), view, false))
                    {
                        if (app == null) continue;
                        int size = data.Length, type;
                        if (RegQueryValueExW(app, "DisplayName", IntPtr.Zero, out type, data, ref size) != 0) continue;
                        string label = Decode((RegistryValueKind)type, data, size);
                        if (label != null) labels.Add(label);
                    }
                }
            }
            finally { key.Dispose(); }
        }

        private static SafeRegistryHandle Open(SafeRegistryHandle parent, string part, RegistryView view, bool branch)
        {
            if (String.IsNullOrEmpty(part) || part.Contains("\\") || part.Contains("/")) return null;
            SafeRegistryHandle key;
            int rights = (int)view | QueryValue | (branch ? EnumerateKeys : 0);
            if (RegOpenKeyExW(parent, part, OpenLink, rights, out key) != 0) return null;
            // Probe link metadata only, without retrieving the target.
            int type, size = 0;
            if (RegQueryValueExW(key, "SymbolicLinkValue", IntPtr.Zero, out type, null, ref size) == MissingValue)
                return key;
            key.Dispose();
            return null;
        }

        internal static string Decode(RegistryValueKind type, byte[] bytes, int size)
        {
            if (type != RegistryValueKind.String || bytes == null || size < 4 || size > bytes.Length ||
                size > (MaxLabel + 1) * 2 || (size & 1) != 0 || bytes[size - 1] != 0 || bytes[size - 2] != 0)
                return null;
            return Label(Encoding.Unicode.GetString(bytes, 0, size - 2));
        }

        private static string Label(string text)
        {
            if (String.IsNullOrEmpty(text) || text.Length > MaxLabel) return null;
            var clean = new StringBuilder();
            bool space = false, letter = false;
            foreach (char c in text)
            {
                if (c == ' ' || c == '\u00a0') { space = clean.Length != 0; continue; }
                if (!Char.IsLetterOrDigit(c) && ".+_#()[],-'®™".IndexOf(c) < 0) return null;
                if (space) clean.Append(' ');
                space = false;
                if (Char.IsLetter(c)) letter = true;
                clean.Append(c);
            }
            if (!letter) return null;
            string label = clean.ToString();
            if (label.Contains("..") || label.Contains(" --")) return null;
            string lower = label.ToLowerInvariant();
            if (lower.EndsWith(".com", StringComparison.Ordinal)) return null;
            foreach (string fragment in UnsafeFragments)
                if (lower.Contains(fragment)) return null;
            string first = lower.Split(' ')[0];
            if (first == "cmd" || first == "powershell" || first == "pwsh" || first == "msiexec" ||
                first == "rundll32" || first == "wscript" || first == "cscript") return null;
            return label;
        }

        private static string Words(string value)
        {
            var words = new StringBuilder(" ");
            foreach (char c in value)
            {
                if (Char.IsLetterOrDigit(c) || c == '+' || c == '#') words.Append(c);
                else if (words[words.Length - 1] != ' ') words.Append(' ');
            }
            return words.ToString().TrimEnd();
        }

        internal static string[] Match(string[] choices, string name)
        {
            string wanted = Label(name);
            if (choices == null || wanted == null) return new string[0];
            string query = Words(wanted);
            var matches = new SortedSet<string>(ByName);
            string exact = null;
            for (int i = 0; i < choices.Length && i < MaxEntries; i++)
            {
                string label = Label(choices[i]);
                if (label == null) continue;
                if (ByName.Equals(label, wanted)) { if (exact == null) exact = label; }
                else if (Words(label).IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0) matches.Add(label);
            }
            var result = new List<string>(matches);
            if (exact != null) result.Insert(0, exact);
            return result.ToArray();
        }

        [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int RegOpenKeyExW(SafeRegistryHandle parent, string subkey, int options,
            int rights, out SafeRegistryHandle key);
        [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int RegEnumKeyExW(SafeRegistryHandle key, int index, StringBuilder name, ref int length,
            IntPtr reserved, IntPtr className, IntPtr classSize, IntPtr lastWrite);
        [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int RegQueryValueExW(SafeRegistryHandle key, string name, IntPtr reserved,
            out int type, [Out] byte[] bytes, ref int length);
    }
}
