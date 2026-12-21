using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace KernAid.Maintenance
{
    internal static class DriverCab
    {
        private const long GiB = 1024L * 1024 * 1024;
        private const string Invalid = "Archivio driver non ammesso. Usa il pacchetto firmato già estratto.";
        private const uint CabinetInfo = 0x10, FileInCabinet = 0x11, FileExtracted = 0x13;
        private const uint DoIt = 1, Skip = 2, Cancelled = 1223;

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate uint Callback(IntPtr context, uint notification, IntPtr param1, IntPtr param2);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern bool SetupIterateCabinetW(string cabinet, uint reserved, Callback callback, IntPtr context);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern bool CreateDirectoryW(string path, IntPtr security);

        public static void ExpandSingle(string path)
        {
            Guid id;
            string transaction = Path.GetDirectoryName(path);
            Check.Require(Guid.TryParseExact(Path.GetFileName(transaction), "N", out id) && id != Guid.Empty &&
                String.Equals(path, Path.Combine(Store.Root, id.ToString("N"), "Candidate"),
                    StringComparison.OrdinalIgnoreCase), Invalid);
            foreach (string folder in new[] { Store.Home, Store.Root, transaction, path }) Store.Private(folder);
            Extract(path);
        }

        // The source is held read-only (no write/delete sharing) for both passes.
        // Only the broker creates Candidate. All output inherits its private ACL.
        private static void Extract(string path)
        {
            string cabinet = null;
            foreach (string entry in Directory.EnumerateFileSystemEntries(path))
            {
                Check.Require(cabinet == null && entry.EndsWith(".cab", StringComparison.OrdinalIgnoreCase) &&
                    entry.Length < 255 && File.Exists(entry), Invalid);
                Store.Plain(entry);
                cabinet = entry;
            }
            Check.Require(cabinet != null, Invalid);
            using (var file = new FileStream(cabinet, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var reader = new BinaryReader(file))
            {
                Packages.VerifyFile(file);
                Check.Require(file.Length >= 36 && file.Length <= GiB && reader.ReadUInt32() == 0x4643534D, Invalid);
                // CFHEADER: reject multipart archives even when no file spans a boundary.
                file.Position = 28;
                int count = reader.ReadUInt16();
                Check.Require(count > 0 && count <= 2048 && (reader.ReadUInt16() & ~4) == 0, Invalid);
                file.Position = 34;
                Check.Require(reader.ReadUInt16() == 0, Invalid);
                var pass = new Pass(Path.Combine(path, "Expanded"), count);
                pass.Run(cabinet, false);
                pass.Run(cabinet, true);
                pass.Verify();
            }
        }

        private sealed class Entry
        {
            public string Path;
            public uint Length;
        }

        private sealed class Pass
        {
            private readonly string root;
            private readonly int count;
            private readonly List<Entry> items = new List<Entry>();
            private readonly HashSet<string> files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            private readonly HashSet<string> folders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            private readonly List<string> parents = new List<string>();
            private bool extract, failed, header;
            private int index, done;
            private long bytes;

            public Pass(string root, int count) { this.root = root; this.count = count; }

            public void Run(string source, bool write)
            {
                extract = write;
                index = 0;
                header = false;
                if (write)
                {
                    Check.Require(CreateDirectoryW(root, IntPtr.Zero), Invalid);
                    Store.Plain(root);
                    foreach (string dir in parents)
                    {
                        Check.Require(CreateDirectoryW(dir, IntPtr.Zero), Invalid);
                        Store.Plain(dir);
                    }
                }
                Check.Require(SetupIterateCabinetW(source, 0, Notify, IntPtr.Zero) && !failed &&
                    header && index == count && (!write || done == count), Invalid);
            }

            private uint Notify(IntPtr context, uint notification, IntPtr data, IntPtr param2)
            {
                // Never let managed exceptions escape through the native callback.
                try
                {
                    Check.Require(!failed && data != IntPtr.Zero, Invalid);
                    if (notification == CabinetInfo)
                    {
                        Check.Require(!header && index == 0, Invalid);
                        header = true;
                        return 0;
                    }
                    Check.Require(header, Invalid);
                    if (notification == FileInCabinet)
                    {
                        // FILE_IN_CABINET_INFO_W: pointer, two DWORDs, three WORDs, WCHAR[MAX_PATH].
                        Check.Require(index < count && Marshal.ReadInt32(data, IntPtr.Size + 4) == 0, Invalid);
                        string name = Marshal.PtrToStringUni(Marshal.ReadIntPtr(data));
                        uint size = unchecked((uint)Marshal.ReadInt32(data, IntPtr.Size));
                        int attrs = (ushort)Marshal.ReadInt16(data, IntPtr.Size + 12);
                        Check.Require((attrs & ~0xA1) == 0, Invalid); // read-only, archive, UTF name
                        string target = Target(name, size);
                        if (!extract)
                        {
                            items.Add(new Entry { Path = target, Length = size });
                            index++;
                            return Skip;
                        }
                        Check.Require(index == done && items[index].Path == target && items[index].Length == size &&
                            !File.Exists(target) && !Directory.Exists(target), Invalid);
                        char[] text = (target + "\0").ToCharArray();
                        Marshal.Copy(text, 0, IntPtr.Add(data, IntPtr.Size + 14), text.Length);
                        index++;
                        return DoIt;
                    }
                    if (notification == FileExtracted)
                    {
                        // FILEPATHS_W: target, source, Win32Error, flags.
                        Check.Require(extract && done < index && Marshal.ReadInt32(data, 2 * IntPtr.Size) == 0 &&
                            Marshal.PtrToStringUni(Marshal.ReadIntPtr(data)) == items[done].Path, Invalid);
                        done++;
                        return 0;
                    }
                    // This includes NEEDNEWCABINET. No alternate source is ever opened.
                }
                catch (Exception) { }
                failed = true;
                return notification == FileInCabinet ? Skip : Cancelled;
            }

            private string Target(string name, uint size)
            {
                Check.Require(!String.IsNullOrEmpty(name) && name.Length < 255 && size > 0 && size <= GiB, Invalid);
                string[] parts = name.Split('\\');
                Check.Require(parts.Length <= 9 && !Regex.IsMatch(name,
                    @"\.(?:cab|msu|msi|zip|7z|rar|tar|gz|iso|wim|lnk|url)\z",
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), Invalid);
                string full = root;
                for (int i = 0; i < parts.Length; i++)
                {
                    string part = parts[i];
                    Check.Require(part.Length > 0 && part.Length <= 150 && part == part.Trim(' ', '.') &&
                        Regex.IsMatch(part, @"\A[A-Za-z0-9_ .()+@&,$%#'-]+\z") &&
                        !Regex.IsMatch(part, @"\A(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com\d|lpt\d) *(?:\.|\z)",
                            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), Invalid);
                    full = Path.Combine(full, part);
                    Check.Require(full.Length < 255 && Path.GetFullPath(full) == full &&
                        full.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase), Invalid);
                    if (extract) continue;
                    Check.Require(!files.Contains(full), Invalid);
                    if (i < parts.Length - 1)
                    {
                        if (folders.Add(full)) parents.Add(full);
                    }
                    else Check.Require(!folders.Contains(full) && files.Add(full), Invalid);
                }
                if (!extract)
                    Check.Require((bytes += size) <= 2 * GiB && count + parents.Count * 2 + 4 < 4096, Invalid);
                return full;
            }

            public void Verify()
            {
                foreach (Entry item in items)
                {
                    Store.Plain(item.Path);
                    using (var file = new FileStream(item.Path, FileMode.Open, FileAccess.Read, FileShare.Read))
                    using (var reader = new BinaryReader(file))
                    {
                        Packages.VerifyFile(file);
                        Check.Require(file.Length == item.Length && (file.Length < 4 ||
                            reader.ReadUInt32() != 0x4643534D), Invalid);
                    }
                }
            }
        }
    }
}
