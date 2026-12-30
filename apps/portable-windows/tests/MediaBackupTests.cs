#if MEDIA_BACKUP_TESTS
using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace KernAid.Portable
{
    internal static class MediaBackupTests
    {
        static readonly CancellationToken None = CancellationToken.None;
        static string fixture;

        // Only emulate device identification. Exercise the same native directory
        // traversal, held handles, exclusive creates, flush and reread as the app.
        internal static void DeviceFixture(string path, bool usb, out uint kind, out byte[] extent, out byte[] descriptor)
        {
            Check(fixture != null && (path == Path.Combine(fixture, "from") || path == Path.Combine(fixture, "to")),
                "Only the isolated test folders may be used.");
            kind = usb ? 2u : 3u;
            extent = new byte[32];
            extent[0] = 1;
            extent[8] = (byte)(path.EndsWith(@"\to", StringComparison.Ordinal) ? 2 : 1);
            extent[29] = 1;
            descriptor = null;
            if (usb) {
                descriptor = new byte[36];
                descriptor[4] = 36;
                descriptor[10] = 1;
                descriptor[28] = 7;
            }
        }

        static void Check(bool success, string reason)
        {
            if (!success) throw new Exception(reason);
        }

        static void Refuses(Action attempt, string name)
        {
            try { attempt(); }
            catch (MediaBackup.Refusal) { return; }
            throw new Exception("Unexpected approval: " + name);
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern bool CreateHardLink(string link, string existing, IntPtr security);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.U1)]
        static extern bool CreateSymbolicLink(string link, string target, int flags);

        static void CheckDiskPolicy()
        {
            var extent = new byte[32];
            extent[0] = 1;
            extent[8] = 13;
            extent[27] = 1;
            var desc = new byte[36];
            desc[4] = 36;
            desc[10] = 1;
            desc[28] = 7;
            Check(MediaBackup.IdentifyDisk(true, 2, extent, desc) == 13 &&
                MediaBackup.IdentifyDisk(false, 3, extent, null) == 13, "single device identity");
            Refuses(() => MediaBackup.IdentifyDisk(true, 3, extent, desc), "fixed disk target");
            Refuses(() => MediaBackup.IdentifyDisk(false, 2, extent, null), "removable source");
            Refuses(() => MediaBackup.IdentifyDisk(true, 2, extent, new byte[12]), "partial USB identity");
            desc[28] = 17;
            Refuses(() => MediaBackup.IdentifyDisk(true, 2, extent, desc), "non-USB bus");
            desc[28] = 7;
            desc[10] = 0;
            Refuses(() => MediaBackup.IdentifyDisk(true, 2, extent, desc), "non-removable device");
            desc[10] = 1;
            extent[0] = 2;
            Refuses(() => MediaBackup.IdentifyDisk(true, 2, extent, desc), "multi-extent disk");
            Console.WriteLine("PASS  Media export rejects ambiguous disk metadata (synthetic descriptors)");
        }

        static string Hash(string file)
        {
            using (var stream = File.OpenRead(file))
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
        }

        static void Folders(string parent, out string from, out string to)
        {
            string root = fixture = Path.Combine(parent, "MediaBackupFixture-" + Guid.NewGuid().ToString("N"));
            from = Path.Combine(root, "from");
            to = Path.Combine(root, "to");
            Check(!Directory.Exists(root) && Directory.Exists(parent), "Require fresh lab location.");
            Directory.CreateDirectory(from);
            Directory.CreateDirectory(to);
        }

        static void TestSelection(string parent)
        {
            string from, to;
            Folders(parent, out from, out to);
            var pdf = Path.Combine(from, "fattura.PdF");
            File.WriteAllText(pdf, "synthetic PDF");
            File.WriteAllBytes(Path.Combine(from, "file.docx"), new byte[] { 1, 2, 3 });
            File.WriteAllText(Path.Combine(from, "copia.X7abc"), "synthetic custom type");
            File.WriteAllText(Path.Combine(from, "README"), "without a suffix");
            File.WriteAllText(Path.Combine(from, "altro.pdf.png"), "different final suffix");
            Directory.CreateDirectory(Path.Combine(from, "empty"));
            string child = Directory.CreateDirectory(Path.Combine(from, "nested")).FullName;
            File.WriteAllBytes(Path.Combine(child, "placeholder"), new byte[0]);
            var hidden = Path.Combine(child, "invisible.PDF");
            File.WriteAllText(hidden, "hidden data");
            File.SetAttributes(hidden, FileAttributes.Hidden);
            File.SetAttributes(child, FileAttributes.Hidden);
            Func<string[], bool, MediaBackup.Plan> prepare = (ext,full) => MediaBackup.Prepare(from, to, ext, full, null, None);
            foreach (var list in new[] {
                null, new string[0], new string[] { null }, new[] { "" }, new[] { "." },
                new[] { "pdf" }, new[] { "*.pdf" }, new[] { ".tar.gz" }, new[] { ".pdf " }, new[] { ".pdf\n" },
                new[] { ".?df" }, new[] { @".a\b" }, new[] { ".pă" }, new[] { ".pdf", ".PDF" },
                new[] { "." + new string('a', 33) }, Enumerable.Range(1, 97).Select(i => ".type" + i).ToArray(),
                new[] { ".bakx" }, new[] { ".pfx" }, new[] { ".key" }
            }) Refuses(() => prepare(list, false), "invalid, sensitive or empty filter result");
            Refuses(() => prepare(null, true), "null filters must not select all");
            Refuses(() => prepare(new[] { ".pdf" }, true), "conflicting full and filtered selection");
            var maximum = prepare(new[] { ".pdf" }.Concat(Enumerable.Range(1, 95).Select(i => ".type" + i)).ToArray(), false);
            Check(maximum.Count == 2 && !maximum.CompleteSelection && maximum.MissingFormats.Split(' ').Length == 95 &&
                maximum.Review.Contains(".pdf (2)") && maximum.Review.Contains(".type95"),
                "maximum filter count and uncovered extensions must be visible");
            var partial = prepare(new[] { ".PDF", ".xls", ".pNg", ".X7abc" }, false);
            Check(!partial.CompleteSelection && partial.MissingFormats==".xls", "missing files block unattended repair");
            MediaBackup.Copy(partial, null, None);
            Check(!partial.CompleteSelection && File.ReadAllText(partial.JournalPath).Contains("Nessun file trovato per .xls"),
                "valid checksums must not clear a missing category");
            var filters = new[] { ".PDF" };
            var p = prepare(filters, false);
            filters[0] = ".png";
            Check(p.Count == 2 && p.Manifest.Contains(Hash(pdf)) && p.Manifest.Contains(Hash(hidden)) &&
                !p.Manifest.Contains("altro") && p.Review.Contains(".pdf"), "exact extension including hidden files");
            MediaBackup.Copy(p, null, None);
            Check(Directory.GetFiles(p.OutputDirectory, "*", SearchOption.AllDirectories).Length == 2 &&
                File.Exists(Path.Combine(p.OutputDirectory, "fattura.PdF")) && !Directory.Exists(Path.Combine(p.OutputDirectory, "empty")),
                "mutable input array must not broaden selection");
            var mixed = prepare(new[] { ".docx", ".X7abc", ".pdf" }, false);
            Check(mixed.CompleteSelection && mixed.Count == 4 && mixed.Manifest.Contains("copia.X7abc"), "arbitrary mixed filters");
            MediaBackup.Copy(mixed, null, None);
            Check(File.ReadAllText(mixed.JournalPath).Contains(".docx .pdf .x7abc"), "canonical filter on receipt");
            var all = prepare(new string[0], true);
            Check(all.CompleteSelection && all.Count == 7 && all.Manifest.Contains("README") && all.Manifest.Contains("DIRECTORY  empty") &&
                all.Review.Contains("senza estensione"), "complete selection");
            MediaBackup.Copy(all, null, None);
            Check(Directory.Exists(Path.Combine(all.OutputDirectory, "empty")) &&
                new FileInfo(Path.Combine(all.OutputDirectory, @"nested\placeholder")).Length == 0 &&
                File.Exists(Path.Combine(all.OutputDirectory, @"nested\invisible.PDF")) &&
                Directory.GetFiles(all.OutputDirectory, "*", SearchOption.AllDirectories).Length == 7,
                "complete folder must preserve hidden file bytes, extensionless files and empty subfolders");
            var changed = prepare(new string[0], true);
            File.WriteAllText(Path.Combine(from, "extra"), "new after approval");
            Refuses(() => MediaBackup.Copy(changed, null, None), "additional extensionless file after approval");
            Check(!File.Exists(changed.JournalPath) && !Directory.Exists(changed.OutputDirectory), "unexpected writes on scope drift");
            Console.WriteLine("PASS  Explicit PDF, mixed and custom filters, immutable scope, all files, empty folders, hidden and extensionless files");
        }

        static void TestProtected(string parent)
        {
            string from, to;
            // Only empty name markers or field labels. No credential values.
            foreach (var name in new[] { "Gemrouter.private", "GemRouter.PRIVATE.bak", ".env.local", "Login Data",
                "client_secret.json", "id_ed25519", "auth.json", "store.pfx", "passwords.csv", "recovery-key.txt" }) {
                Folders(parent, out from, out to);
                File.WriteAllText(Path.Combine(from, "safe.txt"), "allowed");
                File.WriteAllBytes(Path.Combine(from, name), new byte[0]);
                Refuses(() => MediaBackup.Prepare(from, to, new string[0], true, null, None), "sensitive file name");
                Check(!Directory.EnumerateFileSystemEntries(to).Any(), "sensitive files must not create output");
            }
            foreach (var dir in new[] { ".codex", ".ssh", ".gemini", ".azure", "AppData", "Credentials" }) {
                Folders(parent, out from, out to);
                File.WriteAllText(Path.Combine(from, "safe.txt"), "allowed");
                Directory.CreateDirectory(Path.Combine(from, dir));
                Refuses(() => MediaBackup.Prepare(from, to, new[] { ".txt" }, false, null, None), "sensitive subtree");
                Refuses(() => MediaBackup.Prepare(Path.Combine(from, dir), to, new string[0], true, null, None), "sensitive ancestor");
            }
            Folders(parent, out from, out to);
            var candidate = Path.Combine(from, "document.bin");
            File.WriteAllText(candidate, "synthetic object");
            var approved = MediaBackup.Prepare(from, to, new[] { ".bin" }, false, null, None);
            File.WriteAllText(candidate, "Field label only. refresh_token");
            Refuses(() => MediaBackup.Copy(approved, null, None), "protected content after approval");
            foreach (var bytes in new[] {
                Encoding.ASCII.GetBytes("private key"),
                Encoding.UTF8.GetBytes("client_secret"),
                Encoding.ASCII.GetBytes("\"Authorization\": \"Bearer \""),
                Encoding.Unicode.GetBytes(new string('x', 131068) + "API_KEY"),
                new byte[] { 0x50, 0x4b, 3, 4, 0, 0, 1, 0 }
            }) {
                File.WriteAllBytes(candidate, bytes);
                Refuses(() => MediaBackup.Prepare(from, to, new string[0], true, null, None), "sensitive content marker");
                Check(!Directory.EnumerateFileSystemEntries(to).Any(), "protected content produced output");
            }
            Console.WriteLine("PASS  Reject credential-store paths, restricted file names, recognizable field labels across read boundaries and encrypted archive headers");
        }

        static void Test(string parent)
        {
            string from, to;
            Folders(parent, out from, out to);
            string child = Directory.CreateDirectory(Path.Combine(from, "Vacanze 2025")).FullName;
            string image = Path.Combine(child, "foto à.jpg");
            string movie = Path.Combine(from, "video.MP4");
            var images = new[] { ".jpg", ".mp4", ".png" };
            Func<MediaBackup.Plan> prepare = () => MediaBackup.Prepare(from, to, images, false, null, None);
            Refuses(() => prepare(), "empty list");
            Refuses(() => MediaBackup.Prepare(from, from, images, false, null, None), "same disk");
            foreach (string invalid in new[] { @"\\server\share", @"\\?\D:\", @"D:\", from + @"\..\from",
                from + @"\a:b", from + @"\NUL.jpg", from + @"\end.", from + @"\." })
                Refuses(() => MediaBackup.Prepare(invalid, to, images, false, null, None), "unsafe path");
            File.WriteAllBytes(image, new byte[0]);
            Refuses(() => prepare(), "empty files alone cannot satisfy a backup request");
            File.WriteAllText(image, "synthetic photo bytes");
            File.WriteAllBytes(movie, Enumerable.Range(0, 900001).Select(x => (byte)(x * 23)).ToArray());
            File.WriteAllText(Path.Combine(child, "excluded.txt"), "not media");
            File.WriteAllText(Path.Combine(from, "photo.jpg.exe"), "not a photo");
            string photoHash = Hash(image), videoHash = Hash(movie);
            using (var writer = File.Open(movie, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
                Refuses(() => prepare(), "concurrent writer");

            var plan = prepare();
            Check(plan.Count == 2 && plan.Bytes == new FileInfo(image).Length + new FileInfo(movie).Length &&
                plan.Review.Contains("2 file di altre estensioni") && plan.Manifest.Contains(photoHash) &&
                plan.Manifest.Contains(videoHash) && !Directory.EnumerateFileSystemEntries(to).Any(),
                "preparation must be exact and read-only");
            string receipt = MediaBackup.Copy(plan, null, None);
            var exported = Path.Combine(plan.OutputDirectory, "Vacanze 2025", Path.GetFileName(image));
            Check(receipt.Contains("SHA-256") && Hash(image) == photoHash && Hash(movie) == videoHash &&
                Hash(exported) == photoHash &&
                Hash(Path.Combine(plan.OutputDirectory, Path.GetFileName(movie))) == videoHash &&
                Directory.GetFiles(plan.OutputDirectory, "*", SearchOption.AllDirectories).Length == 2, "verified export");
            string text = File.ReadAllText(plan.JournalPath, Encoding.UTF8);
            Check(text.StartsWith("PENDING ") && text.Contains("CREATED ") && text.Contains(plan.Manifest) &&
                text.EndsWith("VERIFIED " + text.Substring(8, 64) + "\r\n"), "transactional journal");
            Refuses(() => MediaBackup.Copy(plan, null, None), "replay");
            Console.WriteLine("PASS  Media export, filtering, SHA-256, journal, protected originals, replay, unsafe paths");

            var changed = prepare();
            var stamp = File.GetLastWriteTimeUtc(image);
            File.WriteAllText(image, "synthetic photo bytes".ToUpperInvariant());
            File.SetLastWriteTimeUtc(image, stamp);
            Refuses(() => MediaBackup.Copy(changed, null, None), "same size and timestamp, different bytes");
            Check(!File.Exists(changed.JournalPath) && !Directory.Exists(changed.OutputDirectory), "changed source wrote files");
            var more = prepare();
            File.WriteAllText(Path.Combine(child, "new.png"), "additional");
            Refuses(() => MediaBackup.Copy(more, null, None), "additional file since approval");
            var collided = prepare();
            Directory.CreateDirectory(collided.OutputDirectory);
            string sentinel = Path.Combine(collided.OutputDirectory, "existing.txt");
            File.WriteAllText(sentinel, "protected");
            Refuses(() => MediaBackup.Copy(collided, null, None), "occupied output");
            Check(File.ReadAllText(sentinel) == "protected" && !File.Exists(collided.JournalPath), "overwrote output");
            var occupied = prepare();
            File.WriteAllText(occupied.JournalPath, "protected");
            Refuses(() => MediaBackup.Copy(occupied, null, None), "occupied journal");
            Check(File.ReadAllText(occupied.JournalPath) == "protected" && !Directory.Exists(occupied.OutputDirectory),
                "overwrote journal");
            Console.WriteLine("PASS  Media export rejects stale content, scope changes and name collisions before writes");

            var interrupted = prepare();
            using (var cancel = new CancellationTokenSource()) {
                try {
                    MediaBackup.Copy(interrupted, message => {
                        if (Directory.Exists(interrupted.OutputDirectory) &&
                            Directory.GetFiles(interrupted.OutputDirectory, "*", SearchOption.AllDirectories).Length == 1) cancel.Cancel();
                    }, cancel.Token);
                    throw new Exception("cancellation ignored");
                } catch (OperationCanceledException) { }
            }
            Check(Directory.GetFiles(interrupted.OutputDirectory, "*", SearchOption.AllDirectories).Length == 1 &&
                File.ReadAllText(interrupted.JournalPath).StartsWith("PENDING ") &&
                !File.ReadAllText(interrupted.JournalPath).Contains("\r\nVERIFIED "), "incomplete copy claimed verified");
            Refuses(() => MediaBackup.Copy(interrupted, null, None), "aborted plan reused");

            var during = prepare();
            bool writerBlocked = false;
            Refuses(() => MediaBackup.Copy(during, message => {
                if (!writerBlocked && Directory.Exists(during.OutputDirectory) &&
                    Directory.GetFiles(during.OutputDirectory, "*", SearchOption.AllDirectories).Length == during.Count) {
                    try {
                        using (File.Open(image, FileMode.Open, FileAccess.Write, FileShare.ReadWrite)) { }
                    } catch (IOException) { writerBlocked = true; }
                    File.WriteAllText(Path.Combine(during.OutputDirectory, "unrelated.txt"), "external");
                }
            }, None), "unexpected extra output");
            Check(writerBlocked && !File.ReadAllText(during.JournalPath).Contains("\r\nVERIFIED "), "writer during transfer");
            Console.WriteLine("PASS  Media export cancellation retains Pending, exclusive sources and external file detection");

            var swapped = prepare();
            Directory.Move(to, to + "-old");
            Directory.CreateDirectory(to);
            Refuses(() => MediaBackup.Copy(swapped, null, None), "same path but new directory");
            Check(!Directory.EnumerateFileSystemEntries(to).Any(), "replacement directory used");
            File.WriteAllText(Path.Combine(to, "safe.jpg"), "known media");
            Check(MediaBackup.Prepare(to, from, images, false, null, None).Count == 1, "media before reparse point");
            if (CreateSymbolicLink(Path.Combine(to, "link.jpg"), image, 2)) {
                Refuses(() => MediaBackup.Prepare(to, from, images, false, null, None), "reparse point");
                Console.WriteLine("PASS  Media export rejects file symlink");
            } else Console.WriteLine("SKIP  Creating unprivileged symlinks unavailable");
            Check(CreateHardLink(Path.Combine(child, "link.jpg"), image, IntPtr.Zero), "could not create fixture hardlink");
            Refuses(() => prepare(), "hardlinked media");
            Console.WriteLine("PASS  Media export rejects swapped folder and hard links");
        }

        public static int Main(string[] args)
        {
            Check(args.Length == 1, "Specify an existing disposable test directory under D:\\ailab.");
            string parent = Path.GetFullPath(args[0]);
            Check(parent.StartsWith(@"D:\ailab\", StringComparison.OrdinalIgnoreCase) && parent.Length < 145 &&
                Directory.Exists(parent), "Expected lab scratch directory.");
            for (var dir = new DirectoryInfo(parent); dir != null; dir = dir.Parent)
                Check((dir.Attributes & FileAttributes.ReparsePoint) == 0, "No test path junctions.");
            CheckDiskPolicy();
            TestSelection(parent);
            TestProtected(parent);
            Test(parent);
            return 0;
        }
    }
}
#endif
