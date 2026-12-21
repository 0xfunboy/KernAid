using System;
using System.IO;
using System.Reflection;
using System.Text;

namespace KernAid.Maintenance
{
    internal static class DriverCabTests
    {
        // A genuine single-folder uncompressed CAB. No installer, external
        // programs, network access, production paths or elevated token needed.
        private static byte[] Fixture(params string[] names)
        {
            int data = 44;
            foreach (string name in names) data += 17 + name.Length;
            using (var buffer = new MemoryStream())
            using (var writer = new BinaryWriter(buffer, Encoding.ASCII))
            {
                writer.Write(0x4643534D); writer.Write(0); writer.Write(data + 8 + names.Length * 4);
                writer.Write(0); writer.Write(44); writer.Write(0);
                writer.Write((ushort)0x0103); writer.Write((ushort)1); writer.Write((ushort)names.Length);
                writer.Write((ushort)0); writer.Write((ushort)1); writer.Write((ushort)0);
                writer.Write(data); writer.Write((ushort)1); writer.Write((ushort)0);
                for (int i = 0; i < names.Length; i++)
                {
                    writer.Write(4); writer.Write(i * 4); writer.Write((ushort)0);
                    writer.Write((ushort)0x5021); writer.Write((ushort)0); writer.Write((ushort)0x20);
                    writer.Write(Encoding.ASCII.GetBytes(names[i] + "\0"));
                }
                writer.Write(0);
                writer.Write((ushort)(names.Length * 4)); writer.Write((ushort)(names.Length * 4));
                for (int i = 0; i < names.Length; ++i) writer.Write(i + 1);
                return buffer.ToArray();
            }
        }

        private static void Extract(string folder, bool reject)
        {
            var method = typeof(DriverCab).GetMethod("Extract", BindingFlags.NonPublic | BindingFlags.Static);
            try { method.Invoke(null, new object[] { folder }); }
            catch (TargetInvocationException e)
            {
                if (reject && e.InnerException is Refusal) return;
                throw e.InnerException;
            }
            if (reject) throw new Exception("DriverCab accepted an invalid fixture.");
        }

        private static void ReadOnlyCopy(string folder, string cat)
        {
            // Some SetupAPI versions omit the archive's DOS attributes.
            File.SetAttributes(cat, FileAttributes.Archive | FileAttributes.ReadOnly);
            string manifest = Packages.Inspect(folder, false).Tree;
            bool refused = false;
            try { Packages.Inspect(folder, true); }
            catch (Refusal) { refused = true; }
            Check.Require(refused && (File.GetAttributes(cat) & FileAttributes.ReadOnly) != 0,
                "Writable inspection changed an external file.");

            // Exercise the handle operation only on this disposable CAB output.
            // The production route requires a private unjournalled transaction.
            var method = typeof(Packages).GetMethod("NormalizeCopy", BindingFlags.NonPublic | BindingFlags.Static);
            try { method.Invoke(null, new object[] { cat }); }
            catch (TargetInvocationException e) { throw e.InnerException; }
            Check.Require((File.GetAttributes(cat) & (FileAttributes.ReadOnly | FileAttributes.Archive)) == FileAttributes.Archive,
                "Unexpected file attributes after normalization.");
            Check.Require(Packages.Inspect(folder, true).Tree == manifest, "CAB payload changed.");
        }

        public static void Run()
        {
            string root = Path.GetFullPath(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")));
            string source = Path.Combine(root, "fixture.cab"), dest = Path.Combine(root, "Expanded");
            string child = Path.Combine(dest, "x64"), inf = Path.Combine(dest, "driver.inf");
            string cat = Path.Combine(child, "driver.cat"), extra = Path.Combine(root, "extra");
            Check.Require(!Directory.Exists(root) && !File.Exists(root) &&
                !root.StartsWith(Store.Home + "\\", StringComparison.OrdinalIgnoreCase), "Unsafe test folder.");
            Directory.CreateDirectory(root);
            try
            {
                foreach (string name in new[] { @"..\driver.cat", @"root\..\driver.cat", @"\root.cat",
                    @"x:/absolute.cat", @"\\host\file.cat", "file:stream", "part/name.cat", "NUL.cat",
                    "com1 .cat", "AUX", "folder.\\file.cat", "name ", "DRIVER.INF", "nested.CAB",
                    @"driver.inf\file.cat", @"file~1.cat", @"two\\file.cat", "shortcut.lnk" })
                {
                    File.WriteAllBytes(source, Fixture("driver.inf", name));
                    Extract(root, true);
                    Check.Require(!Directory.Exists(dest), "Preflight wrote output.");
                }
                foreach (int offset in new[] { 29, 30, 34, 47, 58 })
                {
                    byte[] changed = Fixture("driver.inf");
                    changed[offset] = offset == 29 ? (byte)9 : offset == 47 ? (byte)65 : (byte)2;
                    File.WriteAllBytes(source, changed);
                    Extract(root, true);
                    Check.Require(!Directory.Exists(dest), "Preflight failed to reject invalid cabinet.");
                }
                // Three files with individually permitted sizes exceed the total limit.
                byte[] oversized = Fixture("a.inf", "b.sys", "c.cat");
                for (int i = 0; i < 3; i++)
                    Array.Copy(BitConverter.GetBytes(1 << 30), 0, oversized, 44 + i * 22, 4);
                File.WriteAllBytes(source, oversized);
                Extract(root, true);
                Check.Require(!Directory.Exists(dest), "Aggregate size limit was checked too late.");
                byte[] package = Fixture("driver.inf", @"x64\driver.cat");
                package[44 + 17 + "driver.inf".Length + 14] = 0x21; // second CFFILE is read-only
                Encoding.ASCII.GetBytes("[V]\n").CopyTo(package, package.Length - 8);
                File.WriteAllBytes(source, package);
                bool refused = false;
                try { DriverCab.ExpandSingle(root); }
                catch (Refusal) { refused = true; }
                Check.Require(refused, "Broker accepted a non-transaction directory.");
                File.WriteAllText(extra, "extra");
                Extract(root, true);
                File.Delete(extra);
                Extract(root, false);
                Check.Require(File.ReadAllText(inf) == "[V]\n" &&
                    BitConverter.ToInt32(File.ReadAllBytes(cat), 0) == 2, "Wrong cabinet payload.");
                ReadOnlyCopy(dest, cat);
                Extract(root, true);
            }
            finally
            {
                Store.Plain(root);
                if (Directory.Exists(dest)) Store.Plain(dest);
                if (Directory.Exists(child)) Store.Plain(child);
                if (File.Exists(cat)) { Store.Plain(cat); File.SetAttributes(cat, FileAttributes.Normal); }
                foreach (string file in new[] { inf, cat, source, extra })
                    if (File.Exists(file)) File.Delete(file);
                if (Directory.Exists(child)) Directory.Delete(child, false);
                if (Directory.Exists(dest)) Directory.Delete(dest, false);
                Directory.Delete(root, false);
            }
        }
    }
}
