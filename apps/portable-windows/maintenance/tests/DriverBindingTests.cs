using System;
using System.IO;
using System.Text;

namespace KernAid.Maintenance
{
    // Pure tests only. No driver, device, UAC, driver-store or filesystem calls.
    internal static class DriverBindingTests
    {
        private const string Inf = @"C:\Package\Sample.inf";
        private const string Hardware = @"USB\VID_1234&PID_4321";

        private static void Assert(bool ok)
        {
            if (!ok) throw new Exception("Driver binding validation failed.");
        }

        private static void Reject(Action action)
        {
            try { action(); }
            catch (InvalidOperationException) { return; }
            throw new Exception("Driver binding accepted an invalid input.");
        }

        private static byte[] Detail(string primary, string compatible)
        {
            byte[] ids = Encoding.Unicode.GetBytes(primary + "\0" + compatible);
            byte[] data = new byte[1576 + ids.Length];
            BitConverter.GetBytes(primary.Length + 1).CopyTo(data, 12);
            BitConverter.GetBytes(compatible.Length).CopyTo(data, 16);
            Encoding.Unicode.GetBytes(Inf + "\0").CopyTo(data, 544);
            ids.CopyTo(data, 1576);
            return data;
        }

        public static void Run()
        {
            Catalogs();
            DriverBinding.ValidatePath(Inf);
            foreach (string bad in new[] {
                null, "", "sample.inf", @"C:sample.inf", @"\\host\share\x.inf", @"\\?\C:\x.inf",
                @"C:\Test\..\sample.inf", @"C:\P\x.inf:stream.inf", @"C:\P\x.inf.bak", @"C:\P\NUL.inf",
                @"C:\P\*.inf", @"C:\P\x" + "\0" + ".inf", @"C:\P\" + new string('a', 260) + ".inf"
            }) Reject(() => DriverBinding.ValidatePath(bad));

            Assert(DriverBinding.VersionText(0x00010002FFFF0003UL) == "1.2.65535.3");
            Assert(DriverBinding.VersionText(0xFFFF000000000001UL) == "65535.0.0.1");
            Reject(() => DriverBinding.VersionText(0));

            string list = "OTHER\0" + Hardware + "\0\0";
            Assert(DriverBinding.HasHardware(list, Hardware.ToLowerInvariant()));
            Assert(!DriverBinding.HasHardware(list, Hardware.Substring(0, 7)));
            Assert(!DriverBinding.HasHardware(list, "OTHER\0" + Hardware));
            Assert(!DriverBinding.HasHardware(Hardware + "\0", Hardware));
            Assert(!DriverBinding.HasHardware("OTHER\0\0" + list, Hardware));
            Assert(!DriverBinding.HasHardware("\0" + list, Hardware));

            byte[] valid = Detail(Hardware, "");
            Assert(DriverBinding.ExactNode(valid, valid.Length, Inf.ToLowerInvariant(), Hardware.ToLowerInvariant()));
            Assert(!DriverBinding.ExactNode(valid, valid.Length, Inf, Hardware + "X"));
            Reject(() => DriverBinding.ExactNode(valid, valid.Length, @"C:\Other\sample.inf", Hardware));
            Reject(() => DriverBinding.ExactNode(valid, valid.Length - 2, Inf, Hardware));
            Reject(() => DriverBinding.ExactNode(valid, valid.Length + 2, Inf, Hardware));
            foreach (string primary in new[] { "", "OTHER" })
            {
                byte[] weak = Detail(primary, Hardware + "\0\0");
                Assert(!DriverBinding.ExactNode(weak, weak.Length, Inf, Hardware));
            }
            byte[] malformed = Detail(Hardware, "OTHER\0\0");
            Assert(DriverBinding.ExactNode(malformed, malformed.Length, Inf, Hardware));
            byte[] truncated = Detail(Hardware, "OTHER\0");
            Reject(() => DriverBinding.ExactNode(truncated, truncated.Length, Inf, Hardware));
            BitConverter.GetBytes(Int32.MaxValue).CopyTo(malformed, 16);
            Reject(() => DriverBinding.ExactNode(malformed, malformed.Length, Inf, Hardware));
            BitConverter.GetBytes(-1).CopyTo(malformed, 12);
            Reject(() => DriverBinding.ExactNode(malformed, malformed.Length, Inf, Hardware));
        }

        private static void Catalogs()
        {
            const string cat = @"C:\Package\Sample.cat";
            Assert(DriverBinding.LocalCatalogPath(Inf, "Sample.cat") == cat);
            Assert(DriverBinding.LocalCatalogPath(Inf, cat) == cat);
            Assert(DriverBinding.LocalCatalogPath(Inf, @"c:\PACKAGE\Sample.cat") == cat);
            foreach (string bad in new[] {
                null, "", ".cat", "sample.inf", "*.cat", "NUL.cat", "sample.cat:alt.cat",
                "sample.cat\0extra.cat", @"\\host\share\x.cat", @"c:Sample.cat", @"..\Sample.cat",
                @"C:\Package\sub\Sample.cat", @"C:\Package\..\Package\Sample.cat",
                @"C:\Package-2\Sample.cat", @"\\?\C:\Package\Sample.cat", @"\Sample.cat"
            }) Reject(() => DriverBinding.LocalCatalogPath(Inf, bad));

            var source = new MemoryStream(Encoding.ASCII.GetBytes("abc"));
            var staged = new MemoryStream(Encoding.ASCII.GetBytes("abc"));
            var other = new MemoryStream(Encoding.ASCII.GetBytes("another catalog"));
            var empty = new MemoryStream();
            string expected = DriverBinding.Digest(source);
            Assert(expected.Length == 64 && expected == expected.ToLowerInvariant());
            Assert(expected == DriverBinding.Digest(source) && expected != DriverBinding.Digest(other));
            int calls = 0;
            Action callback = () => calls++;
            Reject(() => DriverBinding.Digest(empty));
            Reject(() => DriverBinding.RevalidateCatalogs(expected, source, staged, null));
            Reject(() => DriverBinding.RevalidateCatalogs(null, source, staged, callback));
            Reject(() => DriverBinding.RevalidateCatalogs(expected.ToUpperInvariant(), source, staged, callback));
            Reject(() => DriverBinding.RevalidateCatalogs(expected, other, staged, callback));
            Reject(() => DriverBinding.RevalidateCatalogs(expected, source, other, callback));
            Assert(calls == 0);
            DriverBinding.RevalidateCatalogs(expected, source, staged, callback);
            Assert(calls == 1);
            Reject(() => DriverBinding.RevalidateCatalogs(expected, source, staged,
                delegate { calls++; throw new InvalidOperationException("Stale device"); }));
            Assert(calls == 2);
        }
    }
}
