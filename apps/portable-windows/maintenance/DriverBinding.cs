using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace KernAid.Maintenance
{
    // Only the local, approved transaction may call Apply. Its caller owns
    // package ACLs, the verified export, durable journal and post-boot checks.
    internal static partial class DriverBinding
    {
        private const int MaxPath = 260, CompatDriver = 2;
        private const int SingleInf = 0x10000, QuietInstall = 0x800000, NoBrowse = 0x200;
        private const int NoOverwrite = 8, SourcePath = 1, FileExists = 80, NoMoreItems = 259;
        private const string Setup = "setupapi.dll";
        private static readonly IntPtr Zero = IntPtr.Zero;
        private static readonly UnicodeEncoding Unicode = new UnicodeEncoding(false, false, true);
        private const string DeviceProperties = "a45c254e-df1c-4efd-8020-67d146a850e0";

        public static string Inspect(string instanceId, string infPath, string classGuid, string hardwareId)
        {
            bool unused;
            using (var file = OpenInf(infPath))
                return Select(instanceId, infPath, classGuid, hardwareId, null, null, out unused);
        }

        public static bool Apply(string instanceId, string infPath, string classGuid, string hardwareId,
            string expectedVersion, string expectedCatalog, Action revalidate)
        {
            bool reboot;
            Require(revalidate != null && ExpectedDigest(expectedCatalog), "Piano driver incompleto.");
            using (var original = OpenInf(infPath))
            using (var sourceCat = OpenCatalog(infPath))
            {
                Require(Digest(sourceCat) == expectedCatalog, "Catalogo diverso da quello autorizzato.");
                string version = Select(instanceId, infPath, classGuid, hardwareId, null, null, out reboot);
                Require(version == expectedVersion, "Versione diversa da quella autorizzata.");
                // DiInstallDevice requires preinstallation. Never use an API
                // which also updates every matching device, or delete an OEM INF.
                try
                {
                    var path = new StringBuilder(MaxPath);
                    int size;
                    bool copied = SetupCopyOEMInfW(infPath, null, SourcePath, NoOverwrite,
                        path, path.Capacity, out size, Zero);
                    if (!copied && Marshal.GetLastWin32Error() != FileExists)
                        throw new InvalidOperationException("Importazione del pacchetto non riuscita.");
                    string name = Path.GetFileName(path.ToString());
                    string published = Published(name);
                    Require(Same(path.ToString(), published) || Same(path.ToString(), name), "Percorso INF pubblicato inatteso.");
                    string stored = StoreInf(name);
                    using (var target = OpenInf(published))
                    using (var package = OpenInf(stored))
                    using (var storedCat = OpenCatalog(stored))
                    {
                        string digest = Digest(original);
                        Require(digest == Digest(target) && digest == Digest(package) && Same(NodePath(stored), published),
                            "Il file INF pubblicato è diverso da quello verificato.");
                        Select(instanceId, published, classGuid, hardwareId, expectedVersion, delegate {
                            Require(Same(StoreInf(name), stored), "Archivio driver cambiato.");
                            RevalidateCatalogs(expectedCatalog, sourceCat, storedCat, revalidate);
                        }, out reboot);
                        return reboot;
                    }
                }
                catch (Exception ex)
                {
                    string reason = ex is InvalidOperationException ? ex.Message : "Operazione interrotta.";
                    throw new InvalidOperationException(reason +
                        " Il pacchetto potrebbe restare nell’archivio driver. Verificare il dispositivo.");
                }
            }
        }

        internal static string CatalogHash(string infPath)
        {
            using (var requested = OpenInf(infPath))
            {
                string systemInf = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF");
                if (Same(Path.GetDirectoryName(infPath), systemInf))
                {
                    string stored = StoreInf(Path.GetFileName(infPath));
                    using (var file = OpenInf(stored))
                    {
                        Require(Same(NodePath(stored), infPath) && Digest(requested) == Digest(file),
                            "L’INF pubblicato non corrisponde al pacchetto.");
                        using (var catalog = OpenCatalog(stored)) return Digest(catalog);
                    }
                }
                using (var catalog = OpenCatalog(infPath)) return Digest(catalog);
            }
        }

        private static bool ExpectedDigest(string digest)
        {
            return digest != null && Regex.IsMatch(digest, @"\A[a-f0-9]{64}\z");
        }

        internal static string Digest(Stream input)
        {
            Require(input.Length > 0 && input.Length <= 256L * 1024 * 1024, "Dimensione INF o CAT non ammessa.");
            input.Position = 0;
            using (var hash = SHA256.Create())
                return BitConverter.ToString(hash.ComputeHash(input)).Replace("-", "").ToLowerInvariant();
        }

        internal static void RevalidateCatalogs(string expected, Stream source, Stream stored, Action revalidate)
        {
            Require(revalidate != null && ExpectedDigest(expected) && Digest(source) == expected && Digest(stored) == expected,
                "Il catalogo del pacchetto non corrisponde a quello autorizzato.");
            revalidate();
        }

        private static string SignedCatalog(string path)
        {
            var signer = new Signer { Size = Marshal.SizeOf(typeof(Signer)) };
            Check(SetupVerifyInfFileW(path, Zero, ref signer), "Firma del catalogo INF non verificabile.");
            Require(!String.IsNullOrWhiteSpace(signer.Catalog) && !String.IsNullOrWhiteSpace(signer.Name),
                "Catalogo o firmatario assente.");
            return signer.Catalog;
        }

        // The catalog must be the one selected by SetupAPI. Do not select
        // the first .cat in the directory or follow a path supplied by an INF.
        internal static string LocalCatalogPath(string infPath, string reference)
        {
            ValidatePath(infPath);
            Require(!String.IsNullOrWhiteSpace(reference) && reference.Length < MaxPath &&
                !Regex.IsMatch(reference, @"[\p{C}/*?""<>|]"), "Nome catalogo non valido.");
            string leaf = Path.GetFileName(reference);
            Require(leaf.Length > 4 && leaf.IndexOf(':') < 0, "Nome catalogo non valido.");
            string path = Path.Combine(Path.GetDirectoryName(infPath), leaf);
            ValidatePackagePath(path, ".cat");
            Require(Same(reference, leaf) || Same(reference, path), "Catalogo esterno al pacchetto.");
            return path;
        }

        private static FileStream OpenCatalog(string path)
        {
            string catalog = LocalCatalogPath(path, SignedCatalog(path));
            var file = OpenPackageFile(catalog, ".cat");
            try
            {
                // Repeat signature verification with the exact catalog pinned.
                Require(Same(catalog, LocalCatalogPath(path, SignedCatalog(path))), "Catalogo del driver cambiato.");
                return file;
            }
            catch { file.Dispose(); throw; }
        }

        public static string InstalledInf(string instanceId)
        {
            using (var device = new Device(instanceId))
            {
                byte[] data = device.Property("a8b865dd-2e3d-4094-ad97-e593a70c75d6", 5, 0x12);
                string name = Unicode.GetString(data);
                Require(name.Length > 1 && name.IndexOf('\0') == name.Length - 1, "INF installato illeggibile.");
                return Published(name.Substring(0, name.Length - 1));
            }
        }

        private static string Published(string name)
        {
            Require(name != null && Regex.IsMatch(name, @"\A[oO][eE][mM][0-9]{1,10}\.[iI][nN][fF]\z"),
                "Serve un pacchetto OEM identificabile.");
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", name);
        }

        public static string StoreInf(string oemInfName)
        {
            var path = new StringBuilder(MaxPath);
            int size;
            Check(SetupGetInfDriverStoreLocationW(Published(oemInfName), Zero, Zero, path, path.Capacity, out size),
                "Pacchetto OEM assente dall’archivio driver.");
            string root = Path.Combine(Environment.SystemDirectory, @"DriverStore\FileRepository\");
            string stored = path.ToString();
            Require(stored.StartsWith(root, StringComparison.OrdinalIgnoreCase), "Archivio driver inatteso.");
            using (OpenInf(stored)) return stored;
        }

        // SetupAPI enumerates an INF in FileRepository by its published
        // name. Both lookups must agree before accepting that exact alias.
        private static string NodePath(string path)
        {
            string root = Path.Combine(Environment.SystemDirectory, @"DriverStore\FileRepository\");
            if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return path;
            int size;
            var name = new StringBuilder(MaxPath);
            Check(SetupGetInfPublishedNameW(path, name, name.Capacity, out size), "Nome INF non verificabile.");
            string oem = Path.GetFileName(name.ToString());
            string published = Published(oem);
            Require((Same(published, name.ToString()) || Same(oem, name.ToString())) && Same(StoreInf(oem), path),
                "Identità INF non confermata.");
            return published;
        }

        private static FileStream OpenInf(string path)
        {
            return OpenPackageFile(path, ".inf");
        }

        private static FileStream OpenPackageFile(string path, string extension)
        {
            ValidatePackagePath(path, extension);
            Require(new DriveInfo(path.Substring(0, 3)).DriveType == DriveType.Fixed,
                "Serve un pacchetto su un disco locale fisso.");
            for (string p = path; p != null; p = Path.GetDirectoryName(p))
                Require((File.GetAttributes(p) & FileAttributes.ReparsePoint) == 0,
                    "Collegamenti non ammessi nel percorso del pacchetto.");
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        }

        internal static void ValidatePath(string path)
        {
            ValidatePackagePath(path, ".inf");
        }

        private static void ValidatePackagePath(string path, string extension)
        {
            Require(path != null && path.Length < MaxPath && Regex.IsMatch(path, @"\A[A-Za-z]:\\") &&
                path.IndexOf(':', 2) < 0 && path.IndexOfAny(new[] { '\0', '/', '*', '?', '"', '|', '<', '>' }) < 0 &&
                path.EndsWith(extension, StringComparison.OrdinalIgnoreCase) && path == Path.GetFullPath(path),
                "Percorso del pacchetto locale non valido.");
            foreach (string part in path.Substring(3).Split('\\'))
                Require(part.Length != 0 && part.TrimEnd(' ', '.') == part &&
                    !Regex.IsMatch(part, @"\A(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|\z)",
                        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), "Nome percorso INF non valido.");
        }

        private static string Select(string instance, string path, string classText, string hardware,
            string applyVersion, Action revalidate, out bool reboot)
        {
            reboot = false;
            Guid expected;
            Require(Guid.TryParse(classText, out expected) && expected != Guid.Empty &&
                expected != new Guid("f2e7dd72-6468-4e36-b6f1-6488f42c1b52") && ValidId(hardware),
                "Classe o identificativo hardware non consentito.");
            using (var device = new Device(instance))
            {
                device.Validate(expected, hardware);
                Guid actual;
                int size;
                Check(SetupDiGetINFClassW(path, out actual, new StringBuilder(MaxPath), MaxPath, out size),
                    "Classe INF non leggibile.");
                Require(actual == expected, "Classe INF diversa dal dispositivo.");
                SignedCatalog(path);

                Driver selected = device.Find(NodePath(path), hardware);
                string version = VersionText(selected.Version);
                if (applyVersion != null)
                {
                    Require(version == applyVersion && revalidate != null, "Versione del pacchetto pubblicato inattesa.");
                    device.Validate(expected, hardware);
                    revalidate();
                    // Pass the exact driver node, never NULL or INSTALLCOPYINFDRIVERS.
                    Check(DiInstallDevice(Zero, device.Set, ref device.Info, ref selected, 0, out reboot),
                        "Windows non ha completato l’associazione del driver.");
                }
                else device.Validate(expected, hardware);
                return version;
            }
        }

        internal static string VersionText(ulong bits)
        {
            Require(bits != 0, "Versione del driver assente.");
            return String.Format(CultureInfo.InvariantCulture, "{0}.{1}.{2}.{3}",
                bits >> 48, (bits >> 32) & 65535, (bits >> 16) & 65535, bits & 65535);
        }

        private sealed class Device : IDisposable
        {
            internal IntPtr Set;
            internal DeviceInfo Info;
            private readonly string instance;
            private bool hasList;

            internal Device(string id)
            {
                Require(Environment.Is64BitProcess && ValidId(id), "Dispositivo o architettura non valida.");
                instance = id;
                Set = SetupDiCreateDeviceInfoList(Zero, Zero);
                Check(Set != new IntPtr(-1) && Set != Zero, "Elenco dispositivi non disponibile.");
                try
                {
                    Info.Size = Marshal.SizeOf(typeof(DeviceInfo));
                    Check(SetupDiOpenDeviceInfoW(Set, id, Zero, 0, ref Info), "Dispositivo non trovato.");
                    Present();
                }
                catch { Dispose(); throw; }
            }

            internal byte[] Property(string guid, int pid, int expected)
            {
                var key = new PropertyKey { Format = new Guid(guid), Id = pid };
                var data = new byte[65536];
                int type, length;
                Check(SetupDiGetDevicePropertyW(Set, ref Info, ref key, out type, data, data.Length, out length, 0),
                    "Proprietà del dispositivo non leggibile.");
                Require(type == expected && length > 0 && length <= data.Length, "Formato proprietà inatteso.");
                Array.Resize(ref data, length);
                return data;
            }

            private void Present()
            {
                int size;
                var text = new StringBuilder(512);
                Check(SetupDiGetDeviceInstanceIdW(Set, ref Info, text, text.Capacity, out size),
                    "Istanza non verificabile.");
                var present = Property("540b947e-8b40-45bc-a8a2-6a0b894cbda2", 5, 0x11);
                Require(Same(instance, text.ToString()) && present.Length == 1 && present[0] == 255,
                    "Istanza assente o diversa.");
            }

            internal void Validate(Guid expected, string hardware)
            {
                Present();
                Require(Info.Class == expected && new Guid(Property(DeviceProperties, 10, 0x0d)) == expected,
                    "Classe del dispositivo cambiata.");
                string list = Unicode.GetString(Property(DeviceProperties, 3, 0x2012));
                Require(HasHardware(list, hardware), "L’hardware non corrisponde al piano.");
            }

            internal Driver Find(string path, string hardware)
            {
                var options = new Parameters { Size = Marshal.SizeOf(typeof(Parameters)) };
                Check(SetupDiGetDeviceInstallParamsW(Set, ref Info, ref options), "Parametri non disponibili.");
                options.Flags |= SingleInf | QuietInstall | NoBrowse;
                options.Path = path;
                Check(SetupDiSetDeviceInstallParamsW(Set, ref Info, ref options), "Impossibile limitare la ricerca INF.");
                Check(SetupDiBuildDriverInfoList(Set, ref Info, CompatDriver), "Ricerca INF non riuscita.");
                hasList = true;
                var match = new Driver();
                for (int i = 0; i < 256; i++)
                {
                    var node = new Driver { Size = Marshal.SizeOf(typeof(Driver)) };
                    if (!SetupDiEnumDriverInfoW(Set, ref Info, CompatDriver, i, ref node))
                    {
                        int error = Marshal.GetLastWin32Error();
                        Require(error == NoMoreItems && match.Size != 0, "Nessun driver hardware univoco e verificato.");
                        return match;
                    }
                    int length;
                    byte[] data = new byte[65536];
                    // x64 SP_DRVINFO_DETAIL_DATA_W.cbSize is sizeof the fixed
                    // structure, not the capacity of the trailing ID buffer.
                    Buffer.BlockCopy(BitConverter.GetBytes(1584), 0, data, 0, 4);
                    Check(SetupDiGetDriverInfoDetailW(Set, ref Info, ref node, data, data.Length, out length),
                        "Dettagli INF non leggibili.");
                    if (!ExactNode(data, length, path, hardware)) continue;
                    Require(match.Size == 0, "Più sezioni INF corrispondono allo stesso hardware.");
                    match = node;
                }
                throw new InvalidOperationException("Elenco dei driver incompleto.");
            }

            public void Dispose()
            {
                if (hasList) SetupDiDestroyDriverInfoList(Set, ref Info, CompatDriver);
                SetupDiDestroyDeviceInfoList(Set);
            }
        }

        private static bool ValidId(string id)
        {
            return !String.IsNullOrWhiteSpace(id) && id.Length < 512 && id.Trim() == id &&
                !Regex.IsMatch(id, @"[\x00-\x1F]");
        }

        internal static bool HasHardware(string list, string id)
        {
            if (!ValidId(id) || list == null || list.Length < 3 || list[0] == '\0' ||
                list.IndexOf("\0\0", StringComparison.Ordinal) != list.Length - 2) return false;
            return Array.Exists(list.Split('\0'), x => Same(x, id));
        }

        // See SP_DRVINFO_DETAIL_DATA_W. The first ID is hardware only when
        // CompatIDsOffset > 1, all remaining IDs are weaker compatible matches.
        internal static bool ExactNode(byte[] data, int length, string path, string hardware)
        {
            const int InfOffset = 544, HardwareOffset = 1576;
            Require(length >= HardwareOffset + 2 && length <= data.Length && (length & 1) == 0,
                "Dettagli INF troncati.");
            int offset = BitConverter.ToInt32(data, 12);
            int compatible = BitConverter.ToInt32(data, 16);
            int available = (length - HardwareOffset) / 2;
            Require(offset >= 0 && offset <= available && compatible >= 0 && compatible <= available - offset,
                "Elenco ID del driver non valido.");
            string inf = Unicode.GetString(data, InfOffset, MaxPath * 2);
            int end = inf.IndexOf('\0');
            Require(end > 0 && Same(inf.Substring(0, end), path), "INF selezionato diverso da quello verificato.");
            if (offset <= 1) return false;
            if (compatible > 0)
            {
                string list = Unicode.GetString(data, HardwareOffset + offset * 2, compatible * 2);
                Require(list.Length >= 3 && list[0] != '\0' &&
                    list.IndexOf("\0\0", StringComparison.Ordinal) == list.Length - 2, "Elenco compatibilità non valido.");
            }
            string primary = Unicode.GetString(data, HardwareOffset, offset * 2);
            return ValidId(hardware) && Same(primary, hardware + "\0");
        }

        private static bool Same(string left, string right)
        {
            return String.Equals(left, right, StringComparison.OrdinalIgnoreCase);
        }

        private static void Check(bool success, string reason)
        {
            if (!success) throw new InvalidOperationException(reason + " (0x" +
                Marshal.GetLastWin32Error().ToString("X8", CultureInfo.InvariantCulture) + ")");
        }

        private static void Require(bool ok, string reason)
        {
            if (!ok) throw new InvalidOperationException(reason);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PropertyKey { public Guid Format; public int Id; }

        [StructLayout(LayoutKind.Sequential)]
        private struct DeviceInfo
        {
            public int Size;
            public Guid Class;
            public int DevInst;
            public IntPtr Reserved;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Parameters
        {
            public int Size, Flags, FlagsEx;
            public IntPtr Parent, Callback, Context, Queue, ClassReserved;
            public int Reserved;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = MaxPath)] public string Path;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Driver
        {
            public int Size, Type;
            public IntPtr Reserved;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Description;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Manufacturer;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Provider;
            public System.Runtime.InteropServices.ComTypes.FILETIME Date;
            public ulong Version;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Signer
        {
            public int Size;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = MaxPath)] public string Catalog;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = MaxPath)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = MaxPath)] public string Version;
            public int Score;
        }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr SetupDiCreateDeviceInfoList(IntPtr cls, IntPtr parent);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool SetupDiOpenDeviceInfoW(IntPtr set, string id, IntPtr parent, int flags, ref DeviceInfo info);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool SetupDiGetDeviceInstanceIdW(IntPtr set, ref DeviceInfo info, StringBuilder id, int capacity, out int size);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true)]
        private static extern bool SetupDiGetDevicePropertyW(IntPtr set, ref DeviceInfo info, ref PropertyKey key,
            out int type, [Out] byte[] bytes, int length, out int size, int flags);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool SetupDiGetINFClassW(string path, out Guid cls, StringBuilder name, int capacity, out int size);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool SetupVerifyInfFileW(string path, IntPtr platform, ref Signer signer);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true)]
        private static extern bool SetupDiGetDeviceInstallParamsW(IntPtr set, ref DeviceInfo info, ref Parameters options);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true)]
        private static extern bool SetupDiSetDeviceInstallParamsW(IntPtr set, ref DeviceInfo info, ref Parameters options);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true)]
        private static extern bool SetupDiBuildDriverInfoList(IntPtr set, ref DeviceInfo info, int type);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true)]
        private static extern bool SetupDiEnumDriverInfoW(IntPtr set, ref DeviceInfo info, int type, int index, ref Driver node);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true)]
        private static extern bool SetupDiGetDriverInfoDetailW(IntPtr set, ref DeviceInfo info, ref Driver node,
            [In, Out] byte[] data, int length, out int size);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true)]
        private static extern bool SetupDiDestroyDriverInfoList(IntPtr set, ref DeviceInfo info, int type);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true)]
        private static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool SetupGetInfPublishedNameW(string file, StringBuilder buffer, int capacity, out int size);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool SetupGetInfDriverStoreLocationW(string file, IntPtr platform, IntPtr locale,
            StringBuilder buffer, int capacity, out int size);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Setup, ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool SetupCopyOEMInfW(string inf, string source, int type, int flags,
            StringBuilder path, int capacity, out int size, IntPtr component);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("newdev.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool DiInstallDevice(IntPtr parent, IntPtr set, ref DeviceInfo info,
            ref Driver node, int flags, out bool reboot);
    }
}
