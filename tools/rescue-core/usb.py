"""Build a dual-mode KernAid USB disk image. Never open a disk or modify the ISO.

The source is the locked Debian mini.iso remastered by build.py. For another
release provide --iso-sha256 from its trusted build receipt. An image is never
made private by renaming it. The edition must match the newc file inventory.
"""
import argparse
from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import zlib


REPO = Path(__file__).resolve().parents[2]
SECTOR = 512
START = 131072
SECTORS = 131072
ISO_SIZE = START * SECTOR
SIZE = (START + SECTORS) * SECTOR
RESERVED, FAT_SECTORS, ROOT_SLOTS, SPC = 1, 128, 512, 4
ROOT = RESERVED + 2 * FAT_SECTORS
DATA = ROOT + ROOT_SLOTS * 32 // SECTOR
CLUSTER = SECTOR * SPC
LABEL = b"KERNAID    "
KNOWN_ISOS = {
    False: "4b72bff6c0326aec51e1f2a59862ba4b9330e548f7128cf8298088337068d6be",
    True: "54fa9aaa82e468486cdc2e9ddd6287b8d1a30d4434dcb91dd61fe4ccfecac9b5",
}
# SHA-256 of every byte outside build.remaster's four fixed file extents.
# This includes the ISO directory records naming those extents, El Torito,
# the signed EFI payload, BIOS loader, live kernel and both GPT tables.
TEMPLATE_HASH = "1dbd81a293d605d27088974686d393193b246acb0458b3dbfa585e7498d6c9a2"
INITRD = (6836224, 40761958)
MUTABLE = ((3975168, 7803), INITRD, (47599616, 164), (60086272, 1244))
PROFILE = "Gemrouter.private"
PROFILE_MEMBER = b"etc/kernaid-assistant/gemrouter.key"
WINDOWS = {
    "KernAid.exe": b"KERNAID EXE",
    "KernAid.exe.sha256": b"KERNAI~1SHA",
    "KernAid.Maintenance.exe": b"KERNAI~1EXE",
    "KernAid.Maintenance.exe.sha256": b"KERNAI~2SHA",
    "LEGGIMI.txt": b"LEGGIMI TXT",
    "PROVA.txt": b"PROVA   TXT",
}
RESCUE_TOOLS = "Rescue6.bin"
GPU_TOOLS = "Gpu17.bin"
GPU_FIRST = 32768  # reserved extent after all fixed EFI files
WIFI_TOOLS = "Wifi18.bin"
WIFI_FIRST = 57600
HIDDEN_TOOLS = (RESCUE_TOOLS, GPU_TOOLS, WIFI_TOOLS)
ALIASES = {WIFI_TOOLS: b"WIFI18  BIN", GPU_TOOLS: b"GPU17   BIN", **WINDOWS,
           PROFILE: b"GEMROU~1PRI", RESCUE_TOOLS: b"RESCUE6 BIN"}
# Public P19 package, both Authenticode signatures verified on Windows.
P19_MANIFEST = "21f68f3130f5ed39a09b9c11e7726c3e26a318519e67d4571d33e19e509f58cd"

# The only permitted ESP is the embedded El Torito FAT12 in the locked ISO.
# The two filesystems use the same 2048-byte clusters. Remap the three
# directories and three contiguous files into a disjoint high FAT16 range.
ESP_SHA256 = "1033c48e4ce93931ed46b470b35aad78a4f50b57714f3b0de0fed2fd062ff3a4"
EFI_OFFSET = 30000 - 2
EFI_DIRS = {"EFI": 2, "EFI/BOOT": 3, "EFI/DEBIAN": 1821}
EFI_FILES = {
    "EFI/BOOT/BOOTX64.EFI": (4, 1036152, "e103c5d02657879f141b086ed703584d28bb9e2721b423333be085ee1b4d397b"),
    "EFI/BOOT/GRUBX64.EFI": (510, 2684352, "970bccf30d50a10b6f8559474a8de0f61218431c0f969a22231f8c8542573565"),
    "EFI/DEBIAN/GRUB.CFG": (1822, 101, "5833bcdb74f4b349773dbb46d2a62ac53755e9ebdb2948629877ea631c728be2"),
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ordinary(path, directory=False):
    """No device paths, alternate streams, symlinks or junctions."""
    path = Path(path).absolute()
    require(".." not in path.parts and not path.drive.startswith("\\\\") and
            all(":" not in p for p in path.parts[1:]), "use ordinary local paths")
    for item in (path, *path.parents):
        st = item.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not getattr(st, "st_file_attributes", 0) & 0x400,
                "linked inputs and directories are not supported")
        if item == path and not directory:
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "expected a regular, unlinked file")
        else:
            require(stat.S_ISDIR(st.st_mode), "expected an existing local directory")
    return path


def read_file(path, maximum):
    path = ordinary(path)
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    require(0 < len(data) <= maximum, "empty or oversized input")
    return data


def package(path, expected=None):
    path = ordinary(path, directory=True)
    require({p.name for p in path.iterdir()} == set(WINDOWS),
            "supply the six-file signed Windows package without a profile")
    files = {name: read_file(path / name, 12 << 20) for name in WINDOWS}
    for name in ("KernAid.exe", "KernAid.Maintenance.exe"):
        checksum_line = f"{sha(files[name])}  {name}".encode("ascii")
        require(files[name + ".sha256"] in (checksum_line + b"\n", checksum_line + b"\r\n"),
                "Windows binary checksum mismatch")
    require(files["KernAid.exe"].count(sha(files["KernAid.Maintenance.exe"]).encode("ascii")) == 1,
            "the agent does not pin this maintenance executable")
    manifest = "".join(f"{sha(files[n])}  {n}\n" for n in sorted(files)).encode("ascii")
    # Authenticode covers the executables, not loose text files. Bind the
    # entire release to its approved receipt before considering a newer build.
    actual = sha(manifest)
    require(actual == (P19_MANIFEST if expected is None else expected.lower()),
            "six-file package does not match the approved release manifest")
    if actual != P19_MANIFEST:
        require(os.name == "nt", "validate new Windows packages on a Windows build host")
        verify_publisher(path, files)
    return files


def verify_publisher(path, files, *, single=False):
    """For subsequent signed candidates verify the publisher and exact input bytes."""
    import ctypes
    system = ctypes.create_unicode_buffer(1024)
    require(0 < ctypes.windll.kernel32.GetSystemDirectoryW(system, len(system)) < len(system),
            "cannot identify the Windows signature verifier")
    shell = Path(system.value) / "WindowsPowerShell/v1.0/powershell.exe"
    code = r"""
$ErrorActionPreference='Stop'
$names=@('KernAid.exe')
if ($env:KERN_SINGLE -ne '1') { $names += 'KernAid.Maintenance.exe' }
foreach($name in $names) {
  $f=Join-Path $env:KERN_INPUT $name
  $s=Get-AuthenticodeSignature -LiteralPath $f
  $cert=$s.SignerCertificate
  if ($s.Status -ne 'Valid' -or $s.SignatureType -ne 'Authenticode' -or !$s.TimeStamperCertificate) {exit 2}
  $sha=[Security.Cryptography.SHA256]::Create()
  $subject=[BitConverter]::ToString($sha.ComputeHash($cert.SubjectName.RawData)).Replace('-','')
  if ($subject -ne '291AC539212743C44ECC6F3A05BE492BB123AE2647C031381462B7B01F7978F9') {exit 3}
  $uses=@($cert.Extensions | Where-Object {$_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]} |
        ForEach-Object {$_.EnhancedKeyUsages} | ForEach-Object {$_.Value})
  if ('1.3.6.1.5.5.7.3.3' -notin $uses -or '1.3.6.1.4.1.311.97.104356645.961706266.954968104.915485954' -notin $uses) {exit 4}
  (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash
}
"""
    env = {k: v for k, v in os.environ.items() if k.upper() in
           ("SYSTEMROOT", "WINDIR", "PROGRAMFILES", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA")}
    env["KERN_INPUT"] = str(path)
    env["KERN_SINGLE"] = "1" if single else "0"
    result = subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-Command", code],
                            cwd=system.value, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=90,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    names = ("KernAid.exe",) if single else ("KernAid.exe", "KernAid.Maintenance.exe")
    expected = [sha(files[n]).encode("ascii") for n in names]
    require(result.returncode == 0 and result.stdout.lower().split() == expected,
            "signed Windows publisher, timestamp or package verification failed")


def verify_archive(image, profile):
    """Parse the one gzip member and one bounded newc archive without extracting."""
    offset, size = INITRD
    z = zlib.decompressobj(16 + zlib.MAX_WBITS)
    archive = z.decompress(memoryview(image)[offset:offset + size], 192 << 20)
    require(z.eof and not any(z.unused_data), "unexpected initrd compression or trailing payload")
    names = set()
    pos = 0
    while True:
        header = archive[pos:pos + 110]
        require(len(header) == 110 and header[:6] == b"070701" and
                re.fullmatch(b"[0-9a-f]{104}", header[6:]), "unexpected newc header")
        fields = [int(header[i:i + 8], 16) for i in range(6, 110, 8)]
        mode, length, count = fields[1], fields[6], fields[11]
        require(1 < count <= 1024 and len(names) < 10000, "invalid newc member")
        name = archive[pos + 110:pos + 110 + count]
        require(len(name) == count and name[-1] == 0, "truncated newc member")
        name = name[:-1]
        require(b"\0" not in name and all(p not in (b"", b".", b"..") for p in name.split(b"/"))
                and name not in names, "unsafe or duplicate newc member")
        start = (pos + 110 + count + 3) & ~3
        pos = (start + length + 3) & ~3
        require(pos <= len(archive), "out-of-range newc member")
        if name == b"TRAILER!!!":
            require(length == 0 and pos == len(archive), "unexpected newc trailer")
            break
        if name == PROFILE_MEMBER:
            require(profile is not None and mode == 0o100400 and length == len(profile) and
                    hmac.compare_digest(memoryview(archive)[start:start + length], profile),
                    "private profile mismatch")
        else:
            require(not name.lower().endswith((b".key", b".private")),
                    "unexpected private file in the rescue image")
        names.add(name)
    require((PROFILE_MEMBER in names) == (profile is not None) and
            {b"init", b"usr/bin/kernaid-rescue-core"} <= names, "rescue edition or payload mismatch")


def verify_iso(image, expected, profile):
    require(len(image) == ISO_SIZE and re.fullmatch("[0-9a-fA-F]{64}", expected)
            and sha(image) == expected.lower(), "ISO size or SHA-256 mismatch")
    locked = hashlib.sha256()
    previous = 0
    for offset, size in MUTABLE:
        locked.update(memoryview(image)[previous:offset])
        locked.update(bytes(size))
        previous = offset + size
    locked.update(memoryview(image)[previous:])
    require(locked.hexdigest() == TEMPLATE_HASH, "unknown ISO hybrid, EFI or BIOS layout")
    verify_archive(image, profile)


def chs(lba):
    track, sector = divmod(lba, 63)
    cylinder, head = divmod(track, 255)
    return bytes([head, (sector + 1) | ((cylinder >> 2) & 0xc0), cylinder & 255])


def rescue_prefix(image, sectors=SECTORS):
    # The locked isohybrid boot code loads isolinux at the absolute LBA stored
    # at byte 432. Keep those 446 bytes. Do not expose the in-ISO EFI image
    # to Windows as a second writable disk volume.
    prefix = bytearray(image)
    prefix[446:462] = struct.pack("<B3sB3sII", 0x80, chs(START), 0x0e,
                                  chs(START + sectors - 1), START, sectors)
    prefix[462:510] = bytes(48)
    # GPT entries overlap one another and omit the former padding FAT. Keep
    # ISO9660/El Torito untouched and expose only the shared FAT16 volume.
    prefix[SECTOR:34 * SECTOR] = bytes(33 * SECTOR)
    prefix[118751 * SECTOR:118784 * SECTOR] = bytes(33 * SECTOR)
    return prefix


def checksum(alias):
    value = 0
    for c in alias:
        value = (((value >> 1) | ((value & 1) << 7)) + c) & 255
    return value


def short_entry(alias, attributes, first, length):
    require(len(alias) == 11, "invalid short name")
    entry = bytearray(32)
    entry[:11] = alias
    entry[11] = attributes
    for at in (16, 18, 24):
        struct.pack_into("<H", entry, at, 0x21)  # 1980-01-01, fixed for reproducibility
    struct.pack_into("<HI", entry, 26, first, length)
    return entry


def long_entries(name, alias):
    encoded = name.encode("utf-16le")
    for i in reversed(range((len(encoded) + 25) // 26)):
        entry = bytearray(32)
        part = encoded[i * 26:(i + 1) * 26]
        if len(part) < 26:
            part = (part + b"\0\0").ljust(26, b"\xff")
        entry[0] = (i + 1) | (0x40 if (i + 1) * 26 >= len(encoded) else 0)
        entry[11] = 15
        entry[13] = checksum(alias)
        entry[1:11], entry[14:26], entry[28:32] = part[:10], part[10:22], part[22:]
        yield entry


def efi_entries(parent, delta):
    """Canonical DOS aliases and directory references for the allowlisted tree."""
    for path, number in EFI_DIRS.items():
        base, _, name = path.rpartition("/")
        if base == parent:
            yield short_entry(name.encode().ljust(11), 0x10, number + delta, 0)
    for path, (number, size, _) in EFI_FILES.items():
        base, _, name = path.rpartition("/")
        if base == parent:
            stem, ext = name.split(".")
            yield short_entry(stem.encode().ljust(8) + ext.encode(), 0x20, number + delta, size)


def extract_efi(image):
    # The complete FAT12 hash pins the BPB, both FATs and the contiguous
    # allocation map. Never enumerate or extract arbitrary source paths.
    source = memoryview(image)[264 * SECTOR:7668 * SECTOR]
    require(sha(source) == ESP_SHA256, "unrecognized embedded EFI filesystem")
    for parent, first in {"": 0, **EFI_DIRS}.items():
        cursor = 13 * SECTOR if not parent else 45 * SECTOR + (first - 2) * CLUSTER + 64
        for expected in efi_entries(parent, 0):
            entry = source[cursor:cursor + 32]
            require(entry[:12] == expected[:12] and entry[26:] == expected[26:], "unexpected source EFI path")
            cursor += 32
        require(source[cursor] == 0, "unexpected extra EFI entry")
    payload = {}
    for path, (first, length, digest) in EFI_FILES.items():
        start = 45 * SECTOR + (first - 2) * CLUSTER
        blob = source[start:start + length]
        require(len(blob) == length and sha(blob) == digest, "unexpected source EFI payload")
        payload[path] = blob
    return payload


@dataclass(frozen=True)
class Fat16Layout:
    sectors: int = SECTORS
    spc: int = SPC
    fat_sectors: int = FAT_SECTORS
    hidden_efi: bool = False

    @property
    def root(self):
        return RESERVED + 2 * self.fat_sectors

    @property
    def data(self):
        return self.root + ROOT_SLOTS * 32 // SECTOR

    @property
    def cluster(self):
        return SECTOR * self.spc

    @property
    def clusters(self):
        return (self.sectors - self.data) // self.spc

    def __post_init__(self):
        require(self.spc in (1, 2, 4, 8, 16, 32, 64) and 4085 <= self.clusters < 65525
                and self.clusters + 2 <= self.fat_sectors * SECTOR // 2, "invalid FAT16 geometry")

    def efi_entry(self):
        entry = next(efi_entries("", EFI_OFFSET))
        if self.hidden_efi:
            entry[11] |= 0x06  # SYSTEM | HIDDEN, leave the firmware path unchanged
        return entry


LEGACY = Fat16Layout()


def efi_directory(path, layout=LEGACY):
    parent = path.rpartition("/")[0]
    dot = short_entry(b".          ", 0x10, EFI_DIRS[path] + EFI_OFFSET, 0)
    up = short_entry(b"..         ", 0x10, EFI_DIRS[parent] + EFI_OFFSET if parent else 0, 0)
    return (dot + up + b"".join(efi_entries(path, EFI_OFFSET))).ljust(layout.cluster, b"\0")


def fat16(files, efi, layout=LEGACY):
    disk = bytearray(layout.sectors * SECTOR)
    disk[:11] = b"\xeb\x3c\x90MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", disk, 11, SECTOR, layout.spc, RESERVED, 2, ROOT_SLOTS,
                     0, 0xf8, layout.fat_sectors, 63, 255, START, layout.sectors)
    serial = int(sha(files["KernAid.exe"])[:8], 16)
    struct.pack_into("<BBBI11s8s", disk, 36, 0x80, 0, 0x29, serial, LABEL, b"FAT16   ")
    disk[62:66] = b"\xcd\x18\xeb\xfc"
    disk[510:512] = b"\x55\xaa"
    fat = bytearray(layout.fat_sectors * SECTOR)
    fat[:4] = b"\xf8\xff\xff\xff"
    def store(first, blob):
        count = (len(blob) + layout.cluster - 1) // layout.cluster
        require(0 < count and first + count <= 2 + layout.clusters, "file exceeds FAT16 capacity")
        for i in range(first, first + count):
            require(struct.unpack_from("<H", fat, 2 * i)[0] == 0, "overlapping FAT16 allocations")
            struct.pack_into("<H", fat, 2 * i, i + 1 if i + 1 < first + count else 0xffff)
        at = layout.data * SECTOR + (first - 2) * layout.cluster
        disk[at:at + len(blob)] = blob
        return first + count

    entries = short_entry(LABEL, 8, 0, 0)
    first = 2
    if WIFI_TOOLS in files:
        require(tuple(files)[-2:] == (GPU_TOOLS, WIFI_TOOLS), "invalid Wi-Fi extent order")
    for name, blob in files.items():
        if name == GPU_TOOLS:
            require(first <= EFI_OFFSET + 2 and (WIFI_TOOLS in files or name == next(reversed(files))),
                    "invalid GPU extent order")
            first = GPU_FIRST
        if name == WIFI_TOOLS:
            require(first <= WIFI_FIRST and len(blob) <= 54 << 20, "invalid Wi-Fi extent bounds")
            first = WIFI_FIRST
        alias = ALIASES[name]
        for slot in long_entries(name, alias):
            entries.extend(slot)
        entries.extend(short_entry(alias, 0x07 if name in HIDDEN_TOOLS else 0x20, first, len(blob)))
        first = store(first, blob)
    entries.extend(layout.efi_entry())
    for path, number in EFI_DIRS.items():
        store(number + EFI_OFFSET, efi_directory(path, layout))
    for path, (number, _, _) in EFI_FILES.items():
        store(number + EFI_OFFSET, efi[path])
    for offset in (RESERVED, RESERVED + layout.fat_sectors):
        disk[offset * SECTOR:(offset + layout.fat_sectors) * SECTOR] = fat
    require(len(entries) < ROOT_SLOTS * 32, "root directory full")
    disk[layout.root * SECTOR:layout.root * SECTOR + len(entries)] = entries
    return disk


def verify_fat16(volume, files, layout=LEGACY):
    """Walk the on-disk VFAT directory and actual cluster chains, not source offsets."""
    require(len(volume) == layout.sectors * SECTOR and volume[510:512] == b"\x55\xaa" and
            struct.unpack_from("<HBHBHHBHHHII", volume, 11) ==
            (SECTOR, layout.spc, RESERVED, 2, ROOT_SLOTS, 0, 0xf8, layout.fat_sectors, 63, 255, START, layout.sectors)
            and volume[43:62] == LABEL + b"FAT16   ", "invalid FAT16 boot record")
    fat = volume[RESERVED * SECTOR:(RESERVED + layout.fat_sectors) * SECTOR]
    require(fat == volume[(RESERVED + layout.fat_sectors) * SECTOR:layout.root * SECTOR] and
            fat[:4] == b"\xf8\xff\xff\xff", "FAT copies disagree")
    root = volume[layout.root * SECTOR:layout.data * SECTOR]
    require(root[:12] == LABEL + b"\x08", "missing volume label")
    seen, allocated = set(), set()
    efi_seen = False
    parts, next_slot, check = [], 0, None
    for at in range(32, len(root), 32):
        entry = bytes(root[at:at + 32])
        if entry[0] == 0:
            require(not any(root[at:]), "unexpected trailing directory entry")
            break
        if entry[11] & 0x10:
            require(not parts and not efi_seen and entry == layout.efi_entry(),
                    "invalid root EFI directory")
            efi_seen = True
            continue
        if entry[11] == 15:
            if entry[0] & 0x40:
                require(not parts, "unexpected VFAT sequence")
                next_slot, check = entry[0] & 0x3f, entry[13]
            require(next_slot > 0 and entry[0] & 0x3f == next_slot and entry[13] == check and
                    entry[12] == 0 and entry[26:28] == b"\0\0", "inconsistent VFAT entry")
            parts.insert(0, entry[1:11] + entry[14:26] + entry[28:])
            next_slot -= 1
            continue
        require(parts and next_slot == 0 and checksum(entry[:11]) == check,
                "invalid VFAT checksum")
        name, _, pad = b"".join(parts).decode("utf-16le").partition("\0")
        require(name in files and name not in seen and entry[:11] == ALIASES[name] and
                entry[11] == (0x07 if name in HIDDEN_TOOLS else 0x20) and
                not pad.strip("\uffff"), "unexpected or incorrect Windows filename")
        parts = []
        seen.add(name)
        cluster, length = struct.unpack_from("<HI", entry, 26)
        if name == GPU_TOOLS:
            require(cluster == GPU_FIRST, "GPU tools moved")
        if name == WIFI_TOOLS:
            require(cluster == WIFI_FIRST and length <= 54 << 20 and GPU_TOOLS in seen, "Wi-Fi tools moved")
        require(length == len(files[name]), "file size changed")
        position = 0
        while position < length:
            if name == WIFI_TOOLS:
                require(cluster == WIFI_FIRST + position // layout.cluster, "fragmented Wi-Fi extent")
            require(2 <= cluster < 2 + layout.clusters and cluster not in allocated,
                    "invalid or overlapping FAT chain")
            allocated.add(cluster)
            start = layout.data * SECTOR + (cluster - 2) * layout.cluster
            n = min(layout.cluster, length - position)
            require(hmac.compare_digest(volume[start:start + n], memoryview(files[name])[position:position + n]),
                    "USB file differs from its source")
            position += n
            cluster = struct.unpack_from("<H", fat, 2 * cluster)[0]
        require(cluster == 0xffff, "unbounded FAT chain")
    require(efi_seen, "missing root EFI directory")
    for path in (*EFI_DIRS, *EFI_FILES):
        directory = path in EFI_DIRS
        first, length, digest = ((EFI_DIRS[path], layout.cluster, None) if directory else EFI_FILES[path])
        first += EFI_OFFSET
        count = (length + layout.cluster - 1) // layout.cluster
        for cluster in range(first, first + count):
            expected = 0xffff if cluster + 1 == first + count else cluster + 1
            require(cluster not in allocated and struct.unpack_from("<H", fat, 2 * cluster)[0] == expected,
                    "invalid EFI cluster chain")
            allocated.add(cluster)
        start = layout.data * SECTOR + (first - 2) * layout.cluster
        content = volume[start:start + length]
        require(content == efi_directory(path, layout) if directory else sha(content) == digest,
                "EFI directory or boot file mismatch")
    require(not parts and set(files) == seen and
            sum(val != 0 for (val,) in struct.iter_unpack("<H", fat[4:])) == len(allocated),
            "missing file or unexpected FAT allocation")


def verify_image(image, original, files, layout=LEGACY):
    data = memoryview(image)
    require(len(data) == ISO_SIZE + layout.sectors * SECTOR and data[:446] == original[:446] and
            not any(data[462:510]) and
            data[510:512] == b"\x55\xaa" and
            struct.unpack_from("<B3xB3xII", data, 446) == (128, 14, START, layout.sectors),
            "MBR verification failed")
    require(not any(data[SECTOR:34 * SECTOR]) and not any(data[118751 * SECTOR:118784 * SECTOR]) and
            data[34 * SECTOR:118751 * SECTOR] == memoryview(original)[34 * SECTOR:118751 * SECTOR] and
            data[118784 * SECTOR:ISO_SIZE] == memoryview(original)[118784 * SECTOR:],
            "rescue boot area or ISO content changed")
    verify_fat16(data[ISO_SIZE:], files, layout)


def build(iso, windows, out, *, private_testing=False, profile_file=None, iso_sha256=None,
          windows_sha256=None):
    private = private_testing
    require(private == (profile_file is not None), "private testing requires both private options")
    iso = ordinary(iso)
    out = Path(out).absolute()
    ordinary(out.parent, directory=True)
    require(iso.suffix.lower() == ".iso" and out.suffix.lower() == ".img" and ":" not in out.name and
            not os.path.lexists(out), "supply an ISO and a new local .img filename")
    require(all(("PRIVATE" in p.name.upper()) == private for p in (iso, out)),
            "ISO and IMG names must match the selected edition")
    if private:
        profile_file = ordinary(profile_file)
        require(profile_file.name == PROFILE and
                not any(p.resolve().is_relative_to(REPO) for p in (iso, profile_file, out)),
                "private inputs and output must be outside the repository")
    files = package(windows, windows_sha256)
    original = read_file(iso, ISO_SIZE)
    expected = KNOWN_ISOS[private] if iso_sha256 is None else iso_sha256
    profile = None
    if private:
        profile = read_file(profile_file, 4096)
        require(all(33 <= c <= 126 for c in profile), "invalid private profile")
        files[PROFILE] = profile
    verify_iso(original, expected, profile)
    return write_image(original, files, out)


def write_image(original, files, out, layout=LEGACY):
    """Write a fresh regular image, then independently read back the FAT chains."""
    prefix = rescue_prefix(original, layout.sectors)
    volume = fat16(files, extract_efi(original), layout)
    verify_fat16(memoryview(volume), files, layout)
    digest = hashlib.sha256(prefix)
    digest.update(volume)
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(out, flags, 0o600), "w+b") as output:
        output.write(prefix)
        output.write(volume)
        output.flush()
        os.fsync(output.fileno())
        del prefix, volume
        output.seek(0)
        written = output.read(ISO_SIZE + layout.sectors * SECTOR + 1)
        require(sha(written) == digest.hexdigest(), "image did not verify on reread")
        verify_image(written, original, files, layout)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--iso", required=True, type=Path)
    parser.add_argument("--windows", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--iso-sha256", help="trusted build SHA-256 for a different remastered release")
    parser.add_argument("--windows-sha256", help="for newer signed releases on Windows, SHA-256 of the approved "
                        "manifest (ASCII sha256sum lines, lowercase hashes, filenames in ordinal order, LF)")
    parser.add_argument("--private-testing", action="store_true")
    parser.add_argument("--profile-file", type=Path)
    args = parser.parse_args()
    try:
        digest = build(**vars(args))
    except ValueError as exc:
        # Never put source bytes or the underlying exception context into build logs.
        message = str(exc) if type(exc) is ValueError else "input format rejected"
        parser.exit(1, "USB build refused: " + message + "\n")
    except (OSError, zlib.error, struct.error, subprocess.SubprocessError, OverflowError):
        parser.exit(1, "USB build failed. Check local files, signatures and available space.\n")
    print(f"{digest}  {args.out.name}")


if __name__ == "__main__":
    main()
