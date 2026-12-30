r"""Read back RC10-P91 USB images in place without mounting, writing or running them.

With no arguments, check both D3 release images against the trial digests. Or
pass --final D:\ailab\KernAid-RC10 --private-sha256 ... --keyless-sha256 ...
using independent build receipts. No private profile is extracted or logged.
Python 3.11+ standard library and local KernAid sources only.
"""
import argparse
import ast
import hashlib
from io import BytesIO
import json
import mmap
from pathlib import Path
import re
import stat
import struct
import tarfile
import zipfile
import zlib

import usb
from usb import require, sha
from usb_single import LAYOUT, LAUNCHER_SHA256, P93_SHA256, P94_SHA256, P95_SHA256
from rc7_parent import BOOT_SHA


LAB = Path("D:/ailab/KernAid-RC10-Lab")
PRIVATE = "KernAid-USB-PRIVATE-RC10-P91-x64.img"
KEYLESS = "KernAid-USB-RC10-P91-x64.img"
D3 = "6b2c1494c1e53bf36b7bbcebef1031179fa311f6b6c8ad93f7c942c448efacd6"
D3_LOCAL = "a21d672fc5af6e3b557db0befdca4ae071e7c130741a9d92b1e87812ea801542"
# The RC10 hybrid prefix, excluding exactly the four remasterable ranges.
# Unlike the original Debian ISO this already includes the USB FAT16 MBR.
USB_TEMPLATE = "50773e71ba15da95c16017d10a155b8174bda8918dcd46fcf24c59c1f4249547"
SO = "usr/lib/x86_64-linux-gnu/ntfs-3g/ntfs-plugin-80000017.so"
DOC = "usr/share/doc/ntfs-3g-system-compression/"
TAG = DOC + "ntfs-3g-system-compression-v1.1.git.tar.gz"
CORE = "usr/bin/kernaid-rescue-core"
INDEX = "etc/kernaid-rescue6.json"
RUNTIME = {
    "bin/clamscan": "d5c88da1877829e0d80fe009156deb548ac5ff2658b2b1e999762aac855d5ccf",
    "bin/freshclam": "be46ede1b48850ab135366a5b3323182c838de7f9f2eee61d5c9ffefe51e915f",
    "lib/libclamav.so.12": "d8bba01808d16d274f8e35bca3befa05b40c8b40b8181381a10f330a847d81f5",
    "lib/libfreshclam.so.4": "cdf3b6c15870b2f48f0229e5e0aa9faf802a1cf30f5685f20668f4f9d6f44d04",
    "bin/ntfs-3g": "26a27e1f5d7d1fd8ff368f33dc7a665474165b339052ed22c9f701c282640dd5",
    "lib/libntfs-3g.so.89": "75919cc3302b70fd275fd0e9cbc315ff7d4accd40983259ba03f42907166838e",
}
MANIFEST = {
    "w10": "a4de7db23e5ffe58def135dddf47de9626bf1bae16668fe181bcd02848275f24",
    "w11": "2ef3caba025dfe97a42e91afb0b4d35976e941c3088a4f04be6db9be86373097",
}
ICON_SIZES = (16, 20, 24, 32, 40, 48, 64, 96, 128, 256)


def definitions():
    # Keep one set of CVD pins. Avoid importing the build toolchain and its
    # non-standard Python packages just to read the literal DEFS dictionary.
    tree = ast.parse(Path(__file__).with_name("rc6.py").read_text(encoding="utf-8"))
    value, = (n.value for n in tree.body if isinstance(n, ast.Assign)
              and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "DEFS")
    pins = ast.literal_eval(value)
    require(len(pins) == 6 and len(set(pins.values())) == 6, "incomplete definition receipts")
    return pins


def initrd(image, private):
    start, size = usb.INITRD
    gz = zlib.decompressobj(31)
    archive = gz.decompress(image[start:start+size], 192 << 20)
    require(gz.eof and not any(gz.unused_data), "bad archive compression")
    wanted = {SO, TAG, INDEX, CORE, "init", "lib/libntfs-3g.so.89",
              *(DOC + f for f in ("BUILD.txt", "README.md", "COPYING", "config.h", "sources.json"))}
    names, files, pos = set(), {}, 0
    while True:
        header = archive[pos:pos+110]
        require(re.fullmatch(rb"070701[0-9a-f]{104}", header), "invalid newc header")
        mode, length, count = (int(header[i:i+8], 16) for i in (14, 54, 94))
        require(1 < count <= 1024 and len(names) < 10000, "invalid newc member")
        name = archive[pos+110:pos+110+count]
        require(len(name) == count and name[-1] == 0 and b"\0" not in name[:-1], "invalid newc path")
        name = name[:-1].decode("ascii")
        require(name not in names and not {"", ".", ".."}.intersection(name.split("/")), "duplicate or unsafe path")
        data = (pos+110+count+3) & ~3
        pos = (data+length+3) & ~3
        require(pos <= len(archive), "out-of-range newc member")
        if name == "TRAILER!!!":
            require(length == 0 and pos == len(archive), "bad newc trailer")
            break
        names.add(name)
        if name == usb.PROFILE_MEMBER.decode("ascii"):
            require(private and mode == 0o100400 and 0 < length <= 4096, "wrong private edition")
        else:
            require(not name.lower().endswith((".key", ".private")), "unexpected private file")
        if name in wanted:
            require(stat.S_ISREG(mode) and length > 0, "missing regular file")
            files[name] = archive[data:data+length]
    require(set(files) == wanted and (usb.PROFILE_MEMBER.decode("ascii") in names) == private, "wrong initrd")
    app = files[CORE]
    require(b"RESCUE   /   RC10" in app and b"KERNAID_OFFLINE" in app and
            b"KERNAID_BCD_INSPECT_OK" in app and b"winload.efi" in app and
            b"KERNAID_LAB_PREVIEW" not in app and (b"KA_RC6_WRITER" in app) == private, "wrong RC10 agent")
    for capability in ("BOOT", "BCD", "SERVICE", "SEARCH"):
        for verb in ("APPLY", "UNDO"):
            marker = f"KERNAID_{capability}_{verb}_OK".encode("ascii")
            require((marker in app) == private, "unexpected offline operation for edition")
    require(sha(files["lib/libntfs-3g.so.89"]) == RUNTIME["lib/libntfs-3g.so.89"], "wrong NTFS library")
    return files


def verify_wof(files):
    lock = json.loads(Path(__file__).with_name("rc10_wof.lock.json").read_bytes())
    pins = json.loads(files[DOC + "sources.json"])
    require(all(pins[k] == v for k, v in lock.items()), "wrong WOF lock")
    evidence = {}
    for path, key in ((SO, Path(SO).name), (TAG, "sources/" + Path(TAG).name)):
        item, pin = files[path], lock["files"][key]
        require(len(item) == pin["bytes"] and sha(item) == pin["sha256"], "WOF content mismatch")
        evidence["/" + path] = dict(bytes=len(item), sha256=sha(item))
    require(hashlib.sha512(files[TAG]).hexdigest() == lock["upstream"]["tagSha512"] and
            SO.encode("ascii") in files[DOC + "BUILD.txt"], "wrong WOF tag or recipe")
    with tarfile.open(fileobj=BytesIO(files[TAG]), mode="r:gz") as archive:
        prefix = "ntfs-3g-system-compression-1.1/"
        for name in ("COPYING", "README.md"):
            require(archive.extractfile(prefix + name).read() == files[DOC + name], "source notice mismatch")
        for name in ("plugin", "system_compression", "xpress_decompress", "lzx_decompress"):
            entry = archive.getmember(prefix + "src/" + name + ".c")
            require(entry.isfile() and entry.size > 0, "missing WOF source file")
    return evidence


def icons(pe):
    """Walk the two signed x64 P91 PE resource trees in memory, never load them."""
    def read(fmt, offset):
        return struct.unpack_from("<" + fmt, pe, offset)
    header = read("I", 60)[0]
    require(pe[:2] == b"MZ" and read("4sH", header) == (b"PE\0\0", 0x8664)
            and read("H", header+24)[0] == 0x20b, "wrong Windows target")
    count = read("H", header+6)[0]
    sections = header + 24 + read("H", header+20)[0]
    res, size = read("II", header+24+128)
    cert, length = read("II", header+24+144)
    require(0 < cert < cert+length == len(pe) and read("IHH", cert)[1:] == (0x200, 2), "missing PE signature")
    base, = (start for i in range(count) for name, rva, capacity, start in
             [read("8s4xIII", sections+40*i)] if name.rstrip(b"\0") == b".rsrc" and
             rva == res and size <= capacity and start+size <= cert)
    def directory(offset):
        n = sum(read("HH", base + offset + 12))
        require(n <= 64 and offset+16+8*n <= size, "bad icon directory")
        rows = dict(read("II", base+offset+16+8*i) for i in range(n))
        require(len(rows) == n, "duplicate icon")
        return rows
    def child(ptr):
        require(ptr & 0x80000000, "missing icon resource directory")
        return directory(ptr & 0x7fffffff)
    def resource(ptr):
        item, = child(ptr).values()
        require(item+16 <= size, "invalid icon reference")
        rva, length = read("II", base+item)
        require(res <= rva < rva+length <= res+size, "invalid icon bounds")
        return pe[base+rva-res:base+rva-res+length]
    root = directory(0)
    entries = child(root[3])
    group = resource(child(root[14])[32512])
    require(struct.unpack_from("<HHH", group) == (0, 1, 10) and len(group) == 146 and len(entries) == 10,
            "unexpected icon group")
    result = {}
    for i, size_px in enumerate(ICON_SIZES):
        a,b,_,_,planes,bits,length,ref = struct.unpack_from("<BBBBHHIH", group, 6+14*i)
        item = resource(entries.pop(ref))
        require((a or 256) == (b or 256) == size_px and planes == 1 and bits == 32 and length == len(item),
                "bad icon descriptor")
        if item[:8] == b"\x89PNG\r\n\x1a\n":
            require(struct.unpack_from(">II", item, 16) == (size_px, size_px), "bad PNG icon")
        else:
            require(struct.unpack_from("<III", item) == (40, size_px, 2*size_px), "bad DIB icon")
        result[size_px] = sha(item)
    return result


def launcher(pe, private, defs, *, p93=False, p94=False, p95=False):
    require(sha(pe) == (P95_SHA256 if p95 else P94_SHA256 if p94 else P93_SHA256 if p93 else LAUNCHER_SHA256)[private], "wrong signed launcher receipt")
    sizes = icons(pe)
    # The pinned .NET launcher prefixes its embedded ZIP with its exact size.
    start = pe.find(b"PK\x03\x04")
    require(start >= 4, "missing signed bundle")
    length = struct.unpack_from("<I", pe, start-4)[0]
    require(start+length <= len(pe), "invalid signed bundle size")
    pins = (usb.REPO / "apps/portable-windows/ClamPins.cs").read_text(encoding="utf-8")
    engines = {"Antivirus/Engine/" + n.replace("\\", "_") + ".bin": h.lower() for n,h in
               re.findall(r'\{@"([a-zA-Z0-9._\\-]+)","([0-9A-F]{64})"\}', pins)}
    databases = {"Antivirus/Definitions/" + n: h for n,h in defs.items()}
    with zipfile.ZipFile(BytesIO(pe[start:start+length])) as archive:
        names = set(archive.namelist())
        require(len(names) == len(archive.infolist()) and (usb.PROFILE in names) == private, "wrong signed edition")
        require(len(engines) == 27 and set(engines) | set(databases) ==
                {n for n in names if n.startswith(("Antivirus/Engine/", "Antivirus/Definitions/"))},
                "incomplete Windows antivirus kit")
        for path, digest in {**engines, **databases}.items():
            entry = archive.getinfo(path)
            require(0 < entry.file_size <= 128 << 20, "bad Windows antivirus member size")
            with archive.open(entry) as stream:
                require(hashlib.file_digest(stream, "sha256").hexdigest() == digest, "Windows ClamAV mismatch")
        app = archive.read("KernAid.exe")
        require(icons(app) == sizes, "launcher and Windows application icons differ")
        maintenance = archive.read("KernAid.Maintenance.exe")
    return dict(launcher_sha256=sha(pe), app_sha256=sha(app), maintenance_sha256=sha(maintenance),
                matching_icon_sizes=list(sizes), clamav_engine_files=len(engines), definition_files=len(databases))


def rescue(pack, index, private, defs, proofs):
    require(pack[:512] == b"KA-RC6-TOOLS".ljust(512, b"\0"), "missing rescue tools")
    pos, hashes, manifests = 512, {}, {}
    for name, length, expected in index:
        require(re.fullmatch(r"run/rescue/[\w./+-]+", name, re.ASCII) and
                not {"", ".", ".."}.intersection(name.split("/")) and name not in hashes
                and 0 < length < 160 << 20, "invalid package entry")
        data = pack[pos:pos+length]
        require(len(data) == length and sha(data) == expected, "rescue package checksum mismatch")
        hashes[name] = expected
        if name in ("run/rescue/boot/w10/manifest.json", "run/rescue/boot/w11/manifest.json"):
            manifests[name] = bytes(data)
        pos += length
    require(pos == len(pack), "trailing rescue data")
    for rel, expected in RUNTIME.items():
        require(hashes["run/rescue/" + rel] == expected, "wrong Linux scanner or NTFS driver")
    for rel, expected in defs.items():
        require(hashes["run/rescue/db/" + Path(rel).name] == expected, "wrong Linux definition or signature")
    boot = {name:h for name,h in hashes.items() if name.startswith("run/rescue/boot/")}
    wanted = {}
    if private:
        wanted["run/rescue/boot/lab/bootmgfw.efi"] = BOOT_SHA
        for platform, digest in MANIFEST.items():
            base = "run/rescue/boot/" + platform + "/"
            body = manifests[base+"manifest.json"]
            require(sha(body) == digest, "changed boot manifest")
            if proofs is not None:
                require(usb.read_file(proofs / (platform+"-manifest.json"), 65536) == body,
                        "boot evidence does not match image")
            report = json.loads(body)
            wanted[base+"manifest.json"] = digest
            wanted[base+"kernel.sha256"] = sha(report["kernel"]["sha256"].encode("ascii"))
            for name in ("bootmgfw.efi", "winload.efi", "winresume.efi"):
                item = report["files"][name]
                require(item["status"] == "Valid" and item["signer"] == "Microsoft Windows",
                        "bad Microsoft signature report")
                wanted[base+name] = item["sha256"]
    require(boot == wanted, "wrong boot references for edition")
    return dict(sha256=sha(pack), verified_members=len(hashes), definition_files=len(defs),
                efi_references=sum(n.endswith(".efi") for n in boot), runtime=RUNTIME)


def scan(image, digest, private, proofs=None):
    require(len(image) == 1 << 30 and sha(image) == digest, "wrong USB SHA256 or length")
    fixed, previous = hashlib.sha256(), 0
    for offset, length in usb.MUTABLE:
        fixed.update(image[previous:offset])
        fixed.update(bytes(length))
        previous = offset + length
    fixed.update(image[previous:usb.ISO_SIZE])
    require(fixed.hexdigest() == USB_TEMPLATE, "unexpected USB kernel, BIOS, MBR or EFI layout")
    usb.extract_efi(image)
    volume = image[usb.ISO_SIZE:]
    root = volume[LAYOUT.root*512:LAYOUT.data*512]
    files, offsets = {}, {}
    for i, name in ((64, "KernAid.exe"), (128, usb.RESCUE_TOOLS)):
        require(root[i:i+11] == usb.ALIASES[name], "unexpected FAT16 layout")
        first, length = struct.unpack_from("<HI", root, i+26)
        at = LAYOUT.data*512 + (first-2)*LAYOUT.cluster
        require(2 <= first and 0 < length < 400 << 20 and at+length <= len(volume), "bad FAT16 bounds")
        files[name] = volume[at:at+length]
        offsets[name] = at
    # Walk both FATs and every root and EFI cluster chain, checking against
    # the contiguous extents the boot agent actually consumes.
    usb.verify_fat16(volume, files, LAYOUT)
    staged = initrd(image, private)
    offset, entries = json.loads(staged[INDEX])
    require(offset == offsets[usb.RESCUE_TOOLS], "wrong initramfs rescue tools offset")
    defs = definitions()
    return dict(private=private, sha256=digest, linux_core_sha256=sha(staged[CORE]),
                wof=verify_wof(staged), p91=launcher(bytes(files["KernAid.exe"]), private, defs),
                linux=rescue(files[usb.RESCUE_TOOLS], entries, private, defs, proofs))


def audit(path, digest, private, proofs=None):
    require(re.fullmatch("[0-9a-fA-F]{64}", digest), "missing trusted SHA256")
    with usb.ordinary(path).open("rb") as stream:
        require(stream.seek(0, 2) == 1 << 30, "unexpected image size")
        image = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
        report = scan(memoryview(image), digest.lower(), private, proofs)
        image.close()
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--final", type=Path)
    parser.add_argument("--private-sha256")
    parser.add_argument("--keyless-sha256")
    args = parser.parse_args()
    if args.final is None:
        require(not args.private_sha256 and not args.keyless_sha256, "unexpected pins")
        args.final, args.private_sha256, args.keyless_sha256 = LAB.parent / "KernAid-RC10", D3, D3_LOCAL
    root = usb.ordinary(args.final, directory=True)
    require(root == LAB.parent / "KernAid-RC10" and args.private_sha256 and args.keyless_sha256,
            "supply the RC10 release folder and both independent SHA256 pins")
    reports = [audit(root / "Laboratorio-PRIVATO" / PRIVATE, args.private_sha256, True, root / "Prove"),
               audit(root / "Senza-chiave" / KEYLESS, args.keyless_sha256, False)]
    require(reports[0]["wof"] == reports[1]["wof"], "different WOF payloads")
    print(json.dumps(reports, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Never pass file-controlled paths or profile content to the console.
        reason = str(error) if type(error) is ValueError else type(error).__name__
        raise SystemExit("Media audit failed: " + reason)
