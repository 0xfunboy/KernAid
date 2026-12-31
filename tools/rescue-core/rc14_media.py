r"""Audit RC14 USB media offline. Require SHA256 from an independent build receipt.

--build H1 --private-sha256 ... checks a single lab image.
--final D:\ailab\KernAid-RC14 --private-sha256 ... --keyless-sha256 ... checks both editions.
No execution, extraction, profile inspection, network or filesystem writes.
"""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import re
import stat
import struct
import zlib

import usb
from rescue_paths import RC23_LAB, RC23_RELEASE
from usb import require, sha
from usb_single import LAYOUT
from rc10_media import (SO, TAG, INDEX, CORE, DOC, RUNTIME, USB_TEMPLATE,
                        definitions, launcher, rescue, verify_wof)

LAB = Path("D:/ailab/KernAid-RC14-Lab")
PRIVATE = "KernAid-USB-PRIVATE-RC14-P95-x64.img"
KEYLESS = "KernAid-USB-RC14-P95-x64.img"


def release_version(*flags):
    selected = [version for version, enabled in enumerate(flags, 15) if enabled]
    require(len(selected) <= 1, "ambiguous release")
    return selected[0] if selected else 14


def initrd(image, private, *, rc15=False, rc16=False, rc17=False, rc18=False, rc19=False, rc20=False, rc21=False, rc22=False, rc23=False):
    version = release_version(rc15, rc16, rc17, rc18, rc19, rc20, rc21, rc22, rc23)
    start, size = usb.INITRD
    gz = zlib.decompressobj(31)
    archive = gz.decompress(image[start:start+size], 192 << 20)
    require(gz.eof and not any(gz.unused_data), "bad archive compression")
    wanted = {SO, TAG, INDEX, CORE, "init", "lib/libntfs-3g.so.89",
              *(DOC + f for f in ("BUILD.txt", "README.md", "COPYING", "config.h", "sources.json"))}
    if version >= 18:
        import rc18_payload
        wanted.update({rc18_payload.INDEX, "dhcp", "net-up"})
    if version >= 17:
        import rc17_wifi
        wanted.update(rc17_wifi.AUDIT_FILES)
        wanted.add("etc/kernaid-gpu17.json")
    if version >= 16:
        wanted.update({"modules/" + group for group in ("input", "storage", "net", "wifi")})
        wanted.update({"usr/sbin/iw", "lib/firmware/regulatory.db", "lib/firmware/regulatory.db.p7s",
                       "modules/cfg80211.ko", "modules/mac80211.ko", "usr/share/doc/kernaid/wifi.json"})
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
        if version >= 18:
            require(not name.startswith("run/kernaid-wifi/") and
                    name.split("/")[-1] not in ("wpa_supplicant", "hostapd", "wpa_supplicant.conf"),
                    "unexpected wireless files in initrd")
            if name in ("dhcp", "net-up"):
                require(mode == 0o100755, "unexpected network script permissions")
        if name == usb.PROFILE_MEMBER.decode("ascii"):
            require(private and mode == 0o100400 and 0 < length <= 4096, "wrong private edition")
        else:
            require(not name.lower().endswith((".key", ".private")), "unexpected private file")
        if name in wanted:
            require(stat.S_ISREG(mode) and length > 0, "missing regular file")
            files[name] = archive[data:data+length]
    require(set(files) == wanted and (usb.PROFILE_MEMBER.decode("ascii") in names) == private, "wrong initrd")
    app = files[CORE]
    expected = b"RESCUE   /   RC15" if rc15 else b"RESCUE   /   RC14"
    if version >= 17:
        from rc8 import verify_release
        expected = f"RESCUE   /   RC{version}".encode("ascii")
        verify_release(app, private, f"0.1.0-rc.{version}")
        rc17_wifi.audit(files)
    if version >= 18:
        for script in ("net-up", "dhcp"):
            source = usb.read_file(Path(__file__).with_name(script), 64 << 10)
            require(files[script] == source.replace(b"\r\n", b"\n"), "outdated DHCP hook or network manager")
    if rc16:
        require(not rc15 and expected not in app and b"RESCUE   /   RC15" not in app and
                b"KernAid P97" in app and b"0.1.0-rc.16" in app and
                b"KERNAID_GUI_SCREEN pattern=" in app and b"KERNAID_GUI_HARDWARE_READY" in app and b"KERNAID_GUI_SSD_RESULT" in app,
                "wrong RC16 agent or console")
        expected = b"RESCUE   /   RC16"
        require(sha(files["modules/wifi"]) == "67315083558c08f481f754e0d20e3ca4fa60329223a1322a8b664f8707ea3532"
                and all(line.lstrip("/") in names for line in files["modules/wifi"].decode("ascii").splitlines())
                and all(b"cfg80211.ko" not in files["modules/" + g] for g in ("input", "storage", "net")),
                "unexpected Wi-Fi driver set or boot dependency")
    if rc15:
        require(b"RESCUE   /   RC14" not in app and b"KernAid P96" in app and b"0.1.0-rc.15" in app,
                "wrong RC15 Windows handoff or console")
    require(expected in app and b"KERNAID_SPECIALISTS_OK" in app and b"KERNAID_OFFLINE" in app and
            b"KERNAID_BCD_INSPECT_OK" in app and b"winload.efi" in app and
            b"KERNAID_LAB_PREVIEW" not in app and (b"KA_RC6_WRITER" in app) == private, "wrong Rescue agent")
    for capability in ("BOOT", "BCD", "SERVICE", "SEARCH", "ETHERNET", "PROXY"):
        for verb in ("APPLY", "UNDO"):
            marker = f"KERNAID_{capability}_{verb}_OK".encode("ascii")
            require((marker in app) == private, "unexpected offline operation for edition")
    for op in ("EXPORT_PLANNED", "EXPORT_PENDING", "EXPORT_STAGED", "EXPORT_VERIFIED",
               "QUARANTINE_BACKUP_VERIFIED", "QUARANTINE_VERIFIED", "QUARANTINE_RESTORED"):
        require((("KERNAID_" + op).encode("ascii") in app) == private,
                "unexpected selective export or quarantine operation for edition")
    require(sha(files["lib/libntfs-3g.so.89"]) == RUNTIME["lib/libntfs-3g.so.89"], "wrong NTFS library")
    return files


def scan(image, digest, private, proofs=None, *, rc15=False, rc16=False, rc17=False, rc18=False, rc19=False, rc20=False, rc21=False, rc22=False, rc23=False):
    version = release_version(rc15, rc16, rc17, rc18, rc19, rc20, rc21, rc22, rc23)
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
    roots = [(64, "KernAid.exe"), (128, usb.RESCUE_TOOLS)]
    if version >= 17:
        roots.append((192, usb.GPU_TOOLS))
    if version >= 18:
        roots.append((256, usb.WIFI_TOOLS))
    for i, name in roots:
        require(root[i:i+11] == usb.ALIASES[name], "unexpected FAT16 layout")
        first, length = struct.unpack_from("<HI", root, i+26)
        at = LAYOUT.data*512 + (first-2)*LAYOUT.cluster
        require(2 <= first and 0 < length < (436 if name == usb.GPU_TOOLS else 400) << 20 and at+length <= len(volume), "bad FAT16 bounds")
        files[name] = volume[at:at+length]
        offsets[name] = at
    # Walk both FATs and every root and EFI cluster chain, checking against
    # the contiguous extents the boot agent actually consumes.
    usb.verify_fat16(volume, files, LAYOUT)
    staged = initrd(image, private, rc15=rc15, rc16=rc16, rc17=rc17, rc18=rc18, rc19=rc19, rc20=rc20, rc21=rc21, rc22=rc22, rc23=rc23)
    offset, entries = json.loads(staged[INDEX])
    require(offset == offsets[usb.RESCUE_TOOLS], "wrong initramfs rescue tools offset")
    defs = definitions()
    report = dict(private=private, sha256=digest, linux_core_sha256=sha(staged[CORE]),
                  ethernet_proxy_write_markers=private, export_quarantine_write_markers=private,
                  wof=verify_wof(staged))
    if version >= 20:
        report["batch_write_markers"] = b"KERNAID_BATCH_" in staged[CORE]
    p97 = version >= 16
    report["p97" if p97 else "p96" if rc15 else "p95"] = launcher(bytes(files["KernAid.exe"]), private, defs,
                                                 p95=not (rc15 or p97), p96=rc15, p97=p97)
    if version >= 17:
        import rc17_payload
        report["gpu"] = rc17_payload.audit(staged[rc17_payload.INDEX], files[usb.GPU_TOOLS], offsets[usb.GPU_TOOLS])
        report["wifi_sha256"] = sha(staged["modules/wifi"])
    if version >= 18:
        import rc18_payload
        report["wifi"] = rc18_payload.audit(staged[rc18_payload.INDEX], files[usb.WIFI_TOOLS], offsets[usb.WIFI_TOOLS])
    report["linux"] = rescue(files[usb.RESCUE_TOOLS], entries, private, defs, proofs)
    return report


def audit(path, digest, private, proofs=None, *, rc15=False, rc16=False, rc17=False, rc18=False, rc19=False, rc20=False, rc21=False, rc22=False, rc23=False):
    require(re.fullmatch("[0-9a-fA-F]{64}", digest), "missing trusted SHA256")
    with usb.ordinary(path).open("rb") as stream:
        require(stream.seek(0, 2) == 1 << 30, "unexpected image size")
        image = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
        report = scan(memoryview(image), digest.lower(), private, proofs, rc15=rc15, rc16=rc16,
                      rc17=rc17, rc18=rc18, rc19=rc19, rc20=rc20, rc21=rc21, rc22=rc22, rc23=rc23)
        image.close()
        return report


def inspect_release(description, lab, build_prefix, private_name, keyless_name, verify):
    parser = argparse.ArgumentParser(description=description, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build")
    mode.add_argument("--final", type=Path)
    parser.add_argument("--private-sha256", required=True)
    parser.add_argument("--keyless-sha256")
    args = parser.parse_args()
    if args.build is not None:
        require(re.fullmatch(build_prefix + r"[1-9][0-9]?", args.build) and not args.keyless_sha256,
                "invalid lab build")
        reports = [verify(lab / args.build / private_name, args.private_sha256, True)]
    else:
        root = usb.ordinary(args.final, directory=True)
        expected = RC23_RELEASE if lab == RC23_LAB else lab.with_name(lab.name.removesuffix("-Lab"))
        require(root == expected and args.keyless_sha256,
                "supply the matching release folder and both independent SHA256 pins")
        docs = root / "Documentazione" if lab == RC23_LAB else root
        reports = [verify(root / "Laboratorio-PRIVATO" / private_name, args.private_sha256, True, docs / "Prove"),
                   verify(root / "Senza-chiave" / keyless_name, args.keyless_sha256, False)]
        require(reports[0]["wof"] == reports[1]["wof"], "different WOF payloads")
    print(json.dumps(reports, indent=2))


def main():
    inspect_release(__doc__, LAB, "H", PRIVATE, KEYLESS, audit)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Never pass guest-controlled paths or profile content to the console.
        reason = str(error) if type(error) is ValueError else type(error).__name__
        raise SystemExit("Media audit failed: " + reason)
