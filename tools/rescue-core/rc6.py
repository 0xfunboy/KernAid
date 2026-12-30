"""Build a dual USB using the locked RC5 kernel, signed launchers and a pinned offline pack."""
import argparse
import gzip
import json
import os
from pathlib import Path
import re
import stat

import build
import usb
from usb import require, sha
from usb_single import LAYOUT, signed_launcher

BASE = "837dff67f42f714b7c75c1fc960477eb70beafb033d1eb6302e84f936b6df39b"
DEFS = {
    "bytecode-339/bytecode-339.cvd.sign":"94eb76eff8cf3ab90ec3a67992727e84f9be257f294d72504228e89fa566592f",
    "bytecode-339/bytecode.cvd":"6d4aa01f219e988060fc419f495d07f27e0cdf1a2cccc065971da922c76f7ffb",
    "daily-28225/daily-28225.cvd.sign":"f9d30da9d1ef0e5e9d4629b1de0e53c2e75c6cf865e49115ef36427d99aafe0c",
    "daily-28225/daily.cvd":"55b7c3d668bf2ecc7ed86c65ecc52c3600872f5beea5ab7924cf7000cb153946",
    "main-63/main-63.cvd.sign":"c030a2235e0ac8b53f95bc6f79563c2b3ddfdcf4fd1d722634578a79530898e2",
    "main-63/main.cvd":"0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365",
}


def baseline(source):
    raw = usb.read_file(source, usb.ISO_SIZE)
    usb.verify_iso(raw, BASE, None)
    off, length = usb.INITRD
    data = gzip.decompress(raw[off:off+length])
    pos, files = 0, {}
    while True:
        header = data[pos:pos+110]
        require(header[:6] == b"070701", "bad archive")
        mode, size, namesize = (int(header[i:i+8], 16) for i in (14, 54, 94))
        name = data[pos+110:pos+109+namesize].decode("ascii")
        start = (pos+110+namesize+3) & ~3
        pos = (start+size+3) & ~3
        if name == "TRAILER!!!":
            break
        if stat.S_ISREG(mode):
            files[name] = data[start:start+size]
    return files


def payload(cache, definitions, launcher_length, extra=None):
    import rc6_packages
    tools = rc6_packages.collect(cache)
    for rel, digest in DEFS.items():
        data = usb.read_file(definitions / rel, 128 << 20)
        require(sha(data) == digest, "unexpected definitions")
        tools["run/rescue/db/" + Path(rel).name] = data
    if extra:
        require(not (set(extra) & set(tools)) and all(name.startswith("run/rescue/boot/") for name in extra), "invalid boot pack")
        tools.update(extra)
    # Manifest and offsets live in the initial ramdisk, never in the data volume.
    cluster = (launcher_length + LAYOUT.cluster - 1) // LAYOUT.cluster
    offset = LAYOUT.data * usb.SECTOR + cluster * LAYOUT.cluster
    pack = bytearray(b"KA-RC6-TOOLS".ljust(512, b"\0"))
    manifest = []
    for path, data in sorted(tools.items()):
        require(re.fullmatch(r"run/rescue/[\w./+-]+", path, re.ASCII) and
                all(x not in (".","..","") for x in path.split("/")) and len(data) < 160 << 20,
                "unexpected package entry")
        manifest.append((path, len(data), sha(data)))
        pack.extend(data)
    require(len(pack) + cluster*LAYOUT.cluster <= usb.EFI_OFFSET*LAYOUT.cluster, "payload overlaps EFI")
    return pack, json.dumps([offset, manifest], separators=(",",":")).encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "cache", "launcher", "definitions", "binary", "out"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--private-profile", type=Path)
    args = parser.parse_args()
    private = args.private_profile is not None
    out = args.out.absolute()
    require(out.suffix == ".img" and ("PRIVATE" in out.name) == private and
            not os.path.lexists(out) and not out.resolve().is_relative_to(usb.REPO), "select fresh restricted output")
    usb.ordinary(out.parent, directory=True)
    files = baseline(args.source)
    windows = signed_launcher(usb.ordinary(args.launcher), private)
    pack, pins = payload(args.cache, args.definitions, len(windows["KernAid.exe"]))
    windows[usb.RESCUE_TOOLS] = pack
    files["etc/kernaid-rescue6.json"] = pins
    files["etc/passwd"] = b"root:x:0:0:root:/root:/bin/false\nclamav:x:65534:65534:scanner:/tmp:/bin/false\n"
    files["etc/group"] = b"root:x:0:\nclamav:x:65534:\n"
    app = usb.read_file(args.binary, 8 << 20)
    require((b"KA_RC6_WRITER" in app) == private and b"KERNAID_LAB_PREVIEW" not in app,
            "wrong offline capability for edition")
    files["usr/bin/"+build.APP] = app
    files["init"] = (build.HERE/"init").read_bytes().replace(b"\r\n",b"\n")
    profile = None
    if private:
        require(not args.private_profile.resolve().is_relative_to(usb.REPO), "private input must be outside source")
        profile = usb.read_file(args.private_profile,4096)
        require(all(33 <= c <= 126 for c in profile), "invalid private profile")
        files[usb.PROFILE_MEMBER.decode("ascii")] = profile
    require(build.RELEASE == "0.1.0-rc.6", "RC6 boot menu version mismatch")
    initrd = build.ramdisk(files)
    print("initrd", len(initrd), "pack", len(pack), flush=True)
    iso = build.remaster(build.fetch(usb.REPO/"target/core-cache", "mini.iso"), initrd)
    usb.verify_iso(iso, sha(iso), profile)
    digest = usb.write_image(iso, windows, out, LAYOUT)
    with out.open("rb") as f:
        f.seek(usb.ISO_SIZE + json.loads(pins)[0])
        require(sha(f.read(len(pack))) == sha(pack), "auxiliary pack mismatch")
    print(digest, out.name)


if __name__ == "__main__":
    main()
