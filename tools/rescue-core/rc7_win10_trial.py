"""Offline Windows 10 x64 loader selection on a synthetic NTFS copy.

--prepare seeds a copy of the exact RC6 dummy disk. The only real OS
components in it are the Microsoft kernel and its companion loader.
--trial IMAGE reuses the GUI, readback and rollback checks of the RC7
runner. Optional GemRouter review only on a hash-pinned fixture. No Windows boot claim.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import pack
import tempfile

import rc6_fixture as lab
import rc6_packages
import rc7_sources as sources
import rc7_winload_trial as runner
from usb import ordinary, require

HOME = runner.ROOT / "Win10"
SOURCE = lab.ROOT / "fixture.img"
SOURCE_HASH = "4c0a4e6ea7f2c2a0d44dd326159956fa8eea5479a7bb6aae4518508c96aeb328"
# Only in the isolated seed VM, replace the known dummy on the fresh copy.
# The intact() readback compares all four controls on every subsequent boot.
ANCHOR = b'        intact\n        absent "$loader"\n        absent "$system/Boot"'
SEED = rb"""        same "$system/ntoskrnl.exe" /factory/dummy
        [ "$($bb stat -c %h "$system/ntoskrnl.exe")" = 1 ]
        $bb cp /factory/ntoskrnl.exe "$system/ntoskrnl.exe"
"""


def inputs():
    profile = sources.windows10_esd(sources.ESD_NAME)
    components = sources.esd_cache(profile)
    info = json.loads(components["manifest.json"])
    kernel_sha = info["kernel"]["sha256"]
    path = ordinary(sources.CATALOG / "ntoskrnl.exe")
    require(path.stat().st_size == info["kernel"]["bytes"] <= sources.MAX_FILE
            and info["kernel"]["status"] == "Valid"
            and info["kernel"]["signer"] == "Microsoft Windows", "wrong Windows 10 kernel")
    kernel = lab.verify(path, kernel_sha)
    peer = components["winload.efi"]
    peer_sha = sha256(peer).hexdigest()
    require(kernel_sha != sources.PINS["ntoskrnl.exe"][1] and peer_sha != sources.PINS["winload.efi"][1],
            "Windows 11 files do not qualify for the Windows 10 bench")
    require(runner.CHECK.count(ANCHOR) == 1, "unexpected seed layout")
    lab.verify(lab.QEMU, lab.QEMU_SHA)
    require(ordinary(SOURCE).stat().st_size == lab.SIZE and runner.qa.digest(SOURCE) == SOURCE_HASH,
            "wrong synthetic input")
    with SOURCE.open("rb") as f:
        mbr = f.read(512)
        f.seek(1 << 20)
        boot = f.read(512)
    stable = sha256(boot + pack("<QQ", lab.SIZE, lab.SIZE - (1 << 20)) + b"2048\n").hexdigest()
    linux, files = lab.unpack_iso()
    hive = b"regf".ljust(8192, b"\0")
    files.update({"init": runner.CHECK.replace(ANCHOR, SEED + ANCHOR), "mbr": mbr,
                  "factory/dummy": b"MZ".ljust(4096, b"\0"), "factory/hosts": lab.HOSTS,
                  "factory/SYSTEM": hive, "factory/SOFTWARE": hive,
                  "factory/ntoskrnl.exe": kernel, "factory/winload.efi": peer})
    tools = rc6_packages.collect(lab.ROOT / "packages")
    for item in ("lib/libntfs-3g.so.89", "lib/libc.so.6", "lib/ld-linux-x86-64.so.2",
                 "bin/ntfs-3g", "bin/ntfs-3g.probe"):
        name = "run/rescue/" + item
        files[name] = tools[name]
    return (linux, files), stable, info


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    op = parser.add_mutually_exclusive_group(required=True)
    op.add_argument("--prepare", action="store_true")
    op.add_argument("--trial", type=Path)
    parser.add_argument("--tag", default="Trial1")
    parser.add_argument("--consult", action="store_true", help="GemRouter before physically disconnecting the emulated link")
    args = parser.parse_args()
    require(os.name == "nt", "Windows lab only")
    lab.check_regular(runner.ROOT, folder=True)
    if args.prepare:
        HOME.mkdir(exist_ok=True)
    lab.check_regular(HOME, folder=True)
    payload, stable, manifest = inputs()
    peer = manifest["files"]["winload.efi"]
    receipt = HOME / "source.json"
    # The imported CLI runner is scoped to this process. Keep all its
    # network and disk checks, binding its profile to this dedicated lab.
    runner.HOME, runner.IMAGE = HOME, HOME / "fixture.img"
    runner.SOURCE, runner.SOURCE_HASH = SOURCE, SOURCE_HASH
    runner.LOADER_HASH = peer["sha256"]
    if args.prepare:
        require(not os.path.lexists(receipt) and not os.path.lexists(runner.IMAGE), "already prepared")
        with tempfile.TemporaryDirectory(dir=HOME, prefix="seed-") as directory:
            seed = ordinary(Path(directory), directory=True) / "seed.img"
            require(runner.smoke.stage(SOURCE, seed) == SOURCE_HASH, "copy mismatch")
            record = runner.inspect(payload, seed, "seed")
            require(runner.qa.digest(SOURCE) == SOURCE_HASH, "original changed during preparation")
            record.update(source=SOURCE_HASH, publisher=peer["signer"], version=peer["version"],
                          bootable=False, synthetic_hives=True, source_esd=sources.ESD_SHA256,
                          kernel=manifest["kernel"]["sha256"])
            seed.rename(runner.IMAGE)
            runner.write_json(receipt, record)
            print("PASS", json.dumps(record))
        return
    record = json.loads(ordinary(receipt).read_text(encoding="utf-8"))
    inode = int(record["peer_id"])
    kernel_sha = manifest["kernel"]["sha256"]
    require(0 < inode < 2**64 and record["source_esd"] == sources.ESD_SHA256
            and record["kernel"] == kernel_sha, "wrong Windows 10 seed receipt")
    payload[1]["plan"] = ("KernAid.windows.boot.v1\nkind=ntfs\n"
                          f"volume={stable}\nprevious=absent\nreference={runner.LOADER_HASH}\n"
                          f"bytes={peer['bytes']}\npeer={inode}\nkernel={kernel_sha}\n").encode()
    runner.load_inputs = lambda: payload
    runner.run(args.trial, args.tag, consult=args.consult)


if __name__ == "__main__":
    main()
