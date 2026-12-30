"""Make or check a disposable fixed VHD for the local Windows USB trial.

This command never mounts a disk. After detaching a trial, verify the boot
area and every original allocation before exporting a disposable raw copy
for the second QEMU boot. A VM may add its own FAT metadata and directories.
"""
import argparse
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import usb
import usb_single

LAB = Path(r"D:\ailab\TestData\KernAid-0.2.0\Roadmap")
TRIALS = LAB / "USB-Trials"
QEMU_IMG = "ffcf67d362d9c740b0b72847240ac2d724d58a21053b5c850ee906bce85e5cd9"
# qemu-img from qemu-w64-setup-20260811.exe (11.1.0), verified against the
# separate Microsoft winget installer digest before extraction.
QEMU_IMG_11 = "9d930582d0d574bb106d89982c547688e10b8f356192d302cc3d0ae4e8674534"


def check_fat(source, result):
    """Compare allocated clusters, FAT links and original root names separately."""
    sector = 512
    base = 131072 * sector
    usb.require(len(source) == len(result) and len(source) in (128 << 20, 1 << 30)
                and memoryview(source)[:base] == memoryview(result)[:base],
                "boot area changed")
    layout = usb.LEGACY if len(source) == 128 << 20 else usb_single.LAYOUT
    usb.require(source[base:base + sector] == result[base:base + sector], "volume geometry changed")
    # The Windows trial accepts only the approved single-volume FAT16 layout.
    usb.require(not any(source[462:510]) and
                struct.unpack_from("<B3xB3xII", source, 446) == (128, 14, 131072, layout.sectors)
                and struct.unpack_from("<HBHBH", source, base+11) == (512, layout.spc, 1, 2, 512)
                and struct.unpack_from("<H", source, base+22)[0] == layout.fat_sectors
                and struct.unpack_from("<II", source, base+28) == (131072, layout.sectors), "unexpected layout")
    fat = base + sector
    fat_length = layout.fat_sectors * sector
    root = fat + 2 * fat_length
    data = root + 512 * 32
    usb.require(result[fat:fat + fat_length] == result[fat + fat_length:root],
                "guest left inconsistent FAT copies")
    for pos in range(root, data, 32):
        row = source[pos:pos + 32]
        if not row[0]:
            break
        new = result[pos:pos + 32]
        if row[11] == 15:
            usb.require(row == new, "original long filename changed")
        else:
            usb.require(row[:12] == new[:12] and row[20:22] == new[20:22] and row[26:] == new[26:],
                        "original file name, attributes, length or cluster changed")
    checked = 0
    for cluster in range(2, 2 + layout.clusters):
        entry = fat + 2 * cluster
        link = source[entry:entry + 2]
        if link == b"\x00\x00":
            continue
        pos = data + (cluster - 2) * layout.cluster
        usb.require(link == result[entry:entry + 2] and
                    source[pos:pos + layout.cluster] == result[pos:pos + layout.cluster],
                    "original FAT allocation or payload changed")
        checked += 1
    usb.require(checked > 0, "missing boot and app files")
    return checked


def create(master, raw, vhd, qemu):
    import re
    usb.require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,60}", vhd.parent.name)
                and vhd.parent.parent == TRIALS and not os.path.lexists(vhd.parent),
                "use a new dedicated USB-Trials subdirectory")
    usb.ordinary(TRIALS, directory=True)
    qemu = usb.ordinary(qemu)
    with qemu.open("rb") as f:
        usb.require(hashlib.file_digest(f, "sha256").hexdigest() in (QEMU_IMG, QEMU_IMG_11),
                    "unexpected image tool")
    check_fat(raw, raw)
    # Hyper-V does not accept a sparse VHD, even if its payload is fully written.
    with tempfile.TemporaryDirectory(dir=LAB, prefix="UsbVhd-") as scratch:
        subprocess.run([str(qemu), "convert", "-f", "raw", "-O", "vpc", "-o",
                        "subformat=fixed,force_size=on", str(master), "trial.vhd"],
                       cwd=scratch, check=True, timeout=90, creationflags=subprocess.CREATE_NO_WINDOW,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        copy = usb.read_file(Path(scratch) / "trial.vhd", len(raw) + 512)
        usb.require(len(copy) == len(raw) + 512 and usb.sha(memoryview(copy)[:-512]) == usb.sha(raw)
                    and copy[-512:-504] == b"conectix", "conversion mismatch")
        vhd.parent.mkdir()
        usb.ordinary(vhd.parent, directory=True)
        with vhd.open("xb") as target:
            target.write(copy)
            target.flush()
            os.fsync(target.fileno())
    digest = usb.sha(copy)
    with usb.ordinary(vhd).open("rb") as stream:
        usb.require(hashlib.file_digest(stream, "sha256").hexdigest() == digest, "VHD reread failed")
    print("VHD SHA-256", digest)


def run():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--master", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--vhd", required=True, type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--qemu-img", type=Path, help="create a fresh copy for Hyper-V")
    group.add_argument("--after", type=Path, help="verify the detached copy and export a new raw file")
    args = parser.parse_args()
    usb.require(os.name == "nt", "local Windows QA only")
    master = usb.ordinary(args.master)
    raw = usb.read_file(master, 1 << 30)
    usb.require(usb.sha(raw) == args.sha256.lower(), "wrong input image")
    vhd = args.vhd.absolute()
    usb.require(vhd.parent.parent == TRIALS and vhd.name == "Trial.vhd", "unexpected trial path")
    if args.qemu_img:
        create(master, raw, vhd, args.qemu_img)
        return
    out = args.after.absolute()
    usb.require(out.parent == master.parent and out.name == "After-" + master.name,
                "after-image must be saved alongside the lab master with the After- prefix")
    usb.ordinary(Path(str(vhd) + ".detached.json"))
    copy = usb.read_file(vhd, len(raw) + 512)
    usb.require(copy[-512:-504] == b"conectix", "bad VHD footer")
    result = memoryview(copy)[:-512]
    checked = check_fat(raw, result)
    with out.open("xb") as target:
        target.write(result)
        target.flush()
        os.fsync(target.fileno())
    digest = usb.sha(result)
    with usb.ordinary(out).open("rb") as stream:
        usb.require(hashlib.file_digest(stream, "sha256").hexdigest() == digest, "raw reread failed")
    print("PASS boot area and", checked, "original clusters, post-Windows SHA-256", digest)


if __name__ == "__main__":
    try:
        run()
    except (OSError, ValueError, subprocess.SubprocessError, struct.error) as error:
        sys.exit(str(error) if type(error) is ValueError else "Trial disk operation refused")
