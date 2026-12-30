"""Make a single disconnected, disposable NTFS fixture in the RC6 Windows lab.

A keyless, minimal initramfs gets only the RAM fixture builder. The single
virtio disk is a fresh regular file, opened without probing an image format.
The guest checks exact geometry, serial, partition and a one-time bootstrap
sector before mkntfs. No repair tool from this fixture enters the release.
"""
import argparse
from hashlib import sha256
from io import BytesIO
import gzip
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import subprocess
import tempfile

import build
import rc6_packages

ROOT = Path(r"D:\ailab\KernAid-USB-RC6-P91")
ROAD = Path(r"D:\ailab\TestData\KernAid-0.2.0\Roadmap")
QEMU = ROAD / "P91-Evidence/USB-Tools/tools/qemu/qemu-system-x86_64.exe"
ISO = ROAD / "RC5/ISO2/KernAid-Rescue-AI-0.1.0-rc.5-amd64.iso"
SAMPLE = ROAD / "AV67/media/clam.pdf"
ISO_SHA = "837dff67f42f714b7c75c1fc960477eb70beafb033d1eb6302e84f936b6df39b"
QEMU_SHA = "47d57a6072e0bb3bd98f87926eb129eb1736dfe818c67b3b81ef7ce4edd0b3cd"
SAMPLE_SHA = "c46d28b54a8efe5821125e9002c6de29f52f5ad736625637326e47ceb49a07e7"
SIZE = 128 << 20
HOSTS = (b"# KernAid RC6 - preserve this comment\r\n"
         b"127.0.0.1 localhost\r\n0.0.0.0 windowsupdate.microsoft.com\r\n")

INIT = rb"""#!/usr/bin/busybox sh
bb=/usr/bin/busybox
$bb mount -t devtmpfs devtmpfs /dev
exec </dev/null >/dev/ttyS0 2>&1
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
export PATH=/usr/bin HOME=/tmp LANG=C LC_ALL=C
r=/run/rescue
tool() {
    program="$1"; shift
    "$r/lib/ld-linux-x86-64.so.2" --library-path "$r/lib" --inhibit-cache "$r/bin/$program" "$@"
}
testdisk() {
    set -eu
    $bb insmod /modules/virtio_blk.ko
    $bb sleep 1
    [ -b /dev/vda1 ]
    [ "$($bb cat /sys/block/vda/serial)" = "KA-RC6-TRIAL" ]
    [ "$($bb cat /sys/block/vda/size)" = 262144 ]
    [ "$($bb cat /sys/block/vda/vda1/start)" = 2048 ]
    [ "$($bb cat /sys/block/vda/vda1/size)" = 260096 ]
    $bb dd if=/dev/vda of=/run/mbr bs=512 count=1
    $bb cmp /run/mbr /mbr
    echo RC6_VERIFIED_MBR
    $bb ln -s /proc/self/mounts /etc/mtab
    tool mkntfs -Q -L KA-WINDOWS /dev/vda1
    $bb mkdir /mnt
    tool ntfs-3g -o rw,norecover,nodev,nosuid,noexec,noatime /dev/vda1 /mnt
    $bb grep -q ' /mnt fuseblk rw' /proc/mounts
    cd /mnt
    $bb mkdir -p Users Windows/Temp Windows/WinSxS Windows/System32/config Windows/System32/drivers/etc
    $bb cp /dummy-hive Windows/System32/config/SYSTEM
    $bb cp /dummy-hive Windows/System32/config/SOFTWARE
    $bb cp /dummy-pe Windows/System32/ntoskrnl.exe
    $bb cp /hosts Windows/System32/drivers/etc/hosts
    i=1
    while [ "$i" -le 30 ]; do
        echo "KernAid harmless document $i" >"Windows/Temp/control-$i.txt"
        i=$((i + 1))
    done
    $bb cp /test-document Windows/Temp/clam.pdf
    cd /
    $bb sync
    $bb umount /mnt
    $bb sleep 1
    tool ntfs-3g.probe --readwrite /dev/vda1
    tool ntfs-3g -o ro,norecover,nodev,nosuid,noexec /dev/vda1 /mnt
    $bb grep -q ' /mnt fuseblk ro' /proc/mounts
    $bb cmp /mnt/Windows/System32/config/SYSTEM /dummy-hive
    $bb cmp /mnt/Windows/System32/config/SOFTWARE /dummy-hive
    $bb cmp /mnt/Windows/System32/ntoskrnl.exe /dummy-pe
    $bb cmp /mnt/Windows/System32/drivers/etc/hosts /hosts
    $bb cmp /mnt/Windows/Temp/clam.pdf /test-document
    [ "$($bb ls -1 /mnt/Windows/Temp | $bb wc -l)" = 31 ]
    $bb umount /mnt
    $bb sleep 1
    $bb sync
    echo RC6_FIXTURE_VERIFIED
}
(testdisk)
$bb poweroff -f
"""


def check_regular(path, *, folder=False):
    for parent in path.parents:
        if parent.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("unexpected linked directory")
    info = path.lstat()
    if (info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT or
            not (stat.S_ISDIR(info.st_mode) if folder else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)):
        raise ValueError(f"unsafe lab path: {path.name}")


def verify(path, expected):
    check_regular(path)
    data = path.read_bytes()
    if sha256(data).hexdigest() != expected:
        raise ValueError(f"unexpected lab input: {path.name}")
    return data


def unpack_iso():
    iso = build.pycdlib.PyCdlib()
    iso.open_fp(BytesIO(verify(ISO, ISO_SHA)))
    try:
        kernel, archive = BytesIO(), BytesIO()
        iso.get_file_from_iso_fp(kernel, rr_path="/linux")
        iso.get_file_from_iso_fp(archive, rr_path="/initrd.gz")
    finally:
        iso.close()
    wanted = {"usr/bin/busybox", "modules/virtio_blk.ko"}
    cpio = gzip.decompress(archive.getvalue())
    files, pos = {}, 0
    while cpio[pos:pos + 6] == b"070701":
        header = cpio[pos + 6:pos + 110]
        length, namesize = int(header[48:56], 16), int(header[88:96], 16)
        name = cpio[pos + 110:pos + 109 + namesize].decode("ascii")
        pos = (pos + 110 + namesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        if name in wanted:
            files[name] = cpio[pos:pos + length]
        pos = (pos + length + 3) & ~3
    if set(files) != wanted:
        raise ValueError("missing keyless test environment")
    return kernel.getvalue(), files


def create():
    if os.name != "nt":
        raise RuntimeError("local Windows lab only")
    output = ROOT / "fixture.img"
    check_regular(ROOT, folder=True)
    if os.path.lexists(output):
        raise FileExistsError(output)
    verify(QEMU, QEMU_SHA)
    kernel, files = unpack_iso()
    packages = rc6_packages.collect(ROOT / "packages", lab=True)
    required = ("lib/libntfs-3g.so.89", "lib/libc.so.6", "lib/ld-linux-x86-64.so.2",
                "bin/ntfs-3g", "bin/ntfs-3g.probe", "bin/mkntfs")
    for item in required:
        name = "run/rescue/" + item
        files[name] = packages[name]
    mbr = bytearray(512)
    mbr[:32] = secrets.token_bytes(32)
    mbr[440:444] = secrets.token_bytes(4)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, bytes.fromhex("202100"), 7,
                     bytes.fromhex("feffff"), 2048, SIZE // 512 - 2048)
    mbr[510:] = b"\x55\xaa"
    files.update({"init": INIT, "mbr": bytes(mbr), "hosts": HOSTS,
                  "dummy-hive": b"regf".ljust(8192, b"\0"), "dummy-pe": b"MZ".ljust(4096, b"\0"),
                  "test-document": verify(SAMPLE, SAMPLE_SHA)})
    with tempfile.TemporaryDirectory(prefix="make-fixture-", dir=ROOT) as folder:
        work = Path(folder)
        check_regular(work, folder=True)
        (work / "linux").write_bytes(kernel)
        (work / "ram.gz").write_bytes(build.ramdisk(files))
        disk = work / "fresh.img"
        with disk.open("xb") as target:
            target.write(mbr)
            target.truncate(SIZE)
        check_regular(disk)
        result = subprocess.run([
            str(QEMU), "-no-user-config", "-nodefaults", "-no-reboot", "-nic", "none", "-display", "none",
            "-monitor", "none", "-serial", "stdio", "-accel", "tcg", "-m", "512", "-kernel", "linux",
            "-initrd", "ram.gz", "-append", "console=ttyS0 quiet panic=1",
            "-drive", "if=none,file=fresh.img,format=raw,id=only_fixture",
            "-device", "virtio-blk-pci,drive=only_fixture,serial=KA-RC6-TRIAL",
        ], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
        print(result.stdout[-1500:].decode(errors="replace"))
        if result.returncode or b"RC6_FIXTURE_VERIFIED" not in result.stdout:
            raise ValueError("fixture was not verified inside the isolated guest")
        check_regular(disk)
        data = disk.read_bytes()
        if len(data) != SIZE or data[:512] != mbr or data[1048579:1048587] != b"NTFS    ":
            raise ValueError("bad output geometry")
        disk.rename(output)
        print("PASS fixture", sha256(data).hexdigest(), "hosts", sha256(HOSTS).hexdigest())


SCAN = INIT[:INIT.index(b"testdisk()")] + rb"""
scanner() {
    program="$1"; shift
    "$bb" start-stop-daemon -S -c 65534:65534 -p /run/av-probe.pid -x "$r/lib/ld-linux-x86-64.so.2" -- \
        --library-path "$r/lib" --inhibit-cache "$r/bin/$program" --cvdcertsdir="$r/certs" "$@"
}
trial() {
    set -eu
    $bb insmod /modules/virtio_blk.ko
    $bb sleep 1
    [ "$($bb cat /sys/block/vda/serial)" = "KA-RC6-TRIAL" ]
    [ "$($bb cat /sys/block/vda/ro)" = 1 ]
    $bb mkdir /run/offline /run/rescue/scratch
    tool ntfs-3g -o ro,norecover,nodev,nosuid,noexec,noatime,uid=0,gid=0,fmask=0133,dmask=0022 /dev/vda1 /run/offline
    $bb grep ' /run/offline fuseblk ro,nosuid,nodev,noexec,' /proc/self/mounts
    export HOME=/run/rescue/scratch TMPDIR=/run/rescue/scratch
    $bb chown 65534:65534 "$HOME"
    $bb chmod 700 "$HOME"
    cd "$HOME"
    [ "$($bb start-stop-daemon -S -c 65534:65534 -p /run/uid.pid -x /usr/bin/busybox -- id -u)" = 65534 ]
    echo RC6_SCANNER_UID_65534
    scanner freshclam --config-file=/run/rescue/freshclam.conf --datadir="$r/db" -V
    for name in main daily bytecode; do
        scanner sigtool --fips-limits --verify "$r/db/$name.cvd"
        echo "PASS_DB $name"
    done
    code=0
    scanner clamscan --fips-limits --official-db-only=yes --bytecode-unsigned=no \
        --stdout --infected --recursive=yes --max-dir-recursion=40 --cross-fs=no \
        --follow-dir-symlinks=0 --follow-file-symlinks=0 --max-filesize=64M \
        --max-scansize=256M --max-recursion=15 --max-files=4000 --max-scantime=0 \
        --alert-exceeds-max=yes --alert-encrypted=yes --database="$r/db" \
        --tempdir="$TMPDIR" /run/offline/Windows/Temp || code=$?
    [ "$code" = 1 ]
    $bb umount /run/offline
    echo RC6_VERIFIED_SCANNER
}
(trial)
$bb poweroff -f
"""


def scan(digest):
    """Re-test the actual vendor programs in isolation, separately from any UI tests."""
    from rc6 import DEFS
    if os.name != "nt" or not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("the original printed fixture SHA256 is required")
    check_regular(ROOT, folder=True)
    verify(QEMU, QEMU_SHA)
    disk = verify(ROOT / "fixture.img", digest)
    if len(disk) != SIZE:
        raise ValueError("incorrect fixture size")
    kernel, files = unpack_iso()
    files.update(rc6_packages.collect(ROOT / "packages"))
    for rel, expected in DEFS.items():
        src = Path(r"D:\ailab\KernAid-Windows-P91\Antivirus\Definitions") / rel
        files["run/rescue/db/" + src.name] = verify(src, expected)
    files.update({
        "init": SCAN,
        "etc/passwd": b"root:x:0:0:root:/root:/bin/false\nclamav:x:65534:65534:scanner:/tmp:/bin/false\n",
        "etc/group": b"root:x:0:\nclamav:x:65534:\n",
        "run/rescue/freshclam.conf": (b"DatabaseMirror database.clamav.net\nDatabaseOwner clamav\n"
                                      b"ScriptedUpdates no\nFIPSCryptoHashLimits yes\nTestDatabases yes\n"
                                      b"MaxAttempts 2\nConnectTimeout 10\nReceiveTimeout 30\n"),
    })
    with tempfile.TemporaryDirectory(prefix="verify-av-", dir=ROOT) as folder:
        work = Path(folder)
        check_regular(work, folder=True)
        (work / "test.img").write_bytes(disk)
        (work / "linux").write_bytes(kernel)
        (work / "ram.gz").write_bytes(build.ramdisk(files))
        result = subprocess.run([
            str(QEMU), "-no-user-config", "-nodefaults", "-no-reboot", "-nic", "none", "-display", "none",
            "-monitor", "none", "-serial", "stdio", "-accel", "tcg", "-cpu", "max", "-m", "2560",
            "-kernel", "linux", "-initrd", "ram.gz", "-append", "console=ttyS0 quiet panic=1",
            "-drive", "if=none,file=test.img,format=raw,readonly=on,id=only_fixture",
            "-device", "virtio-blk-pci,drive=only_fixture,serial=KA-RC6-TRIAL",
        ], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW, timeout=300)
        out = result.stdout.replace(b"\r", b"")
        print(out.decode(errors="replace"))
        required = {b"RC6_SCANNER_UID_65534", b"PASS_DB main", b"PASS_DB daily", b"PASS_DB bytecode",
                    b"Scanned files: 31", b"Infected files: 1", b"RC6_VERIFIED_SCANNER",
                    b"/run/offline/Windows/Temp/clam.pdf: Clamav.Test.File-6 FOUND"}
        if result.returncode or not required.issubset(out.splitlines()) or out.count(b" FOUND\n") != 1:
            raise ValueError("NTFS or ClamAV validation failed")
        verify(work / "test.img", digest)
        print("PASS isolated scanner and unchanged NTFS", digest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-av", metavar="SHA256", help="scan a read-only copy of the exact fixture")
    args = parser.parse_args()
    if args.verify_av is not None:
        scan(args.verify_av)
    else:
        create()
