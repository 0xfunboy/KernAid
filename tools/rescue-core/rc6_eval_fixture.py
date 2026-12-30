"""Make one disposable, nonbootable NTFS fixture from the local Evaluation ISO.

The frozen x64 7-Zip handler reads a bounded, seekable view into install.wim.
Only four exact index-1 entries are read into memory. Neither the 8 GB ISO
nor the 7 GB WIM is copied, mounted, altered or executed. No raw device,
operator-specified paths, settings from the host or credentials are accepted.

This isolated lab disk is *not* redistributable with a USB release. It is not
a whole Windows installation. The only intentional fault is a hosts suffix.
"""
import argparse
import ctypes as c
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import tempfile
import uuid

import build
import rc6_fixture as lab
import rc6_packages

OUTPUT = lab.ROOT / "MS-Test"
ISO = Path(r"D:\ailab\ISO\26300.9457.260913-1737.26h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_it-it.iso")
ISO_HASH = "768bbee59cdab88a552fed6fb8cf13e6eb0be91884460838d947841a247303cc"
DLL = lab.ROAD / "P91-Evidence/USB-Tools/tools/7z/7z.dll"
DLL_HASH = "78bf6b668d75801e3aa180b4ccb16e6d8395fba80dec8a065055bb6f8dfabb82"
# Index, path, exact size and SHA256 in this specific Evaluation WIM.
ITEMS = {
    87107: (r"Windows\System32\ntoskrnl.exe", 13104632,
            "d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2"),
    92574: (r"Windows\System32\config\SYSTEM", 10485760,
            "f2aa216a4a56022f2d211af8f9397ba13c8ec3cda169f147d68d4df22ad73734"),
    92886: (r"Windows\System32\drivers\etc\hosts", 824,
            "2d6bdfb341be3a6234b24742377f93aa7c7cfb0d9fd64efa9282c87852e57085"),
    103127: (r"Windows\System32\config\SOFTWARE", 77070336,
             "0c0dfb1252a1268ef2ca12e477c10659dd49f6d6b55be9bb9a1bd7e69f487925"),
}
FAULT = b"0.0.0.0 windowsupdate.microsoft.com\r\n"
# Factory file is ASCII, 21 CRLF-terminated lines.
FAULT_DIGEST = "5188c8956a1d3a0d1a8bf49fcb3f258f04f7ac14f0e1bd13bca4aed25d11764f"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def wim_extent(media):
    iso = build.pycdlib.PyCdlib()
    iso.open_fp(media)
    try:
        record = iso.get_record(udf_path="/sources/install.wim")
        base = iso.udf_main_descs.partitions[0].part_start_location
        offset = (base + record.alloc_descs[0].log_block_num) * 2048
        length = 0
        for part in record.alloc_descs:
            require((base + part.log_block_num) * 2048 == offset + length, "WIM is not contiguous")
            length += part.extent_length
        require(offset == 667232256 and length == 7261255959, "unexpected install.wim geometry")
        media.seek(offset)
        header = media.read(208)
        require(header[:8] == b"MSWIM\0\0\0" and struct.unpack_from("<I", header, 44)[0] == 1,
                "expected the pinned single-image install.wim")
        return offset, length
    finally:
        iso.close()


P, U32, U64, HR = c.c_void_p, c.c_uint32, c.c_uint64, c.c_long


def abi(*params):
    return c.WINFUNCTYPE(HR, P, *params)


class Variant(c.Structure):
    _fields_ = [("vt", c.c_uint16), ("reserved", c.c_uint16 * 3), ("data", P), ("more", P)]


class Callback:
    """7-Zip 26.05 x64 interface; objects remain pinned until Close returns."""
    def __init__(self, *methods):
        self.refs = 1

        @abi(P, c.POINTER(P))
        def no_extension(_self, _iid, out):
            out[0] = None
            return -2147467262  # E_NOINTERFACE for optional provider interfaces

        @abi()
        def add_ref(_self):
            self.refs += 1
            return self.refs

        @abi()
        def release(_self):
            self.refs -= 1
            return self.refs

        self.keep = (no_extension, add_ref, release, *methods)
        self.table = (P * len(self.keep))(*(c.cast(f, P) for f in self.keep))
        self.vtable = c.cast(self.table, P)
        self.addr = c.cast(c.pointer(self.vtable), P)


def extract(media):
    start, size = wim_extent(media)
    lab.verify(DLL, DLL_HASH)
    handler = c.WinDLL(str(DLL), winmode=0x800)  # load dependencies only from System32
    # 7-Zip WIM class and IInArchive.
    cls = uuid.UUID("23170f69-40c1-278a-1000-000110e60000")
    iid = uuid.UUID("23170f69-40c1-278a-0000-000600600000")
    archive = P()
    require(handler.CreateObject(cls.bytes_le, iid.bytes_le, c.byref(archive)) == 0 and archive.value,
            "pinned WIM handler unavailable")

    def method(slot, *params):
        vtable = c.cast(archive, c.POINTER(c.POINTER(P))).contents
        return abi(*params)(vtable[slot])

    pos = 0

    @abi(P, U32, c.POINTER(U32))
    def read(_self, dest, requested, done):
        nonlocal pos
        try:
            media.seek(start + pos)
            block = media.read(min(requested, max(0, size - pos), 8 << 20))
            if block:
                c.memmove(dest, block, len(block))
            pos += len(block)
            if done:
                done[0] = len(block)
            return 0
        except (ValueError, OSError):
            return -1

    @abi(c.c_int64, U32, c.POINTER(U64))
    def seek(_self, delta, origin, out):
        nonlocal pos
        if origin > 2:
            return -1
        new = (0, pos, size)[origin] + delta
        if not 0 <= new <= size:
            return -1
        pos = new
        if out:
            out[0] = pos
        return 0

    output, done_items = {}, []
    current = None

    @abi(P, U32, c.POINTER(U32))
    def write(_self, src, amount, done):
        if current not in output or len(output[current]) + amount > ITEMS[current][1]:
            return -1
        output[current].extend(c.string_at(src, amount))
        if done:
            done[0] = amount
        return 0

    writer = Callback(write)

    @abi(U32, c.POINTER(P), HR)
    def get_stream(_self, index, out, mode):
        nonlocal current
        if index not in ITEMS or index in output or mode != 0:
            return -1
        current = index
        output[index] = bytearray()
        out[0] = writer.addr
        return 0

    @abi(U64)
    def total(_self, _size):
        return 0

    @abi(P)
    def progress(_self, _done):
        return 0

    @abi(HR)
    def prepare(_self, mode):
        return mode

    @abi(HR)
    def result(_self, code):
        if code != 0:
            return -1
        done_items.append(current)
        return 0

    stream = Callback(read, seek)
    notify = Callback(total, progress, get_stream, prepare, result)
    try:
        require(method(3, P, P, P)(archive, stream.addr, None, None) == 0, "cannot open install.wim")
        get = method(6, U32, U32, c.POINTER(Variant))
        for index, (expected, _, _) in ITEMS.items():
            value = Variant()
            try:
                require(get(archive, index, 3, c.byref(value)) == 0 and value.vt == 8
                        and c.wstring_at(value.data) == expected, "WIM item changed")
            finally:
                c.windll.ole32.PropVariantClear(c.byref(value))
        selection = (U32 * len(ITEMS))(*ITEMS)
        status = method(7, c.POINTER(U32), U32, HR, P)(archive, selection, len(ITEMS), 0, notify.addr)
        require(status == 0 and done_items == list(ITEMS), "incomplete WIM extraction")
    finally:
        method(4)(archive)
        method(2)(archive)
    files = {}
    for index, (path, length, expected) in ITEMS.items():
        data = bytes(output[index])
        require(len(data) == length and sha256(data).hexdigest() == expected, "Microsoft file mismatch")
        files["factory/" + Path(path).name] = data
    require(sha256(files["factory/hosts"] + FAULT).hexdigest() == FAULT_DIGEST, "wrong hosts suffix")
    return files


# Only the fixed, isolated guest sees the cleartext test files. The boot
# sector with a fresh nonce must match before formatting this disposable
# disk. No mounted or user-supplied host drive is accessible from QEMU.
INIT = lab.INIT[:lab.INIT.index(b"testdisk()")] + rb"""
open_target() {
    tool ntfs-3g -o "$1,norecover,nodev,nosuid,noexec,noatime" /dev/vda1 /mnt
    $bb grep -q "^/dev/vda1 /mnt fuseblk $1,nosuid,nodev,noexec," /proc/self/mounts
}
close_target() {
    $bb sync
    $bb umount /mnt
    $bb sleep 1
}
verify_untouched() {
    $bb cmp /mnt/Windows/System32/config/SYSTEM /factory/SYSTEM
    $bb cmp /mnt/Windows/System32/config/SOFTWARE /factory/SOFTWARE
    $bb cmp /mnt/Windows/System32/ntoskrnl.exe /factory/ntoskrnl.exe
}
trial() {
    set -eu
    $bb insmod /modules/virtio_blk.ko
    $bb sleep 1
    [ -b /dev/vda1 ]
    [ "$($bb cat /sys/block/vda/serial)" = "KA-RC6-EVAL" ]
    [ "$($bb cat /sys/block/vda/size)" = 262144 ]
    [ "$($bb cat /sys/block/vda/vda1/start)" = 2048 ]
    [ "$($bb cat /sys/block/vda/vda1/size)" = 260096 ]
    $bb dd if=/dev/vda of=/run/mbr bs=512 count=1
    $bb cmp /run/mbr /mbr
    $bb mkdir /mnt
    tool mkntfs -Q -L KA-EVAL /dev/vda1
    open_target rw
    $bb mkdir -p /mnt/Users /mnt/Windows/Temp /mnt/Windows/WinSxS \
        /mnt/Windows/System32/config /mnt/Windows/System32/drivers/etc
    $bb cp /factory/SYSTEM /mnt/Windows/System32/config/SYSTEM
    $bb cp /factory/SOFTWARE /mnt/Windows/System32/config/SOFTWARE
    $bb cp /factory/ntoskrnl.exe /mnt/Windows/System32/ntoskrnl.exe
    target=/mnt/Windows/System32/drivers/etc/hosts
    $bb cp /factory/hosts "$target"
    close_target
    open_target ro
    verify_untouched
    $bb cmp /factory/hosts "$target"
    echo KA_EVAL_FACTORY_VERIFIED
    close_target
    tool ntfs-3g.probe --readwrite /dev/vda1
    open_target rw
    $bb cmp /factory/hosts "$target"
    $bb cat /suffix >>"$target"
    close_target
    tool ntfs-3g.probe --readwrite /dev/vda1
    open_target ro
    verify_untouched
    $bb cat /factory/hosts /suffix >/run/expected
    $bb cmp /run/expected "$target"
    close_target
    echo KA_EVAL_FAULT_VERIFIED
}
(trial)
$bb poweroff -f
"""


def factory_files():
    require(os.name == "nt" and c.sizeof(P) == 8, "use the x64 Windows lab")
    lab.check_regular(ISO)
    with ISO.open("rb") as media:
        require(sha256_file(media) == ISO_HASH, "unexpected Microsoft Evaluation medium")
        media.seek(0)
        return extract(media)


def create():
    lab.check_regular(lab.ROOT, folder=True)
    OUTPUT.mkdir(exist_ok=True)
    lab.check_regular(OUTPUT, folder=True)
    require(not any(OUTPUT.iterdir()), "MS-Test must be empty")
    files = factory_files()
    lab.verify(lab.QEMU, lab.QEMU_SHA)
    kernel, base = lab.unpack_iso()
    files.update(base)
    packages = rc6_packages.collect(lab.ROOT / "packages", lab=True)
    for name in ("lib/libntfs-3g.so.89", "lib/libc.so.6", "lib/ld-linux-x86-64.so.2",
                 "bin/ntfs-3g", "bin/ntfs-3g.probe", "bin/mkntfs"):
        files["run/rescue/" + name] = packages["run/rescue/" + name]
    mbr = bytearray(512)
    mbr[:32] = secrets.token_bytes(32)
    mbr[440:444] = secrets.token_bytes(4)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, bytes.fromhex("202100"), 7,
                     bytes.fromhex("feffff"), 2048, lab.SIZE // 512 - 2048)
    mbr[510:] = b"\x55\xaa"
    files.update({"init": INIT, "mbr": bytes(mbr), "suffix": FAULT})
    with tempfile.TemporaryDirectory(prefix="isolated-", dir=OUTPUT) as folder:
        work = Path(folder)
        lab.check_regular(work, folder=True)
        (work / "linux").write_bytes(kernel)
        (work / "ram.gz").write_bytes(build.ramdisk(files))
        disk = work / "fresh.img"
        with disk.open("xb") as target:
            target.write(mbr)
            target.truncate(lab.SIZE)
        lab.check_regular(disk)
        result = subprocess.run([
            str(lab.QEMU), "-no-user-config", "-nodefaults", "-no-reboot", "-nic", "none", "-display", "none",
            "-monitor", "none", "-serial", "stdio", "-accel", "tcg", "-m", "1024", "-kernel", "linux",
            "-initrd", "ram.gz", "-append", "console=ttyS0 quiet panic=1",
            "-drive", "if=none,file=fresh.img,format=raw,id=only_fixture",
            "-device", "virtio-blk-pci,drive=only_fixture,serial=KA-RC6-EVAL",
        ], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW, timeout=100)
        markers = result.stdout.replace(b"\r", b"").splitlines()
        require(result.returncode == 0 and b"KA_EVAL_FACTORY_VERIFIED" in markers
                and b"KA_EVAL_FAULT_VERIFIED" in markers, "NTFS guest verification failed")
        lab.check_regular(disk)
        data = disk.read_bytes()
        require(len(data) == lab.SIZE and data[:512] == mbr and data[1048579:1048587] == b"NTFS    ",
                "bad output geometry")
        receipt = {"source_iso": ISO_HASH, "wim_index": 1, "files": ITEMS, "size": len(data),
                   "fixture_sha256": sha256(data).hexdigest(), "faulted_hosts_sha256": FAULT_DIGEST,
                   "added_line": 22, "offset": 824, "faulted_hosts_bytes": 824 + len(FAULT),
                   "verified_factory_files": True, "verified_after_fault": True, "bootable": False}
        disk.rename(OUTPUT / "fixture.img")
        with (OUTPUT / "evaluation.json").open("x", encoding="utf-8") as out:
            json.dump(receipt, out, indent=2)
        print("PASS offline Evaluation fixture", receipt["fixture_sha256"])


def sha256_file(stream):
    h = sha256()
    while block := stream.read(8 << 20):
        h.update(block)
    return h.hexdigest()


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    create()
