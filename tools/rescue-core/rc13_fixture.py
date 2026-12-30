"""RC13 private QEMU fixture. Only the lab's own disposable NTFS images.

python -B rc13_fixture.py --prepare
python -B rc13_fixture.py --trial --build G1 --attempt 1 --sha256 <USB master SHA256>

Creates two seeds, then uses a new directory per attempt. No host mounts,
Hyper-V, real disks, network, external documents or malware. Source files are
synthetic, including the three Windows identification stubs. The test probes
file selection, byte fidelity and persistence, not Windows installation health.
A failed attempt is retained. Roll back by starting from fresh verified seeds.
"""
import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import struct
import subprocess
import tempfile
import zlib

import build
import rc6_fixture as lab
import rc6_packages as pkg
import rc10_readback as io
from rc12_trial import (CODE, VARS, QEMU, IMG, PINS, IO_ERRORS, READ, event, firmware, guest,
                        orderly_quit, screenshot, tool)

ROOT = Path(r"D:\ailab\KernAid-RC13-Lab\Fixtures")
SIZE = 128 << 20
START = 1 << 20
SOURCE = "KA-WINDOWS"
TARGET = "KERNAIDDATA"
PROFILE = "Users/KaLab/"
AV_PROBE = b"KernAid RC13 lab only / harmless quarantine workflow sample / 8494e301\r\n"
require = io.require


def digest(b):
    return sha256(b).hexdigest()


def pin(path):
    lab.check_regular(path)
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def pdf(title, pagesize_test=False):
    """Small valid documents, one exceeding a MiB to exercise streaming."""
    text = f"BT /F1 14 Tf 50 700 Td ({title}) Tj ET\n".encode("ascii")
    if pagesize_test:
        text += (b"% " + b"X" * 510 + b"\n") * 2050
    body = bytearray(b"%PDF-1.4\n")
    refs = []
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
        b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(text) + text + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    for n, obj in enumerate(objects, 1):
        refs.append(len(body))
        body.extend(b"%d 0 obj\n" % n + obj + b"\nendobj\n")
    offset = len(body)
    body.extend(b"xref\n0 6\n0000000000 65535 f \n")
    for pos in refs:
        body.extend(b"%010d 00000 n \n" % pos)
    body.extend(b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % offset)
    return bytes(body)


def png(rgb):
    def chunk(tag, b):
        return struct.pack(">I", len(b)) + tag + b + struct.pack(">I", zlib.crc32(tag + b))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 8, 8, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress((b"\0" + rgb * 8) * 8)) + chunk(b"IEND", b""))


# Independent oracle. Do not select by applying the product's extension rules.
EXPECTED = {
    PROFILE + "Documents/report.pdf": pdf("KernAid documents", True),
    PROFILE + "Desktop/report.pdf": pdf("KernAid desktop"),
    PROFILE + "Documents/Archive 2025/Brief.PDF": pdf("Uppercase extension"),
    PROFILE + "Pictures/Lab/one.png": png(b"\x22\x75\x89"),
    "Users/KaTwo/Pictures/Lab/one.PNG": png(b"\x87\x41\x88"),
}
SOURCE_FILES = {
    **EXPECTED,
    "Windows/System32/config/SYSTEM": b"regf".ljust(8192, b"\0"),
    "Windows/System32/config/SOFTWARE": b"regf".ljust(8192, b"\0"),
    "Windows/System32/ntoskrnl.exe": b"MZ".ljust(4096, b"\0"),
    "Windows/System32/drivers/etc/hosts": b"127.0.0.1 localhost\r\n",
    PROFILE + "Documents/list.csv": b"index,label\r\n1,decoy\r\n",
    PROFILE + "Documents/photo.png.txt": b"Only a text note\r\n",
    PROFILE + "Documents/note.rtf": b"{\\rtf1\\ansi Harmless text.}",
    PROFILE + "AppData/temp.pdf": pdf("Outside the allowed folders"),
    PROFILE + "Desktop/.private.pdf": pdf("Dot prefix"),
    "Users/Default/Documents/false.pdf": pdf("Template"),
    "unrelated.png": png(b"\x86\x75\x59"),
    **{PROFILE + f"Downloads/control-{i:02}.txt": f"clean file {i}\r\n".encode()
       for i in range(1, 31)},
    PROFILE + "Downloads/ka-probe.txt": AV_PROBE,
}
TARGET_FILES = {"PRESERVE.TXT": b"Existing destination content must stay intact.\r\n"}
SEEDS = {SOURCE: SOURCE_FILES, TARGET: TARGET_FILES}
TOTAL = sum(map(len, EXPECTED.values()))


def inputs():
    kernel, files = lab.unpack_iso()
    names = {pkg.DEB + "libntfs-3g.so.89.0.0": "lib/libntfs-3g.so.89",
             pkg.DEB + "ld-linux-x86-64.so.2": "lib/ld-linux-x86-64.so.2",
             pkg.DEB + "libc.so.6": "lib/libc.so.6", "usr/sbin/mkntfs": "bin/mkntfs",
             "usr/bin/ntfs-3g": "bin/ntfs-3g", "usr/bin/ntfs-3g.probe": "bin/ntfs-3g.probe"}
    for package in pkg.LOCK["files"]:
        if package.startswith(("libntfs-3g", "libc6_", "ntfs-3g_")) and package.endswith(".deb"):
            with pkg.deb(pkg.checked(lab.ROOT / "packages", package)) as archive:
                for entry in archive:
                    wanted = names.pop(entry.name.removeprefix("./"), None)
                    if wanted:
                        require(entry.isfile() and 0 < entry.size <= 4 << 20, "bad NTFS runtime")
                        files[pkg.BASE + wanted] = archive.extractfile(entry).read()
    require(not names, "missing NTFS runtime")
    pkg.check_elf(files)
    return kernel, files


INIT = lab.INIT[:lab.INIT.index(b"testdisk()")] + rb"""
seed() {
    set -eu
    stage=identity
    trap 'echo KA13_STOP=$stage' EXIT
    $bb insmod /modules/virtio_blk.ko
    $bb sleep 1
    [ -b /dev/vda1 ] && [ ! -e /dev/vdb ] || exit 1
    [ "$($bb cat /sys/block/vda/serial)" = "SEED-KA_LABEL" ]
    [ "$($bb cat /sys/block/vda/ro)" = 0 ]
    [ "$($bb cat /sys/block/vda/size)" = 262144 ]
    [ "$($bb cat /sys/block/vda/vda1/start)" = 2048 ]
    [ "$($bb cat /sys/block/vda/vda1/size)" = 260096 ]
    $bb dd if=/dev/vda of=/run/mbr bs=512 count=1
    $bb cmp /run/mbr /mbr
    $bb ln -s /proc/self/mounts /etc/mtab
    stage=mkntfs
    tool mkntfs -Q -L KA_LABEL /dev/vda1
    stage=mount
    $bb mkdir /mnt
    tool ntfs-3g -o rw,norecover,nodev,nosuid,noexec,noatime /dev/vda1 /mnt
    $bb grep -q '^/dev/vda1 /mnt fuseblk rw,nosuid,nodev,noexec,' /proc/self/mounts
    stage=populate
    $bb cp -R /factory/. /mnt/
    $bb sync
    $bb umount /mnt
    $bb sleep 1
    stage=probe
    tool ntfs-3g.probe --readwrite /dev/vda1
    $bb sync
    trap - EXIT
    echo KA13_SEED_VERIFIED
}
(seed)
$bb poweroff -f
"""


def seed(work, label, runtime, *, init=INIT, entries=None, serial_input=None):
    mbr = bytearray(512)
    mbr[:32] = secrets.token_bytes(32)
    mbr[440:444] = secrets.token_bytes(4)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, bytes.fromhex("202100"), 7,
                     bytes.fromhex("feffff"), 2048, 260096)
    mbr[510:] = b"\x55\xaa"
    files = {**runtime, "init": init.replace(b"KA_LABEL", label.encode()), "mbr": bytes(mbr)}
    files.update({"factory/" + name: content for name, content in
                  (SEEDS[label] if entries is None else entries).items()})
    image = work / (label + ".img")
    with image.open("xb") as target:
        target.write(mbr)
        target.truncate(SIZE)
    lab.check_regular(image)
    (work / "ram.gz").write_bytes(build.ramdisk(files))
    args = [
        lab.QEMU, "-no-user-config", "-nodefaults", "-no-reboot", "-nic", "none", "-display", "none",
        "-monitor", "none", "-serial", "stdio", "-accel", "tcg", "-m", "512", "-kernel", "linux",
        "-initrd", "ram.gz", "-append", "console=ttyS0 quiet panic=1",
        "-drive", f"if=none,file={image.name},format=raw,id=fresh",
        "-device", f"virtio-blk-pci,drive=fresh,serial=SEED-{label}",
    ]
    if serial_input is None:
        p = subprocess.run(args, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW, timeout=100)
        code, log = p.returncode, p.stdout
    else:
        code, log = serial_input(args, work)
    stage = re.search(rb"KA13_STOP=([a-z]+)", log)
    require(not code and b"KA13_SEED_VERIFIED" in log and not stage,
            "seed failure at " + (stage[1].decode() if stage else "boot"))
    with image.open("rb") as stream:
        require(stream.read(512) == mbr, "unexpected seed header")
    return image


def readback(image):
    """Pinned, independent 7-Zip NTFS reader, no mount and no path extraction."""
    lab.check_regular(image)
    require(image.stat().st_size == SIZE, "size changed")
    files, dirs = {}, set()
    with image.open("rb") as stream:
        mbr = stream.read(512)
        require(mbr[510:] == b"\x55\xaa" and mbr[450] == 7 and
                struct.unpack_from("<II", mbr, 454) == (2048, 260096) and
                mbr[462:510] == bytes(48), "geometry changed")

        def read_at(pos, n):
            stream.seek(START + pos)
            return stream.read(n)

        head = read_at(0, 512)
        require(head[3:11] == b"NTFS    " and head[72:80] != bytes(8), "missing NTFS serial")
        with io.Archive(io.reader(), "d9", io.Input(SIZE - START, read_at)) as volume:
            require(volume.count < 512 and not volume.prop(None, 71), "invalid NTFS index")
            for i in range(volume.count):
                path = (volume.prop(i, 3) or "").replace("\\", "/")
                if path.startswith("[SYSTEM]/") or path == "[SYSTEM]" or volume.prop(i, 65):
                    continue
                require(path and not path.startswith("/") and path not in files and path not in dirs
                        and not volume.prop(i, 63) and not (volume.prop(i, 9) or 0) & 0x400,
                        "ambiguous NTFS entry")
                if volume.prop(i, 6):
                    dirs.add(path)
                else:
                    length = volume.prop(i, 7)
                    require(0 <= length <= 2 << 20 and sum(map(len, files.values())) + length <= 4 << 20,
                            "unexpected NTFS payload")
                    with volume.stream(i) as seq:
                        files[path] = io.read_exact(seq, length)
    expected_dirs = {str(d) for path in files for d in PurePosixPath(path).parents if str(d) != "."}
    require(dirs == expected_dirs, "unexpected folders")
    return files, head[72:80]


def prepare():
    lab.check_regular(ROOT, folder=True)
    require(not any(os.path.lexists(ROOT / name) for name in ("seeds.json", SOURCE + ".img", TARGET + ".img")),
            "a seed already exists")
    lab.verify(lab.QEMU, lab.QEMU_SHA)
    kernel, runtime = inputs()
    pins, serials = {}, set()
    with tempfile.TemporaryDirectory(prefix="make-", dir=ROOT) as folder:
        work = Path(folder)
        lab.check_regular(work, folder=True)
        (work / "linux").write_bytes(kernel)
        for label, expected in SEEDS.items():
            image = seed(work, label, runtime)
            actual, serial = readback(image)
            require(actual == expected and serial not in serials, "unexpected seed contents or duplicate serial")
            serials.add(serial)
            pins[label] = pin(image)
        for label in SEEDS:
            image = work / (label + ".img")
            image.rename(ROOT / image.name)
    with (ROOT / "seeds.json").open("x", encoding="ascii") as out:
        json.dump(pins, out, sort_keys=True)
    print("PASS NTFS seeds", pins, "files", len(EXPECTED), "bytes", TOTAL,
          "probe", digest(AV_PROBE), "probe_bytes", len(AV_PROBE))


def fingerprint(image):
    """Reconstruct the Linux volume binding from MBR geometry and the NTFS boot sector."""
    lab.check_regular(image)
    with image.open("rb") as stream:
        stream.seek(454)
        first, length = struct.unpack("<II", stream.read(8))
        require(first * 512 == START and (first + length) * 512 == SIZE, "unexpected partition")
        stream.seek(first * 512)
        vbr = stream.read(512)
        require(len(vbr) == 512 and vbr[3:11] == b"NTFS    ", "invalid volume header")
    return digest(vbr + struct.pack("<QQ", SIZE, length * 512) + f"{first}\n".encode())


def manifest(binding):
    expected = dict(schema="KernAid.windows.export.v1", binding=binding, scope="PDF, Foto",
                    excluded=37, files=[dict(path=name, bytes=len(data), sha256=digest(data))
                                        for name, data in sorted(EXPECTED.items())])
    return json.dumps(expected, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def exported(files, binding):
    """No manifest-controlled names are opened. Exact tree, file bytes, plan and seal."""
    plans = [b for name, b in files.items() if re.fullmatch("KA-DATI-[0-9A-F]{16}/PLAN[.]JSON", name)]
    require(len(plans) == 1 and len(plans[0]) < 8192, "expected exactly one export plan")
    data = plans[0]
    require(data == manifest(binding), "wrong volumes, plan, scope, count, paths, sizes or digests")
    seal = digest(data)
    prefix = "KA-DATI-" + seal[:16].upper() + "/"
    required = {**TARGET_FILES, prefix + "PLAN.JSON": data, prefix + "DONE.TXT": (seal + "\n").encode(),
                **{prefix + p: b for p, b in EXPECTED.items()}}
    require(files == required, "missing, unexpected or altered destination data")
    return dict(plan_sha256=seal, files=len(EXPECTED), bytes=TOTAL, excluded=37,
                original_target_preserved=True, exact_bytes=True)


def seeds():
    index = ROOT / "seeds.json"
    lab.check_regular(index)
    require(index.stat().st_size < 1024, "invalid seed receipt")
    pins = json.loads(index.read_text("ascii"))
    require(set(pins) == set(SEEDS), "wrong seed set")
    serials = {}
    for label, expected in SEEDS.items():
        path = ROOT / (label + ".img")
        require(path.stat().st_size == SIZE and pin(path) == pins[label], "seed changed")
        actual, serial = readback(path)
        require(actual == expected and serial not in serials.values(), "unexpected NTFS seed")
        serials[label] = serial
    return pins, serials


def copy_seed(work, label, expected):
    target = work / (label + ".img")
    with (ROOT / target.name).open("rb") as source, target.open("xb") as out:
        shutil.copyfileobj(source, out)
    require(pin(target) == expected, "copy differs from seed")
    return target


def check_drives(m, written=False, *, av_disk=None):
    expected = {"boot": ("removable.qcow2", "qcow2", True, 128000000000),
                "source": (SOURCE + ".img", "raw", True, SIZE),
                "target": (TARGET + ".img", "raw", False, SIZE)}
    if av_disk is not None:
        del expected["source"]
        expected["target"] = (av_disk, "raw", False, SIZE)
    drives = {e["device"]: e for e in m.command("query-block") if e.get("device") in expected}
    stats = {e["device"]: e["stats"] for e in m.command("query-blockstats") if e.get("device") in expected}
    require(drives.keys() == stats.keys() == expected.keys(), "missing fixture drives")
    totals = {}
    for device, (filename, fmt, ro, size) in expected.items():
        drive, stat = drives[device]["inserted"], stats[device]
        require(drives[device].get("io-status", "ok") == "ok" and drive["drv"] == fmt
                and drive["ro"] is ro and drive["image"]["virtual-size"] == size
                and (m.work / drive["image"]["filename"]).samefile(m.work / filename),
                "unexpected drive mapping")
        require(not any(stat.get(k, 0) for k in (*IO_ERRORS, "unmap_operations")), "I/O or discard error")
        if written and device == "target":
            require(stat["wr_bytes"] >= (68 if av_disk else TOTAL) and stat["wr_operations"] > 0,
                    "missing target writes")
        else:
            require(stat["wr_bytes"] == stat["wr_operations"] == 0, "unauthorized write")
        if written:
            require(stat["rd_bytes"] > 0, "missing reads")
        totals[device] = dict(read=stat["rd_bytes"], written=stat["wr_bytes"])
    return totals


def select(m, request, *, av_disk=None):
    event(m, "KERNAID_GUI_READY mode=uefi")
    event(m, "KERNAID_NET state=no-device", budget=40)
    check_drives(m, av_disk=av_disk)
    serial = m.work / "serial.log"
    m.key("f3")
    event(m, "KERNAID_AI_PREVIEW", budget=12)
    for key in request:
        m.key(key)
    screenshot(m, "question")
    start = serial.stat().st_size
    m.key("ret")
    menu, _ = event(m, "KERNAID_OFFLINE_TARGETS count=", start, 15)
    require(re.findall(rb"KERNAID_OFFLINE_TARGETS count=(\d+)\r?\n", menu) ==
            ([b"1"] if av_disk else [b"2"]), "unexpected fixture volume count")
    screenshot(m, "volumes")
    start = serial.stat().st_size
    m.key("1")
    _, cursor = event(m, "KERNAID_OFFLINE_SELECTED index=0", start, 10)
    return cursor


def approve(m, *, av_disk=None):
    screenshot(m, "plan")
    for _ in range(12):
        m.key("down")
    screenshot(m, "approval")
    check_drives(m, av_disk=av_disk)
    start = (m.work / "serial.log").stat().st_size
    m.key("s")
    return start


def exercise(m):
    serial = m.work / "serial.log"
    cursor = select(m, "salva i pdf e le foto")
    inventory, cursor = event(m, "KERNAID_OFFLINE_REPORT action=inventory ", cursor)
    require(READ in inventory and b"KERNAID_INVENTORY_DONE files=5 excluded=3 partial=0" in inventory,
            "wrong inventory")
    screenshot(m, "inventory")
    check_drives(m)
    start = serial.stat().st_size
    m.key("p")
    planned = f"files={len(EXPECTED)} bytes={TOTAL}"
    _, cursor = event(m, "KERNAID_EXPORT_PLANNED " + planned + " resumed=0", start)
    _, cursor = event(m, "KERNAID_OFFLINE_CONFIRM action=export-apply", cursor)
    start = approve(m)
    _, cursor = event(m, "KERNAID_EXPORT_PENDING", start)
    _, cursor = event(m, "KERNAID_EXPORT_STAGED " + planned, cursor)
    _, cursor = event(m, "KERNAID_EXPORT_VERIFIED " + planned, cursor)
    event(m, "KERNAID_OFFLINE_REPORT action=export-apply apply=0 undo=0", cursor)
    screenshot(m, "verified")
    trace = serial.read_bytes()
    require(not re.search(rb"KERNAID_(?:AI_CONFIRM|AI_ANSWER|NET state=ready|OFFLINE_FAILED)", trace)
            and trace.count(b"KERNAID_EXPORT_VERIFIED") == trace.count(b"KERNAID_EXPORT_PENDING") == 1
            and trace.count(b"KERNAID_OFFLINE_CONFIRM") == 1, "unexpected interaction")
    return check_drives(m, written=True)


def private_master(build_id, attempt, usb_pin):
    require(build_id and re.fullmatch(r"G[1-9][0-9]?", build_id) and 1 <= attempt <= 99
            and re.fullmatch("[a-f0-9]{64}", usb_pin), "invalid build, attempt or pin")
    master = ROOT.parent / build_id / "KernAid-USB-PRIVATE-RC13-P94-x64.img"
    require(all(pin(x) == PINS[x] for x in (QEMU, IMG, CODE, VARS)), "bad lab tools")
    require(pin(master) == usb_pin, "master mismatch")
    return master


def boot(work, master, usb_pin, disks, exercise, proof, timeout, memory_mib):
    require(memory_mib in (2048, 3072, 4096), "unsupported guest memory")
    proof["memory_mib"] = memory_mib
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
          "removable.qcow2", "128000000000"], work)
    usb = work / "removable.qcow2"
    overlay_pin = pin(usb)
    info = json.loads(tool([IMG, "info", "-f", "qcow2", "--output=json", usb], work))
    require(info["virtual-size"] == 128000000000 and info["backing-filename-format"] == "raw"
            and Path(info["full-backing-filename"]).samefile(master), "wrong USB parent")
    args = ["-m", str(memory_mib), "-machine", "q35,smm=on,i8042=off", *firmware(work),
            "-serial", "file:serial.log", "-nic", "none",
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
            "-device", "usb-kbd", *disks]
    (work / "serial.log").touch(exist_ok=False)
    with guest(work, args, timeout) as monitor:
        try:
            proof["io"] = exercise(monitor)
        except Exception:
            if monitor.process.poll() is None:
                screenshot(monitor, "failure")
            raise
        orderly_quit(monitor, proof)
    require(pin(usb) == overlay_pin and pin(master) == usb_pin, "read-only USB changed")
    proof["serial_sha256"] = pin(work / "serial.log")


def trial(build_id, attempt, usb_pin, memory_mib=2048):
    master = private_master(build_id, attempt, usb_pin)
    pins, serials = seeds()
    work = ROOT / f"{build_id}-export-{attempt}"
    work.mkdir()
    lab.check_regular(work, folder=True)
    source = copy_seed(work, SOURCE, pins[SOURCE])
    target = copy_seed(work, TARGET, pins[TARGET])
    binding = digest(f"KA.Export.v1|{fingerprint(source)}|{fingerprint(target)}".encode())
    disks = ["-drive", f"if=none,id=source,format=raw,readonly=on,file={source.name}",
             "-device", "virtio-blk-pci,drive=source,serial=KA-RC13-SOURCE",
             "-drive", f"if=none,id=target,format=raw,readonly=off,file={target.name}",
             "-device", "virtio-blk-pci,drive=target,serial=KA-RC13-TARGET"]
    proof = dict(build=build_id, attempt=attempt, usb_sha256=usb_pin, seeds=pins, network=False)
    boot(work, master, usb_pin, disks, exercise, proof, 480, memory_mib)
    require(pin(source) == pins[SOURCE], "read-only source changed")
    contents, serial = readback(target)
    require(serial == serials[TARGET], "destination changed identity")
    proof.update(independent_ntfs=exported(contents, binding), target_sha256=pin(target), source_sha256=pin(source))
    with (work / "result.json").open("x", encoding="ascii") as out:
        json.dump(proof, out, sort_keys=True, indent=2)
    print("PASS", work.name, proof["independent_ntfs"])


def refusal(build_id, attempt, usb_pin, keyless, memory_mib):
    require(build_id and re.fullmatch(r"G[1-9][0-9]?", build_id) and 1 <= attempt <= 99
            and re.fullmatch("[a-f0-9]{64}", usb_pin), "invalid build, attempt or pin")
    require(all(pin(x) == PINS[x] for x in (QEMU, IMG, CODE, VARS)), "bad lab tools")
    if keyless:
        master = ROOT.parent / (build_id + "key") / "KernAid-USB-RC13-P94-x64.img"
        require(pin(master) == usb_pin, "master mismatch")
    else:
        master = private_master(build_id, attempt, usb_pin)
    cause = "keyless" if keyless else "filter"
    pins, _ = seeds()
    work = ROOT / f"{build_id}-refuse-{cause}-{attempt}"
    work.mkdir()
    lab.check_regular(work, folder=True)
    source = copy_seed(work, SOURCE, pins[SOURCE])
    target = copy_seed(work, TARGET, pins[TARGET])
    disks = ["-drive", f"if=none,id=source,format=raw,readonly=on,file={source.name}",
             "-device", "virtio-blk-pci,drive=source,serial=KA-RC13-SOURCE",
             "-drive", f"if=none,id=target,format=raw,readonly=off,file={target.name}",
             "-device", "virtio-blk-pci,drive=target,serial=KA-RC13-TARGET"]

    def reject(m):
        request = "salva i pdf e le foto" if keyless else "salva solo i pdf del desktop"
        cursor = select(m, request)
        expected = b"files=5 excluded=3 partial=0" if keyless else b"files=0 excluded=0 partial=1"
        for first in (True, False):
            inventory, cursor = event(m, "KERNAID_OFFLINE_REPORT action=inventory ", cursor)
            require(READ in inventory and b"KERNAID_INVENTORY_DONE " + expected in inventory,
                    "unexpected scope")
            if first:
                screenshot(m, "inventory")
                for key in ("p", "s", "d"):
                    m.key(key)
        screenshot(m, "refused")
        trace = (m.work / "serial.log").read_bytes()
        require(trace.count(b"KERNAID_INVENTORY_DONE ") == 2 and
                not re.search(rb"KERNAID_(?:AI_CONFIRM|AI_ANSWER|NET state=ready|OFFLINE_FAILED|"
                              rb"OFFLINE_CONFIRM|EXPORT_|OFFLINE_START action=export|NTFS_MOUNT write=1)", trace),
                "unexpected action")
        return check_drives(m)

    proof = dict(build=build_id, attempt=attempt, usb_sha256=usb_pin, seeds=pins, network=False, refusal=cause)
    boot(work, master, usb_pin, disks, reject, proof, 240, memory_mib)
    require(pin(source) == pins[SOURCE] and pin(target) == pins[TARGET], "fixture changed")
    with (work / "result.json").open("x", encoding="ascii") as out:
        json.dump(proof, out, sort_keys=True, indent=2)
    print("PASS", work.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", action="store_true")
    mode.add_argument("--trial", action="store_true")
    mode.add_argument("--refuse", choices=("filter", "keyless"))
    parser.add_argument("--build")
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--memory-mib", type=int, choices=(2048, 3072, 4096), default=2048)
    parser.add_argument("--sha256", type=str.lower, default="")
    args = parser.parse_args()
    require(os.name == "nt", "Windows lab only")
    lab.check_regular(ROOT, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(ROOT)
    if args.prepare:
        prepare()
    elif args.refuse:
        refusal(args.build, args.attempt, args.sha256, args.refuse == "keyless", args.memory_mib)
    else:
        trial(args.build, args.attempt, args.sha256, args.memory_mib)
