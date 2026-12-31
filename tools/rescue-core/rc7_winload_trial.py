"""Offline x64 winload.efi missing-file trial. Windows QA lab only.

--prepare makes an NTFS copy with the exact Microsoft boot peer in
System32/Boot. --trial <RC7.img> uses a fresh throwaway copy of it for two
independent USB boots. Inspections run in a separate keyless guest whose
disk is read-only. No host volume or Hyper-V session. Optional NIC only for an initial live review.
The lab fixture contains Microsoft files. Keep it outside all releases.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from struct import pack
import subprocess
import tempfile
import time

import build
import rc6_eval_fixture as ms
import rc6_fixture as lab
import rc6_packages
import rc6_trial as qa
import smoke
import rc7_trial as review
from usb import ordinary, require
from rescue_paths import WINPE

ROOT = Path(r"D:\ailab\KernAid-USB-RC7-P91")
HOME = ROOT / "Winload"
SOURCE = ms.OUTPUT / "fixture.img"
SOURCE_HASH = "42da4369e4cc1c44b7c3ed795fafe28464ae28d335cb1fd360fb854d12f6d6e2"
BANK = ROOT / "Sources/w11"
LOADER_HASH = "1c1a978448b8e0fc2284c13d6e55fde8bf9827dca432cdc8a9be66c2e729adda"
LOADER_SIZE = 3358408
IMAGE = HOME / "fixture.img"
REQUEST = "windows non parte"
RESTORE = "ripristina avvio windows"

CHECK = ms.INIT[:ms.INIT.index(b"trial()")] + rb"""
absent() {
    [ ! -e "$1" ] && [ ! -L "$1" ] || return 1
}
same() {
    [ ! -L "$1" ] && [ -f "$1" ] || return 1
    $bb cmp "$1" "$2"
}
intact() {
    verify_untouched
    same "$system/drivers/etc/hosts" /factory/hosts
    absent "$system/drivers/etc/KernAid-WU-v1"
    absent /mnt/Windows/WinSxS/pending.xml
}
trial() {
    set -eu
    $bb insmod /modules/virtio_blk.ko
    $bb sleep 1
    [ -b /dev/vda1 ]
    [ "$($bb cat /sys/block/vda/serial)" = "KA-WINLOAD-ONLY" ]
    [ "$($bb cat /sys/block/vda/size)" = 262144 ]
    [ "$($bb cat /sys/block/vda/vda1/start)" = 2048 ]
    [ "$($bb cat /sys/block/vda/vda1/size)" = 260096 ]
    $bb dd if=/dev/vda of=/run/mbr bs=512 count=1
    $bb cmp /run/mbr /mbr
    $bb mkdir /mnt
    system=/mnt/Windows/System32
    peer="$system/Boot/winload.efi"
    loader="$system/winload.efi"
    store="$system/KA-RC7"
    phase="$($bb cat /phase)"
    if [ "$phase" = seed ]; then
        [ "$($bb cat /sys/block/vda/ro)" = 0 ]
        tool ntfs-3g.probe --readwrite /dev/vda1
        open_target rw
        intact
        absent "$loader"
        absent "$system/Boot"
        absent "$store"
        $bb mkdir "$system/Boot"
        $bb cp /factory/winload.efi "$peer"
        close_target
        tool ntfs-3g.probe --readwrite /dev/vda1
    else
        [ "$($bb cat /sys/block/vda/ro)" = 1 ]
    fi
    open_target ro
    intact
    [ -d "$system/Boot" ] && [ ! -L "$system/Boot" ] || return 1
    same "$peer" /factory/winload.efi
    echo KA_PEER_ID="$($bb stat -c %i "$peer")"
    if [ "$phase" = seed ] || [ "$phase" = initial ]; then
        absent "$loader"
        absent "$store"
        [ "$($bb stat -c %h "$peer")" = 1 ]
    else
        [ -d "$store" ] && [ ! -L "$store" ] || return 1
        same "$store/BEFORE.BIN" /factory/winload.efi
        [ "$($bb stat -c %h "$store/BEFORE.BIN")" = 1 ]
        same "$store/PLAN.TXT" /plan
        same "$store/LOG.TXT" /journal
        echo KA_STORE_ID="$($bb stat -c %i "$store"):$($bb stat -c %i "$store/BEFORE.BIN"):$($bb stat -c %i "$store/PLAN.TXT"):$($bb stat -c %i "$store/LOG.TXT")"
        echo KA_WINLOAD_BACKUP_OK
        case "$phase" in
            repair)
                absent "$store/READY.BIN"
                active="$loader"
                expected=3
                ;;
            rollback)
                absent "$loader"
                absent "$store/READY.BIN"
                expected=3
                ;;
            *) return 1 ;;
        esac
        [ "$($bb find "$store" -mindepth 1 -maxdepth 1 -print | $bb wc -l)" = "$expected" ]
        if [ "$phase" = repair ]; then
            same "$active" /factory/winload.efi
            [ "$($bb stat -c %h "$peer")" = 2 ]
            [ "$($bb stat -c %i "$peer")" = "$($bb stat -c %i "$active")" ]
        else
            [ "$($bb stat -c %h "$peer")" = 1 ]
        fi
    fi
    close_target
    echo KA_WINLOAD_VERIFIED="$phase"
}
(trial)
$bb poweroff -f
"""


def load_inputs():
    require(os.name == "nt", "Windows lab only")
    for folder in (ROOT, HOME, BANK):
        lab.check_regular(folder, folder=True)
    require(SOURCE.stat().st_size == lab.SIZE and qa.digest(SOURCE) == SOURCE_HASH,
            "unexpected Evaluation fixture")
    lab.verify(lab.QEMU, lab.QEMU_SHA)
    loader = lab.verify(BANK / "winload.efi", LOADER_HASH)
    require(len(loader) == LOADER_SIZE, "wrong loader size")
    command = r"""
$ErrorActionPreference='Stop'
$env:PSModulePath="$PSHOME\Modules"
$p='D:\ailab\KernAid-USB-RC7-P91\Sources\w11\winload.efi'
$item=Get-Item -LiteralPath $p
$sig=Get-AuthenticodeSignature -LiteralPath $p
if($sig.Status -ne 'Valid' -or $sig.SignatureType -ne 'Authenticode' -or !$sig.IsOSBinary -or
   $sig.SignerCertificate.Thumbprint -ne 'DC91E564D5BC1E3A8E02D6A8508682ABEA8A2443' -or
   $sig.SignerCertificate.GetNameInfo('SimpleName',$false) -ne 'Microsoft Windows' -or
   $item.VersionInfo.ProductVersion -ne '10.0.26100.9444' -or
   (Get-FileHash -LiteralPath $p).Hash -ne '1C1A978448B8E0FC2284C13D6E55FDE8BF9827DCA432CDC8A9BE66C2E729ADDA'){
    throw 'Wrong loader'
}
"""
    shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    subprocess.run([shell, "-NonInteractive", "-Command", command], check=True,
                   stdin=subprocess.DEVNULL, timeout=60, creationflags=qa.HIDDEN)
    with ordinary(SOURCE).open("rb") as f:
        mbr = f.read(512)
        f.seek(1 << 20)
        boot = f.read(512)
    stable = sha256(boot + pack("<QQ", lab.SIZE, lab.SIZE - (1 << 20)) + b"2048\n").hexdigest()
    plan = ("KernAid.windows.boot.v1\nkind=ntfs\n"
            f"volume={stable}\nprevious=absent\nreference={LOADER_HASH}\nbytes={len(loader)}\n"
            "peer=77\nkernel=d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2\n").encode()
    kernel, base = lab.unpack_iso()
    base.update(ms.factory_files())
    base["factory/hosts"] += ms.FAULT
    base.update({"factory/winload.efi": loader, "init": CHECK, "mbr": mbr, "plan": plan})
    packages = rc6_packages.collect(lab.ROOT / "packages")
    for name in ("lib/libntfs-3g.so.89", "lib/libc.so.6", "lib/ld-linux-x86-64.so.2",
                 "bin/ntfs-3g", "bin/ntfs-3g.probe"):
        base["run/rescue/" + name] = packages["run/rescue/" + name]
    return kernel, base


def inspect(inputs, disk, phase):
    kernel, base = inputs
    require(phase in ("seed", "initial", "repair", "rollback"), "unknown check")
    lab.check_regular(disk)
    require(ordinary(disk).is_relative_to(HOME) and disk.stat().st_size == lab.SIZE and
            not disk.samefile(SOURCE), "unexpected disk")
    before = qa.digest(disk)
    seed = phase == "seed"
    if seed:
        require(disk.name == "seed.img" and before == SOURCE_HASH, "unexpected seed")
    journal = b"AVUR" if phase == "rollback" else b"AV"
    with tempfile.TemporaryDirectory(dir=HOME, prefix="readback-") as directory:
        work = ordinary(Path(directory), directory=True)
        (work / "linux").write_bytes(kernel)
        (work / "ram.gz").write_bytes(build.ramdisk({**base, "phase": phase.encode(), "journal": journal}))
        opt = "off" if seed else "on"
        command = [
            str(lab.QEMU), "-no-user-config", "-nodefaults", "-no-reboot", "-nic", "none", "-display", "none",
            "-monitor", "none", "-serial", "stdio", "-accel", "tcg", "-m", "1024", "-kernel", "linux",
            "-initrd", "ram.gz", "-append", "console=ttyS0 quiet panic=1",
            "-drive", f"if=none,file={disk.as_posix()},format=raw,readonly={opt},id=only_fixture",
            "-device", "virtio-blk-pci,drive=only_fixture,serial=KA-WINLOAD-ONLY",
        ]
        result = subprocess.run(command, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, creationflags=qa.HIDDEN, timeout=130)
        lines = result.stdout.replace(b"\r", b"").splitlines()
        observed = [line.decode("ascii") for line in lines if line.startswith(b"KA_")]
        require(result.returncode == 0 and observed and observed[-1] == "KA_WINLOAD_VERIFIED=" + phase,
                f"independent NTFS inspection failed, phase {phase}, events {observed}")
        require(re.fullmatch("KA_PEER_ID=[0-9]+", observed[0]), "invalid peer identity")
        after = qa.digest(disk)
        require((before != after) == seed, "wrong write state")
        record = dict(phase=phase, disk=after, peer_id=observed[0].split("=")[1], peer_sha256=LOADER_HASH,
                      ntoskrnl_system_software_hosts_unchanged=True, loader_present=phase == "repair")
        if phase in ("repair", "rollback"):
            require(len(observed) == 4 and observed[2] == "KA_WINLOAD_BACKUP_OK"
                    and re.fullmatch(r"KA_STORE_ID=\d+:\d+:\d+:\d+", observed[1]), "unverified backup")
            record.update(plan_sha256=sha256(base["plan"]).hexdigest(), journal=journal.decode("ascii"),
                          backup_equal=True, previous_state="absent", link_to_peer=(phase == 'repair'),
                          backup_ids=observed[1].split("=")[1])
        return record


def write_json(path, obj):
    with path.open("x", encoding="utf-8") as file:
        json.dump(obj, file, indent=2)


def prepare():
    require(not os.path.lexists(IMAGE) and not os.path.lexists(HOME/"source.json"), "fixture already exists")
    inputs = load_inputs()
    with tempfile.TemporaryDirectory(dir=HOME, prefix="seed-") as directory:
        disk = ordinary(Path(directory), directory=True) / "seed.img"
        require(smoke.stage(SOURCE, disk) == SOURCE_HASH, "copy mismatch")
        record = inspect(inputs, disk, "seed")
        record.update(source=SOURCE_HASH, publisher="Microsoft Windows", version="10.0.26100.9444",
                      bootable=False, source_iso=ms.ISO_HASH)
        require(qa.digest(SOURCE) == SOURCE_HASH, "source changed")
        disk.rename(IMAGE)
        write_json(HOME/"source.json", record)
        print("PASS", json.dumps(record))


def expect(monitor, marker, offset):
    """A closed or rejected operation must not spend the full boot timeout."""
    log = monitor.work/"serial.log"
    while time.monotonic() < monitor.deadline:
        require(monitor.process.poll() is None, "guest exited")
        events = log.read_bytes()[offset:]
        require(b"KERNAID_OFFLINE_FAILED" not in events and b"KERNAID_AI_CONFIRM" not in events,
                "unexpected failure or online request while waiting for " + marker)
        if marker.encode() in events:
            return events
        time.sleep(0.15)
    raise TimeoutError("no event " + marker)


def exercise(m, undo, consult):
    serial = m.work/"serial.log"
    chat = RESTORE if undo else REQUEST
    plan = "boot-recovery" if undo else "boot-plan"
    op = "boot-undo" if undo else "boot-apply"
    expect(m, "KERNAID_GUI_READY mode=bios", 0)
    expect(m, "KERNAID_NET state=ready" if consult else "KERNAID_NET state=no-device", 0)
    start = serial.stat().st_size
    m.key("f3")
    expect(m, "KERNAID_AI_PREVIEW", start)
    m.type_line(chat)
    picker = qa.complete_event(m, "KERNAID_OFFLINE_TARGETS count=", start)
    require(re.search(rb"KERNAID_OFFLINE_TARGETS count=1\r?\n", picker), "expected only one NTFS candidate")
    qa.screenshot(m, "targets")
    start = serial.stat().st_size
    m.key("1")
    expect(m, "KERNAID_OFFLINE_SELECTED index=0", start)
    if not undo:
        expect(m, "KERNAID_OFFLINE_REPORT action=inspect apply=0 undo=0", start)
        inspection = expect(m, "KERNAID_OFFLINE_NEXT action=boot-plan", start)
        require(b"KERNAID_NTFS_MOUNT write=0 code=0" in inspection and
                b"KERNAID_OFFLINE_CONFIRM" not in inspection, "diagnosis failure")
    qa.screenshot(m, "diagnosis")
    down = review.live_review(m, plan) if consult else None
    review.network_stays_down(serial, down)
    require(qa.writes(m) == 0, "write before plan")
    start = serial.stat().st_size
    m.key("b" if undo else "t")
    flags = "apply=0 undo=1" if undo else "apply=1 undo=0"
    expect(m, f"KERNAID_OFFLINE_REPORT action={plan} {flags}", start)
    expect(m, f"KERNAID_OFFLINE_CONFIRM action={op}", start)
    qa.screenshot(m, "plan")
    for _ in range(10):
        m.key("down")
    qa.screenshot(m, "plan-end")
    require(qa.writes(m) == 0, "write before local confirmation")
    start = serial.stat().st_size
    review.network_stays_down(serial, down)
    m.key("s")
    expect(m, f"KERNAID_OFFLINE_START action={op}", start)
    result = expect(m, f"KERNAID_OFFLINE_REPORT action={op} apply=0 undo=0", start)
    require((b"KERNAID_BOOT_UNDO_OK" if undo else b"KERNAID_BOOT_APPLY_OK") in result
            and b"KERNAID_NTFS_PROBE code=0" in result
            and re.findall(rb"KERNAID_NTFS_MOUNT write=(\d) code=0", result) == [b"0", b"1", b"0"],
            "missing verified NTFS operation")
    qa.screenshot(m, "result")
    reads = serial.read_bytes()
    review.network_stays_down(serial, down)
    require(b"KERNAID_OFFLINE_FAILED" not in reads, "failed action")
    if not consult:
        require(b"KERNAID_AI_CONFIRM" not in reads and b"KERNAID_AI_ANSWER" not in reads
                and b"KERNAID_NET state=ready" not in reads, "unexpected network")
    require(re.findall(rb"KERNAID_OFFLINE_START action=(\S+)", reads) ==
            ([] if undo else [b"inspect"]) + [plan.encode(), op.encode()], "wrong operation sequence")
    wrote = qa.writes(m)
    require(wrote > 0, "no NTFS writes observed")
    return dict(local_chat=chat, action=op, write_bytes=wrote, network_during_write=False,
                verified_reply=consult, saw_link_down=(down is not None), fresh_boot=True)


def live(work, disk, usb, undo, consult):
    # The caller supplies only the exact RC7 lab image. QEMU opens it as
    # a read-only raw drive instead of duplicating the 1 GiB USB for each boot.
    require(ordinary(disk).is_relative_to(HOME) and disk.name == "trial.img"
            and not disk.samefile(SOURCE) and not disk.samefile(IMAGE), "unexpected writable disk")
    lab.check_regular(disk)
    args = [
        str(lab.QEMU), "-no-user-config", "-accel", "tcg", "-m", "3072", "-display", "none",
        "-serial", "file:serial.log", "-monitor", "none", "-qmp", "stdio", "-nic", "none",
        "-no-reboot", "-boot", "strict=on", "-machine", "pc,i8042=off",
        "-drive", f"if=none,id=boot,format=raw,readonly=on,file={usb.as_posix()}",
        "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
        "-device", "usb-kbd", "-drive", f"if=none,id=fixture,format=raw,file={disk.as_posix()}",
        "-device", "virtio-blk-pci,drive=fixture",
    ]
    if consult:
        require(not undo and qa.digest(disk) in {
                    "b150c452291ce056e36bdfec038cab65a5b4cf9415216548bf8dd65099e2b223",
                    "fdd2ef9ff572c33e12791a00ce9d729501fdf55667fc2ef640813f2d17905afb",
                },
                "only the verified missing-file fixture may consult the provider")
        i = args.index("-nic")
        args[i:i+2] = ["-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan"]
    work.mkdir()
    (work/"serial.log").touch(exist_ok=False)
    with (work/"qemu.log").open("xb") as err, subprocess.Popen(
            args, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=err, creationflags=qa.HIDDEN) as guest:
        m = None
        try:
            m = smoke.Monitor(guest, work, time.monotonic() + 180)
            block = m.command("query-block")
            for name, path in (("boot", usb), ("fixture", disk)):
                drives = [d for d in block if d["device"] == name]
                require(len(drives) == 1, "wrong drive count")
                d = drives[0]["inserted"]
                require(d["drv"] == "raw" and d["ro"] == (name == "boot")
                        and d["image"]["virtual-size"] == path.stat().st_size
                        and Path(d["image"]["filename"]).samefile(path), "wrong lab attachment")
            outcome = exercise(m, undo, consult)
            m.command("quit")
            require(guest.wait(timeout=10) == 0, "guest failed to shut down")
            return outcome
        except Exception:
            if m is not None and guest.poll() is None:
                m.deadline = time.monotonic() + 6
                try:
                    m.screenshot(work, "failure")
                except Exception:
                    pass
            raise
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait(timeout=10)


def run(usb, tag, consult=False):
    usb = ordinary(usb)
    delivered = ROOT.parent / "KernAid-RC7/Laboratorio-PRIVATO/KernAid-USB-PRIVATE-RC7-P91-x64.img"
    in_lab = usb.is_relative_to(ROOT) or (usb == delivered and qa.digest(usb) ==
        "e5fb516c93ec52b05e712191d56a3893e7e44e4d6656e9a03e29c2ea51a25685")
    b3 = WINPE / "B3/KernAid-USB-PRIVATE-RC8-P91-x64.img"
    rc8 = usb == b3 and qa.digest(usb) == "1752dc3fa6b8cefec259dc74da65c506cf5810595cccdbdb85e0ecbb41f43e77"
    require(((in_lab and usb.name == "KernAid-USB-PRIVATE-RC7-P91-x64.img") or rc8)
            and usb.stat().st_size == 1 << 30 and "," not in str(usb), "unqualified private USB image")
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,40}", tag), "unsafe tag")
    target = HOME/tag
    require(not os.path.lexists(target), "use a fresh trial tag")
    inputs = load_inputs()
    record = json.loads(ordinary(HOME/"source.json").read_text(encoding="utf-8"))
    require(record["source"] == SOURCE_HASH and record["peer_sha256"] == LOADER_HASH
            and qa.digest(IMAGE) == record["disk"] and record["loader_present"] is False,
            "wrong initial fixture")
    digest = qa.digest(usb)
    target.mkdir()
    disk = target/"trial.img"
    require(smoke.stage(IMAGE, disk) == record["disk"], "fixture changed during copy")
    initial = inspect(inputs, disk, "initial")
    require(initial["peer_id"] == record["peer_id"], "wrong original peer")
    write_json(target/"initial.json", initial)
    before = record["disk"]
    backup = None
    for phase in ("repair", "rollback"):
        print("START", phase, flush=True)
        started = time.monotonic()
        observed = live(target/phase, disk, usb, phase == "rollback", consult and phase == "repair")
        result = inspect(inputs, disk, phase)
        require(result["peer_id"] == initial["peer_id"] and result["disk"] != before,
                "missing change or peer identity mismatch")
        if phase == "repair":
            backup = result["backup_ids"]
        else:
            require(result["backup_ids"] == backup, "unexpected change in retained backup")
        require(qa.digest(SOURCE) == SOURCE_HASH and qa.digest(IMAGE) == record["disk"]
                and qa.digest(usb) == digest, "master changed during trial")
        receipt = dict(usb=digest, before=before, seconds=round(time.monotonic()-started, 1),
                       **observed, **result)
        write_json(target/phase/"receipt.json", receipt)
        print("PASS", json.dumps(receipt), flush=True)
        before = result["disk"]
    write_json(target/"verified.json", dict(usb=digest, before=record["disk"], after=before,
                                             backup_ids=backup, verified_rollback=True, bootable=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    op = parser.add_mutually_exclusive_group(required=True)
    op.add_argument("--prepare", action="store_true")
    op.add_argument("--trial", type=Path)
    parser.add_argument("--consult", action="store_true", help="GemRouter before unplugging the virtual link")
    parser.add_argument("--tag", default="Trial1")
    args = parser.parse_args()
    require(os.name == "nt", "Windows QA lab only")
    lab.check_regular(ROOT, folder=True)
    if args.prepare:
        HOME.mkdir(exist_ok=True)
        prepare()
    else:
        run(args.trial, args.tag, args.consult)
