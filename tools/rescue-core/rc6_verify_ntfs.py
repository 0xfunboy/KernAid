"""Compare two RC6 GUI NTFS trial disks offline with the pristine fixture.

Give --repair and --rollback the respective rc6_trial output fixture.img.
Add --evaluation for trials made from MS-Test/fixture.img. That mode
re-reads the four references from the local pinned Microsoft medium.
The host checks the receipt chain, then stages three disposable, read-only
copies. The keyless guest gets BusyBox, a reader and literal expectations.
No application code, network or host volumes are available to the guest.
This checks the Windows file transaction, not Windows Update connectivity.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import build
import rc6_fixture as fixture
import rc6_packages

# Independent fixture expectations, including original CRLF and localhost.
BEFORE = (b"# KernAid RC6 - preserve this comment\r\n"
          b"127.0.0.1 localhost\r\n"
          b"0.0.0.0 windowsupdate.microsoft.com\r\n")
REPAIRED = (b"# KernAid RC6 - preserve this comment\r\n"
            b"127.0.0.1 localhost\r\n"
            b"#.0.0.0 windowsupdate.microsoft.com\r\n")
OFFSET = 2048 * 512
PROOFS = fixture.ROOT / "Prove"
NAMES = ("original", "repair", "rollback")

# No host input, disk content or observed paths are interpolated here.
INIT = rb"""#!/usr/bin/busybox sh
bb=/usr/bin/busybox
$bb mount -t devtmpfs devtmpfs /dev
exec </dev/null >/dev/ttyS0 2>&1
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
export PATH=/usr/bin HOME=/tmp LANG=C LC_ALL=C
r=/run/rescue
base=/mnt/Windows/System32/drivers/etc
store=$base/KernAid-WU-v1
file() {
    [ ! -L "$1" ] && [ -f "$1" ] && [ "$($bb stat -c %h "$1")" = 1 ] || return 1
    [ "$($bb stat -c %s "$1")" = "$($bb stat -c %s "$2")" ] || return 1
    $bb cmp "$1" "$2"
}
verify() {
    disk="$1"
    part="$2"
    phase="$3"
    [ "$($bb cat /sys/block/$disk/serial)" = "ka-$phase" ]
    [ "$($bb cat /sys/block/$disk/ro)" = 1 ]
    [ "$($bb cat /sys/block/$disk/size)" = 262144 ]
    [ "$($bb cat /sys/block/$disk/$part/start)" = 2048 ]
    [ "$($bb cat /sys/block/$disk/$part/size)" = 260096 ]
    echo "KA_CHECK=$phase"
    "$r/lib/ld-linux-x86-64.so.2" --library-path "$r/lib" --inhibit-cache "$r/bin/ntfs-3g" \
        -o ro,norecover,nodev,nosuid,noexec,noatime "/dev/$part" /mnt
    $bb grep -q "^/dev/$part /mnt fuseblk ro,nosuid,nodev,noexec," /proc/self/mounts
    for d in /mnt/Windows /mnt/Windows/System32 /mnt/Windows/System32/drivers "$base"; do
        [ ! -L "$d" ] && [ -d "$d" ] || return 1
    done
    file "$base/hosts" "/expected/$phase"
    echo "KA_HOSTS=$phase"
    if [ -f /factory/SYSTEM ]; then
        system=/mnt/Windows/System32
        [ ! -L "$system/config" ] && [ -d "$system/config" ] || return 1
        file "$system/config/SYSTEM" /factory/SYSTEM
        file "$system/config/SOFTWARE" /factory/SOFTWARE
        file "$system/ntoskrnl.exe" /factory/ntoskrnl.exe
        system_ids="$($bb stat -c %i "$system/config/SYSTEM" "$system/config/SOFTWARE" "$system/ntoskrnl.exe")"
        if [ "$phase" = original ]; then
            original_system_ids="$system_ids"
        else
            [ "$system_ids" = "$original_system_ids" ]
        fi
        echo "KA_FACTORY=$phase"
    fi
    id="$($bb stat -c %i "$base"):$($bb stat -c %i "$base/hosts")"
    if [ "$phase" = original ]; then
        [ ! -e "$store" ] && [ ! -L "$store" ] || return 1
        original_id="$id"
        # Construct the exact plan independently from the pristine volume.
        $bb cat /expected/prefix >/run/manifest
        printf '%s\n' "$original_id" >>/run/manifest
        $bb cat /expected/suffix >>/run/manifest
    else
        [ "$original_id" = "$id" ]
        [ ! -L "$store" ] && [ -d "$store" ] || return 1
        [ "$($bb find "$store" -mindepth 1 -maxdepth 1 -print | $bb wc -l)" = 3 ]
        file "$store/hosts.before" /expected/original
        echo "KA_BACKUP=$phase"
        file "$store/plan.v1" /run/manifest
        echo "KA_PLAN=$phase"
        file "$store/phases.v1" "/expected/$phase.log"
        echo "KA_JOURNAL=$phase"
        transaction="$($bb stat -c %i "$store" "$store/hosts.before" "$store/plan.v1" "$store/phases.v1")"
        if [ "$phase" = repair ]; then
            saved_transaction="$transaction"
        else
            [ "$transaction" = "$saved_transaction" ]
        fi
    fi
    $bb umount /mnt
    echo "KA_PASS=$phase"
}
trial() {
    set -eu
    $bb insmod /modules/virtio_blk.ko
    $bb sleep 1
    $bb mkdir /mnt
    verify vda vda1 original
    verify vdb vdb1 repair
    verify vdc vdc1 rollback
    echo KA_NTFS_BYTE_COMPARE_OK
}
(trial)
$bb poweroff -f
"""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def read_image(path):
    fixture.check_regular(path)
    require(path.stat().st_size == fixture.SIZE, "expected the 128 MiB disposable image")
    with path.open("rb") as stream:
        data = stream.read(fixture.SIZE + 1)
    require(len(data) == fixture.SIZE, "fixture read incomplete")
    return data


def read_trial(path, case, previous, proofs=PROOFS):
    path = path.absolute()
    require(path.is_relative_to(proofs) and path == path.resolve() and path.name == "fixture.img",
            "expected one rc6_trial.py fixture.img under lab Prove")
    receipt = path.with_name("receipt.json")
    fixture.check_regular(receipt)
    require(receipt.stat().st_size <= 4096, "oversized trial receipt")
    record = json.loads(receipt.read_text(encoding="utf-8"))
    data = read_image(path)
    require(record["case"] == case and record["before"] == digest(previous)
            and record["after"] == digest(data) and record["write_bytes"] > 0
            and re.fullmatch("[0-9a-f]{64}", record["usb"]), "mismatched trial receipt")
    require(data[:OFFSET + 512] == previous[:OFFSET + 512], "changed partition or NTFS boot sector")
    return data, record["usb"]


def expected(raw, before=BEFORE, repaired=REPAIRED):
    boot = raw[OFFSET:OFFSET + 512]
    require(boot[3:11] == b"NTFS    " and boot[510:] == b"\x55\xaa", "unexpected NTFS header")
    stable = digest(boot + struct.pack("<QQ", len(raw), len(raw) - OFFSET) + b"2048\n")
    prefix = "KernAid.windows.hosts.wu.v1\nfile=" + digest(stable.encode("ascii")) + ":"
    suffix = f"bytes={len(before)}\nbefore={digest(before)}\nafter={digest(repaired)}\nlines=1\n"
    return {
        "expected/original": before, "expected/repair": repaired, "expected/rollback": before,
        "expected/repair.log": b"AV", "expected/rollback.log": b"AVUR",
        "expected/prefix": prefix.encode("ascii"), "expected/suffix": suffix.encode("ascii"),
    }


def boot(images, before=BEFORE, repaired=REPAIRED, factory=None):
    fixture.verify(fixture.QEMU, fixture.QEMU_SHA)
    kernel, files = fixture.unpack_iso()
    files["init"] = INIT
    files.update(expected(images[0], before, repaired))
    if factory is not None:
        require(set(factory) == {"factory/SYSTEM", "factory/SOFTWARE", "factory/ntoskrnl.exe", "factory/hosts"},
                "incomplete WIM reference set")
        files.update(factory)
    tools = rc6_packages.collect(fixture.ROOT / "packages")
    for item in ("lib/libntfs-3g.so.89", "lib/libc.so.6", "lib/ld-linux-x86-64.so.2", "bin/ntfs-3g"):
        filename = "run/rescue/" + item
        files[filename] = tools[filename]
    root = fixture.ROOT if factory is None else fixture.ROOT / "MS-Test"
    with tempfile.TemporaryDirectory(prefix="verify-ntfs-", dir=root) as folder:
        work = Path(folder)
        fixture.check_regular(work, folder=True)
        (work / "linux").write_bytes(kernel)
        (work / "ram.gz").write_bytes(build.ramdisk(files))
        command = [
            str(fixture.QEMU), "-no-user-config", "-nodefaults", "-no-reboot", "-nic", "none",
            "-monitor", "none", "-display", "none", "-serial", "stdio", "-accel", "tcg",
            "-m", "1024" if factory is not None else "512",
            "-kernel", "linux", "-initrd", "ram.gz", "-append", "console=ttyS0 quiet panic=1",
        ]
        for index, (name, data) in enumerate(zip(NAMES, images, strict=True)):
            with (work / f"{name}.img").open("xb") as target:
                target.write(data)
            command += [
                "-drive", f"if=none,file={name}.img,format=raw,readonly=on,id=proof{index}",
                "-device", f"virtio-blk-pci,drive=proof{index},addr={index+3},serial=ka-{name}",
            ]
        guest = subprocess.run(command, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               stdin=subprocess.DEVNULL, timeout=120 if factory is not None else 60,
                               creationflags=subprocess.CREATE_NO_WINDOW)
        markers = [line for line in guest.stdout.replace(b"\r", b"").splitlines() if line.startswith(b"KA_")]
        wanted = []
        for name in NAMES:
            stages = ["CHECK", "HOSTS"]
            if factory is not None:
                stages.append("FACTORY")
            if name != "original":
                stages += ["BACKUP", "PLAN", "JOURNAL"]
            for stage in stages + ["PASS"]:
                wanted.append(f"KA_{stage}={name}".encode("ascii"))
        wanted.append(b"KA_NTFS_BYTE_COMPARE_OK")
        if guest.returncode or markers != wanted:
            matched = 0
            for got, needed in zip(markers, wanted):
                if got != needed:
                    break
                matched += 1
            raise ValueError(f"independent NTFS verification stopped at {matched} of {len(wanted)} checks")
        for name, data in zip(NAMES, images, strict=True):
            require(read_image(work / f"{name}.img") == data, "read-only fixture changed")


def run(repair_path, rollback_path, evaluation=False, rc7_live=False):
    require(os.name == "nt", "Windows QA lab only")
    fixture.check_regular(fixture.ROOT, folder=True)
    original_path = fixture.ROOT / ("MS-Test/fixture.img" if evaluation else "fixture.img")
    original = read_image(original_path)
    proofs = fixture.ROOT.parent / "KernAid-USB-RC7-P91" / "Prove" if rc7_live else PROOFS
    rc8 = fixture.ROOT.parent / "KernAid-USB-RC8-P91" / "Prove"
    if rc7_live and repair_path.absolute().is_relative_to(rc8):
        proofs = rc8
    rc10 = fixture.ROOT.parent / "KernAid-RC10-Lab" / "Prove"
    if rc7_live and repair_path.absolute().is_relative_to(rc10):
        proofs = rc10
    repaired, release = read_trial(repair_path, "repair-live" if rc7_live else "repair", original, proofs)
    if rc7_live:
        record = json.loads(repair_path.with_name("receipt.json").read_text(encoding="utf-8"))
        require(record["verified_reply"] and record["saw_link_down"] and not record["cancelled"],
                "missing GemRouter review or link-down event")
    rollback, undo_release = read_trial(rollback_path, "rollback", repaired, proofs)
    require(release == undo_release and len({digest(s) for s in (original, repaired, rollback)}) == 3,
            "ambiguous release or duplicate fixture")
    before, after, factory = BEFORE, REPAIRED, None
    details = {}
    if evaluation:
        import rc6_eval_fixture as ms

        receipt = ms.OUTPUT / "evaluation.json"
        fixture.check_regular(receipt)
        require(receipt.stat().st_size <= 4096, "oversized Evaluation receipt")
        record = json.loads(receipt.read_text(encoding="utf-8"))
        require(record["fixture_sha256"] == digest(original) and record["source_iso"] == ms.ISO_HASH
                and record["faulted_hosts_sha256"] == ms.FAULT_DIGEST
                and record["verified_factory_files"] is True and record["verified_after_fault"] is True,
                "mismatched Evaluation fixture receipt")
        factory = ms.factory_files()
        pristine = factory["factory/hosts"]
        before = pristine + b"0.0.0.0 windowsupdate.microsoft.com\r\n"
        after = pristine + b"#.0.0.0 windowsupdate.microsoft.com\r\n"
        require(digest(before) == ms.FAULT_DIGEST, "wrong local Evaluation hosts or suffix")
        details = {
            "evaluation_iso_sha256": ms.ISO_HASH,
            "factory_sha256": {name.split("/")[1]: digest(data) for name, data in factory.items()},
            "factory_hosts_prefix_bytes": len(pristine),
            "unchanged_contents_and_inodes": ["SYSTEM", "SOFTWARE", "ntoskrnl.exe"],
        }
    changes = [i for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b]
    require(len(changes) == 1 and before[changes[0]] == ord("0") and after[changes[0]] == ord("#"),
            "expected one byte to be commented")
    boot((original, repaired, rollback), before, after, factory)
    for path, data in ((original_path, original), (repair_path, repaired), (rollback_path, rollback)):
        require(read_image(path) == data, "input changed while verification was running")
    print(json.dumps({
        "result": "PASS", "usb": release,
        "disk_sha256": dict(zip(NAMES, map(digest, (original, repaired, rollback)), strict=True)),
        "hosts_sha256": dict(zip(NAMES, map(digest, (before, after, before)), strict=True)),
        "hosts_bytes": len(before), "changed_line": before[:changes[0]].count(b"\n") + 1,
        "changed_offset": changes[0], **details,
        "backup_equal_to_original": True, "plan_exact_match": True, "same_file_and_backup_inodes": True,
        "journals": ["AV", "AVUR"], "read_only": True, "network": False,
    }, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--repair", type=Path, required=True)
    parser.add_argument("--rollback", type=Path, required=True)
    parser.add_argument("--evaluation", action="store_true",
                        help="compare MS-Test trials with the local Windows Evaluation ISO")
    parser.add_argument("--rc7-live", action="store_true", help="RC7 onward, live repair + disconnected rollback")
    arguments = parser.parse_args()
    run(arguments.repair, arguments.rollback, arguments.evaluation, arguments.rc7_live)
