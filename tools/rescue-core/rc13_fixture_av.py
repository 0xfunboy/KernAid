"""Create a separate RC13 NTFS antivirus validation disk. Never execute the test file.

python -B rc13_fixture_av.py --prepare
python -B rc13_fixture_av.py --trial --build G1 --attempt 1 --sha256 <USB master SHA256>

Download only the standard 68-byte harmless EICAR text published at
https://www.eicar.org/download-anti-malware-testfile/. No networking in the
guest. Send the exact bytes once over a private virtual COM port, after the
guest identifies its brand new image and requests the test. The text is
neither source code nor part of the boot medium. A protection block is a test
stop, not permission to change protection or retry through another service.
"""
import argparse
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.request import urlopen

from rc13_fixture import (ROOT, PROFILE, INIT, SOURCE_FILES, approve, boot, check_drives,
                          copy_seed, digest, event, fingerprint, inputs, lab, pin, private_master,
                          readback, require, screenshot, seed, select)

URL = "https://secure.eicar.org/eicar.com.txt"
HASH = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
NAME = PROFILE + "Downloads/eicar.com.txt"
LABEL = "KA-AVTEST"
STEP = rb"""
    stage=sample
    [ "$($bb ls -1 /mnt/Users/KaLab/Downloads | $bb wc -l)" = 30 ]
    [ ! -e /mnt/Users/KaLab/Downloads/eicar.com.txt ]
    [ -c /dev/ttyS1 ]
    exec 3</dev/ttyS1
    $bb stty raw -echo min 0 time 100 <&3
    echo KA13_INPUT_READY
    $bb dd of=/mnt/Users/KaLab/Downloads/eicar.com.txt bs=1 count=68 <&3
    exec 3<&-
    $bb sha256sum /mnt/Users/KaLab/Downloads/eicar.com.txt | $bb grep -q '^KA_HASH '
    echo KA13_SAMPLE_VERIFIED
"""
AV_INIT = INIT.replace(b"    $bb sync\n    $bb umount",
                       STEP.replace(b"KA_HASH", HASH.encode()) + b"    $bb sync\n    $bb umount")


def send(args, work, sample):
    args[args.index("stdio")] = "file:seed.log"
    args.extend(["-serial", "stdio"])
    trace = work / "seed.log"
    trace.touch(exist_ok=False)
    deadline = time.monotonic() + 100
    with subprocess.Popen(args, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW) as p:
        try:
            while p.poll() is None and b"KA13_INPUT_READY" not in trace.read_bytes():
                require(time.monotonic() < deadline, "guest did not request test input")
                time.sleep(0.1)
            if p.poll() is None:
                # The emulated UART on TCG drops burst writes on the Windows host.
                for byte in sample:
                    p.stdin.write(bytes([byte]))
                    p.stdin.flush()
                    time.sleep(0.05)
                p.wait(timeout=30)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)
        log = trace.read_bytes()
        if b"KA13_SEED_VERIFIED" in log:
            require(log.count(b"KA13_SAMPLE_VERIFIED") == 1, "guest test input not confirmed")
        return p.returncode, log


def prepare():
    require(os.name == "nt", "Windows lab only")
    lab.check_regular(ROOT, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(ROOT)
    image = ROOT / (LABEL + ".img")
    index = ROOT / "av-seed.json"
    require(not os.path.lexists(image) and not os.path.lexists(index), "AV disk already exists")
    lab.verify(lab.QEMU, lab.QEMU_SHA)
    with urlopen(URL, timeout=15) as result:
        require(result.geturl() == URL and result.status == 200, "official test resource unavailable")
        sample = result.read(69)
    require(len(sample) == 68 and digest(sample) == HASH, "unrecognized test resource")
    entries = controls()
    kernel, runtime = inputs()
    with tempfile.TemporaryDirectory(prefix="av-", dir=ROOT) as folder:
        work = Path(folder)
        lab.check_regular(work, folder=True)
        (work / "linux").write_bytes(kernel)
        created = seed(work, LABEL, runtime, init=AV_INIT, entries=entries,
                       serial_input=lambda args, directory: send(args, directory, sample))
        require(readback(created)[0] == {**entries, NAME: sample}, "AV disk content mismatch")
        sha = pin(created)
        created.rename(image)
    with index.open("x", encoding="ascii") as out:
        json.dump(dict(disk_sha256=sha, sample_sha256=HASH, controls=30), out)
    print("PASS isolated NTFS AV disk", image.name, sha)


def antivirus_seed():
    index = ROOT / "av-seed.json"
    lab.check_regular(index)
    require(index.stat().st_size <= 1024, "bad AV seed receipt")
    data = json.loads(index.read_text("ascii"))
    image = ROOT / (LABEL + ".img")
    require(pin(image) == data["disk_sha256"] and data["sample_sha256"] == HASH and data["controls"] == 30,
            "changed AV disk or receipt")
    files, serial = readback(image)
    sample = files.pop(NAME)
    require(len(sample) == 68 and digest(sample) == HASH and files == controls(),
            "AV seed did not match the test vector")
    return data["disk_sha256"], sample, serial


def controls():
    return {p: b for p, b in SOURCE_FILES.items() if not p.endswith("/ka-probe.txt")}


def check_av_files(files, sample, volume, previous=None):
    """Require the exact pre-existing complete tree, minus/plus the quarantined test item."""
    plans = [(name, b) for name, b in files.items()
             if re.fullmatch("KA-QUARANTINE-[0-9A-F]{16}/PLAN[.]JSON", name)]
    require(len(plans) == 1, "expected a single AV plan")
    name, data = plans[0]
    prefix = name.removesuffix("PLAN.JSON")
    require(0 < len(data) <= 4096, "oversize quarantine plan")
    record = json.loads(data.decode("utf-8"))
    signature, daily = record["signature"], record["daily"]
    require(isinstance(signature, str) and re.fullmatch("[A-Za-z0-9._-]{1,90}", signature)
            and "eicar" in signature.lower() and type(daily) is int and 0 < daily <= 0xffffffff,
            "expected EICAR identification and a daily signature version")
    nonce = digest(f"KA.Q1|{volume}|KaLab|eicar.com.txt|{HASH}|0".encode())[:16].upper()
    expected_plan = dict(schema="KernAid.Quarantine.v1", volume=volume, profile="KaLab",
                         name="eicar.com.txt", bytes=68, sha256=HASH, signature=signature,
                         daily=daily, nonce=nonce)
    require(data == json.dumps(expected_plan, separators=(",", ":")).encode()
            and prefix == f"KA-QUARANTINE-{nonce}/", "wrong sample, volume or plan")
    if previous is not None:
        require((name, data) == previous, "quarantine plan or location changed on restore")
    original = NAME if previous else prefix + "ITEM.KAQ"
    expected = {**controls(), original: sample, prefix + "BACKUP.KAQ": sample, name: data}
    require(files == expected, "missing or altered test files, controls, backup or quarantine")
    return name, data


def exercise_av(m, disk, undo):
    request = "ripristina dalla quarantena" if undo else "metti in quarantena i virus"
    inspect = "quarantine-recovery" if undo else "quarantine-plan"
    action = "quarantine-undo" if undo else "quarantine-apply"
    result = "KERNAID_QUARANTINE_RESTORED" if undo else "KERNAID_QUARANTINE_VERIFIED"
    count = 1 if undo else 31
    scan = f"KERNAID_AV_RESULT files={count} infected=1 errors=0"
    cursor = select(m, request, av_disk=disk)
    _, cursor = event(m, "KERNAID_OFFLINE_START action=" + inspect, cursor, 12)
    _, cursor = event(m, scan, cursor, 360)
    _, cursor = event(m, "KERNAID_OFFLINE_CONFIRM action=" + action, cursor, 40)
    cursor = approve(m, av_disk=disk)
    _, cursor = event(m, "KERNAID_OFFLINE_START action=" + action, cursor, 12)
    _, cursor = event(m, scan, cursor, 360)
    _, cursor = event(m, "KERNAID_QUARANTINE_BACKUP_VERIFIED", cursor, 40)
    _, cursor = event(m, result, cursor, 40)
    event(m, "KERNAID_OFFLINE_REPORT action=" + action + " apply=0 undo=0", cursor, 20)
    screenshot(m, "restored" if undo else "quarantined")
    trace = (m.work / "serial.log").read_bytes()
    scans = re.findall(rb"KERNAID_AV_RESULT [^\r\n]*", trace)
    require(scans == [scan.encode(), scan.encode()]
            and trace.count(result.encode()) == trace.count(b"KERNAID_OFFLINE_CONFIRM") == 1
            and re.findall(rb"KERNAID_OFFLINE_START action=(\S+)", trace) == [inspect.encode(), action.encode()]
            and not re.search(rb"KERNAID_(?:AI_CONFIRM|AI_ANSWER|NET state=ready|OFFLINE_FAILED)", trace),
            "unexpected AV session")
    return dict(block=check_drives(m, written=True, av_disk=disk), scan_count=len(scans),
                files_per_scan=count, infected_per_scan=1, errors=0)


def trial(build_id, attempt, usb_pin, memory_mib=3072):
    master = private_master(build_id, attempt, usb_pin)
    before, sample, serial = antivirus_seed()
    trial = ROOT / f"{build_id}-antivirus-{attempt}"
    trial.mkdir()
    lab.check_regular(trial, folder=True)
    disk = copy_seed(trial, LABEL, before)
    volume = fingerprint(disk)
    devices = ["-drive", f"if=none,id=target,format=raw,readonly=off,file={disk}",
               "-device", "virtio-blk-pci,drive=target,serial=KA-RC13-AV"]
    previous = None
    proof = dict(build=build_id, attempt=attempt, usb_sha256=usb_pin, network=False, seed=before)
    for undo, step in enumerate(("quarantine", "restore")):
        work = trial / step
        work.mkdir()
        lab.check_regular(work, folder=True)
        require(pin(disk) == before, "intervening disk change")
        result = proof[step] = dict(before=before, usb_sha256=usb_pin)
        boot(work, master, usb_pin, devices, lambda m: exercise_av(m, disk, undo), result, 950, memory_mib)
        after = pin(disk)
        files, current = readback(disk)
        require(current == serial and before != after, "wrong AV disk or missing modification")
        previous = check_av_files(files, sample, volume, previous)
        result.update(after=after, sample_sha256=HASH, restored=bool(undo), controls_unchanged=30,
                      backup_verified=True, plan_sha256=digest(previous[1]))
        with (work / "result.json").open("x", encoding="ascii") as out:
            json.dump(result, out, sort_keys=True, indent=2)
        print("PASS", step, "independent NTFS", after, flush=True)
        before = after
    require(pin(ROOT / disk.name) == proof["seed"], "AV seed changed")
    with (trial / "result.json").open("x", encoding="ascii") as out:
        json.dump(proof, out, sort_keys=True, indent=2)
    print("PASS", trial.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", action="store_true")
    mode.add_argument("--trial", action="store_true")
    parser.add_argument("--build")
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--memory-mib", type=int, choices=(3072, 4096), default=3072)
    parser.add_argument("--sha256", type=str.lower, default="")
    args = parser.parse_args()
    require(os.name == "nt", "Windows lab only")
    lab.check_regular(ROOT, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(ROOT)
    if args.prepare:
        prepare()
    else:
        trial(args.build, args.attempt, args.sha256, args.memory_mib)
