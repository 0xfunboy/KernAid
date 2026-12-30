"""Exercise an interrupted undo on a copy of the validated two-service QEMU trial.

This models the durable AU state before the undo byte is written. It is not
a physical power cut. No device, input path, offset or payload is accepted.
"""
import argparse
from hashlib import sha256
import json
import re
import time

from rc9_trial import (ROOT, CODE, VARS, QEMU, IMG, PINS, medium, base, check_regular,
                       digest, exercise, parent_state, require, screenshot, vm_pass)
from rc9_fixture import STORE, HIVE_PATH, archive, expected_hive, native_service_state


def guard(m):
    m.wait_for("KERNAID_GUI_READY mode=uefi")
    m.wait_for("KERNAID_NET state=no-device")
    m.key("f3")
    m.wait_for("KERNAID_AI_PREVIEW")
    m.type_line("ripara servizio di ricerca")
    m.wait_for("KERNAID_OFFLINE_TARGETS count=1")
    m.key("1")
    m.wait_for("KERNAID_SERVICE_RECOVERY_REQUIRED")
    m.wait_for("KERNAID_OFFLINE_REPORT action=inspect apply=0 undo=0")
    screenshot(m, "pending")
    for key in ("g", "p"):
        m.key(key)
    time.sleep(2)
    screenshot(m, "blocked")
    serial = (m.work / "serial.log").read_bytes()
    require(serial.count(b"KERNAID_AI_PREVIEW") == 1
            and serial.count(b"KERNAID_OFFLINE_START") == 1
            and b"KERNAID_OFFLINE_CONFIRM" not in serial
            and b"KERNAID_NTFS_MOUNT write=1" not in serial and base.writes(m) == 0,
            "a second operation was offered during recovery")
    return {"guard_write_bytes": 0, "peer_blocked": True}


def run(build, pin, attempt):
    require(re.fullmatch(r"C[1-9][0-9]?", build) and re.fullmatch(r"[a-f0-9]{64}", pin)
            and 1 <= attempt <= 99, "invalid build identity")
    master = medium(build)
    require(all(digest(p) == PINS[p] for p in (CODE, VARS, QEMU, IMG)) and
            digest(master) == pin, "unexpected tool or medium")
    job = ROOT / "Both" / f"{build}-{attempt}"
    check_regular(job, folder=True)
    source, before = parent_state(job, "Both", 1, build, pin, attempt)
    raw = source.read_bytes()
    require(sha256(raw).hexdigest() == before["disk_sha256"], "parent changed")
    needle = "phases.v1".encode("utf-16le")
    require(raw.count(needle) == 1 and archive(source, STORE+"phases.v1") == b"AV",
            "expected one completed service operation")
    start = raw.index(needle) // 1024 * 1024
    record = raw[start:start+1024]
    require(record[:4] == b"FILE" and record.count(b"AV") == 1, "unexpected resident record")
    offset = start + record.index(b"AV") + 1
    model = raw[:offset] + b"U" + raw[offset+1:]
    work = job / "interruption"
    work.mkdir()
    check_regular(work, folder=True)
    test = work / "fixture.img"
    with test.open("xb") as f:
        f.write(model)
    require(archive(test, STORE+"phases.v1") == b"AU" and
            archive(test, HIVE_PATH) == expected_hive("WSearch"), "invalid interrupted fixture")
    proof = vm_pass(work, master, test, True, guard)
    require(test.read_bytes() == model, "guard changed disk")
    recovery = work / "recovery"
    recovery.mkdir()
    copy = recovery / "fixture.img"
    with copy.open("xb") as f:
        f.write(model)
    proof["undo"] = vm_pass(recovery, master, copy, True, lambda m: exercise(m, True, "Spooler"))
    data = archive(copy, HIVE_PATH)
    require(data == expected_hive("Both") and archive(copy, STORE+"phases.v1") == b"AUR"
            and archive(copy, STORE+"SYSTEM.before") == data
            and archive(copy, STORE+"plan.v1") == archive(source, STORE+"plan.v1")
            and digest(source) == before["disk_sha256"] and digest(master) == pin, "bad undo")
    proof.update(service=native_service_state(data), usb_sha256=pin, modeled_state="AU",
                 restored_state="AUR", system_sha256=sha256(data).hexdigest())
    with (work / "result.json").open("x", encoding="ascii") as f:
        json.dump(proof, f, indent=2)
    print("PASS", json.dumps(proof))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--build", required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--attempt", type=int, default=1)
    cfg = cli.parse_args()
    run(cfg.build, cfg.sha256.lower(), cfg.attempt)
