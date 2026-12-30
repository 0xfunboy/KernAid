"""Two isolated GUI boots against the detached RC12 copy after both undos.

Only the USB can boot. Both data devices are read-only, with no network
adapter and no approval key. The only mutable firmware is a fresh OVMF copy.
"""
import argparse
import json
import os
from pathlib import Path
import re
import time

import rc12_trial as lab
from rc9_trial import base, command_for, screenshot
from rc12_trial import CODE, VARS, QEMU, IMG, PINS, DISK, LAB, check_regular, digest, require

READY = "KERNAID_GUI_READY mode=uefi"
FAULT = {"ethernet": b"KERNAID_ETHERNET_DISABLED", "proxy": b"KERNAID_PROXY_LOOPBACK"}
CASES = {
    "private": (("combined", "controlla la rete e windows update"),
                ("negated", "non riparare la scheda ethernet")),
    "keyless": tuple((kind, command_for(kind, False)) for kind in FAULT),
}


def verify_devices(m):
    disks = [row for row in m.command("query-block") if row["device"] in ("boot", "fixture")]
    media = {row["device"]: row["inserted"] for row in disks}
    require(len(disks) == len(media) == 2 and all(d["ro"] for d in media.values()),
            "expected two read-only data disks")
    boot, target = media["boot"], media["fixture"]
    require(boot["drv"] == "qcow2" and boot["image"]["virtual-size"] == 128000000000
            and target["drv"] == "vhdx" and target["image"]["virtual-size"] == 100 << 30
            and Path(target["file"]).samefile(DISK), "unexpected virtual disks")


def counters(m):
    result = {}
    for row in m.command("query-blockstats"):
        name, stats = row.get("device"), row["stats"]
        if name in ("fixture", "boot"):
            require(name not in result and stats["rd_bytes"] > 0
                    and stats["wr_bytes"] == stats["wr_operations"] == 0
                    and not any(stats.get(k, 0) for k in ("unmap_operations", "failed_wr_operations",
                                                           "invalid_wr_operations")),
                    "absent reads or attempted writes on a data disk")
            result[name] = {k: stats[k] for k in ("rd_bytes", "wr_bytes", "wr_operations")}
    require(set(result) == {"fixture", "boot"}, "missing QMP counters")
    return result


def check_log(log, actions):
    require(re.findall(rb"KERNAID_OFFLINE_START action=(\S+)", log) == actions
            and re.findall(rb"KERNAID_OFFLINE_REPORT action=([^\r\n]+)", log)
            == [a + b" apply=0 undo=0" for a in actions], "unexpected operation or ticket")
    require(not re.search(rb"KERNAID_(?:OFFLINE_(?:FAILED|NEXT|CONFIRM|CHAT_PLAN)|"
                          rb"AI_(?:CONFIRM|ANSWER_OK)|TOOL_PLAN|LOCAL_GUIDE|SERVICE_RECOVERY_REQUIRED|"
                          rb"\w+_MOUNT write=1|\w+_(?:APPLY|UNDO)_OK|NET state=ready)", log),
            "unexpected proposal, remote activity, mutation or failure")


def probe(m, case, question):
    serial = m.work / "serial.log"
    start = serial.stat().st_size
    m.key("f3")
    m.wait_for("KERNAID_AI_PREVIEW", start)
    for char in question:
        m.key(char)
    screenshot(m, case + "-question")
    m.key("ret")
    menu = base.complete_event(m, "KERNAID_OFFLINE_TARGETS count=", start)
    require(re.search(rb"KERNAID_OFFLINE_TARGETS count=3\r?\n", menu), "wrong volume layout")
    m.key("2")
    m.wait_for("KERNAID_OFFLINE_SELECTED index=1", start)
    report = base.complete_event(m, "KERNAID_OFFLINE_REPORT action=inspect ", start)
    expected = {"combined": set(FAULT), "negated": {"ethernet"}}.get(case, {case})
    require({kind for kind, marker in FAULT.items() if marker in report} == expected
            and (b"KERNAID_NETWORK_ONLY" in report) == (case == "combined")
            and b"KERNAID_OFFLINE_INSPECT_OK" in report
            and b"KERNAID_NTFS_MOUNT write=0 code=0" in report, "wrong or missing fault diagnosis")
    screenshot(m, case + "-diagnosis")
    actions = [b"inspect"]
    check_log(serial.read_bytes()[start:], actions)
    offset = serial.stat().st_size
    m.key("p")
    if case in FAULT:
        # The diagnostic build routes P to its own stub, never to a writer.
        plan = case + "-plan"
        refusal = base.complete_event(m, "KERNAID_OFFLINE_REPORT action=" + plan + " ", offset)
        require(b"KERNAID_OFFLINE_PLAN_DISABLED" in refusal, "missing explicit diagnostic refusal")
        actions.append(plan.encode())
    screenshot(m, case + "-after-p")
    # A fresh Home event proves the GUI processed P and is not stuck. Refresh
    # also clears the previous draft before the next independent F3 request.
    for key in ("f1", "r"):
        offset = serial.stat().st_size
        m.key(key)
        base.complete_event(m, READY, offset)
    log = serial.read_bytes()[start:]
    check_log(log, actions)
    require(log.count(b"KERNAID_OFFLINE_PLAN_DISABLED") == int(case in FAULT),
            "unexpected planner path")
    return actions, dict(case=case, question=question, faults=sorted(expected), qmp=counters(m))


def boot(work, master, edition, deadline):
    work.mkdir()
    check_regular(work, folder=True)
    lab.tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
              "removable.qcow2", "128000000000"], work)
    args = ["-m", "4096", "-machine", "q35,smm=on,i8042=off", *lab.firmware(work),
            "-serial", "file:serial.log", "-nic", "none",
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
            "-device", "usb-kbd", "-drive", f"if=none,id=fixture,format=vhdx,readonly=on,file={DISK}",
            "-device", "virtio-blk-pci,drive=fixture"]
    serial = work / "serial.log"
    serial.touch(exist_ok=False)
    actions, tests = [], []
    budget = min(205, deadline - time.monotonic())
    require(budget > 0, "RC12 time budget exhausted")
    with lab.guest(work, args, budget) as m:
        try:
            verify_devices(m)
            m.wait_for(READY)
            m.wait_for("KERNAID_NET state=no-device")
            for case, question in CASES[edition]:
                observed, test = probe(m, case, question)
                actions.extend(observed)
                tests.append(test)
            m.command("stop")
            verify_devices(m)
            final = counters(m)
        except Exception:
            if m.process.poll() is None:
                m.deadline = time.monotonic() + 6
                screenshot(m, "failure")
            raise
    check_log(serial.read_bytes(), actions)
    captures = {p.name: digest(p) for p in work.glob("*.png")}
    require(len(captures) == 3 * len(tests), "missing visual evidence")
    return dict(tests=tests, qmp=final, serial_sha256=digest(serial), screenshots_sha256=captures)


def run(build, private, keyless, disk, attempt):
    deadline = time.monotonic() + 445
    require(re.fullmatch(r"F[1-9][0-9]?", build) and 1 <= attempt <= 99, "invalid pass")
    require(private != keyless and all(re.fullmatch("[a-f0-9]{64}", s)
                                       for s in (private, keyless, disk)), "bad pins")
    check_regular(LAB, folder=True)
    tmp, parent = LAB / "tmp", LAB / "Prove"
    for path in (tmp, parent):
        path.mkdir(exist_ok=True)
        check_regular(path, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(tmp)
    work = parent / f"{build}-negative-{attempt}"
    work.mkdir()
    check_regular(work, folder=True)
    images = {"private": LAB / build / "KernAid-USB-PRIVATE-RC12-P93-x64.img",
              "keyless": LAB / (build + "key") / "KernAid-USB-RC12-P93-x64.img"}
    pins = {images["private"]: private, images["keyless"]: keyless,
            **{p: PINS[p] for p in (CODE, VARS, QEMU, IMG)}}
    require(all(digest(p) == pin for p, pin in pins.items()), "unverified USB or lab tool")
    before = lab.detached_digest(disk)
    try:
        info = json.loads(lab.tool([IMG, "info", "-f", "vhdx", "--output=json", DISK], work))
        require(info["format"] == "vhdx" and info["virtual-size"] == 100 << 30
                and not info.get("backing-filename") and not info.get("full-backing-filename")
                and not info.get("encrypted"), "unexpected backing disk")
        evidence = {edition: boot(work / edition, image, edition, deadline)
                    for edition, image in images.items()}
    finally:
        after = lab.detached_digest(disk)
        require(all(digest(p) == pin for p, pin in pins.items()), "USB or tool changed")
    result = dict(build=build, attempt=attempt, usb_sha256=private, keyless_sha256=keyless,
                  before=before, after=after, evidence=evidence)
    with (work / "result.json").open("x", encoding="ascii") as output:
        json.dump(result, output, indent=2)
    print("NEGATIVE PASS", work / "result.json", flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--build", required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--keyless-sha256", required=True)
    cli.add_argument("--disk-sha256", required=True)
    cli.add_argument("--attempt", type=int, default=1)
    cfg = cli.parse_args()
    run(cfg.build, cfg.sha256.lower(), cfg.keyless_sha256.lower(), cfg.disk_sha256.lower(), cfg.attempt)
