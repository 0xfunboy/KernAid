"""Read-only RC12 Windows inventory, handoff, integrity advice and web review.

python -B rc12_review.py --build F4 --sha256 USB_SHA --disk-sha256 WORK_SHA --attempt 1

Use only the detached disposable Work.vhdx, after recovery has finished.
Leave the private build in its own RC12 build directory. No repair action
is authorized by this test. Only two new remote consultations are expected.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import time

from rc12_trial import (CODE, VARS, QEMU, IMG, PINS, DISK, LAB, READ, check_regular,
                        detached_digest, digest, event, firmware, guest, require, screenshot, tool)

COUNT = "conta i pdf e le foto"
INTEGRITY = "ripara i file di sistema con sfc e dism"
SEARCH = "cerca sul web driver"
ACTIONS = (b"inventory", b"inspect")


def position(m):
    return (m.work / "serial.log").stat().st_size


def check_drives(m):
    drives = {e["device"]: e["inserted"] for e in m.command("query-block")
              if e.get("device") in ("fixture", "boot") and "inserted" in e}
    require(set(drives) == {"fixture", "boot"}, "missing read-only drives")
    for key, fmt, size, path in (("fixture", "vhdx", 100 << 30, DISK),
                                 ("boot", "qcow2", 128000000000, m.work / "removable.qcow2")):
        drive = drives[key]
        require(drive["ro"] and drive["drv"] == fmt and drive["image"]["virtual-size"] == size
                and (m.work / drive["image"]["filename"]).samefile(path), "unexpected drive mapping")


def read_counts(m):
    stats = {e["device"]: e["stats"] for e in m.command("query-blockstats")
             if e.get("device") in ("fixture", "boot")}
    require(set(stats) == {"fixture", "boot"} and all(
        v["rd_bytes"] > 0 and v["wr_bytes"] == 0 and v["wr_operations"] == 0
        and not any(v.get(k, 0) for k in ("failed_wr_operations", "invalid_wr_operations",
                                        "unmap_operations", "failed_unmap_operations"))
        for v in stats.values()), "missing reads or write/discard attempt")
    return {key: v["rd_bytes"] for key, v in stats.items()}


def chat(m, name, request, old=""):
    start = position(m)
    m.key("f3")
    event(m, "KERNAID_AI_PREVIEW", start, 10)
    # F3 can retain an unsubmitted local draft. Do not mix the two scopes.
    for _ in old:
        m.key("backspace")
    for key in request:
        m.key(key)
    screenshot(m, name + "-question")
    start = position(m)
    m.key("ret")
    return start


def selected(m, action, request, old=""):
    start = chat(m, action, request, old)
    menu, _ = event(m, "KERNAID_OFFLINE_TARGETS count=", start, 12)
    require(re.search(rb"KERNAID_OFFLINE_TARGETS count=3\r?\n", menu)
            and b"KERNAID_AI_CONFIRM" not in menu, "expected local volume selection")
    screenshot(m, action + "-volumes")
    start = position(m)
    m.key("2")
    _, cursor = event(m, "KERNAID_OFFLINE_SELECTED index=1", start, 10)
    _, cursor = event(m, "KERNAID_OFFLINE_START action=" + action, cursor, 12)
    result, _ = event(m, f"KERNAID_OFFLINE_REPORT action={action} apply=0 undo=0", cursor)
    require(READ in result and b"KERNAID_NTFS_MOUNT write=1" not in result,
            "missing read-only NTFS observation")
    screenshot(m, action + "-local")
    read_counts(m)
    return result


def inventory(m):
    result = selected(m, "inventory", COUNT)
    counts = re.findall(rb"KERNAID_INVENTORY_DONE files=(\d+) excluded=(\d+) partial=([01])\r?\n", result)
    require(len(counts) == 1, "missing aggregate inventory")
    for key, profile in (("h", "TECHNICIAN"), ("c", "CUSTOMER")):
        start = position(m)
        m.key(key)
        event(m, "KERNAID_HANDOFF_" + profile, start, 10)
        screenshot(m, "handoff-" + profile.lower())
    m.key("esc")
    screenshot(m, "inventory-return")
    files, excluded, partial = map(int, counts[0])
    return dict(files=files, excluded=excluded, partial=bool(partial))


def consult(m, name, start, web):
    preview, _ = event(m, "KERNAID_AI_CONFIRM", start, 10)
    require(b"KERNAID_OFFLINE_TARGETS" not in preview, "question routed back to volume picker")
    screenshot(m, name + "-preview")
    start = position(m)
    m.key("s")
    response, _ = event(m, "KERNAID_AI_ANSWER_OK", start)
    screenshot(m, name + "-answer")
    tools = re.findall(rb"KERNAID_TOOL_DONE id=([a-z0-9_-]+)\r?\n", response)
    require(response.count(b"KERNAID_TOOL_PLAN source=gemrouter") == 1 and tools
            and b"KERNAID_TOOL_PLAN source=local" not in response
            and b"KERNAID_OFFLINE_START" not in response, "no verified GemRouter tool evidence")
    require(response.count(b"KERNAID_LEARN_RESULTS") == int(web) and
            b"KERNAID_LEARN_UNAVAILABLE" not in response, "wrong or unavailable Microsoft Learn search")
    read_counts(m)
    return dict(gemrouter=True, learn_results=web, measurements=[v.decode("ascii") for v in tools])


def exercise(m):
    event(m, "KERNAID_GUI_READY mode=uefi")
    event(m, "KERNAID_NET state=ready", budget=40)
    screenshot(m, "dashboard")
    counts = inventory(m)
    result = selected(m, "inspect", INTEGRITY, old=COUNT)
    evidence = re.findall(rb"KERNAID_INTEGRITY_OBSERVED tools=([0-4]) cbs=([01]) dism=([01])\r?\n", result)
    require(len(evidence) == 1, "missing offline integrity evidence")
    components, cbs, dism = map(int, evidence[0])
    require(components or cbs or dism, "no readable servicing evidence")
    start = position(m)
    m.key("g")
    event(m, "KERNAID_OFFLINE_ADVICE", start, 10)
    screenshot(m, "inspect-advice")
    start = position(m)
    m.key("ret")
    advice = consult(m, "inspect", start, False)
    start = position(m)
    m.key("esc")
    event(m, "KERNAID_GUI_READY mode=uefi", start, 10)
    web = consult(m, "web", chat(m, "web", SEARCH), True)
    check_drives(m)
    reads = read_counts(m)
    serial = (m.work / "serial.log").read_bytes()
    require(tuple(re.findall(rb"KERNAID_OFFLINE_START action=(\S+)", serial)) == ACTIONS
            and tuple(re.findall(rb"KERNAID_OFFLINE_REPORT action=(\S+) apply=0 undo=0", serial)) == ACTIONS
            and re.findall(rb"KERNAID_OFFLINE_SELECTED index=(\d+)", serial) == [b"1", b"1"]
            and re.findall(rb"KERNAID_HANDOFF_(\w+)", serial) == [b"TECHNICIAN", b"CUSTOMER"]
            and not re.search(rb"KERNAID_(?:NTFS_MOUNT write=1|OFFLINE_CONFIRM|OFFLINE_NEXT|"
                              rb"OFFLINE_CHAT_PLAN|LEARN_UNAVAILABLE|AI_UNAVAILABLE|LOCAL_GUIDE)", serial)
            and serial.count(b"KERNAID_AI_CONFIRM") == serial.count(b"KERNAID_AI_ANSWER_OK") == 2
            and serial.count(b"KERNAID_LEARN_RESULTS") == 1, "unexpected combined session")
    return dict(requests=[COUNT, INTEGRITY, SEARCH], inventory=counts, handoff=["technician", "customer"],
                integrity=dict(readable_components=components, cbs_log=bool(cbs), dism_log=bool(dism),
                               repair_attempted=False, advice=advice),
                search=web, read_bytes=reads, written_bytes=0, serial_sha256=sha256(serial).hexdigest())


def run(build, usb_pin, disk_pin, attempt):
    require(re.fullmatch(r"F[1-9][0-9]?", build) and 1 <= attempt <= 99, "invalid RC12 review")
    require(all(re.fullmatch("[a-f0-9]{64}", s) for s in (usb_pin, disk_pin)), "bad pins")
    check_regular(LAB, folder=True)
    for folder in (LAB / "tmp", LAB / "Prove"):
        folder.mkdir(exist_ok=True)
        check_regular(folder, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(LAB / "tmp")
    master = LAB / build / "KernAid-USB-PRIVATE-RC12-P93-x64.img"
    check_regular(master)
    require(all(digest(x) == PINS[x] for x in (QEMU, IMG, CODE, VARS)), "bad lab tools")
    require(digest(master) == usb_pin, "USB changed")
    work = LAB / "Prove" / f"{build}-review-{attempt}"
    work.mkdir()
    check_regular(work, folder=True)
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
          "removable.qcow2", "128000000000"], work)
    usb = work / "removable.qcow2"
    check_regular(usb)
    overlay_pin = digest(usb)
    info = json.loads(tool([IMG, "info", "-f", "qcow2", "--output=json", usb], work))
    require(info["virtual-size"] == 128000000000 and info["backing-filename-format"] == "raw"
            and Path(info["full-backing-filename"]).samefile(master), "wrong USB parent")
    args = ["-m", "4096", "-machine", "q35,smm=on,i8042=off", *firmware(work),
            "-serial", "file:serial.log", "-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan",
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
            "-device", "usb-kbd", "-drive", f"if=none,id=fixture,format=vhdx,readonly=on,file={DISK}",
            "-device", "virtio-blk-pci,drive=fixture"]
    (work / "serial.log").touch(exist_ok=False)
    detached_digest(disk_pin)
    info = json.loads(tool([IMG, "info", "-f", "vhdx", "--output=json", DISK], work))
    require(info["format"] == "vhdx" and info["virtual-size"] == 100 << 30
            and not info.get("backing-filename") and not info.get("full-backing-filename")
            and not info.get("encrypted"), "unexpected backing disk")
    try:
        with guest(work, args, 480) as monitor:
            check_drives(monitor)
            try:
                proof = exercise(monitor)
            except Exception:
                if monitor.process.poll() is None:
                    monitor.deadline = time.monotonic() + 6
                    screenshot(monitor, "failure")
                raise
    finally:
        after = detached_digest(disk_pin)
        require(digest(master) == usb_pin and digest(usb) == overlay_pin, "USB or read-only overlay changed")
    result = dict(build=build, attempt=attempt, usb_sha256=usb_pin, overlay_sha256=overlay_pin,
                  before=disk_pin, after=after, step="review", exercise=proof)
    with (work / "result.json").open("x", encoding="ascii") as f:
        json.dump(result, f, indent=2)
    print("RESCUE REVIEW PASS", json.dumps(result))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--build", required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--disk-sha256", required=True)
    cli.add_argument("--attempt", type=int, default=1)
    cfg = cli.parse_args()
    run(cfg.build, cfg.sha256.lower(), cfg.disk_sha256.lower(), cfg.attempt)
