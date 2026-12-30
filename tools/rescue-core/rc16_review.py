"""Read-only chat trial on the released RC16 image. USB only, no target disk.
The virtual NIC is for the requested GemRouter and Microsoft Learn consultation.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import time

from rc12_trial import (CODE, VARS, QEMU, IMG, PINS, check_regular, digest, event,
                        firmware, guest, require, screenshot, tool)
from rc12_review import chat, SEARCH, position

LAB = Path("D:/ailab/KernAid-RC16-Lab")


def check_drives(m):
    items = [e for e in m.command("query-block") if "inserted" in e and e["inserted"]["drv"] != "raw"]
    require(len(items) == 1 and items[0]["device"] == "boot", "unexpected storage")
    drive = items[0]["inserted"]
    require(drive["ro"] and drive["drv"] == "qcow2" and drive["image"]["virtual-size"] == 128000000000
            and (m.work / drive["image"]["filename"]).samefile(m.work / "removable.qcow2"),
            "wrong boot medium")
    stats = [e["stats"] for e in m.command("query-blockstats") if e.get("device") == "boot"]
    require(len(stats) == 1 and stats[0]["wr_operations"] == 0 and stats[0]["wr_bytes"] == 0, "write to USB")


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
    status = re.findall(rb"KERNAID_LEARN_OBSERVED count=([123])\r?\n", response)
    require(len(status) == 1 and response.find(b"KERNAID_LEARN_RESULTS") <
            response.find(b"KERNAID_LEARN_OBSERVED") < response.find(b"KERNAID_AI_ANSWER_OK"),
            "missing search observation before response")
    require(response.count(b"KERNAID_LEARN_RESULTS") == int(web) and
            b"KERNAID_LEARN_UNAVAILABLE" not in response, "wrong or unavailable Microsoft Learn search")
    check_drives(m)
    return dict(gemrouter=True, learn_results=web, references=int(status[0]), measurements=[v.decode("ascii") for v in tools])


def exercise(m):
    event(m, "KERNAID_GUI_READY mode=uefi")
    event(m, "KERNAID_NET state=ready", budget=40)
    for key in ("f6", "r"):
        start = position(m)
        m.key(key)
        info, _ = event(m, "KERNAID_GUI_HARDWARE_READY", start, 30)
        rows = re.search(rb"KERNAID_GUI_HARDWARE_READY rows=(\d+)", info)
        require(rows and int(rows[1]) >= 5, "incomplete hardware diagnostics")
        check_drives(m)
    screenshot(m, "hardware")
    for n, key in enumerate(("v", "ret", "spc", "3", "4", "5", "6", "7")):
        start = position(m)
        m.key(key)
        event(m, f"KERNAID_GUI_SCREEN pattern={n}", start, 8)
        if n <= 2:
            screenshot(m, f"screen-{n}")
    start = position(m)
    m.key("esc")
    event(m, "KERNAID_GUI_HARDWARE_READY", start, 8)
    start = position(m)
    m.key("s")
    choices, _ = event(m, "KERNAID_GUI_SSD_CHOICES", start, 15)
    count = re.search(rb"KERNAID_GUI_SSD_CHOICES count=(\d+)", choices)
    require(count and int(count[1]) <= 1, "unexpected hardware target")
    screenshot(m, "ssd-selection")
    if int(count[1]):
        start = position(m)
        m.key("1")
        event(m, "KERNAID_GUI_SSD_RESULT", start, 15)
        screenshot(m, "ssd-protection")
    check_drives(m)
    search = consult(m, "web", chat(m, "web", SEARCH), True)
    serial = (m.work / "serial.log").read_bytes()
    require(not re.search(rb"KERNAID_(?:NTFS_MOUNT|OFFLINE_START|OFFLINE_CONFIRM|"
                          rb"LEARN_UNAVAILABLE|AI_UNAVAILABLE|LOCAL_GUIDE)", serial)
            and serial.count(b"KERNAID_AI_CONFIRM") == serial.count(b"KERNAID_AI_ANSWER_OK") == 1
            and serial.count(b"KERNAID_LEARN_RESULTS") == 1, "unexpected tool session")
    return dict(search=search, hardware_rows=int(rows[1]), hardware_runs=2, screen_patterns=7, ssd_choices=int(count[1]), written_bytes=0, serial_sha256=sha256(serial).hexdigest())


def run(build, usb_pin, attempt):
    require(re.fullmatch(r"K[1-9][0-9]?", build) and 1 <= attempt <= 99, "invalid RC16 review")
    require(re.fullmatch("[a-f0-9]{64}", usb_pin), "bad pins")
    check_regular(LAB, folder=True)
    for folder in (LAB / "tmp", LAB / "Prove"):
        folder.mkdir(exist_ok=True)
        check_regular(folder, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(LAB / "tmp")
    master = LAB / build / "KernAid-USB-PRIVATE-RC16-P97-x64.img"
    if not master.exists():
        master = LAB.parent / "KernAid-RC16" / "Laboratorio-PRIVATO" / master.name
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
    args = ["-m", "2048", "-machine", "q35,smm=on,i8042=off", *firmware(work),
            "-serial", "file:serial.log", "-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan",
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
            "-device", "usb-kbd"]
    (work / "serial.log").touch(exist_ok=False)
    try:
        with guest(work, args, 280) as monitor:
            check_drives(monitor)
            try:
                proof = exercise(monitor)
            except Exception:
                if monitor.process.poll() is None:
                    monitor.deadline = time.monotonic() + 6
                    screenshot(monitor, "failure")
                raise
    finally:
        require(digest(master) == usb_pin and digest(usb) == overlay_pin, "USB or read-only overlay changed")
    result = dict(build=build, attempt=attempt, usb_sha256=usb_pin, overlay_sha256=overlay_pin,
                  step="review", exercise=proof)
    with (work / "result.json").open("x", encoding="ascii") as f:
        json.dump(result, f, indent=2)
    print("RESCUE REVIEW PASS", json.dumps(result))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--build", required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--attempt", type=int, default=1)
    cfg = cli.parse_args()
    run(cfg.build, cfg.sha256.lower(), cfg.attempt)
