"""Boot the pinned private RC17 USB under QEMU TCG with no target disk.

python -B rc17_review.py --build L3 --sha256 PRIVATE_USB_SHA256 --attempt 1

Exercise the local Hardware controls through the guest keyboard. Only the
subsequent GemRouter and Microsoft Learn consultation requires the NIC.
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
from rc16_review import check_drives, consult
import rc17_media

LAB = rc17_media.LAB


def press(m, key, marker, seconds=12):
    start = position(m)
    m.key(key)
    return event(m, marker, start, seconds)


def extended(m):
    """Wait for each serial acknowledgement, including post-cancellation UI."""
    press(m, "m", "KERNAID_GUI_RAM_READY")
    screenshot(m, "ram-selection")
    _, cursor = press(m, "1", "KERNAID_GUI_RAM_STARTED")
    row, cursor = event(m, "KERNAID_RAM_TEST state=", cursor, 180)
    require(row.rstrip(b"\r\n").endswith(b"KERNAID_RAM_TEST state=pass mib=64 passes=12"),
            "expected all 12 memory passes over 64 MiB")
    event(m, "KERNAID_GUI_RAM_RESULT", cursor, 12)
    screenshot(m, "ram-pass")
    check_drives(m)

    # R reopens the selection. Exercise both Enter (default) and the larger
    # sample, cancelling after the worker starts, not on the selection page.
    cancelled = []
    for level, key in ((2, "ret"), (3, "3")):
        press(m, "r", "KERNAID_GUI_RAM_READY")
        press(m, key, "KERNAID_GUI_RAM_STARTED")
        row, cursor = press(m, "esc", "KERNAID_RAM_TEST state=", 30)
        match = re.search(rb"KERNAID_RAM_TEST state=cancelled mib=(\d+) passes=(\d+)\r?\n\Z", row)
        require(match and 64 < int(match[1]) <= 2048 and int(match[1]) % 16 == 0
                and 0 <= int(match[2]) < 12, "invalid or missing memory cancellation")
        event(m, "KERNAID_GUI_RAM_RESULT", cursor, 12)
        screenshot(m, f"ram-cancel-{level}")
        check_drives(m)
        cancelled.append(dict(level=level, mib=int(match[1]), passes=int(match[2])))
    require(cancelled[1]["mib"] > cancelled[0]["mib"], "larger sample was not selected")
    press(m, "esc", "KERNAID_GUI_HARDWARE_READY")

    # Standard VGA deliberately has no render node. An apparent GPU pass
    # here would be a false positive, not evidence of physical GPU coverage.
    press(m, "g", "KERNAID_GUI_GPU_READY")
    screenshot(m, "gpu-selection")
    _, cursor = press(m, "ret", "KERNAID_GUI_GPU_STARTED")
    row, cursor = event(m, "KERNAID_GPU_TEST state=", cursor, 30)
    require(row.rstrip(b"\r\n").endswith(b"KERNAID_GPU_TEST state=unsupported"),
            "expected unsupported virtual GPU")
    event(m, "KERNAID_GUI_GPU_RESULT", cursor, 12)
    screenshot(m, "gpu-unsupported")
    press(m, "esc", "KERNAID_GUI_HARDWARE_READY")
    check_drives(m)
    return dict(ram=dict(state="pass", mib=64, passes=12, cancelled=cancelled),
                gpu=dict(state="unsupported", adapter="QEMU standard VGA"))


def exercise(m):
    event(m, "KERNAID_GUI_READY mode=uefi")
    event(m, "KERNAID_NET state=ready", budget=40)
    for key in ("f6", "r"):
        info, _ = press(m, key, "KERNAID_GUI_HARDWARE_READY", 30)
        rows = re.search(rb"KERNAID_GUI_HARDWARE_READY rows=(\d+)", info)
        require(rows and int(rows[1]) >= 5, "incomplete hardware diagnostics")
        check_drives(m)
    screenshot(m, "hardware")
    press(m, "w", "KERNAID_GUI_WIFI_READY")
    screenshot(m, "wifi-selection")
    _, cursor = press(m, "ret", "KERNAID_GUI_WIFI_STARTED")
    _, cursor = event(m, "KERNAID_WIFI_TEST state=unavailable", cursor, 35)
    event(m, "KERNAID_GUI_WIFI_RESULT", cursor, 8)
    screenshot(m, "wifi-unavailable")
    press(m, "esc", "KERNAID_GUI_HARDWARE_READY")
    check_drives(m)
    tests = extended(m)
    patterns = ("ret", "spc", "3", "4", "5", "6", "7")
    for n, key in enumerate(("v", *patterns)):
        press(m, key, f"KERNAID_GUI_SCREEN pattern={n}", 8)
        if n <= 2:
            screenshot(m, f"screen-{n}")
    press(m, "esc", "KERNAID_GUI_HARDWARE_READY", 8)
    choices, _ = press(m, "s", "KERNAID_GUI_SSD_CHOICES", 15)
    count = re.search(rb"KERNAID_GUI_SSD_CHOICES count=(\d+)", choices)
    require(count and int(count[1]) <= 1, "unexpected hardware target")
    screenshot(m, "ssd-selection")
    if int(count[1]):
        press(m, "1", "KERNAID_GUI_SSD_RESULT", 15)
        screenshot(m, "ssd-protection")
    check_drives(m)
    search = consult(m, "web", chat(m, "web", SEARCH), True)
    serial = (m.work / "serial.log").read_bytes()
    for kind, expected in ((b"RAM", 3), (b"GPU", 1)):
        require(serial.count(b"KERNAID_GUI_" + kind + b"_STARTED") ==
                serial.count(b"KERNAID_" + kind + b"_TEST state=") == expected,
                "missing or repeated hardware run")
    require(not re.search(rb"KERNAID_(?:NTFS_MOUNT|OFFLINE_START|OFFLINE_CONFIRM|"
                          rb"LEARN_UNAVAILABLE|AI_UNAVAILABLE|LOCAL_GUIDE)", serial)
            and serial.count(b"KERNAID_AI_CONFIRM") == serial.count(b"KERNAID_AI_ANSWER_OK") == 1
            and serial.count(b"KERNAID_LEARN_RESULTS") == 1, "unexpected tool session")
    return dict(search=search, hardware_rows=int(rows[1]), hardware_runs=2, wifi_trial=True, **tests,
                screen_patterns=len(patterns), ssd_choices=int(count[1]), written_bytes=0,
                serial_sha256=sha256(serial).hexdigest())


def run(build, usb_pin, attempt):
    require(re.fullmatch(r"L[1-9][0-9]?", build) and 1 <= attempt <= 99, "invalid RC17 review")
    require(re.fullmatch("[a-f0-9]{64}", usb_pin), "bad pins")
    require(LAB == Path("D:/ailab/KernAid-RC17-Lab"), "unexpected lab directory")
    check_regular(LAB, folder=True)
    for folder in (LAB / "tmp", LAB / "Prove"):
        folder.mkdir(exist_ok=True)
        check_regular(folder, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(LAB / "tmp")
    master = LAB / build / rc17_media.PRIVATE
    if not master.exists():
        master = LAB.parent / "KernAid-RC17" / "Laboratorio-PRIVATO" / master.name
    check_regular(master)
    require(all(digest(x) == PINS[x] for x in (QEMU, IMG, CODE, VARS)), "bad lab tools")
    rc17_media.audit(master, usb_pin, True)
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
    args = ["-m", "2048", "-machine", "q35,smm=on,i8042=off", "-vga", "std", *firmware(work),
            "-serial", "file:serial.log", "-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan",
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
            "-device", "usb-kbd"]
    (work / "serial.log").touch(exist_ok=False)
    try:
        with guest(work, args, 510) as monitor:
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
