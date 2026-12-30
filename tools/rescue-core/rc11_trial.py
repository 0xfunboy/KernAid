"""Headless RC11 trial on the single detached RC11 Work.vhdx, including undo.

The controller pins the USB master and the complete guest copy before each
attempt. Verify the resulting Windows state separately with rc11_readback.
Only the private USB can boot. Undo has no NIC, even during startup.
"""
import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import time

from rc9_trial import (CODE, VARS, QEMU, IMG, PINS, check_regular, require, digest, tool,
                       guest, firmware, exercise, screenshot, compact_captures)
from rc10_trial import verify
from rc11_readback import io as storage

LAB = Path(r"D:\ailab\KernAid-RC11-Lab")
DISK = LAB / "Work.vhdx"
STEPS = ("ethernet", "proxy", "undo-proxy", "undo-ethernet")


def detached_digest(expected=None):
    """Exclusive read. Bind both GPTs, the Windows partition and the VHDX size."""
    check_regular(DISK)
    require(8 << 30 < DISK.stat().st_size < 100 << 30, "expected a full lab copy")
    previous = storage.LAB, storage.ALLOWED
    storage.LAB, storage.ALLOWED = LAB, (DISK.name,)
    try:
        with storage.detached(DISK) as stream:
            pin = file_digest(stream, "sha256").hexdigest()
            require(expected is None or pin == expected, "Windows copy changed")
            with storage.vhdx(storage.reader(), stream) as read:
                storage.windows_partition(read)
            return pin
    finally:
        storage.LAB, storage.ALLOWED = previous


def run(build, usb_pin, disk_pin, step, attempt):
    require(re.fullmatch(r"E[1-9][0-9]?", build) and 1 <= attempt <= 99 and step in STEPS,
            "invalid RC11 pass")
    require(all(re.fullmatch("[a-f0-9]{64}", s) for s in (usb_pin, disk_pin)), "bad pins")
    check_regular(LAB, folder=True)
    temporary = LAB / "tmp"
    temporary.mkdir(exist_ok=True)
    check_regular(temporary, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(temporary)
    master = LAB / build / "KernAid-USB-PRIVATE-RC11-P91-x64.img"
    check_regular(master)
    require(all(digest(x) == PINS[x] for x in (QEMU, IMG, CODE, VARS)), "bad lab tools")
    require(digest(master) == usb_pin, "USB changed")
    parent = LAB / "Prove"
    parent.mkdir(exist_ok=True)
    check_regular(parent, folder=True)
    work = parent / f"{build}-{step}-{attempt}"
    work.mkdir()
    check_regular(work, folder=True)
    undo = step.startswith("undo-")
    name = step.removeprefix("undo-")
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
          "removable.qcow2", "128000000000"], work)
    network = ["-nic", "none"] if undo else [
        "-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan"]
    args = ["-m", "4096", "-machine", "q35,smm=on,i8042=off", *firmware(work),
            "-serial", "file:serial.log", *network,
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
            "-device", "usb-kbd", "-drive", f"if=none,id=fixture,format=vhdx,file={DISK}",
            "-device", "virtio-blk-pci,drive=fixture"]
    (work / "serial.log").touch(exist_ok=False)
    detached_digest(disk_pin)
    info = json.loads(tool([IMG, "info", "-f", "vhdx", "--output=json", DISK], work))
    require(info["format"] == "vhdx" and info["virtual-size"] == 100 << 30
            and not info.get("backing-filename") and not info.get("full-backing-filename")
            and not info.get("encrypted"), "unexpected backing disk")
    with guest(work, args, 600 if name == "proxy" else 420) as m:
        verify(m, DISK)
        try:
            proof = exercise(m, undo, name, installed=True)
            require(proof["gemrouter"] == proof["saw_link_down"] == (not undo)
                    and proof["no_virtual_nic"] == undo and (undo or proof["observations"]),
                    "missing live observations or unexpected connectivity")
        except Exception:
            if m.process.poll() is None:
                m.deadline = time.monotonic() + 6
                screenshot(m, "failure")
            raise
    compact_captures(work)
    require(digest(master) == usb_pin, "USB changed")
    result = dict(build=build, attempt=attempt, usb_sha256=usb_pin, before=disk_pin,
                  after=detached_digest(), step=step, exercise=proof)
    require(result["before"] != result["after"], "guest writes not persisted")
    with (work / "result.json").open("x", encoding="ascii") as f:
        json.dump(result, f, indent=2)
    print("RESCUE PASS", json.dumps(result))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--build", required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--disk-sha256", required=True)
    cli.add_argument("--step", choices=STEPS, required=True)
    cli.add_argument("--attempt", type=int, default=1)
    cfg = cli.parse_args()
    run(cfg.build, cfg.sha256.lower(), cfg.disk_sha256.lower(), cfg.step, cfg.attempt)
