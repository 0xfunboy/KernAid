"""Headless RC10 workbench for one offline copy of the isolated Windows 11 guest.

Start from the host controller, after checking the detached VHDX, volume and
two Windows service states with rc10_readback. No paths from the question or
guest. Only the USB image can boot. The private network window closes before P.
"""
import argparse
import json
import re
import time
from pathlib import Path
from rc9_trial import (CODE, VARS, QEMU, IMG, PINS, check_regular, require, digest, tool,
                       guest, firmware, exercise, screenshot, compact_captures)

LAB = Path(r"D:\ailab\KernAid-RC10-Lab")
STEPS = {"print": ("Spooler", False), "search": ("WSearch", False),
         "undo-search": ("WSearch", True), "undo-print": ("Spooler", True)}


def verify(m, disk):
    attached = {i["device"]: i["inserted"] for i in m.command("query-block")
                if i.get("device") in ("fixture", "boot") and "inserted" in i}
    boot = attached["boot"]
    target = attached["fixture"]
    require(boot["ro"] and boot["drv"] == "qcow2" and
            boot["image"]["virtual-size"] == 128000000000 and target["drv"] == "vhdx"
            and not target["ro"] and target["image"]["virtual-size"] == 100 << 30
            and Path(target["file"]).samefile(disk), "unexpected virtual disks")


def run(build, usb_pin, disk_pin, step, attempt):
    require(re.fullmatch("D[1-9][0-9]?", build) and 1 <= attempt <= 99, "invalid pass")
    require(all(re.fullmatch("[a-f0-9]{64}", s) for s in (usb_pin, disk_pin)), "bad pins")
    check_regular(LAB, folder=True)
    master = LAB / build / "KernAid-USB-PRIVATE-RC10-P91-x64.img"
    if build == "D3" and not master.exists():
        master = LAB.parent / "KernAid-RC10" / "Laboratorio-PRIVATO" / master.name
    check_regular(master)
    name, undo = STEPS[step]
    disk = LAB / ("Rollback.vhdx" if undo else "Work.vhdx")
    check_regular(disk)
    require(disk.stat().st_nlink == 1 and 8 << 30 < disk.stat().st_size < 100 << 30,
            "not a private full guest copy")
    require(all(digest(x) == PINS[x] for x in (QEMU, IMG, CODE, VARS)), "bad lab tools")
    require(digest(master) == usb_pin and digest(disk) == disk_pin, "input changed")
    work = LAB / "Prove" / f"{build}-{step}-{attempt}"
    work.mkdir()
    check_regular(work, folder=True)
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
          "removable.qcow2", "128000000000"], work)
    network = ["-nic", "none"] if undo else [
        "-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan"]
    args = ["-m", "4096", "-machine", "q35,smm=on,i8042=off", *firmware(work),
            "-serial", "file:serial.log", *network,
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
            "-device", "usb-kbd", "-drive", f"if=none,id=fixture,format=vhdx,file={disk}",
            "-device", "virtio-blk-pci,drive=fixture"]
    (work / "serial.log").touch(exist_ok=False)
    with guest(work, args, 360) as m:
        verify(m, disk)
        try:
            proof = exercise(m, undo, name, installed=True)
        except Exception:
            if m.process.poll() is None:
                m.deadline = time.monotonic() + 6
                screenshot(m, "failure")
            raise
    compact_captures(work)
    require(digest(master) == usb_pin, "USB changed")
    result = dict(usb_sha256=usb_pin, before=disk_pin, after=digest(disk), step=step, exercise=proof)
    require(result["before"] != result["after"], "guest writes not persisted")
    with (work / "result.json").open("x", encoding="ascii") as f:
        json.dump(result, f, indent=2)
    print("RESCUE PASS", json.dumps(result))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--build", required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--disk-sha256", required=True)
    cli.add_argument("--step", choices=STEPS, required=True)
    cli.add_argument("--attempt", type=int, default=1)
    cfg = cli.parse_args()
    run(cfg.build, cfg.sha256.lower(), cfg.disk_sha256.lower(), cfg.step, cfg.attempt)
