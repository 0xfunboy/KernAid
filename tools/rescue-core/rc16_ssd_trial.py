"""Offline RC16 SSD read trial. UEFI, one pinned Rescue USB and a new sparse disk.

    python -B rc16_ssd_trial.py --attempt 1 --bus sata
    python -B rc16_ssd_trial.py --attempt 1 --bus nvme
    python -B rc16_ssd_trial.py --attempt 1 --bus nvme-critical

F6 → S → 1 selects the synthetic disk before the USB. Only the SATA fixture
can prove sampling. The pinned QEMU's NVMe has ambiguous SMART (zero reported
spare and threshold), or an injected fault. Both must refuse all sampling.
Inspect the local screenshots alongside the receipt to confirm the GUI reason.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import time

from rc12_trial import (CODE, VARS, QEMU, IMG, PINS, check_regular, digest, event,
                        firmware, guest, orderly_quit, require, screenshot, tool)

LAB = Path("D:/ailab/KernAid-RC16-Lab")
MEDIA = "KernAid-USB-PRIVATE-RC16-P97-x64.img"
PIN = "30a7dd3099a182359e243e03ab6160300bf011288d8d539b1e4b28516b78beab"
KEYLESS_PIN = "62e38afa42a0d483740470b426557169d3b743fd0058c97ac2b55f8d3a38ddec"
BUILD, OUTPUT = "K2", "KernAid-RC16"
SSD_SIZE = 256 << 20
USB_SIZE = 128000000000
COUNT = 64
CHUNK = 64 << 10
DRIVES = {"boot": ("usb.qcow2", USB_SIZE), "ssd": ("ssd.qcow2", SSD_SIZE)}


def counters(m):
    drives = {v["device"]: v for v in m.command("query-block")
              if v.get("inserted", {}).get("drv") != "raw" and "inserted" in v}
    require(drives.keys() == DRIVES.keys(), "unexpected drives")
    values = {}
    for row in m.command("query-blockstats"):
        name = row.get("device")
        if name not in DRIVES:
            continue
        path, size = DRIVES[name]
        device = drives[name]["inserted"]
        require(device["drv"] == "qcow2" and device["image"]["virtual-size"] == size
                and (m.work / device["image"]["filename"]).samefile(m.work / path)
                and (name != "boot" or device["ro"]), "wrong disk mapping")
        stats = row["stats"]
        keys = ("rd_operations", "rd_bytes", "wr_operations", "wr_bytes", "unmap_operations",
                "failed_rd_operations", "failed_wr_operations", "invalid_wr_operations",
                "invalid_rd_operations", "failed_unmap_operations", "invalid_unmap_operations")
        require(all(type(stats.get(key)) is int and stats[key] >= 0 for key in keys),
                "missing counters")
        values[name] = {key: stats[key] for key in keys}
        require(not any(stats[key] for key in keys[2:]), "I/O error, discard or write")
    require(values.keys() == DRIVES.keys(), "missing I/O counters")
    return values


def verify_offsets(work):
    trace = work / "reads.log"
    require(trace.stat().st_size <= 32768, "oversize read trace")
    lines = trace.read_bytes().splitlines()
    require(len(lines) == COUNT, "incomplete read trace")
    backends, offsets = set(), []
    for i, line in enumerate(lines):
        row = re.fullmatch(rb"blk_co_preadv blk (\S+) bs (\S+) offset (\d+) bytes (\d+) flags 0x0", line)
        require(row is not None, "malformed read trace")
        backends.add(row.group(1, 2))
        offset = int(row[3])
        require(int(row[4]) == CHUNK and offset % 4096 == 0
                and (not offsets or offset >= offsets[-1] + CHUNK)
                and 0 <= (SSD_SIZE - CHUNK) * i - offset * (COUNT - 1) < 4096 * (COUNT - 1),
                "overlap, alignment or distribution error")
        offsets.append(offset)
    require(len(backends) == 1 and offsets[0] == 0 and offsets[-1] + CHUNK == SSD_SIZE,
            "unexpected backend or SSD bounds")
    return dict(count=COUNT, chunk=CHUNK, first=offsets[0], last_byte=offsets[-1] + CHUNK - 1,
                trace_sha256=digest(trace))


def trial(m, proof):
    def perform(key, marker):
        cursor = (m.work / "serial.log").stat().st_size
        m.key(key)
        return event(m, marker, cursor, 30)[0]

    event(m, "KERNAID_GUI_READY mode=uefi", budget=110)
    counters(m)
    perform("f6", "KERNAID_GUI_HARDWARE_READY")
    screenshot(m, "hardware")
    choices = perform("s", "KERNAID_GUI_SSD_CHOICES")
    screenshot(m, "selection")
    require(re.search(rb"KERNAID_GUI_SSD_CHOICES count=2\r?\n", choices),
            "expected one SSD plus the boot disk")
    before = proof["before"] = counters(m)
    require(before["ssd"]["rd_bytes"] > 0, "missing initial SSD inventory")
    m.command("trace-event-set-state", name="blk_co_preadv", enable=True)
    start = time.monotonic()
    perform("1", "KERNAID_GUI_SSD_RESULT")
    proof["elapsed_ms"] = round(1000 * (time.monotonic() - start))
    screenshot(m, "result")
    after = proof["after"] = counters(m)
    m.command("trace-event-set-state", name="blk_co_preadv", enable=False)
    proof["result_sha256"] = digest(m.work / "result.png")
    proof["read_operations"] = after["ssd"]["rd_operations"] - before["ssd"]["rd_operations"]
    proof["read_bytes"] = after["ssd"]["rd_bytes"] - before["ssd"]["rd_bytes"]
    proof["usb_reads"] = after["boot"]["rd_bytes"] - before["boot"]["rd_bytes"]
    serial = (m.work / "serial.log").read_bytes()
    require(len(serial) <= 2 << 20 and serial.count(b"KERNAID_GUI_SSD_RESULT") == 1
            and not re.search(rb"KERNAID_(?:NET state=ready|AI_CONFIRM|OFFLINE_START|NTFS_MOUNT)", serial),
            "unexpected operation")
    proof["serial_sha256"] = sha256(serial).hexdigest()


def run(bus, attempt, keyless=False):
    require(bus in ("sata", "nvme", "nvme-critical") and 1 <= attempt <= 99,
            "invalid SSD trial")
    media = MEDIA.replace("PRIVATE-", "") if keyless else MEDIA
    expected = KEYLESS_PIN if keyless else PIN
    folder = "Senza-chiave" if keyless else "Laboratorio-PRIVATO"
    master = LAB / (BUILD + "key" if keyless else BUILD) / media
    if not master.exists():
        master = LAB.parent / OUTPUT / folder / media
    check_regular(master)
    check_regular(LAB / "Prove", folder=True)
    require(all(digest(x) == PINS[x] for x in (QEMU, IMG, CODE, VARS)), "bad lab tools")
    require(digest(master) == expected, "USB changed")
    work = LAB / "Prove" / (f"SSD-{bus}-{attempt}" + ("-keyless" if keyless else ""))
    work.mkdir()
    check_regular(work, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(work)
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
          "usb.qcow2", str(USB_SIZE)], work)
    tool([IMG, "create", "-q", "-f", "qcow2", "ssd.qcow2", str(SSD_SIZE)], work)
    pins = {}
    for role, (path, size) in DRIVES.items():
        check_regular(work / path)
        info = json.loads(tool([IMG, "info", "-f", "qcow2", "--output=json", path], work))
        require(info["virtual-size"] == size and info["format"] == "qcow2"
                and info["actual-size"] < 1 << 20, "unexpected size")
        if role == "boot":
            require(info["backing-filename-format"] == "raw"
                    and Path(info["full-backing-filename"]).samefile(master), "wrong USB parent")
        else:
            require("backing-filename" not in info, "expected a blank disk")
        pins[path] = digest(work / path)
    device = ("ide-hd,drive=ssd,bus=ide.0,rotation_rate=1,serial=KA-TEST-SSD"
              if bus == "sata" else "nvme,drive=ssd,serial=KA-TEST-NVME")
    if bus == "nvme-critical":
        device += ",smart_critical_warning=4"
    args = ["-m", "2048", "-machine", "q35,smm=on,i8042=off", *firmware(work),
            "-serial", "file:serial.log", "-nic", "none", "-D", "reads.log",
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=usb.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
            "-device", "usb-kbd", "-drive", "if=none,id=ssd,format=qcow2,file=ssd.qcow2",
            "-device", device]
    proof = dict(bus=bus, index=1, usb_sha256=expected, fixture_size=SSD_SIZE,
                 offline=True, samples_verified=False, refusal_observed=False)
    (work / "serial.log").touch(exist_ok=False)
    try:
        with guest(work, args, 165) as monitor:
            try:
                trial(monitor, proof)
            except Exception:
                if monitor.process.poll() is None:
                    monitor.deadline = time.monotonic() + 6
                    screenshot(monitor, "failure")
                raise
            orderly_quit(monitor, proof)
        require(proof["usb_reads"] == 0, "unexpected USB reads")
        if bus == "sata":
            require(proof["read_operations"] == COUNT and proof["read_bytes"] == COUNT * CHUNK,
                    "no complete SSD sample")
            proof["offsets"] = verify_offsets(work)
            proof["samples_verified"] = True
        else:
            require(proof["read_operations"] == proof["read_bytes"] == 0
                    and (work / "reads.log").stat().st_size == 0, "unexpected NVMe sample")
            proof["refusal_observed"] = True
    finally:
        require(digest(master) == expected and all(digest(work / path) == pin
                for path, pin in pins.items()), "image changed")
        proof["unchanged"] = True
        with (work / "result.json").open("x", encoding="ascii") as output:
            json.dump(proof, output, indent=2)
    print("SSD trial passed", bus, proof["read_operations"], proof["read_bytes"])


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--bus", choices=("sata", "nvme", "nvme-critical"), required=True)
    cli.add_argument("--attempt", type=int, required=True)
    cli.add_argument("--keyless", action="store_true")
    opts = cli.parse_args()
    run(opts.bus, opts.attempt, opts.keyless)


if __name__ == "__main__":
    main()
