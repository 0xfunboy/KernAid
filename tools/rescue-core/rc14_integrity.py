"""Read-only RC14 chat and P95 handoff. Run under the lab's exclusive lock.

python -B rc14_integrity.py --build H1 --attempt 1 --sha256 USB_SHA256

Only the detached, disposable Integrity.vhdx is accepted. No Windows boot,
repair, approval of a plan or mount on the host. The fixture stays read-only.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import time

from rc12_review import INTEGRITY, consult, position, read_counts, selected
from rc12_trial import orderly_quit
from rc14_review import (CODE, VARS, QEMU, IMG, PINS, LAB, check_regular, digest,
                         event, firmware, guest, require, screenshot, tool)

DISK = Path(r"D:\ailab\KernAid-RC12-Lab\Integrity.vhdx")
DISK_SHA = "0c8eb173ad5d643e1bcb57310a49dca4fe2f75e20207054ce4c9854bb9be3ddf"
USB_SIZE = 128000000000


def detached():
    """Check Hyper-V geometry, then hash the whole file under exclusive read access."""
    check_regular(DISK)
    script = r"""
$ErrorActionPreference='Stop'
$env:PSModulePath="$PSHOME\Modules"
$path='D:\ailab\KernAid-RC12-Lab\Integrity.vhdx'
$d=Get-VHD -Path $path
if ($d.Path -ine $path -or $d.VhdFormat -ne 'VHDX' -or
    $d.VhdType -notin @('Dynamic','Fixed') -or $d.ParentPath -or
    $d.Attached -ne $false -or $d.Size -ne 100GB -or !(Test-VHD -Path $path)) { exit 1 }
$f=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
try { [Console]::WriteLine((Get-FileHash -InputStream $f -Algorithm SHA256).Hash) }
finally { $f.Dispose() }
"""
    proc = subprocess.run([r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                           "-NoProfile", "-NonInteractive", "-Command", script],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=300, creationflags=subprocess.CREATE_NO_WINDOW)
    check_regular(DISK)
    value = proc.stdout.strip().lower()
    require(proc.returncode == 0 and value == DISK_SHA.encode("ascii"),
            "fixture attached, invalid, or changed")
    return value.decode("ascii")


def drives(m, *, confirm_reads=False):
    items = [b for b in m.command("query-block") if "inserted" in b and b["inserted"]["drv"] != "raw"]
    require(len(items) == 2 and {b["device"] for b in items} == {"boot", "fixture"},
            "unexpected block devices")
    for item in items:
        disk = item["device"] == "fixture"
        dev = item["inserted"]
        image = dev["image"]
        expected = DISK if disk else m.work / "removable.qcow2"
        require(dev["ro"] is True and dev["drv"] == ("vhdx" if disk else "qcow2")
                and image["virtual-size"] == (100 << 30 if disk else USB_SIZE)
                and (m.work / image["filename"]).samefile(expected)
                and item.get("io-status", "ok") == "ok", "unexpected disk or access mode")
    stats = [b for b in m.command("query-blockstats") if b.get("device") in ("fixture", "boot")]
    require(len(stats) == 2 and {b["device"] for b in stats} == {"boot", "fixture"},
            "missing or ambiguous QMP counters")
    for block in stats:
        data = block["stats"]
        require(data["wr_bytes"] == data["wr_operations"] == 0 and not any(
            data.get(k, 0) for k in ("failed_wr_operations", "invalid_wr_operations",
                                     "unmap_operations", "failed_unmap_operations",
                                     "invalid_unmap_operations")), "write or discard on read-only medium")
    if confirm_reads:
        return read_counts(m)


def capture_handoff(m, name):
    # Keep both the evidence at the top and the P95 instructions below it.
    for _ in range(5):
        m.key("down")
    screenshot(m, name + "-middle")
    for _ in range(15):
        m.key("down")
    screenshot(m, name + "-end")


def exercise(m):
    event(m, "KERNAID_GUI_READY mode=uefi")
    event(m, "KERNAID_NET state=ready", budget=40)
    require(INTEGRITY == "ripara i file di sistema con sfc e dism", "wrong lab request")
    result = selected(m, "inspect", INTEGRITY)
    observations = re.findall(rb"KERNAID_INTEGRITY_OBSERVED tools=([0-4]) cbs=([01]) dism=([01])\r?\n", result)
    require(len(observations) == 1, "missing or ambiguous integrity result")
    tools, cbs, dism = map(int, observations[0])
    require(tools or cbs or dism, "no Windows servicing evidence")
    capture_handoff(m, "inspect-p95")
    drives(m, confirm_reads=True)
    start = position(m)
    m.key("g")
    event(m, "KERNAID_OFFLINE_ADVICE", start, 10)
    screenshot(m, "inspect-advice")
    start = position(m)
    m.key("ret")
    advice = consult(m, "inspect", start, False)
    capture_handoff(m, "answer-p95")
    reads = drives(m, confirm_reads=True)
    serial = (m.work / "serial.log").read_bytes()
    require(re.findall(rb"KERNAID_OFFLINE_START action=(\S+)", serial) == [b"inspect"]
            and re.findall(rb"KERNAID_OFFLINE_SELECTED index=(\d+)", serial) == [b"1"]
            and serial.count(b"KERNAID_OFFLINE_REPORT") == 1
            and serial.count(b"KERNAID_OFFLINE_REPORT action=inspect apply=0 undo=0") == 1
            and serial.count(b"KERNAID_AI_CONFIRM") == serial.count(b"KERNAID_AI_ANSWER_OK") == 1
            and not re.search(rb"KERNAID_(?:NTFS_MOUNT write=1|OFFLINE_CONFIRM|OFFLINE_NEXT|"
                              rb"OFFLINE_CHAT_PLAN|AI_UNAVAILABLE|LOCAL_GUIDE|SERVICE_RECOVERY_REQUIRED)", serial),
            "unexpected action or consultation")
    return dict(request=INTEGRITY, readable_components=tools, cbs_log=bool(cbs), dism_log=bool(dism),
                repair_attempted=False, advice=advice, read_bytes=reads, written_bytes=dict(boot=0, fixture=0),
                serial_sha256=sha256(serial).hexdigest(),
                handoff_screenshots={p.name: digest(p) for p in (
                    m.work / "inspect-p95-end.png", m.work / "answer-p95-end.png")})


def run(build, usb_pin, attempt):
    require(build == "H1" and 1 <= attempt <= 99 and re.fullmatch("[a-f0-9]{64}", usb_pin),
            "invalid build, attempt or pin")
    check_regular(LAB, folder=True)
    for folder in (LAB / "tmp", LAB / "Prove"):
        folder.mkdir(exist_ok=True)
        check_regular(folder, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(LAB / "tmp")
    master = LAB / build / "KernAid-USB-PRIVATE-RC14-P95-x64.img"
    if not master.exists():
        master = LAB.parent / "KernAid-RC14" / "Laboratorio-PRIVATO" / master.name
    check_regular(master)
    require(all(digest(x) == PINS[x] for x in (QEMU, IMG, CODE, VARS)), "bad lab tools")
    require(digest(master) == usb_pin, "USB changed")
    work = LAB / "Prove" / f"{build}-integrity-{attempt}"
    work.mkdir()
    check_regular(work, folder=True)
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
          "removable.qcow2", str(USB_SIZE)], work)
    usb = work / "removable.qcow2"
    check_regular(usb)
    overlay_pin = digest(usb)
    info = json.loads(tool([IMG, "info", "-f", "qcow2", "--output=json", usb], work))
    require(info["virtual-size"] == USB_SIZE and info["backing-filename-format"] == "raw"
            and Path(info["full-backing-filename"]).samefile(master), "wrong USB parent")
    args = ["-m", "4096", "-machine", "q35,smm=on,i8042=off", *firmware(work),
            "-serial", "file:serial.log", "-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan",
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
            "-device", "usb-kbd", "-drive", f"if=none,id=fixture,format=vhdx,readonly=on,file={DISK}",
            "-device", "virtio-blk-pci,drive=fixture"]
    (work / "serial.log").touch(exist_ok=False)
    before = detached()
    try:
        info = json.loads(tool([IMG, "info", "-f", "vhdx", "--output=json", DISK], work))
        require(info["format"] == "vhdx" and info["virtual-size"] == 100 << 30
                and not info.get("backing-filename") and not info.get("full-backing-filename")
                and not info.get("encrypted"), "unexpected backing disk")
        with guest(work, args, 480) as monitor:
            drives(monitor)
            try:
                proof = exercise(monitor)
                orderly_quit(monitor, proof)
            except Exception:
                if monitor.process.poll() is None:
                    monitor.deadline = time.monotonic() + 6
                    screenshot(monitor, "failure")
                raise
    finally:
        after = detached()
        require(digest(master) == usb_pin and digest(usb) == overlay_pin, "USB or overlay changed")
    result = dict(build=build, attempt=attempt, usb_sha256=usb_pin, overlay_sha256=overlay_pin,
                  before=before, after=after, step="integrity", exercise=proof)
    with (work / "result.json").open("x", encoding="ascii") as output:
        json.dump(result, output, indent=2)
    print("RESCUE INTEGRITY PASS", json.dumps(result))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--build", required=True, choices=["H1"])
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--attempt", type=int, default=1)
    cfg = cli.parse_args()
    run(cfg.build, cfg.sha256.lower(), cfg.attempt)
