r"""One RC19 combined-incident step on the detached, disposable Work.vhdx in the RC19 lab.

python -B rc19_trial.py --build N1 --sha256 USB_SHA --disk-sha256 BEFORE_SHA --step print --attempt 1

Use print, search, repair, undo, undo-search and undo-print with independently checked
disk hashes and service readbacks between passes. A new attempt preserves
earlier evidence. Repairs consult GemRouter, then drop the link before the
local plan. Undo boots without a network adapter. No Windows boot here.
"""
import argparse
from contextlib import nullcontext
from hashlib import file_digest, sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import subprocess
import time

from rc9_trial import (CODE, VARS, QEMU, IMG, PINS, check_regular, require, digest, tool,
                       guest, firmware, exercise, screenshot, compact_captures)
from rc10_trial import STEPS as SERVICES, verify
from rc12_trial import (READ, WRITE, DIRECT, ISSUES, health, event, inspect, orderly_quit,
                        local_step, exercise as undo_network, base)
from rc18_services import ServiceMonitor
from rc19_air import station
from rc19_media import LAB, PRIVATE

# Do not rebind the lab of any other imported test controller.
_spec = spec_from_file_location("_rc19_trial_reader", Path(__file__).with_name("rc10_readback.py"))
storage = module_from_spec(_spec)
_spec.loader.exec_module(storage)
DISK = LAB / "Work.vhdx"
storage.LAB, storage.ALLOWED = LAB, (DISK.name,)
TAG = "N"
STEPS = {**SERVICES, "repair": (None, False), "undo": (None, True)}
SCOPES = {"print": ("1", ("service",)), "search": ("2", ("search",)),
          "repair": ("3", ("ethernet", "proxy"))}
REQUEST = "ripara la stampa la ricerca di windows la rete e windows update"


def geometry():
    """Cross-check the pinned copy with the native VHDX reader. No attachment."""
    check_regular(DISK)
    script = r"""
$ErrorActionPreference='Stop'
$env:PSModulePath="$PSHOME\Modules"
$path='D:\ailab\KernAid-RC19-Lab\Work.vhdx'
$d=Get-VHD -Path $path
if ($d.Path -ine $path -or $d.VhdFormat -ne 'VHDX' -or $d.VhdType -ne 'Dynamic' -or
    $d.ParentPath -or $d.Attached -or $d.Size -ne 100GB -or $d.BlockSize -ne 32MB -or
    ($null -ne $d.LogicalSectorSize -and $d.LogicalSectorSize -ne 512) -or
    !(Test-VHD -Path $path)) { exit 1 }
[Console]::WriteLine(('{0},{1}' -f $d.BlockSize,[int]$d.LogicalSectorSize))
"""
    shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
    values = result.stdout.strip()
    require(result.returncode == 0 and values in (b"33554432,512", b"33554432,0"),
            "expected a detached, healthy 32 MiB VHDX with 512-byte logical sectors")
    return dict(block_bytes=32 << 20, logical_sector_bytes=int(values.split(b",")[1]) or None)


def detached_digest(expected=None):
    """Pin the complete VHDX and check both GPTs through an exclusive handle."""
    check_regular(DISK)
    require(8 << 30 < DISK.stat().st_size < 100 << 30, "expected a full lab copy")
    with storage.detached(DISK) as stream:
        pin = file_digest(stream, "sha256").hexdigest()
        require(expected is None or pin == expected, "Windows copy changed")
        with storage.vhdx(storage.reader(), stream) as read:
            storage.windows_partition(read)
        return pin


def review(m, plan, radio, samples):
    serial = m.work / "serial.log"
    start = serial.stat().st_size
    m.key("g")
    event(m, "KERNAID_OFFLINE_ADVICE", start, 8)
    screenshot(m, "question")
    m.key("ret")
    event(m, "KERNAID_AI_CONFIRM", start, 8)
    screenshot(m, "preview")
    m.key("s")
    consultation, _ = event(m, "KERNAID_OFFLINE_CHAT_PLAN action=" + plan, start, 220)
    require(b"KERNAID_AI_ANSWER_OK" in consultation and b"KERNAID_REVIEW_DONE added=" in consultation
            and b"KERNAID_REVIEW_FALLBACK" not in consultation
            and (plan != "ethernet-plan" or b"KERNAID_SPECIALISTS_OK" in consultation)
            and b"KERNAID_TOOL_PLAN source=gemrouter" in consultation
            and b"KERNAID_TOOL_DONE id=" in consultation and b"KERNAID_TOOL_PLAN source=local" not in consultation
            and b"KERNAID_OFFLINE_START" not in consultation and health(m, "live", samples) == 0,
            "live specialists, plan or tool evidence missing")
    screenshot(m, "advice")
    down = radio.cut(m)
    screenshot(m, "offline")
    return down


def mixed(m, step, radio, samples):
    number, operations = SCOPES[step]
    serial = m.work / "serial.log"
    radio.connect(m)
    start = serial.stat().st_size
    m.key("f3")
    event(m, "KERNAID_AI_PREVIEW", start, 8)
    for key in REQUEST:
        m.key(key)
    screenshot(m, "request")
    m.key("ret")
    menu, _ = event(m, "KERNAID_OFFLINE_TARGETS count=", start, 12)
    require(re.search(rb"KERNAID_OFFLINE_TARGETS count=3\r?\n", menu)
            and b"KERNAID_AI_CONFIRM" not in menu, "unexpected volume layout or intent")
    screenshot(m, "volumes")
    start = serial.stat().st_size
    m.key("2")
    event(m, "KERNAID_OFFLINE_SELECTED index=1", start, 12)
    _, start = event(m, "KERNAID_WORKLIST_READY index=1", start, 12)
    screenshot(m, "worklist")
    m.key(number)
    event(m, "KERNAID_WORKLIST_SCOPE number=" + number, start, 12)
    plan = operations[0] + "-plan"
    if step == "repair":
        inspect(m, start, set(ISSUES), next_plan=plan)
    else:
        report, end = event(m, "KERNAID_OFFLINE_REPORT action=inspect ", start)
        require(b"action=inspect apply=0 undo=0" in report and b"KERNAID_OFFLINE_INSPECT_OK" in report
                and READ in report, "incomplete service inspection")
        event(m, "KERNAID_OFFLINE_NEXT action=" + plan, end, 8)
    screenshot(m, "diagnosis")
    require(base.writes(m) == 0, "write during diagnosis")
    down = review(m, plan, radio, samples)
    written, sequence, actions = 0, ["inspect"], []
    for index, kind in enumerate(operations):
        written, plan, action = local_step(m, kind, False, down, written, index, samples, radio=radio)
        sequence.extend([plan, action])
        if step == "repair":
            sequence.append("inspect")
        actions.append(action)
    start = serial.stat().st_size
    m.key("l")
    event(m, "KERNAID_WORKLIST_READY index=1", start, 12)
    screenshot(m, "worklist-verified")
    log = serial.read_bytes()
    require(re.findall(rb"KERNAID_OFFLINE_START action=(\S+)", log) == [s.encode() for s in sequence]
            and re.findall(rb"KERNAID_OFFLINE_CONFIRM action=(\S+)", log) == [a.encode() for a in actions]
            and re.findall(rb"KERNAID_WORKLIST_CHANGE action=(\S+)", log) == [a.encode() for a in actions]
            and log.count(b"KERNAID_NTFS_MOUNT write=1") == log.count(WRITE) == len(actions)
            and log.count(DIRECT) == int(step == "repair")
            and log.count(b"KERNAID_AI_CONFIRM") == log.count(b"KERNAID_AI_ANSWER_OK") == 1
            and health(m, "list", samples) == written, "unexpected operation sequence")
    return dict(local_chat=REQUEST, scope=number, radio=radio.proof(m), gemrouter=True, no_virtual_nic=False,
                saw_link_down=down is not None, written_bytes=written, rechecked=actions,
                direct_confirmed=DIRECT in log, specialists=b"KERNAID_SPECIALISTS_OK" in log,
                serial_sha256=sha256(log).hexdigest(),
                observations=[i.decode() for i in re.findall(rb"KERNAID_TOOL_DONE id=([a-z0-9_-]+)", log)])


def scenario(m, step, radio, samples):
    m.rc12_watch = True
    service, undo = STEPS[step]
    if not undo:
        return mixed(m, step, radio, samples)
    if service is None:
        return undo_network(m, step, samples)
    guard = ServiceMonitor(m, service, True, samples)
    proof = exercise(guard, True, service, installed=True)
    guard.finish(proof)
    require(proof["no_virtual_nic"] and not proof["gemrouter"] and not proof["observations"],
            "unexpected connectivity during service rollback")
    return proof


def run(build, usb_pin, disk_pin, step, attempt):
    require(re.fullmatch(TAG + r"[1-9][0-9]?", build) and 1 <= attempt <= 99 and step in STEPS,
            "invalid trial pass")
    require(all(re.fullmatch("[a-f0-9]{64}", s) for s in (usb_pin, disk_pin)), "bad pins")
    require(DISK == Path(r"D:\ailab\KernAid-RC19-Lab\Work.vhdx")
            and LAB == DISK.parent == storage.LAB and storage.ALLOWED == ("Work.vhdx",)
            and PRIVATE == "KernAid-USB-PRIVATE-RC19-P97-x64.img", "wrong trial")
    check_regular(LAB, folder=True)
    # A technician can stop a queued series at a pass boundary without
    # ever stopping a running guest or abandoning a disk write.
    require(not (LAB / "Prove" / "PAUSE").exists(), "lab paused between runs")
    temporary = LAB / "tmp"
    temporary.mkdir(exist_ok=True)
    check_regular(temporary, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(temporary)
    master = LAB / build / PRIVATE
    if not master.exists() and build == "N2":
        master = LAB.parent / "KernAid-RC19" / "Laboratorio-PRIVATO" / PRIVATE
    check_regular(master)
    require(all(digest(x) == PINS[x] for x in (QEMU, IMG, CODE, VARS)), "bad lab tools")
    require(master.stat().st_size == 1 << 30 and digest(master) == usb_pin, "USB changed")
    parent = LAB / "Prove"
    parent.mkdir(exist_ok=True)
    check_regular(parent, folder=True)
    work = parent / f"{build}-{step}-{attempt}"
    work.mkdir()
    check_regular(work, folder=True)
    _, undo = STEPS[step]
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
          "removable.qcow2", "128000000000"], work)
    boot = ["-machine", "q35,smm=on,i8042=off", *firmware(work), "-nic", "none"] if undo else [
        "-machine", "q35,i8042=off", "-vga", "std"]
    args = ["-m", "3000", *boot, "-serial", "file:serial.log",
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,removable=on" + (",bootindex=1" if undo else ""),
            "-device", "usb-kbd", "-drive", f"if=none,id=fixture,format=vhdx,rerror=stop,werror=stop,file={DISK}",
            "-device", "virtio-blk-pci,drive=fixture"]
    (work / "serial.log").touch(exist_ok=False)
    detached_digest(disk_pin)
    layout = geometry()
    info = json.loads(tool([IMG, "info", "-f", "vhdx", "--output=json", DISK], work))
    require(info["format"] == "vhdx" and info["virtual-size"] == 100 << 30
            and not info.get("backing-filename") and not info.get("full-backing-filename")
            and not info.get("encrypted") and not info.get("dirty-flag")
            and info.get("cluster-size", 32 << 20) == 32 << 20, "unexpected backing disk")
    samples, shutdown = [], dict(quit_acknowledged=False, orderly=False, exit_code=None)
    monitor = None
    try:
        connection = nullcontext() if undo else station(master, usb_pin, work, args, sae=step == "search")
        with connection as radio, guest(work, args, 920) as m:
            monitor = m
            try:
                verify(m, DISK)
                proof = scenario(m, step, radio, samples)
            except Exception:
                if m.process.poll() is None:
                    m.deadline = time.monotonic() + 10
                    try:
                        health(m, "failure", samples)
                    except Exception:
                        pass  # Keep the original error and partial backend sample.
                    if m.process.poll() is None:
                        m.deadline = time.monotonic() + 6
                        screenshot(m, "failure")
                raise
            finally:
                orderly_quit(m, shutdown)
    finally:
        if monitor is not None:
            shutdown["exit_code"] = monitor.process.poll()
        with (work / "io.json").open("x", encoding="ascii") as f:
            json.dump(dict(geometry=layout, samples=samples, shutdown=shutdown), f, indent=2)
    require(shutdown["orderly"] and shutdown["exit_code"] == 0, "unclean QEMU exit")
    require(digest(master) == usb_pin, "USB changed")
    compact_captures(work)
    result = dict(build=build, attempt=attempt, usb_sha256=usb_pin, before=disk_pin,
                  after=detached_digest(), step=step, exercise=proof, io_samples=samples,
                  shutdown=shutdown, geometry=layout)
    require(result["before"] != result["after"] and geometry() == layout,
            "guest writes not persisted or unexpected VHDX geometry")
    with (work / "result.json").open("x", encoding="ascii") as f:
        json.dump(result, f, indent=2)
    print("RESCUE PASS", json.dumps(result))


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--build", required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--disk-sha256", required=True)
    cli.add_argument("--step", choices=STEPS, required=True)
    cli.add_argument("--attempt", type=int, default=1)
    cfg = cli.parse_args()
    run(cfg.build, cfg.sha256.lower(), cfg.disk_sha256.lower(), cfg.step, cfg.attempt)


if __name__ == "__main__":
    main()
