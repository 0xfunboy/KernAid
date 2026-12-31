r"""One RC18 service operation on the detached, disposable Work.vhdx in the RC18 lab.

python -B rc18_services.py --build M1 --sha256 USB_SHA --disk-sha256 BEFORE_SHA --step print --attempt 1

Use print, search, undo-search and undo-print with independently checked
disk hashes and service readbacks between passes. A new attempt preserves
earlier evidence. Repairs consult GemRouter, then drop the link before the
local plan. Undo boots without a network adapter. No Windows boot here.
"""
import argparse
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
from rc10_trial import STEPS, verify
from rc12_trial import READ, WRITE, health, event, disconnected, orderly_quit
from rc18_media import LAB, PRIVATE

# Do not rebind the lab of any other imported test controller.
_spec = spec_from_file_location("_rc18_services_reader", Path(__file__).with_name("rc10_readback.py"))
storage = module_from_spec(_spec)
_spec.loader.exec_module(storage)
DISK = LAB / "Work.vhdx"
storage.LAB, storage.ALLOWED = LAB, (DISK.name,)
TAG = "M"


def geometry():
    """Cross-check the pinned copy with the native VHDX reader. No attachment."""
    check_regular(DISK)
    script = r"""
$ErrorActionPreference='Stop'
$env:PSModulePath="$PSHOME\Modules"
$path='D:\ailab\KernAid-RC18-Lab\Work.vhdx'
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


class ServiceMonitor:
    """Keep the original GUI driver, with RC12's event and block guards."""

    def __init__(self, m, service, undo, samples):
        self.monitor, self.samples, self.undo = m, samples, undo
        self.serial = m.work / "serial.log"
        prefix = {"Spooler": "service", "WSearch": "search", "ethernet": "ethernet",
                  "proxy": "proxy"}[service]
        self.plan = prefix + ("-recovery" if undo else "-plan")
        self.action = prefix + ("-undo" if undo else "-apply")
        self.down = self.authorized = None
        self.planning = False
        m.rc12_watch = True

    def __getattr__(self, name):
        return getattr(self.monitor, name)

    def wait_for(self, marker, offset=0):
        budget = 360 if self.authorized is not None else 180
        log, _ = event(self.monitor, marker, offset, budget)
        return log

    def command(self, operation, **args):
        if operation == "set_link":
            require(not self.undo and self.down is None and args == dict(name="lan", up=False),
                    "unexpected link change")
            log = self.serial.read_bytes()
            require(log.count(b"KERNAID_OFFLINE_START action=") == 1
                    and b"KERNAID_OFFLINE_START action=inspect" in log
                    and b"KERNAID_TOOL_PLAN source=gemrouter" in log
                    and b"KERNAID_TOOL_PLAN source=local" not in log
                    # A single service has a single analysis branch. Parallel
                    # specialists are reserved for the joint Ethernet/proxy job.
                    and b"KERNAID_TOOL_DONE id=" in log and b"KERNAID_REVIEW_DONE added=" in log
                    and b"KERNAID_REVIEW_FALLBACK" not in log
                    and b"KERNAID_AI_ANSWER_OK" in log
                    and b"KERNAID_OFFLINE_CHAT_PLAN action=" + self.plan.encode() in log
                    and health(self.monitor, "consultation", self.samples) == 0,
                    "missing live review or premature write")
            self.down = len(log)
        return self.monitor.command(operation, **args)

    def key(self, key):
        # type_line is delegated intact. These keys are GUI actions, not
        # individual letters in the technician's chat message.
        if key in ("p", "u"):
            require(not self.planning and (self.down is None) == self.undo
                    and key == ("u" if self.undo else "p"), "unexpected service plan")
            disconnected(self.serial, self.down)
            require(health(self.monitor, "before-plan", self.samples) == 0, "write before plan")
            self.planning = True
        elif key == "s" and self.planning:
            disconnected(self.serial, self.down)
            log = self.serial.read_bytes()
            plan = self.plan.encode()
            controls = b"apply=0 undo=1" if self.undo else b"apply=1 undo=0"
            starts = re.findall(rb"KERNAID_OFFLINE_START action=(\S+)", log)
            require(self.authorized is None and starts == ([plan] if self.undo else [b"inspect", plan])
                    and READ in log[log.rindex(b"KERNAID_OFFLINE_START action="):]
                    and b"KERNAID_OFFLINE_REPORT action=" + plan + b" " + controls in log
                    and re.findall(rb"KERNAID_OFFLINE_CONFIRM action=(\S+)", log) == [self.action.encode()]
                    and b"KERNAID_NTFS_MOUNT write=1" not in log and b"KA_RC6_WRITER" not in log
                    and health(self.monitor, "before-confirmation", self.samples) == 0,
                    "invalid service ticket or premature write")
            self.authorized = len(log)
        elif key == "s":
            require(not self.undo and self.down is None and b"KERNAID_AI_CONFIRM" in self.serial.read_bytes(),
                    "unexpected consultation")
        return self.monitor.key(key)

    def finish(self, proof):
        disconnected(self.serial, self.down)
        log = self.serial.read_bytes()
        require(self.authorized is not None and log.count(b"KERNAID_NTFS_MOUNT write=1") == 1
                and log.count(b"KA_RC6_WRITER") == 1, "wrong local write count")
        result = log[self.authorized:]
        marker = ("KERNAID_" + self.action.replace("-", "_").upper() + "_OK").encode()
        require(result.count(WRITE) == result.count(marker) == 1
                and 0 <= result.find(READ) < result.index(WRITE) < result.rfind(READ) < result.index(marker)
                and b"KERNAID_OFFLINE_REPORT action=" + self.action.encode() + b" apply=0 undo=0" in result
                and health(self.monitor, "after-verification", self.samples) == proof["written_bytes"] > 0,
                "service change was not verified after reopening")
        proof.update(reviewed=b"KERNAID_REVIEW_DONE added=" in log, verified_action=self.action,
                     serial_sha256=sha256(log).hexdigest())


def run(build, usb_pin, disk_pin, step, attempt):
    require(re.fullmatch(TAG + r"[1-9][0-9]?", build) and 1 <= attempt <= 99 and step in STEPS,
            "invalid trial pass")
    require(all(re.fullmatch("[a-f0-9]{64}", s) for s in (usb_pin, disk_pin)), "bad pins")
    require(DISK == Path(r"D:\ailab\KernAid-RC18-Lab\Work.vhdx")
            and LAB == DISK.parent == storage.LAB and storage.ALLOWED == ("Work.vhdx",)
            and PRIVATE == "KernAid-USB-PRIVATE-RC18-P97-x64.img", "wrong trial")
    check_regular(LAB, folder=True)
    temporary = LAB / "tmp"
    temporary.mkdir(exist_ok=True)
    check_regular(temporary, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(temporary)
    master = LAB / build / PRIVATE
    if not master.exists() and build == "M3":
        master = LAB.parent / "KernAid-RC18" / "Laboratorio-PRIVATO" / PRIVATE
    check_regular(master)
    require(all(digest(x) == PINS[x] for x in (QEMU, IMG, CODE, VARS)), "bad lab tools")
    require(master.stat().st_size == 1 << 30 and digest(master) == usb_pin, "USB changed")
    parent = LAB / "Prove"
    parent.mkdir(exist_ok=True)
    check_regular(parent, folder=True)
    work = parent / f"{build}-{step}-{attempt}"
    work.mkdir()
    check_regular(work, folder=True)
    service, undo = STEPS[step]
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
          "removable.qcow2", "128000000000"], work)
    network = ["-nic", "none"] if undo else [
        "-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan"]
    args = ["-m", "4096", "-machine", "q35,smm=on,i8042=off", *firmware(work),
            "-serial", "file:serial.log", *network,
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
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
        with guest(work, args, 800) as m:
            monitor = m
            try:
                verify(m, DISK)
                monitor_guard = ServiceMonitor(m, service, undo, samples)
                proof = exercise(monitor_guard, undo, service, installed=True)
                monitor_guard.finish(proof)
                require(proof["gemrouter"] == proof["saw_link_down"] == (not undo)
                        and proof["reviewed"] == (not undo) and proof["no_virtual_nic"] == undo
                        and bool(proof["observations"]) == (not undo),
                        "missing live observations or unexpected connectivity")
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
