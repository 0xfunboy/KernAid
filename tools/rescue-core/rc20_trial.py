r"""One full incident in one RC20 guest. Only the detached, disposable lab Work.vhdx.

python -B rc20_trial.py --build O1 --sha256 USB_SHA --disk-sha256 BEFORE_SHA --step apply --attempt 1
Add --rc21-lab only for the fresh Windows installation with --build O3 or O4.

Use --rc22-lab for the independent RC22 copy only. --interrupt-after N stops
that guest after N verified operations. --prefix N limits undo to N leading
repairs and must agree with the recovery plan built from disk.

For the RC23 copy use --rc23-lab. To interrupt WinHTTP after the second
sector use --step apply --interrupt-after 4 --pending-write --cut-sector 2.
The pending transaction requires explicit readback before --recover-from.

For the fresh Windows installation use --rc24-lab --build R2. Only full
apply, undo and reapply are eligible, using the published RC23 USB.

Use undo, then apply --attempt 2 with independently checked full disk pins and
a readback between passes. One local choice starts all four operations.
Wi-Fi is for consultation only. Restoration uses UEFI with no virtual NIC.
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
                       guest, firmware, screenshot, compact_captures)
from rc10_trial import verify
from rc12_review import position
from rc12_trial import READ, WRITE, DIRECT, health, event, orderly_quit
from rc19_air import station, STATE, REMOTE
from rc20_media import LAB, PRIVATE
import rc20_bench as bench

# Do not rebind the lab of any other imported test controller.
_spec = spec_from_file_location("_rc20_trial_reader", Path(__file__).with_name("rc10_readback.py"))
storage = module_from_spec(_spec)
_spec.loader.exec_module(storage)
DISK = LAB / "Work.vhdx"
storage.LAB, storage.ALLOWED = LAB, (DISK.name,)
STEPS = ("apply", "undo")
REQUEST = "ripara la stampa la ricerca di windows la rete e windows update"
ORDER = ("service", "search", "ethernet", "proxy")


def select_rc21():
    """CLI startup only. The VHDX reader belongs to this controller alone."""
    global LAB, DISK
    LAB = storage.LAB = bench.RC21
    DISK = LAB / "Work.vhdx"


def select_rc22():
    """Only the disposable power-cut bench is eligible for interruption."""
    global LAB, DISK
    LAB = storage.LAB = bench.RC22
    DISK = LAB / "Work.vhdx"


def select_rc23():
    """Only the disposable RC23 copy may exercise network sector cuts."""
    global LAB, DISK
    LAB = storage.LAB = bench.RC23
    DISK = LAB / "Work.vhdx"


def select_rc24():
    """Fresh, independent installation for the complete batch sequence."""
    global LAB, DISK
    LAB = storage.LAB = bench.RC24
    DISK = LAB / "Work.vhdx"


def geometry():
    """Cross-check the pinned copy with the native VHDX reader. No attachment."""
    require(LAB in (bench.RC20, bench.RC21, bench.RC22, bench.RC23, bench.RC24)
            and DISK == LAB / "Work.vhdx", "wrong lab disk")
    check_regular(DISK)
    script = r"""
$ErrorActionPreference='Stop'
$env:PSModulePath="$PSHOME\Modules"
$path='D:\ailab\KernAid-RC20-Lab\Work.vhdx'
$d=Get-VHD -Path $path
if ($d.Path -ine $path -or $d.VhdFormat -ne 'VHDX' -or $d.VhdType -ne 'Dynamic' -or
    $d.ParentPath -or $d.Attached -or $d.Size -ne 100GB -or $d.BlockSize -ne 32MB -or
    ($null -ne $d.LogicalSectorSize -and $d.LogicalSectorSize -ne 512) -or
    !(Test-VHD -Path $path)) { exit 1 }
[Console]::WriteLine(('{0},{1}' -f $d.BlockSize,[int]$d.LogicalSectorSize))
"""
    script = script.replace(str(bench.RC20), str(LAB))
    shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
    values = result.stdout.strip()
    require(result.returncode == 0 and values == b"33554432,512",
            "expected a detached, healthy 32 MiB VHDX with 512-byte logical sectors")
    return dict(block_bytes=32 << 20, logical_sector_bytes=int(values.split(b",")[1]))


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


class Approval:
    """From the local confirm screen onward permit a single S and no further input."""

    def __init__(self, m):
        self.approvals = self.late_inputs = 0
        self.original = m.command
        m.command = self.command

    def command(self, operation, **args):
        if operation in ("input-send-event", "send-key"):
            if self.approvals:
                self.late_inputs += 1
            require(not self.approvals and operation == "send-key"
                    and args.get("keys") == [{"type": "qcode", "data": "s"}], "unexpected batch input")
            self.approvals += 1
        else:
            require(operation in ("query-status", "query-block", "query-blockstats", "screendump", "quit"),
                    "unexpected QMP operation after local confirmation")
        return self.original(operation, **args)


def transcript(m):
    serial = m.work / "serial.log"
    check_regular(serial)
    with serial.open("rb") as stream:
        raw = stream.read((2 << 20) + 1)
    require(len(raw) <= 2 << 20, "oversize serial transcript")
    return raw


def milestone(m, expected, cursor, seconds):
    """Match the next complete batch line. A failure is an immediate stop."""
    chunk, end = event(m, "KERNAID_BATCH_", cursor, seconds)
    require(chunk.splitlines()[-1] == b"KERNAID_BATCH_" + expected.encode("ascii"),
            "unexpected batch transition before " + expected)
    return chunk, end


def isolated(m, radio):
    if radio is not None:
        return radio.proof(m)
    log = transcript(m)
    states = STATE.findall(log)
    require(states and all(s == b"no-device" for s in states)
            and not REMOTE.search(log) and b"KERNAID_WIFI_" not in log
            and b"LAB_WLAN_" not in log, "unexpected connectivity during offline undo")


def pending(m):
    log = transcript(m)
    forbidden = (DIRECT, b"KERNAID_NTFS_MOUNT write=1", b"KA_RC6_WRITER", b"KERNAID_OFFLINE_CONFIRM",
                 b"KERNAID_BATCH_AUTHORIZED", b"KERNAID_BATCH_STEP", b"KERNAID_BATCH_FAILED")
    require(all(marker not in log for marker in forbidden), "unexpected activity before local authorization")
    return log


def review(m, radio, samples):
    start = position(m)
    m.key("g")
    event(m, "KERNAID_OFFLINE_ADVICE", start, 12)
    screenshot(m, "question")
    m.key("ret")
    event(m, "KERNAID_AI_CONFIRM", start, 12)
    screenshot(m, "preview")
    m.key("s")
    consultation, _ = event(m, "KERNAID_OFFLINE_CHAT_PLAN action=batch-plan", start, 240)
    require(0 <= consultation.find(b"KERNAID_TOOL_PLAN source=gemrouter")
            < consultation.find(b"KERNAID_TOOL_DONE id=") < consultation.find(b"KERNAID_AI_ANSWER_OK")
            and b"KERNAID_TOOL_PLAN source=local" not in consultation
            and health(m, "live", samples) == 0, "missing GemRouter evidence or premature write")
    pending(m)
    screenshot(m, "advice")
    radio.cut(m)
    screenshot(m, "offline")
    m.key("p")


def preflight(m, undo, radio, samples, prefix=4):
    if undo:
        event(m, "KERNAID_GUI_READY mode=uefi")
        event(m, "KERNAID_NET state=no-device", budget=40)
        isolated(m, radio)
    else:
        radio.connect(m)
    screenshot(m, "dashboard")
    start = position(m)
    m.key("f3")
    event(m, "KERNAID_AI_PREVIEW", start, 12)
    for key in REQUEST:
        m.key(key)
    screenshot(m, "request")
    m.key("ret")
    menu, end = event(m, "KERNAID_OFFLINE_TARGETS count=", start, 12)
    require(re.search(rb"KERNAID_OFFLINE_TARGETS count=3\r?\n", menu)
            and b"KERNAID_AI_CONFIRM" not in menu, "unexpected volume layout or intent")
    screenshot(m, "volumes")
    m.key("2")
    _, end = event(m, "KERNAID_OFFLINE_SELECTED index=1", end, 12)
    _, end = event(m, "KERNAID_WORKLIST_READY index=1", end, 12)
    screenshot(m, "worklist")
    suffix = f" undo={int(undo)} count=4"
    m.key("u" if undo else "a")
    _, end = milestone(m, "PREFLIGHT" + suffix, end, 20)
    suffix = f" undo={int(undo)} count={prefix}"
    plan, end = milestone(m, "READY" + suffix, end, 350)
    require(READ in plan, "missing read-only preflight")
    pending(m)
    screenshot(m, "preflight")
    if not undo:
        review(m, radio, samples)
    milestone(m, "CONFIRM" + suffix, end, 20)
    screenshot(m, "confirmation")
    for _ in range(32):
        m.key("down")
    screenshot(m, "confirmation-end")
    isolated(m, radio)
    before = pending(m)
    require(before.count(b"KERNAID_BATCH_CONFIRM") == 1
            and before.count(b"KERNAID_AI_CONFIRM") == before.count(b"KERNAID_AI_ANSWER_OK") == int(not undo)
            and health(m, "before-confirmation", samples) == 0, "unconfirmed plan or premature I/O")
    return suffix, len(before)


def observe(m, actions, cursor, suffix, radio, samples):
    """Observe the automatic run. Capture counters immediately at each receipt."""
    deadline = min(m.deadline, time.monotonic() + 900)
    before = samples[-1]["fixture"]
    _, cursor = milestone(m, "AUTHORIZED" + suffix, cursor, 30)
    reports = []
    for action in actions:
        _, cursor = milestone(m, "STEP action=" + action, cursor, deadline - time.monotonic())
        report, cursor = milestone(m, "VERIFIED action=" + action, cursor, deadline - time.monotonic())
        health(m, action + "-after", samples)
        reports.append((samples[-1]["fixture"], report))
        isolated(m, radio)
    milestone(m, "DONE" + suffix, cursor, deadline - time.monotonic())
    screenshot(m, "verified")
    written = health(m, "verified", samples)
    # Validate after DONE rather than interrupt a subsequent transaction
    # because a receipt or a sample taken asynchronously was incomplete.
    for after, report in reports:
        require(report.count(WRITE) == 1 and report.count(b"KA_RC6_WRITER") == 1
                and 0 <= report.find(READ) < report.index(b"KA_RC6_WRITER")
                < report.index(WRITE) < report.rfind(READ),
                "missing read-only verification")
        require(all(after[key] > before[key] for key in ("rd_bytes", "wr_bytes", "flush_operations")),
                "expected reads, persisted changes and flush per action")
        before = after
    require(before["wr_bytes"] == written, "write after last action")
    return written


def scenario(m, step, radio, samples, *, prefix, cut, pending_write, shutdown, cut_sector=0):
    m.rc12_watch = True
    undo = step == "undo"
    require(undo == (radio is None), "unexpected virtual NIC")
    actions = [kind + "-" + step for kind in (ORDER[:prefix][::-1] if undo else ORDER)]
    suffix, start = preflight(m, undo, radio, samples, prefix)
    guard = Approval(m)
    m.key("s")
    if cut:
        from rc22_power import interrupt
        return dict(local_chat=REQUEST, full_auto=True, **interrupt(
            m, actions[:cut], start, suffix, radio, samples, guard, shutdown,
            pending=pending_write, isolated=isolated, milestone=milestone, transcript=transcript,
            lab=LAB, cut_sector=cut_sector))
    written = observe(m, actions, start, suffix, radio, samples)
    wireless = isolated(m, radio)
    log = transcript(m)
    require(guard.approvals == 1 and guard.late_inputs == 0
            and log.count(b"KERNAID_BATCH_AUTHORIZED") == log.count(b"KERNAID_BATCH_DONE") == 1
            and log.count(b"KERNAID_NTFS_MOUNT write=1") == log.count(WRITE) == len(actions)
            and log.count(DIRECT) == int(not undo)
            and (undo or start <= log.index(DIRECT) < log.index(b"KERNAID_BATCH_STEP"))
            and b"KERNAID_BATCH_FAILED" not in log and b"KERNAID_OFFLINE_CONFIRM" not in log,
            "wrong automatic execution receipts")
    return dict(local_chat=REQUEST, full_auto=True, local_approvals=guard.approvals,
                keys_after_approval=guard.late_inputs, gemrouter=not undo, radio=wireless,
                no_virtual_nic=undo, saw_link_down=not undo, written_bytes=written,
                rechecked=actions, direct_confirmed=DIRECT in log, specialists=b"KERNAID_SPECIALISTS_OK" in log,
                serial_sha256=sha256(log).hexdigest(),
                observations=[i.decode() for i in re.findall(rb"KERNAID_TOOL_DONE id=([a-z0-9_-]+)", log)])


def run(build, usb_pin, disk_pin, step, attempt, *, prefix=4, cut=0, pending_write=False, recover_from=None,
        cut_sector=0):
    power_lab = LAB in (bench.RC22, bench.RC23)
    require((power_lab or (not cut and not pending_write and prefix == 4))
            and (prefix == 4 or step == "undo") and 1 <= prefix <= 4
            and 0 <= cut <= prefix and (cut < prefix or pending_write)
            and (not pending_write or (cut > 0 and build != "O4")), "invalid interruption")
    require(type(cut_sector) is int and (1 <= cut_sector <= 8 if LAB == bench.RC23 and pending_write
                                         else cut_sector == 0), "invalid sync boundary")
    if LAB == bench.RC23 and pending_write:
        index = prefix - cut if step == "undo" else cut - 1
        require(index == 3 or cut_sector == 1, "only WinHTTP has multiple sectors")
    elif pending_write:
        # Only the two services have a qualified single-step recovery driver.
        # Network cuts remain available after the verified read-only remount.
        index = prefix - cut if step == "undo" else cut - 1
        require(index in (0, 1), "no qualified pending recovery for network steps")
    pattern = r"[OR][1-9][0-9]?" if power_lab else r"O[1-9][0-9]?"
    if LAB == bench.RC24:
        pattern = "R2"
        require(not recover_from, "no single-step recovery on the fresh bench")
    require(re.fullmatch(pattern, build) and 1 <= attempt <= 99 and step in STEPS,
            "invalid trial pass")
    require(all(re.fullmatch("[a-f0-9]{64}", s) for s in (usb_pin, disk_pin)), "bad pins")
    image_name = bench.check_build(LAB, build, usb_pin)
    runner = scenario
    if recover_from:
        import rc22_evidence as evidence
        from rc22_single import scenario as recover_one
        from functools import partial
        net = LAB == bench.RC23
        require(power_lab and step == "undo" and build != "O4"
                and (prefix in (3, 4) if net else prefix in (1, 2))
                and ((cut == 0 and not pending_write)
                     or (net and prefix == 4 and cut == 1 and pending_write)), "bad single recovery")
        if net:
            evidence.select_rc23()
        history = evidence.verify("fault23" if net else "fault22", recover_from, final_sha256=disk_pin)
        target = ("Spooler", "WSearch", "ethernet", "proxy")[prefix - 1]
        require(history["pending"] == target, "the selected operation is not interrupted")
        outstanding = history.get("pending_sectors") if net else None
        if net:
            require(type(outstanding) is int and 0 <= outstanding <= 8
                    and (not cut or cut_sector < outstanding), "invalid recovery boundary")
        runner = partial(recover_one, lab=LAB, outstanding=outstanding)
    require(DISK == LAB / "Work.vhdx"
            and LAB == DISK.parent == storage.LAB and storage.ALLOWED == ("Work.vhdx",)
            and PRIVATE == bench.RC20_IMAGE, "wrong trial")
    check_regular(LAB, folder=True)
    # A technician can stop a queued series at a pass boundary without
    # ever stopping a running guest or abandoning a disk write.
    require(not (LAB / "Prove" / "PAUSE").exists(), "lab paused between runs")
    temporary = LAB / "tmp"
    temporary.mkdir(exist_ok=True)
    check_regular(temporary, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(temporary)
    master = (bench.RC21 if LAB == bench.RC22 and build == "O4" else LAB) / build / image_name
    if LAB == bench.RC24 or (LAB == bench.RC23 and build == "R2" and not os.path.lexists(master)):
        master = bench.RC23_PRIVATE
    check_regular(master)
    require(all(digest(x) == PINS[x] for x in (QEMU, IMG, CODE, VARS)), "bad lab tools")
    require(master.stat().st_size == 1 << 30 and digest(master) == usb_pin, "USB changed")
    parent = LAB / "Prove"
    parent.mkdir(exist_ok=True)
    check_regular(parent, folder=True)
    work = parent / f"{build}-{step}-{attempt}"
    work.mkdir()
    check_regular(work, folder=True)
    undo = step == "undo"
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
          "removable.qcow2", "128000000000"], work)
    overlay = work / "removable.qcow2"
    check_regular(overlay)
    overlay_pin = digest(overlay)
    image = json.loads(tool([IMG, "info", "-f", "qcow2", "--output=json", overlay], work))
    require(image["format"] == "qcow2" and image["virtual-size"] == 128000000000
            and image["backing-filename-format"] == "raw"
            and Path(image["full-backing-filename"]).samefile(master), "wrong read-only USB parent")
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
        connection = nullcontext() if undo else station(master, usb_pin, work, args, sae=attempt >= 2, lab=LAB)
        with connection as radio, guest(work, args, 1850) as m:
            monitor = m
            try:
                verify(m, DISK)
                proof = runner(m, step, radio, samples, prefix=prefix, cut=cut,
                               pending_write=pending_write, shutdown=shutdown, cut_sector=cut_sector)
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
                if not shutdown.get("power_cut"):
                    orderly_quit(m, shutdown)
    finally:
        if monitor is not None:
            shutdown["exit_code"] = monitor.process.poll()
        with (work / "io.json").open("x", encoding="ascii") as f:
            json.dump(dict(geometry=layout, samples=samples, shutdown=shutdown), f, indent=2)
    if cut:
        require(shutdown.get("power_cut") and shutdown["exit_code"] not in (0, None)
                and not shutdown["orderly"] and not shutdown["quit_acknowledged"], "cut failed")
    else:
        require(shutdown["orderly"] and shutdown["exit_code"] == 0, "unclean QEMU exit")
    require(digest(master) == usb_pin and digest(overlay) == overlay_pin, "USB or its overlay changed")
    require(digest(work / "serial.log") == proof["serial_sha256"], "late serial activity")
    compact_captures(work)
    result = dict(build=build, attempt=attempt, usb_sha256=usb_pin, before=disk_pin,
                  after=detached_digest(), step=step, exercise=proof, io_samples=samples,
                  shutdown=shutdown, geometry=layout, **bench.identity(LAB))
    if LAB in (bench.RC23, bench.RC24):
        result["cut_sector"] = cut_sector
    if power_lab or LAB == bench.RC24:
        result.update(prefix=prefix, cut=cut, pending_write=pending_write)
        if recover_from:
            result["single_recovery"] = True
    require(result["before"] != result["after"] and geometry() == layout,
            "guest writes not persisted or unexpected VHDX geometry")
    with (work / "result.json").open("x", encoding="ascii") as f:
        json.dump(result, f, indent=2)
    print("RESCUE PASS", json.dumps(result))


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    bench.add_option(cli)
    cli.add_argument("--build", required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--disk-sha256", required=True)
    cli.add_argument("--step", choices=STEPS, required=True)
    cli.add_argument("--attempt", type=int, default=1)
    cli.add_argument("--rc22-lab", action="store_true")
    cli.add_argument("--rc23-lab", action="store_true")
    cli.add_argument("--rc24-lab", action="store_true")
    cli.add_argument("--cut-sector", type=int, default=0,
                     help="RC23 only, number of durable writes in the interrupted step")
    cli.add_argument("--prefix", type=int, default=4)
    cli.add_argument("--interrupt-after", type=int, default=0)
    cli.add_argument("--pending-write", action="store_true",
                     help="interrupt after sync and before verification")
    cli.add_argument("--recover-from", action="append", metavar="TRIAL:NAME:COUNT[AU]",
                     help="verify the complete history before recovering one pending transaction")
    cfg = cli.parse_args()
    require(sum((cfg.rc21_lab, cfg.rc22_lab, cfg.rc23_lab, cfg.rc24_lab)) <= 1, "conflicting labs")
    if cfg.rc24_lab:
        select_rc24()
    if cfg.rc23_lab:
        select_rc23()
    if cfg.rc22_lab:
        select_rc22()
    if cfg.rc21_lab:
        select_rc21()
    run(cfg.build, cfg.sha256.lower(), cfg.disk_sha256.lower(), cfg.step, cfg.attempt,
        prefix=cfg.prefix, cut=cfg.interrupt_after, pending_write=cfg.pending_write, recover_from=cfg.recover_from,
        cut_sector=cfg.cut_sector)


if __name__ == "__main__":
    main()
