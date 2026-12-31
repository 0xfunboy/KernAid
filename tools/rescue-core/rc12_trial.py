"""RC12 joint Windows network trial. Only the detached disposable Work.vhdx.

python -B rc12_trial.py --build F4 --sha256 USB_SHA --disk-sha256 BEFORE_SHA --step repair --attempt 1
python -B rc12_trial.py --build F4 --sha256 USB_SHA --disk-sha256 AFTER_SHA --step undo --attempt 1

Use the independently verified SHA256 for the current full VHDX at each
startup. Run rc12_readback.py --disk Work.vhdx --test NAME after each pass
before booting Windows. Use another --attempt to retain previous evidence.
"""
import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import time

from rc9_trial import (CODE, VARS, QEMU, IMG, PINS, check_regular, require, digest, tool,
                       guest, firmware, base, network_stays_down, screenshot)
from rc10_trial import verify
from rc12_readback import LAB, io as storage

DISK = LAB / "Work.vhdx"
EDITION = "KernAid-USB-PRIVATE-RC12-P93-x64.img"
TAG = "F"
REQUEST = {"repair": "ripara la rete e windows update",
           "undo": "annulla riparazione rete e windows update"}
ISSUES = {"ethernet": b"KERNAID_ETHERNET_DISABLED", "proxy": b"KERNAID_PROXY_LOOPBACK"}
READ = b"KERNAID_NTFS_MOUNT write=0 code=0"
WRITE = b"KERNAID_NTFS_MOUNT write=1 code=0"
DIRECT = b"KERNAID_WINHTTP_DIRECT_CONFIRMED"
IO_ERRORS = tuple(f"{failure}_{op}_operations" for failure in ("failed", "invalid")
                  for op in ("rd", "wr", "flush", "unmap"))


def geometry():
    """Cross-check the pinned copy with the native VHDX reader. No attachment."""
    check_regular(DISK)
    script = r"""
$ErrorActionPreference='Stop'
$env:PSModulePath="$PSHOME\Modules"
$path='D:\ailab\KernAid-RC12-Lab\Work.vhdx'
$d=Get-VHD -Path $path
if ($d.Path -ine $path -or $d.VhdFormat -ne 'VHDX' -or $d.VhdType -ne 'Dynamic' -or
    $d.ParentPath -or $d.Attached -or $d.Size -ne 100GB -or $d.BlockSize -ne 32MB -or
    ($null -ne $d.LogicalSectorSize -and $d.LogicalSectorSize -ne 512) -or
    !(Test-VHD -Path $path)) { exit 1 }
[Console]::WriteLine(('{0},{1}' -f $d.BlockSize,[int]$d.LogicalSectorSize))
"""
    if DISK == Path(r"D:\ailab\KernAid-RC17-Lab\Work.vhdx"):
        script = script.replace("KernAid-RC12-Lab", "KernAid-RC17-Lab")
    else:
        require(DISK == Path(r"D:\ailab\KernAid-RC12-Lab\Work.vhdx"), "wrong trial")
    shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
    values = result.stdout.strip()
    require(result.returncode == 0 and values in (b"33554432,512", b"33554432,0"),
            "expected a detached, healthy 32 MiB VHDX with 512-byte logical sectors")
    return dict(block_bytes=32 << 20, logical_sector_bytes=int(values.split(b",")[1]) or None)


def running(m):
    status = m.command("query-status")
    return status.get("running") is True and status.get("status") == "running"


def health(m, phase, samples):
    """Collect aggregate evidence only. Keep the failing sample if the guest stops."""
    row = dict(phase=phase, healthy=False)
    samples.append(row)
    row["running"] = running(m)
    blocks = [b for b in m.command("query-block") if b.get("device") in ("fixture", "boot")]
    stats = [b for b in m.command("query-blockstats") if b.get("device") in ("fixture", "boot")]
    require(all(len(items) == 2 and {i["device"] for i in items} == {"fixture", "boot"}
                for items in (blocks, stats)), "ambiguous lab block counters")
    row["backend_ok"] = all(b.get("io-status", "ok") == "ok" and not b.get("tray_open")
                            and b.get("inserted", {}).get("ro") == (b["device"] == "boot")
                            and b["inserted"].get("drv") == ("qcow2" if b["device"] == "boot" else "vhdx")
                            for b in blocks)
    for drive in stats:
        counters = drive["stats"]
        keys = ("rd_bytes", "wr_bytes", "flush_operations", *IO_ERRORS)
        require(all(type(counters.get(key)) is int and counters[key] >= 0 for key in keys),
                "missing or invalid QMP I/O error counters")
        # Protect the raw USB parent as well as the NTFS target. Include
        # underlying file errors when QEMU exposes nested block statistics.
        metrics = row[drive["device"]] = {key: counters[key] for key in keys}
        node = drive.get("parent")
        while node:
            for key in IO_ERRORS:
                metrics[key] += node["stats"].get(key, 0)
            node = node.get("parent")
        if len(samples) > 1 and drive["device"] in samples[-2]:
            previous = samples[-2][drive["device"]]
            require(all(metrics[k] >= previous[k] for k in keys), "QMP I/O counters reset")
    row["healthy"] = (row["running"] and row["backend_ok"] and not row["boot"]["wr_bytes"]
                      and all(row[name]["rd_bytes"] > 0 and not any(row[name][k] for k in IO_ERRORS)
                              for name in ("fixture", "boot")))
    require(row["healthy"], "unhealthy or stopped QEMU block backend")
    return row["fixture"]["wr_bytes"]


def orderly_quit(m, summary):
    """Never qualify an unexpected exit, failed QMP quit or forced termination."""
    require(m.process.poll() is None, "guest exited before quit")
    m.deadline = time.monotonic() + 15
    m.command("quit")
    summary["quit_acknowledged"] = True
    code = m.process.wait(timeout=40)
    summary["orderly"] = code == 0
    require(code == 0, "QEMU failed during shutdown")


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


def event(m, marker, offset=0, budget=180, *, poll_interval=0.12):
    """Return exactly through the completed line, retaining later events.

    The automatic recheck can start in the same UART flush as the result.
    Never echo the serial tail or AI-generated content on a timeout.
    """
    serial = m.work / "serial.log"
    end = min(m.deadline, time.monotonic() + budget)
    poll_at = time.monotonic() + 5
    while time.monotonic() < end:
        require(m.process.poll() is None, "guest exited before " + marker)
        if getattr(m, "rc12_watch", False) and time.monotonic() >= poll_at:
            require(running(m), "stopped guest while waiting for " + marker)
            poll_at = time.monotonic() + 5
        with serial.open("rb") as stream:
            stream.seek(offset)
            log = stream.read((2 << 20) + 1)
        require(len(log) <= 2 << 20, "oversize serial transcript")
        require(not re.search(rb"KERNAID_(?:AI_UNAVAILABLE|LOCAL_GUIDE|OFFLINE_FAILED|LAB_FAILED|"
                              rb"SERVICE_RECOVERY_REQUIRED|NETWORK_RECHECK action=\S+ ok=0)", log),
                "guest reported a failed check before " + marker)
        start = log.find(marker.encode("ascii"))
        if start >= 0:
            stop = log.find(b"\n", start)
            if stop >= 0:
                return log[:stop+1], offset + stop + 1
        time.sleep(poll_interval)
    raise TimeoutError("missing serial event " + marker)


def inspect(m, start, issues, *, previous=None, next_plan=None):
    report, end = event(m, "KERNAID_OFFLINE_REPORT action=inspect ", start)
    require(b"KERNAID_OFFLINE_START action=inspect" in report
            and b"action=inspect apply=0 undo=0" in report
            and b"KERNAID_OFFLINE_INSPECT_OK" in report and b"KERNAID_NETWORK_ONLY" in report
            and READ in report and b"KERNAID_NTFS_MOUNT write=1" not in report
            and {key for key, marker in ISSUES.items() if marker in report} == issues,
            "wrong network inventory or ticket during inspection")
    if previous:
        _, end = event(m, f"KERNAID_NETWORK_RECHECK action={previous} ok=1", end, 8)
    if next_plan:
        event(m, "KERNAID_OFFLINE_NEXT action=" + next_plan, end, 8)


def review(m):
    serial = m.work / "serial.log"
    start = serial.stat().st_size
    m.key("g")
    event(m, "KERNAID_OFFLINE_ADVICE", start, 8)
    screenshot(m, "question")
    m.key("ret")
    event(m, "KERNAID_AI_CONFIRM", start, 8)
    screenshot(m, "preview")
    m.key("s")
    consultation, _ = event(m, "KERNAID_OFFLINE_CHAT_PLAN action=ethernet-plan", start)
    require(b"KERNAID_AI_ANSWER_OK" in consultation and b"KERNAID_SPECIALISTS_OK" in consultation
            and b"KERNAID_TOOL_PLAN source=gemrouter" in consultation
            and b"KERNAID_TOOL_DONE id=" in consultation and b"KERNAID_TOOL_PLAN source=local" not in consultation
            and b"KERNAID_OFFLINE_START" not in consultation and base.writes(m) == 0,
            "live specialists, plan or tool evidence missing")
    screenshot(m, "advice")
    down = serial.stat().st_size
    m.command("set_link", name="lan", up=False)
    event(m, "KERNAID_NET state=no-link", down, 35)
    screenshot(m, "offline")
    network_stays_down(serial, down)
    return down


def disconnected(serial, down):
    log = serial.read_bytes()
    if down is None:
        require(b"KERNAID_NET state=no-device" in log and b"KERNAID_NET state=ready" not in log,
                "unexpected guest NIC during undo")
    else:
        network_stays_down(serial, down)
    require(not re.search(rb"KERNAID_(?:TOOL_|AI_CONFIRM|AI_ANSWER|SPECIALISTS_)", log[down or 0:]),
            "remote work after network isolation")


def local_step(m, kind, undo, down, written, index, samples, *, radio=None):
    def isolated():
        if radio is not None:
            radio.proof(m)
        else:
            disconnected(serial, down)

    serial = m.work / "serial.log"
    plan = kind + ("-recovery" if undo else "-plan")
    action = kind + ("-undo" if undo else "-apply")
    isolated()
    require(base.writes(m) == written, "write before local plan")
    start = serial.stat().st_size
    m.key("u" if undo else "p")
    event(m, "KERNAID_OFFLINE_START action=" + plan, start, 12)
    report, end = event(m, "KERNAID_OFFLINE_REPORT action=" + plan + " ", start)
    controls = "apply=0 undo=1" if undo else "apply=1 undo=0"
    require(f"action={plan} {controls}".encode() in report and READ in report,
            "missing local read-only plan")
    event(m, "KERNAID_OFFLINE_CONFIRM action=" + action, end, 8)
    screenshot(m, plan)
    for _ in range(12):
        m.key("down")
    screenshot(m, plan + "-end")
    isolated()
    before = serial.read_bytes()
    require(health(m, action + "-before", samples) == written
            and before.count(b"KERNAID_NTFS_MOUNT write=1") == index
            and before.count(b"KERNAID_OFFLINE_CONFIRM action=") == index + 1
            and DIRECT not in before, "premature write or confirmation")
    m.key("s")
    started, _ = event(m, "KERNAID_OFFLINE_START action=" + action, len(before), 12)
    require(started.count(DIRECT) == int(action == "proxy-apply"), "incorrect DIRECT consent")
    result, end = event(m, "KERNAID_OFFLINE_REPORT action=" + action + " ", len(before), 360)
    marker = ("KERNAID_" + action.replace("-", "_").upper() + "_OK").encode()
    require(result.count(marker) == 1 and result.count(WRITE) == 1
            and 0 <= result.find(READ) < result.index(WRITE) < result.rfind(READ) < result.index(marker)
            and f"action={action} apply=0 undo=0".encode() in result, "unverified disk change")
    if kind in ("ethernet", "proxy"):
        # The first transition in both directions leaves only the proxy fault.
        remaining = {"proxy"} if index == 0 else (set(ISSUES) if undo else set())
        inspect(m, end, remaining, previous=action,
                next_plan="proxy-plan" if not undo and index == 0 else None)
    screenshot(m, action + "-result")
    isolated()
    total = health(m, action + "-after", samples)
    require(total > written, "no persisted target write")
    return total, plan, action


def exercise(m, step, samples):
    serial = m.work / "serial.log"
    undo = step == "undo"
    event(m, "KERNAID_GUI_READY mode=uefi")
    event(m, "KERNAID_NET state=" + ("no-device" if undo else "ready"), budget=40)
    screenshot(m, "dashboard")
    start = serial.stat().st_size
    m.key("f3")
    event(m, "KERNAID_AI_PREVIEW", start, 8)
    for key in REQUEST[step]:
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
    inspect(m, start, set() if undo else set(ISSUES), next_plan=None if undo else "ethernet-plan")
    screenshot(m, "diagnosis")
    require(base.writes(m) == 0, "write during diagnosis")
    down = None if undo else review(m)
    written, sequence, actions = 0, ["inspect"], []
    for index, kind in enumerate(("proxy", "ethernet") if undo else ("ethernet", "proxy")):
        written, plan, action = local_step(m, kind, undo, down, written, index, samples)
        sequence.extend([plan, action, "inspect"])
        actions.append(action)
    log = serial.read_bytes()
    require(re.findall(rb"KERNAID_OFFLINE_START action=(\S+)", log) == [s.encode() for s in sequence]
            and re.findall(rb"KERNAID_OFFLINE_CONFIRM action=(\S+)", log) == [a.encode() for a in actions]
            and re.findall(rb"KERNAID_NETWORK_RECHECK action=(\S+) ok=1", log) == [a.encode() for a in actions]
            and log.count(b"KERNAID_NTFS_MOUNT write=1") == log.count(WRITE) == 2
            and log.count(DIRECT) == log.count(b"KERNAID_AI_CONFIRM") ==
                log.count(b"KERNAID_AI_ANSWER_OK") == int(not undo), "unexpected operation sequence")
    return dict(local_chat=REQUEST[step], gemrouter=not undo, no_virtual_nic=undo,
                saw_link_down=down is not None, written_bytes=written, rechecked=actions,
                direct_confirmed=DIRECT in log, specialists=b"KERNAID_SPECIALISTS_OK" in log,
                serial_sha256=sha256(log).hexdigest(),
                observations=[i.decode() for i in re.findall(rb"KERNAID_TOOL_DONE id=([a-z0-9_-]+)", log)])


def run(build, usb_pin, disk_pin, step, attempt):
    require(re.fullmatch(TAG + r"[1-9][0-9]?", build) and 1 <= attempt <= 99 and step in REQUEST,
            "invalid trial pass")
    require(all(re.fullmatch("[a-f0-9]{64}", s) for s in (usb_pin, disk_pin)), "bad pins")
    check_regular(LAB, folder=True)
    temporary = LAB / "tmp"
    temporary.mkdir(exist_ok=True)
    check_regular(temporary, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(temporary)
    master = LAB / build / EDITION
    if not master.exists() and LAB == Path(r"D:\ailab\KernAid-RC17-Lab") and build == "L3":
        master = LAB.parent / "KernAid-RC17" / "Laboratorio-PRIVATO" / EDITION
    check_regular(master)
    require(all(digest(x) == PINS[x] for x in (QEMU, IMG, CODE, VARS)), "bad lab tools")
    require(digest(master) == usb_pin, "USB changed")
    parent = LAB / "Prove"
    parent.mkdir(exist_ok=True)
    check_regular(parent, folder=True)
    work = parent / f"{build}-{step}-{attempt}"
    work.mkdir()
    check_regular(work, folder=True)
    undo = step == "undo"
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
            m.rc12_watch = True
            try:
                verify(m, DISK)
                proof = exercise(m, step, samples)
                require(proof["gemrouter"] == proof["saw_link_down"] == (not undo)
                        and proof["no_virtual_nic"] == undo and (undo or proof["observations"]),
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
    cli.add_argument("--step", choices=REQUEST, required=True)
    cli.add_argument("--attempt", type=int, default=1)
    cfg = cli.parse_args()
    run(cfg.build, cfg.sha256.lower(), cfg.disk_sha256.lower(), cfg.step, cfg.attempt)


if __name__ == "__main__":
    main()
