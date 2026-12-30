#!/usr/bin/env python3
"""Exercise RC6 from its real USB GUI on an isolated, disposable NTFS copy.

Example from the Windows lab, with explicit paths under D:/ailab:
  python -B rc6_trial.py --iso USB.img --fixture clean.img --work Test01 \
    --qemu .../qemu-system-x86_64.exe --mode bios --case repair
For a fresh-boot rollback pass Test01/fixture.img as the next input. The
original and each independent output remain available for verification.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import smoke
from usb import ordinary, require

HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
LAB = Path("D:/ailab")
WRITES = {"repair", "rollback"}
CASES = {
    "offline": ("d", "inspect"),
    "advice": ("d", "inspect"),
    "update": ("a", "update"),
    "scan": ("v", "quick"),
    "full": ("c", "full"),
    "repair": ("p", "plan"),
    "rollback": ("u", "recovery"),
    "refuse": ("p", "plan"),
    "damaged": ("d", "inspect"),
    "cancel": ("p", "plan"),
}
CHAT = {
    "scan": "verifica antivirus",
    "repair": "ripara windows update",
    "cancel": "ripara windows update",
    "rollback": "ripristina hosts",
}


def digest(path):
    with ordinary(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def command(args, work):
    # All disk filenames exposed to QEMU are constants inside a new directory.
    qemu = ordinary(args.qemu)
    image = ordinary(qemu.with_name("qemu-img.exe"))
    require(qemu.name.lower() == "qemu-system-x86_64.exe", "expected x64 QEMU")
    subprocess.run([str(image), "create", "-q", "-f", "qcow2", "-F", "raw",
                    "-b", "rescue.iso", "removable.qcow2", "128000000000"],
                   cwd=work, creationflags=HIDDEN, check=True, timeout=30)
    cmd = [
        str(qemu), "-accel", "tcg", "-m", "4096", "-display", "none",
        "-serial", "file:serial.log", "-monitor", "none", "-qmp", "stdio",
        "-nic", "none", "-no-reboot", "-boot", "strict=on",
    ]
    if args.case in ("update", "advice"):
        # Dedicated read-only trials only. No repair case can acquire a NIC.
        index = cmd.index("-nic")
        cmd[index:index+2] = ["-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan"]
    if args.mode == "bios":
        cmd += ["-machine", "pc,i8042=off"]
    else:
        secure = args.mode == "secure"
        folder = ordinary(args.ovmf_dir, directory=True)
        for src, dst in [
            ("OVMF_CODE_4M.secboot.fd" if secure else "OVMF_CODE_4M.fd", "code.fd"),
            ("OVMF_VARS_4M.ms.fd" if secure else "OVMF_VARS_4M.fd", "vars.fd"),
        ]:
            smoke.stage(ordinary(folder / src), work / dst)
        cmd += [
            "-machine", "q35,smm=on,i8042=off",
            "-drive", "if=pflash,unit=0,format=raw,readonly=on,file=code.fd",
            "-drive", "if=pflash,unit=1,format=raw,file=vars.fd",
        ]
        if secure:
            cmd += ["-global", "driver=cfi.pflash01,property=secure,value=on"]
    return cmd + [
        "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
        "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
        "-device", "usb-kbd", "-drive", "if=none,id=fixture,format=raw,file=fixture.img",
        "-device", "virtio-blk-pci,drive=fixture",
    ]


def verify_drives(m, fixture):
    disks = m.command("query-block")
    for name in ("boot", "fixture"):
        matching = [d for d in disks if d["device"] == name]
        require(len(matching) == 1, "unexpected disk count")
        drive = matching[0]
        inserted = drive["inserted"]
        if name == "boot":
            require(drive["removable"] and inserted["ro"]
                    and inserted["image"]["virtual-size"] == 128000000000,
                    "invalid removable medium")
        else:
            require(not inserted["ro"] and inserted["drv"] == "raw"
                    and inserted["image"]["virtual-size"] == fixture.stat().st_size,
                    "expected disposable writable raw fixture")


def writes(m):
    stats = [entry["stats"] for entry in m.command("query-blockstats")
             if entry.get("device") == "fixture"]
    require(len(stats) == 1 and stats[0]["rd_bytes"] > 0, "missing fixture reads")
    return stats[0]["wr_bytes"]


def screenshot(m, name):
    time.sleep(0.55)
    frame = m.screenshot(m.work, name)
    header = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", frame)
    require(header is not None, "invalid screendump")
    w, h = map(int, header.groups())
    pixels = memoryview(frame)[header.end():]
    require(w >= 800 and h >= 540 and len(pixels) == 3*w*h, "invalid framebuffer geometry")
    if name != "console":
        require(len({bytes(pixels[i:i+3]) for i in range(0, len(pixels), 111)}) >= 32,
                "blank or text-only framebuffer")


def complete_event(m, marker, offset):
    # QEMU can flush the UART in the middle of a line. A prefix is not a
    # receipt, especially when testing counts and single-use authorizations.
    m.wait_for(marker, offset)
    while time.monotonic() < m.deadline:
        log = (m.work / "serial.log").read_bytes()[offset:]
        if any(marker.encode() in line for line in log.split(b"\n")[:-1]):
            return log
        time.sleep(0.05)
    raise TimeoutError("incomplete serial event")


def exercise(m, args):
    case = args.case
    serial = m.work / "serial.log"
    firmware = "bios" if args.mode == "bios" else "uefi"
    suffix = " secure=1" if args.mode == "secure" else ""
    ready = f"mode={firmware}{suffix}"
    m.wait_for("KERNAID_GUI_READY " + ready)
    m.wait_for("KERNAID_NET state=" + ("ready" if case in ("advice","update") else "no-device"))
    screenshot(m, "dashboard")
    offset = serial.stat().st_size
    if case == "scan" or args.chat:
        m.key("f3")
        m.wait_for("KERNAID_AI_PREVIEW", offset)
        m.type_line(CHAT[case])
    else:
        m.key("f5")
    menu = complete_event(m, "KERNAID_OFFLINE_TARGETS count=", offset)
    require(re.search(rb"KERNAID_OFFLINE_TARGETS count=1\r?\n", menu),
            "expected exactly one NTFS candidate")
    require(b"KERNAID_AI_CONFIRM" not in menu and b"KERNAID_LOCAL_GUIDE" not in menu,
            "chat did not reach local volume picker")
    screenshot(m, "volumes")
    m.key("1")
    m.wait_for("KERNAID_OFFLINE_SELECTED index=0", offset)
    screenshot(m, "windows")
    offset = serial.stat().st_size
    key, action = CASES[case]
    m.key(key)
    m.wait_for(f"KERNAID_OFFLINE_START action={action}", offset)
    screenshot(m, "operation")
    report = complete_event(m, f"KERNAID_OFFLINE_REPORT action={action} ", offset)
    require(writes(m) == 0, "unexpected write before local approval")
    if case not in WRITES and case != "cancel":
        require(b"apply=0 undo=0" in report and b"KERNAID_OFFLINE_CONFIRM" not in report,
                "unexpected authorization in a read-only test")
    observed = {}
    if case == "scan" or args.chat:
        observed["local_chat"] = CHAT[case]
    if case == "damaged":
        require(b"KERNAID_OFFLINE_FAILED" in report and b"KERNAID_RC6_PACK_OK" not in report
                and b"KERNAID_NTFS_MOUNT" not in report, "failed to reject damaged tools before mount")
        observed["rejected_before_mount"] = True
    elif case in ("offline", "advice"):
        require(b"KERNAID_OFFLINE_INSPECT_OK" in report, "diagnosis incomplete")
        if case == "advice":
            screenshot(m, "diagnosis")
            m.key("g")
            m.wait_for("KERNAID_OFFLINE_ADVICE", offset)
            screenshot(m, "question")
            m.key("ret")
            m.wait_for("KERNAID_AI_CONFIRM", offset)
            screenshot(m, "preview")
            m.key("s")
            result = m.wait_for("KERNAID_AI_ANSWER_OK", offset)
            require(b"KERNAID_TOOL_PLAN source=gemrouter" in result and b"KERNAID_TOOL_DONE" in result,
                    "missing live observations")
            observed["verified_reply"] = True
    elif case == "update":
        screenshot(m, "updated")
        require(b"KERNAID_AV_UPDATED daily=" in report, "no verified database update")
    elif case in ("scan", "full"):
        av = re.search(rb"KERNAID_AV_RESULT files=(\d+) infected=1 errors=0(?:\s|$)", report)
        require(av is not None and int(av[1]) > 0, "expected a completed positive ClamAV scan")
        observed.update(files=int(av[1]), infected=1, errors=0)
    elif case == "cancel":
        require(b"apply=1 undo=0" in report, "missing plan to cancel")
        m.wait_for("KERNAID_OFFLINE_CONFIRM action=apply", offset)
        screenshot(m, "plan")
        m.key("esc")
        time.sleep(0.5)
        m.key("s")
        time.sleep(0.5)
        require(b"KERNAID_OFFLINE_START action=apply" not in serial.read_bytes()[offset:],
                "cancelled plan became actionable")
        observed["cancelled"] = True
    elif case == "refuse":
        require(b"KERNAID_OFFLINE_PLAN_DISABLED" in report, "unverified refusal")
        m.key("s")
        time.sleep(0.4)
        after = serial.read_bytes()[offset:]
        require(b"KERNAID_OFFLINE_START action=apply" not in after
                and b"KERNAID_OFFLINE_CONFIRM" not in after, "disabled plan became actionable")
    else:
        apply = case == "repair"
        change = "apply" if apply else "undo"
        require((b"apply=1 undo=0" if apply else b"apply=0 undo=1") in report,
                "unverified or ambiguous local plan")
        m.wait_for(f"KERNAID_OFFLINE_CONFIRM action={change}", offset)
        time.sleep(0.5)
        screenshot(m, "plan")
        require(writes(m) == 0, "fixture changed before confirmation")
        offset = serial.stat().st_size
        m.key("s")
        m.wait_for(f"KERNAID_OFFLINE_START action={change}", offset)
        result = complete_event(m, f"KERNAID_OFFLINE_REPORT action={change} ", offset)
        require(f"KERNAID_OFFLINE_{change.upper()}_OK".encode() in result,
                "offline operation not verified")
    screenshot(m, "result")
    changed = writes(m)
    require((changed > 0) == (case in WRITES), "unexpected fixture write count")
    smoke.check_fallback(m, "KERNAID_CORE_READY " + ready, True)
    time.sleep(0.4)
    screenshot(m, "console")
    require(writes(m) == changed, "unexpected write during console handoff")
    log = serial.read_bytes()
    require(log.count(b"KERNAID_OFFLINE_START action=") == (2 if case in WRITES else 1),
            "unexpected number of operations")
    if case != "advice":
        require(b"KERNAID_AI_CONFIRM" not in log and b"KERNAID_AI_ANSWER_OK" not in log,
                "unexpected remote action")
    observed["write_bytes"] = changed
    return observed


def boot(args, work):
    cmd = command(args, work)
    (work / "serial.log").touch(exist_ok=False)
    deadline = time.monotonic() + args.timeout
    with (work / "qemu.log").open("xb") as err, subprocess.Popen(
        cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=err, creationflags=HIDDEN
    ) as guest:
        monitor = None
        try:
            monitor = smoke.Monitor(guest, work, deadline)
            verify_drives(monitor, work / "fixture.img")
            observed = exercise(monitor, args)
            monitor.command("quit")
            require(guest.wait(timeout=10) == 0, "guest did not exit cleanly")
            return observed
        except Exception:
            if monitor is not None and guest.poll() is None:
                monitor.deadline = time.monotonic() + 5
                try:
                    monitor.screenshot(work, "failure")
                except Exception:
                    pass
            raise
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait(timeout=10)


def run(args):
    require(os.name == "nt", "Windows lab only")
    for p in (args.iso, args.fixture):
        require(ordinary(p).is_relative_to(LAB) and p.suffix.lower() == ".img",
                "supply raw .img files under the lab")
    require(args.iso != args.fixture, "distinct boot and fixture inputs required")
    require(ordinary(args.work.parent, directory=True).is_relative_to(LAB)
            and re.fullmatch(r"[a-zA-Z0-9._-]{1,80}", args.work.name)
            and not os.path.lexists(args.work), "choose a fresh lab work directory")
    args.work.mkdir()
    work = ordinary(args.work, directory=True)
    medium, fixture = work / "rescue.iso", work / "fixture.img"
    started = time.monotonic()
    require(args.iso.stat().st_size in (128 << 20, 1 << 30), "unexpected dual USB size")
    master = smoke.stage(args.iso, medium)
    source = smoke.stage(args.fixture, fixture)
    staged_digest = master
    try:
        if args.case == "damaged":
            # Only corrupt the temporary private copy of the keyless test image.
            require(args.iso.name == "KernAid-USB-RC6-P91-x64.img" and medium.stat().st_nlink == 1
                    and not medium.samefile(args.iso), "must be a disposable keyless copy")
            from usb import ISO_SIZE
            from usb_single import LAYOUT
            with ordinary(medium).open("r+b") as output:
                data = ISO_SIZE + LAYOUT.data * 512
                for cluster in range(1, 29998):
                    output.seek(data + cluster * LAYOUT.cluster)
                    if output.read(12) == b"KA-RC6-TOOLS":
                        break
                else:
                    raise ValueError("missing auxiliary tools")
                output.seek(data + cluster * LAYOUT.cluster + 512 + 1024)
                byte = output.read(1)[0]
                output.seek(-1, 1)
                output.write(bytes([byte ^ 1]))
            staged_digest = digest(medium)
            require(staged_digest != master, "damage simulation failed")
        observed = boot(args, work)
        if staged_digest != master:
            observed["damaged_copy_sha256"] = staged_digest
        final = digest(fixture)
        require((source != final) == (args.case in WRITES), "unexpected NTFS image change")
        result = dict(case=args.case, mode=args.mode, seconds=round(time.monotonic()-started, 1),
                      usb=master, before=source, after=final, **observed)
    finally:
        require(digest(args.iso) == master and digest(args.fixture) == source,
                "source changed during run")
        require(digest(medium) == staged_digest, "read-only USB copy modified")
        # These two local disposable files were created for this invocation.
        # Retain the output fixture and proof, including after a failed trial.
        overlay = work / "removable.qcow2"
        if overlay.exists():
            ordinary(overlay).unlink()
        ordinary(medium).unlink()
    with (work / "receipt.json").open("x", encoding="utf-8") as file:
        json.dump(result, file, indent=2)
    print("PASS", json.dumps(result), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--iso", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--qemu", required=True, type=Path)
    parser.add_argument("--mode", required=True, choices=["bios", "uefi", "secure"])
    parser.add_argument("--ovmf-dir", type=Path)
    parser.add_argument("--case", required=True, choices=CASES)
    parser.add_argument("--chat", action="store_true", help="enter the volume picker from a fixed chat request")
    parser.add_argument("--timeout", type=int, default=390)
    args = parser.parse_args()
    if args.chat and args.case not in CHAT:
        parser.error("this trial has no chat prompt")
    if args.case in ("update", "advice"):
        require(digest(args.fixture) == "4c0a4e6ea7f2c2a0d44dd326159956fa8eea5479a7bb6aae4518508c96aeb328",
                "network allowed for this exact synthetic fixture only")
    if args.mode != "bios" and not args.ovmf_dir:
        parser.error("--ovmf-dir is required for UEFI and Secure Boot")
    if not 30 <= args.timeout <= 1800:
        parser.error("timeout outside safe range")
    run(args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL {error}")
