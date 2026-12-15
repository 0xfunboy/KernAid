#!/usr/bin/env python3
"""Boot Rescue Core in isolated QEMU guests. Never attach a host disk."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time


def stage(src, dst):
    """Only copy non-empty regular files, never pass caller disk paths to QEMU."""
    src = Path(src)
    reserved = os.path.isreserved(src) if hasattr(os.path, "isreserved") else src.is_reserved()
    if src.drive.startswith("\\\\") or reserved or src.is_symlink() or not src.is_file():
        raise ValueError(f"expected a local regular file: {src}")
    digest = hashlib.sha256()
    with src.open("rb") as source, dst.open("xb") as target:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or not info.st_size:
            raise ValueError(f"empty or non-regular input: {src}")
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
            target.write(chunk)
        if target.tell() != info.st_size:
            raise ValueError(f"input size changed: {src}")
    return digest.hexdigest()


class Monitor:
    """Bound QMP response times even on Windows, where pipes cannot be polled."""

    def __init__(self, process, work, deadline):
        self.process, self.work, self.deadline = process, work, deadline
        self.lines = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        if "QMP" not in self._next():
            raise RuntimeError("no QMP greeting")
        self.command("qmp_capabilities")

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _next(self):
        try:
            line = self.lines.get(timeout=max(0, min(10, self.deadline - time.monotonic())))
        except queue.Empty as exc:
            raise TimeoutError("QMP command timed out") from exc
        if line is None:
            raise RuntimeError("QEMU closed its monitor")
        return json.loads(line)

    def command(self, name, **args):
        message = json.dumps({"execute": name, "arguments": args}) + "\n"
        self.process.stdin.write(message.encode())
        self.process.stdin.flush()
        while True:
            reply = self._next()
            if "return" in reply:
                return reply["return"]
            if "error" in reply:
                raise RuntimeError(f"{name}: {reply['error']['desc']}")

    def wait_for(self, marker):
        serial = self.work / "serial.log"
        while time.monotonic() < self.deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"guest exited before {marker}")
            log = serial.read_bytes()
            if b"KERNAID_AI_UNAVAILABLE" in log or b"KERNAID_LAB_FAILED" in log:
                raise TimeoutError("guest reported a failed check")
            if marker.encode() in log:
                return
            time.sleep(0.2)
        tail = serial.read_bytes()[-500:]
        raise TimeoutError(f"serial timeout waiting for {marker}, last output {tail!r}")

    def screenshot(self, folder, name):
        self.command("screendump", filename="screen.ppm")
        with (folder / (name + ".ppm")).open("xb") as output:
            output.write((self.work / "screen.ppm").read_bytes())

    def type_line(self, text):
        for key in [*text, "ret"]:
            self.command("send-key", keys=[{"type": "qcode", "data": "spc" if key == " " else key}], **{"hold-time": 45})
            time.sleep(0.13)


def command_line(args, mode, media, work):
    cmd = [
        args.qemu, "-accel", "tcg", "-m", str(args.memory),
        "-nic", "user,model=virtio-net-pci" if args.live_ai else "none",
        "-display", "none", "-serial", "file:serial.log", "-monitor", "none",
        "-qmp", "stdio", "-no-reboot", "-boot", "strict=on",
    ]
    if mode != "bios":
        secure = mode == "secure"
        stage(args.ovmf_dir / ("OVMF_CODE_4M.secboot.fd" if secure else "OVMF_CODE_4M.fd"),
              work / "code.fd")
        stage(args.ovmf_dir / ("OVMF_VARS_4M.ms.fd" if secure else "OVMF_VARS_4M.fd"),
              work / "vars.fd")
        cmd += [
            "-machine", "q35,smm=on",
            "-drive", "if=pflash,unit=0,format=raw,readonly=on,file=code.fd",
            "-drive", "if=pflash,unit=1,format=raw,file=vars.fd",
        ]
        if secure:
            cmd += ["-global", "driver=cfi.pflash01,property=secure,value=on"]
    image = "if=none,id=boot,format=raw,readonly=on,file=rescue.iso"
    if media == "cd":
        cmd += ["-drive", image + ",media=cdrom", "-device", "ide-cd,drive=boot,bootindex=1"]
    else:
        cmd += ["-drive", image, "-device", "qemu-xhci",
                "-device", "usb-storage,drive=boot,bootindex=1"]
    if args.fixture:
        controller = "nvme,serial=KA-TEST" if args.disk == "nvme" else "virtio-blk-pci"
        cmd += ["-drive", "if=none,id=fixture,format=raw,file=fixture.img",
                "-device", controller + ",drive=fixture"]
    return cmd


def run_guest(args, mode, media, work):
    name = f"{mode}-{media}"
    cmd = command_line(args, mode, media, work)
    (work / "serial.log").touch()
    deadline = time.monotonic() + args.timeout
    monitor = None
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as guest:
        try:
            monitor = Monitor(guest, work, deadline)
            firmware = "bios" if mode == "bios" else "uefi"
            suffix = " secure=1" if mode == "secure" else ""
            monitor.wait_for(f"KERNAID_CORE_READY mode={firmware}{suffix}")
            if args.fixture:
                monitor.type_line("1")
                monitor.wait_for(f"KERNAID_CORE_CHECK fs={args.fs} state={args.expect}")
            if args.live_ai:
                time.sleep(2)
                monitor.type_line("")
                monitor.wait_for("KERNAID_AI_PREVIEW")
                monitor.type_line("il pc non si avvia")
                monitor.wait_for("KERNAID_AI_CONFIRM")
                monitor.type_line("s")
                monitor.wait_for("KERNAID_AI_ANSWER_OK")
            if args.lab:
                monitor.type_line("l")
                monitor.wait_for("KERNAID_LAB_PREVIEW")
                monitor.type_line("applica")
                monitor.wait_for("KERNAID_LAB_BACKUP_AND_REPAIR_OK")
                monitor.type_line("ripristina")
                monitor.wait_for("KERNAID_LAB_ROLLBACK_OK")
            if args.fixture:
                stats = [r["stats"] for r in monitor.command("query-blockstats")
                         if r.get("device") == "fixture"]
                if len(stats) != 1 or stats[0]["rd_bytes"] == 0 or stats[0]["wr_bytes"] != 0:
                    raise RuntimeError("fixture must be read with zero writes")
            if args.screenshot_dir:
                time.sleep(0.4)
                monitor.screenshot(args.screenshot_dir, name)
            monitor.command("quit")
            guest.wait(timeout=5)
        except TimeoutError:
            if args.screenshot_dir and monitor and guest.poll() is None:
                monitor.deadline = time.monotonic() + 5
                try:
                    monitor.screenshot(args.screenshot_dir, name + "-timeout")
                except (OSError, ValueError, RuntimeError) as exc:
                    print(f"Could not capture screen: {exc}", file=sys.stderr)
            raise
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait(timeout=5)
    if guest.returncode:
        raise RuntimeError(f"QEMU exited with code {guest.returncode}")


def run_case(args, mode, media):
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="kernaid-smoke-") as directory:
        work = Path(directory)
        iso_hash = stage(args.iso, work / "rescue.iso")
        if args.fixture:
            initial = stage(args.fixture, work / "fixture.img")
        try:
            run_guest(args, mode, media, work)
        finally:
            if args.fixture:
                with (work / "fixture.img").open("rb") as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() != initial:
                        raise RuntimeError("fixture changed during guest run")
    result = f"PASS {mode}-{media} {time.monotonic() - start:.1f}s iso={iso_hash}"
    if args.fixture:
        result += f" {args.disk} {args.fs}={args.expect} writes=0 fixture={initial}"
    if args.lab:
        result += " lab=backup+repair+rollback"
    if args.live_ai:
        result += " llm=live-answer"
    print(result, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", required=True, type=Path)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--ovmf-dir", type=Path, default=Path("/usr/share/OVMF"))
    parser.add_argument("--mode", choices=["bios", "uefi", "secure", "all"], default="all")
    parser.add_argument("--media", choices=["cd", "usb", "all"], default="all")
    parser.add_argument("--fixture", type=Path, help="disposable local disk image")
    parser.add_argument("--lab", action="store_true", help="exercise the separate fixture lab")
    parser.add_argument("--live-ai", action="store_true", help="opt into one real Gemrouter call using ONLY a synthetic VM fixture and a private test image")
    parser.add_argument("--expect", choices=["healthy","repair-required","unsupported"], default="healthy")
    parser.add_argument("--fs", choices=["ext4", "ntfs"], default="ext4")
    parser.add_argument("--disk", choices=["virtio", "nvme"], default="virtio")
    parser.add_argument("--timeout", type=int, default=180, help="seconds per guest")
    parser.add_argument("--memory", type=int, default=512, help="RAM in MiB")
    parser.add_argument("--screenshot-dir", type=Path, help="save PPM files outside the checkout")
    args = parser.parse_args()
    if args.live_ai and (args.lab or not args.fixture or args.mode == "all" or args.media == "all"):
        parser.error("select one mode, medium and disposable fixture for the live AI test")
    binary = shutil.which(args.qemu)
    if not binary or args.timeout < 1 or args.memory < 1:
        parser.error("check QEMU path, timeout and memory")
    args.qemu = str(Path(binary).absolute())
    if args.screenshot_dir:
        args.screenshot_dir = args.screenshot_dir.resolve()
        if args.screenshot_dir.is_relative_to(Path(__file__).resolve().parents[2]):
            parser.error("save screenshots outside the checkout")
        args.screenshot_dir.mkdir(parents=True, exist_ok=True)
    modes = ["bios", "uefi", "secure"] if args.mode == "all" else [args.mode]
    media = ["cd", "usb"] if args.media == "all" else [args.media]
    failed = False
    for mode in modes:
        for medium in media:
            try:
                run_case(args, mode, medium)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                print(f"FAIL {mode}-{medium}: {exc}", file=sys.stderr, flush=True)
                failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
