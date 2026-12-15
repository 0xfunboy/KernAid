#!/usr/bin/env python3
"""Boot Rescue Core in isolated QEMU guests. Never attach a host disk."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

NIC_MODELS = ("virtio-net-pci", "e1000", "e1000e", "igb", "rtl8139", "vmxnet3", "pcnet", "usb-net")
SCENARIOS = ("none", "dhcp", "unplugged", "isolated", "failover", "replug", "nonet")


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

    def command(self, operation, **args):
        message = json.dumps({"execute": operation, "arguments": args}) + "\n"
        self.process.stdin.write(message.encode())
        self.process.stdin.flush()
        while True:
            reply = self._next()
            if "return" in reply:
                return reply["return"]
            if "error" in reply:
                raise RuntimeError(f"{operation}: {reply['error']['desc']}")

    def wait_for(self, marker, offset=0):
        serial = self.work / "serial.log"
        while time.monotonic() < self.deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"guest exited before {marker}")
            log = serial.read_bytes()[offset:]
            if b"KERNAID_AI_UNAVAILABLE" in log or b"KERNAID_LAB_FAILED" in log:
                raise TimeoutError("guest reported a failed check")
            if marker.encode() in log:
                return log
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

    def choose_nonet(self, mode):
        # Wait for the actual boot menus, not a host-dependent POST delay.
        # BIOS vesamenu uses a full-screen background. GRUB highlights in cyan.
        while time.monotonic() < self.deadline:
            self.command("screendump", filename="menu.ppm")
            pixels = (self.work / "menu.ppm").read_bytes()
            if mode == "bios":
                visible = pixels.count(b"\0\0\0") * 6 < len(pixels)
            else:
                visible = any(bytes((0, c, c)) * 20 in pixels for c in (152, 168, 170, 255))
            if visible:
                time.sleep(0.25)
                self.type_line(["down"])
                return
            time.sleep(0.2)
        raise TimeoutError("boot menu unavailable for kernaid.nonet")


def network_devices(args):
    if not args.live_ai and args.network in (None, "none"):
        return ["-nic", "none"]
    cmd = []
    # Adjacent igb slots overlap QEMU's reserved SR-IOV virtual functions.
    second_slot = ",addr=0x9" if args.nic_model == "igb" and args.network == "failover" else ""
    if args.network in ("isolated", "failover"):
        # Carrier is present but no DHCPv4 server. Capture this disposable
        # network only, so a skipped first adapter cannot pass as failover.
        cmd += ["-netdev", "user,id=dry,restrict=on,ipv4=off,ipv6=on",
                "-device", f"{args.nic_model},netdev=dry",
                "-object", "filter-dump,id=trace,netdev=dry,file=dry.pcap"]
    if args.network != "isolated":
        # QEMU suppresses the DHCP gateway option in restricted mode.
        # Only --live-ai drives the explicit consent prompt.
        restricted = ",restrict=on" if args.network in ("nonet", "unplugged") else ""
        cmd += ["-netdev", "user,id=lan" + restricted,
                "-device", f"{args.nic_model},id=adapter,netdev=lan{second_slot}"]
    return cmd


def check_network(monitor, scenario, model, ready, started):
    """Prove keyboard response, then check live updates without forcing redraws."""
    expected = {"none": "no-device", "nonet": "disabled", "unplugged": "no-link",
                "isolated": "no-lease"}.get(scenario, "ready")
    serial = monitor.work / "serial.log"
    offset = serial.stat().st_size
    before = time.monotonic()
    monitor.type_line("n")
    monitor.wait_for(ready, offset)
    latency = time.monotonic() - before
    transitions = []

    def observe(state, offset):
        monitor.wait_for(f"KERNAID_NET state={state}", offset)
        transitions.append(f"{state}@{time.monotonic() - started:.1f}s")

    observe(expected, offset)
    if scenario == "replug" and model == "usb-net":
        # QEMU's USB Ethernet model does not propagate set_link to the
        # guest. Hot-unplug the actual adapter, then insert it again.
        offset = serial.stat().st_size
        monitor.command("device_del", id="adapter")
        observe("no-device", offset)
        offset = serial.stat().st_size
        monitor.command("device_add", driver="usb-net", id="adapter", netdev="lan")
        observe("ready", offset)
    elif scenario == "replug":
        for up, state in ((False, "no-link"), (True, "ready")):
            offset = serial.stat().st_size
            monitor.command("set_link", name="lan", up=up)
            observe(state, offset)
    offset = serial.stat().st_size
    monitor.type_line("d")
    monitor.wait_for("KERNAID_DRIVERS", offset)
    monitor.type_line("")
    monitor.wait_for(ready, offset)
    return f"input={latency:.2f}s states={','.join(transitions)} drivers=opened"


def command_line(args, mode, media, work):
    cmd = [
        args.qemu, "-accel", "tcg", "-m", str(args.memory),
        "-display", "none", "-serial", "file:serial.log", "-monitor", "none",
        "-qmp", "stdio", "-no-reboot", "-boot", "strict=on",
    ]
    if mode == "bios" and args.usb_keyboard:
        cmd += ["-machine", "pc,i8042=off"]
    if mode != "bios":
        secure = mode == "secure"
        stage(args.ovmf_dir / ("OVMF_CODE_4M.secboot.fd" if secure else "OVMF_CODE_4M.fd"),
              work / "code.fd")
        stage(args.ovmf_dir / ("OVMF_VARS_4M.ms.fd" if secure else "OVMF_VARS_4M.fd"),
              work / "vars.fd")
        cmd += [
            "-machine", "q35,smm=on" + (",i8042=off" if args.usb_keyboard else ""),
            "-drive", "if=pflash,unit=0,format=raw,readonly=on,file=code.fd",
            "-drive", "if=pflash,unit=1,format=raw,file=vars.fd",
        ]
        if secure:
            cmd += ["-global", "driver=cfi.pflash01,property=secure,value=on"]
    image = "if=none,id=boot,format=raw,readonly=on,file=rescue.iso"
    if media == "cd":
        cmd += ["-drive", image + ",media=cdrom", "-device", "ide-cd,drive=boot,bootindex=1"]
        if args.nic_model == "usb-net" or args.usb_keyboard:
            cmd += ["-device", "qemu-xhci"]
    else:
        cmd += ["-drive", image, "-device", "qemu-xhci",
                "-device", "usb-storage,drive=boot,bootindex=1"]
    if args.usb_keyboard:
        cmd += ["-device", "usb-kbd"]
    cmd += network_devices(args)
    if args.fixture:
        controller = {"nvme": "nvme,serial=KA-TEST", "virtio": "virtio-blk-pci",
                      "sata": "ide-hd,bus=targetahci.0"}[args.disk]
        if args.disk == "sata":
            cmd += ["-device", "ich9-ahci,id=targetahci"]
        cmd += ["-drive", "if=none,id=fixture,format=raw,file=fixture.img",
                "-device", controller + ",drive=fixture"]
    return cmd


def run_guest(args, mode, media, work):
    name = f"{mode}-{media}"
    if args.network:
        name += f"-{args.network}-{args.nic_model}"
    cmd = command_line(args, mode, media, work)
    (work / "serial.log").touch()
    started = time.monotonic()
    deadline = started + args.timeout
    monitor = None
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as guest:
        try:
            monitor = Monitor(guest, work, deadline)
            if args.network == "nonet":
                monitor.choose_nonet(mode)
            if args.network == "unplugged":
                monitor.command("set_link", name="lan", up=False)
            firmware = "bios" if mode == "bios" else "uefi"
            suffix = " secure=1" if mode == "secure" else ""
            ready = f"KERNAID_CORE_READY mode={firmware}{suffix}"
            initial = monitor.wait_for(ready)
            metrics = f"boot={time.monotonic() - started:.1f}s"
            if args.network:
                metrics += f" network={args.network}"
                if args.network != "none":
                    metrics += f" nic={args.nic_model}"
                metrics += " " + check_network(monitor, args.network, args.nic_model, ready, started)
            if args.fixture:
                monitor.type_line("1")
                monitor.wait_for(f"KERNAID_CORE_CHECK fs={args.fs} state={args.expect}")
            if args.live_ai or args.preview_ai:
                if b"KERNAID_NET state=" in initial:
                    monitor.wait_for("KERNAID_NET state=ready")
                else:
                    time.sleep(2)  # RC1 has no lease marker.
                monitor.type_line("")
                monitor.wait_for("KERNAID_AI_PREVIEW")
                monitor.type_line("il pc non si avvia")
                monitor.wait_for("KERNAID_AI_CONFIRM")
                if args.live_ai:
                    monitor.type_line("s")
                    monitor.wait_for("KERNAID_AI_ANSWER_OK")
                else:
                    offset = (work / "serial.log").stat().st_size
                    monitor.type_line("n")
                    monitor.wait_for(ready, offset)
                    metrics += " ai=preview-cancelled"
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
    if args.network in ("isolated", "failover"):
        # DHCP client -> server UDP ports, BOOTREQUEST and the DHCP magic
        # cookie at the fixed offset after the UDP and BOOTP headers.
        trace = (work / "dry.pcap").read_bytes()
        if not re.search(rb"\x00\x44\x00\x43.{4}\x01.{235}\x63\x82\x53\x63", trace, re.S):
            raise RuntimeError("no DHCP request on first adapter")
        metrics += " first-dhcp=requested"
    return metrics


def run_case(args, mode, media):
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="kernaid-smoke-") as directory:
        work = Path(directory)
        iso_hash = stage(args.iso, work / "rescue.iso")
        if args.fixture:
            initial = stage(args.fixture, work / "fixture.img")
        try:
            metrics = run_guest(args, mode, media, work)
        finally:
            if args.fixture:
                with (work / "fixture.img").open("rb") as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() != initial:
                        raise RuntimeError("fixture changed during guest run")
    result = f"PASS {mode}-{media} {time.monotonic() - start:.1f}s iso={iso_hash} {metrics}"
    if args.fixture:
        result += f" {args.disk} {args.fs}={args.expect} writes=0 fixture={initial}"
    if args.lab:
        result += " lab=backup+repair+rollback"
    if args.usb_keyboard:
        result += " keyboard=usb-only"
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
    parser.add_argument("--usb-keyboard", action="store_true", help="disable PS/2, use only a USB keyboard")
    parser.add_argument("--preview-ai", action="store_true", help="exercise the AI preview and decline transmission")
    parser.add_argument("--live-ai", action="store_true", help="opt into one real Gemrouter call using ONLY a synthetic VM fixture and a private test image")
    parser.add_argument("--network", choices=SCENARIOS,
                        help="exercise the console with virtual NICs, no AI requests")
    parser.add_argument("--nic-model", choices=NIC_MODELS, default="virtio-net-pci")
    parser.add_argument("--expect", choices=["healthy","repair-required","unsupported"], default="healthy")
    parser.add_argument("--fs", choices=["ext4", "ntfs"], default="ext4")
    parser.add_argument("--disk", choices=["virtio", "nvme", "sata"], default="virtio")
    parser.add_argument("--timeout", type=int, default=180, help="seconds per guest")
    parser.add_argument("--memory", type=int, default=512, help="RAM in MiB")
    parser.add_argument("--screenshot-dir", type=Path, help="save PPM files outside the checkout")
    args = parser.parse_args()
    if args.network == "unplugged" and args.nic_model == "usb-net":
        parser.error("USB Ethernet does not report simulated cable loss. Use --network replug")
    if args.preview_ai and (args.live_ai or args.network not in ("dhcp", "replug", "failover")):
        parser.error("--preview-ai needs --network dhcp, replug or failover and excludes --live-ai")
    if args.live_ai and args.network:
        parser.error("--network scenarios cannot make live AI requests")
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
