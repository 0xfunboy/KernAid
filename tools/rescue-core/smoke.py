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
            if b"KERNAID_AI_UNAVAILABLE" in log:
                used = int(b"KERNAID_TOOL_PLAN source=gemrouter" in log)
                done = log.count(b"KERNAID_TOOL_DONE id=")
                plan = log.count(b"KERNAID_AI_CORRECTION stage=plan")
                analysis = log.count(b"KERNAID_AI_CORRECTION stage=analysis")
                raise TimeoutError(f"AI unavailable remote_plan={used} observations={done} "
                                   f"plan_corrections={plan} analysis_corrections={analysis}")
            if b"KERNAID_LAB_FAILED" in log:
                raise TimeoutError("guest reported a failed check")
            if marker.startswith("KERNAID_GUI_") and b"KERNAID_CORE_READY" in log:
                raise TimeoutError("guest dropped to the console before " + marker)
            if marker.encode() in log:
                return log
            time.sleep(0.2)
        tail = serial.read_bytes()[-500:]
        raise TimeoutError(f"serial timeout waiting for {marker}, last output {tail!r}")

    def screenshot(self, folder, name):
        self.command("screendump", filename="screen.ppm")
        frame = (self.work / "screen.ppm").read_bytes()
        if folder:
            with (folder / (name + ".ppm")).open("xb") as output:
                output.write(frame)
        return frame

    def key(self, key):
        self.command("send-key", keys=[{"type": "qcode", "data": "spc" if key == " " else key}],
                     **{"hold-time": 45})
        time.sleep(0.13)

    def type_line(self, text):
        for key in [*text, "ret"]:
            self.key(key)

    def click_drivers(self, initial, width, height):
        # Derive the target from the actual layout, which scales with the
        # firmware framebuffer. Only bounded numeric coordinates enter QMP.
        match = re.search(rb"KERNAID_GUI_TARGET x=(\d+) y=(\d+) width=(\d+) height=(\d+)\r?\n",
                          initial)
        if not match:
            raise RuntimeError("no pointer target for the driver view")
        x, y, w, h = map(int, match.groups())
        if (w, h) != (width, height) or not (0 < x < w and 0 < y < h):
            raise RuntimeError("invalid driver view target or screen dimensions")
        # Force reports for both axes even when the tablet started at one
        # of the requested coordinates. Send a distinct click and release.
        for px, py in [(1, 1), (x * 32767 // (w - 1), y * 32767 // (h - 1))]:
            self.command("input-send-event", events=[
                {"type": "abs", "data": {"axis": "x", "value": px}},
                {"type": "abs", "data": {"axis": "y", "value": py}},
            ])
            time.sleep(0.13)
        for down in (True, False):
            self.command("input-send-event", events=[
                {"type": "btn", "data": {"button": "left", "down": down}},
            ])
            time.sleep(0.13)

    def choose_entry(self, mode, index):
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
                self.type_line(["down"] * index)
                return
            time.sleep(0.2)
        raise TimeoutError(f"boot menu unavailable for entry {index + 1}")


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


def check_link(monitor, scenario, model, started, offset):
    """Observe initial state and live updates without forcing redraws."""
    expected = {"none": "no-device", "nonet": "disabled", "unplugged": "no-link",
                "isolated": "no-lease"}.get(scenario, "ready")
    serial = monitor.work / "serial.log"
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
    return "states=" + ",".join(transitions)


def check_network(monitor, scenario, model, ready, started):
    serial = monitor.work / "serial.log"
    offset = serial.stat().st_size
    before = time.monotonic()
    monitor.type_line("n")
    monitor.wait_for(ready, offset)
    latency = time.monotonic() - before
    states = check_link(monitor, scenario, model, started, offset)
    offset = serial.stat().st_size
    monitor.type_line("d")
    monitor.wait_for("KERNAID_DRIVERS", offset)
    monitor.type_line("")
    monitor.wait_for(ready, offset)
    return f"input={latency:.2f}s {states} drivers=opened"


def check_gui(monitor, args, name, initial, ready, started):
    # Validate the actual QEMU framebuffer even if no screenshot was requested.
    # A serial marker alone would miss a blank display or a text-only console.
    time.sleep(0.35)
    frame = monitor.screenshot(args.screenshot_dir, name + "-dashboard")
    header = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", frame)
    if not header:
        raise RuntimeError("invalid QEMU framebuffer header")
    width, height = map(int, header.groups())
    pixels = memoryview(frame)[header.end():]
    if len(pixels) != 3 * width * height or min(width, height) < 2:
        raise RuntimeError("invalid QEMU framebuffer dimensions")
    if len({bytes(pixels[i:i+3]) for i in range(0, len(pixels), 3 * 37)}) < 32:
        raise RuntimeError("blank or text-only framebuffer")
    result = f" gui={width}x{height}"
    if args.network:
        result += " " + check_link(monitor, args.network, args.nic_model, started, 0)
    serial = monitor.work / "serial.log"
    offset = serial.stat().st_size
    if args.gui_mouse:
        monitor.click_drivers(initial, width, height)
    else:
        monitor.key("d")
    monitor.wait_for("KERNAID_GUI_DRIVERS", offset)
    time.sleep(0.35)
    if frame == monitor.screenshot(args.screenshot_dir, name + "-drivers"):
        raise RuntimeError("driver view did not repaint")
    offset = serial.stat().st_size
    monitor.key("esc")
    monitor.wait_for(ready, offset)
    return result + (" drivers=mouse" if args.gui_mouse else " drivers=keyboard")


def check_tools(log, source, expected):
    plan = b"KERNAID_TOOL_PLAN source=" + source
    done = b"KERNAID_TOOL_DONE id=" + expected
    end = re.search(rb"KERNAID_TOOL_LOOP count=(\d+)", log)
    remote = source == b"gemrouter"
    before = b"KERNAID_AI_CONFIRM" if remote else b"KERNAID_AI_PREVIEW"
    after = b"KERNAID_AI_ANSWER_OK" if remote else b"KERNAID_LOCAL_GUIDE"
    if not end or not (0 <= log.find(before) < log.find(plan) < log.find(done)
                       < end.start() < log.find(after)):
        raise RuntimeError("missing ordered plan, real observation or tool completion")
    if log.count(b"KERNAID_TOOL_PLAN source=") != 1 or log.count(b"KERNAID_TOOL_LOOP count=") != 1:
        raise RuntimeError("expected one approved diagnostic loop")
    readings = log[log.find(plan):end.start()]
    count = readings.count(b"KERNAID_TOOL_DONE id=")
    if count != int(end.group(1)) or count != log.count(b"KERNAID_TOOL_DONE id="):
        raise RuntimeError("tool count does not match guest observations")
    corrections = log.count(b"KERNAID_AI_CORRECTION stage=")
    if corrections > int(remote):
        raise RuntimeError("unexpected additional AI request")
    return f" tools={count} corrections={corrections}"


def check_ai(monitor, args, name, initial, ready):
    metrics = ""
    if args.offline_guide:
        serial = monitor.work / "serial.log"
        start = serial.stat().st_size
        monitor.key("f3")
        monitor.wait_for("KERNAID_AI_PREVIEW", start)
        monitor.type_line("prima salva i pdf poi verifica rete e audio")
        log = monitor.wait_for("KERNAID_LOCAL_GUIDE", start)
        if args.require_tools:
            metrics = check_tools(log, b"local", b"network")
        if b"KERNAID_AI_CONFIRM" in log or b"KERNAID_AI_ANSWER_OK" in log:
            raise RuntimeError("offline guide unexpectedly routed to remote review")
        if args.screenshot_dir:
            time.sleep(0.35)
            monitor.screenshot(args.screenshot_dir, name + "-local")
        offset = serial.stat().st_size
        monitor.key("esc")
        monitor.wait_for(ready, offset)
        return " ai=local-guide" + metrics
    if args.gui or b"KERNAID_NET state=" in initial:
        monitor.wait_for("KERNAID_NET state=ready")
    else:
        time.sleep(2)  # RC1 has no lease marker.
    monitor.key("ret")
    monitor.wait_for("KERNAID_AI_PREVIEW")
    monitor.type_line("il pc non si avvia")
    monitor.wait_for("KERNAID_AI_CONFIRM")
    if args.gui and args.screenshot_dir:
        time.sleep(0.35)
        monitor.screenshot(args.screenshot_dir, name + "-preview")
    if args.live_ai:
        if args.gui:
            monitor.key("s")
        else:
            monitor.type_line("s")
        log = monitor.wait_for("KERNAID_AI_ANSWER_OK")
        if args.require_tools:
            metrics = check_tools(log, b"gemrouter", b"boot")
        if args.gui and args.screenshot_dir:
            time.sleep(0.35)
            monitor.screenshot(args.screenshot_dir, name + "-answer")
        return " llm=live-answer" + metrics
    offset = (monitor.work / "serial.log").stat().st_size
    if args.gui:
        monitor.key("esc")
    else:
        monitor.type_line("n")
    monitor.wait_for(ready, offset)
    return " ai=preview-cancelled"


def check_fallback(monitor, console, graphical):
    serial = monitor.work / "serial.log"
    if graphical:
        offset = serial.stat().st_size
        monitor.key("f10")
        if b"KERNAID_GUI_UNAVAILABLE" in monitor.wait_for(console, offset):
            raise RuntimeError("GUI failed during F10 handoff")
    else:
        log = serial.read_bytes()
        if b"KERNAID_GUI_UNAVAILABLE" not in log or b"KERNAID_GUI_READY" in log:
            raise RuntimeError("no proof of automatic GUI fallback without VGA")
    # Verify a fresh console response, including restored keyboard mode.
    offset = serial.stat().st_size
    monitor.type_line("n")
    monitor.wait_for(console, offset)
    return " fallback=f10" if graphical else " fallback=no-vga"


def command_line(args, mode, media, work):
    cmd = [
        args.qemu, "-accel", "tcg", "-m", str(args.memory),
        "-display", "none", "-serial", "file:serial.log", "-monitor", "none",
        "-qmp", "stdio", "-no-reboot", "-boot", "strict=on",
    ]
    if args.auto_fallback:
        cmd += ["-vga", "none"]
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
    if args.usb_128gb:
        # Size a disposable overlay, never the source file. The guest sees a
        # removable drive with the remaining capacity blank after a raw write.
        if (work / "rescue.iso").stat().st_size not in (128 << 20, 1 << 30):
            raise ValueError("the dual USB disk image must be exactly 128 MiB or 1 GiB")
        subprocess.run([args.qemu_img, "create", "-q", "-f", "qcow2", "-F", "raw",
                        "-b", "rescue.iso", "removable.qcow2", "128000000000"],
                       cwd=work, check=True, timeout=30)
        image = "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2"
    if media == "cd":
        cmd += ["-drive", image + ",media=cdrom", "-device", "ide-cd,drive=boot,bootindex=1"]
        if args.nic_model == "usb-net" or args.usb_keyboard or args.gui_mouse:
            cmd += ["-device", "qemu-xhci"]
    else:
        cmd += ["-drive", image, "-device", "qemu-xhci",
                "-device", "usb-storage,drive=boot,bootindex=1" +
                (",removable=on" if args.usb_128gb else "")]
    if args.usb_keyboard:
        cmd += ["-device", "usb-kbd"]
    if args.gui_mouse:
        cmd += ["-device", "usb-tablet"]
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
    if args.gui:
        name += "-gui"
    if args.network:
        name += f"-{args.network}-{args.nic_model}"
    cmd = command_line(args, mode, media, work)
    serial = work / "serial.log"
    serial.touch()
    started = time.monotonic()
    deadline = started + args.timeout
    monitor = None
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as guest:
        try:
            monitor = Monitor(guest, work, deadline)
            if args.usb_128gb:
                drives = [d for d in monitor.command("query-block") if d["device"] == "boot"]
                if (len(drives) != 1 or not drives[0]["removable"] or not drives[0]["inserted"]["ro"]
                        or drives[0]["inserted"]["image"]["virtual-size"] != 128000000000):
                    raise RuntimeError("guest removable drive geometry or read-only flag mismatch")
            if args.network == "unplugged":
                monitor.command("set_link", name="lan", up=False)
            if args.network == "nonet":
                monitor.choose_entry(mode, 1)
            elif not (args.gui or args.rc2 or args.auto_fallback):
                monitor.choose_entry(mode, 2)
            firmware = "bios" if mode == "bios" else "uefi"
            suffix = " secure=1" if mode == "secure" else ""
            console = f"KERNAID_CORE_READY mode={firmware}{suffix}"
            ready = f"KERNAID_GUI_READY mode={firmware}{suffix}" if args.gui else console
            initial = monitor.wait_for(ready)
            if not (args.gui or args.auto_fallback) and b"KERNAID_GUI_" in initial:
                raise RuntimeError("direct console boot unexpectedly attempted graphics")
            metrics = f"boot={time.monotonic() - started:.1f}s"
            if args.network:
                metrics += f" network={args.network}"
                if args.network != "none":
                    metrics += f" nic={args.nic_model}"
            if args.gui:
                metrics += check_gui(monitor, args, name, initial, ready, started)
            elif args.network:
                metrics += " " + check_network(monitor, args.network, args.nic_model, ready, started)
            if args.fixture:
                if args.gui:
                    offset = serial.stat().st_size
                    monitor.key("f2")
                    monitor.wait_for("KERNAID_GUI_STORAGE", offset)
                    if args.screenshot_dir:
                        time.sleep(0.35)
                        monitor.screenshot(args.screenshot_dir, name + "-storage")
                offset = serial.stat().st_size
                if args.gui:
                    monitor.key("1")
                else:
                    monitor.type_line("1")
                checked = f"KERNAID_CORE_CHECK fs={args.fs} state={args.expect}"
                report = monitor.wait_for(checked, offset)
                if args.gui:
                    monitor.wait_for(ready, offset + report.index(checked.encode()))
                    if args.screenshot_dir:
                        time.sleep(0.35)
                        monitor.screenshot(args.screenshot_dir, name + "-result")
            if args.live_ai or args.preview_ai or args.offline_guide:
                metrics += check_ai(monitor, args, name, initial, ready)
            if args.gui or args.auto_fallback:
                metrics += check_fallback(monitor, console, args.gui)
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
            if args.screenshot_dir and not args.auto_fallback:
                time.sleep(0.4)
                monitor.screenshot(args.screenshot_dir, name + "-console" if args.gui else name)
            monitor.command("quit")
            guest.wait(timeout=5)
        except TimeoutError:
            if args.screenshot_dir and not args.auto_fallback and monitor and guest.poll() is None:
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
    if args.usb_128gb:
        result += " removable=128GB"
    print(result, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--usb-128gb", action="store_true",
                        help="simulate an empty 128 GB removable drive after writing the dual USB image")
    parser.add_argument("--offline-guide", action="store_true",
                        help="exercise the graphical offline guide with no network adapter")
    parser.add_argument("--iso", required=True, type=Path)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--ovmf-dir", type=Path, default=Path("/usr/share/OVMF"))
    parser.add_argument("--mode", choices=["bios", "uefi", "secure", "all"], default="all")
    parser.add_argument("--media", choices=["cd", "usb", "all"], default="all")
    parser.add_argument("--fixture", type=Path, help="disposable local disk image")
    parser.add_argument("--lab", action="store_true", help="exercise the separate fixture lab")
    parser.add_argument("--gui", action="store_true", help="test the default graphical boot and F10 console fallback")
    parser.add_argument("--gui-mouse", action="store_true", help="click a graphical control with a USB tablet (implies --gui)")
    parser.add_argument("--auto-fallback", action="store_true", help="boot without a VGA card and verify the automatic console fallback")
    parser.add_argument("--rc2", action="store_true", help="use a legacy image whose default boot is the console")
    parser.add_argument("--usb-keyboard", action="store_true", help="disable PS/2, use only a USB keyboard")
    parser.add_argument("--preview-ai", action="store_true", help="exercise the AI preview and decline transmission")
    parser.add_argument("--live-ai", action="store_true", help="opt into real Gemrouter calls using ONLY a synthetic VM fixture and a private test image")
    parser.add_argument("--require-tools", action="store_true", help="verify actual tool completion and the planner used")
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
    args.gui = args.gui or args.gui_mouse
    if args.require_tools and not (args.offline_guide or args.live_ai):
        parser.error("--require-tools needs --live-ai or --offline-guide")
    if args.offline_guide and (not args.gui or args.network != "none" or args.live_ai or args.preview_ai):
        parser.error("--offline-guide requires --gui --network none and excludes remote options")
    if args.gui and (args.rc2 or args.network == "nonet" or args.lab):
        parser.error("--gui requires the standard graphical boot. The emergency, lab and RC2 tests use the console")
    if args.auto_fallback and (args.gui or args.rc2 or args.network == "nonet" or args.lab):
        parser.error("--auto-fallback requires the default graphical boot without a GUI or legacy menu override")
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
    if args.usb_128gb:
        args.qemu_img = str(Path(args.qemu).with_name("qemu-img" + Path(args.qemu).suffix))
        if args.media != "usb" or not Path(args.qemu_img).is_file():
            parser.error("--usb-128gb requires --media usb, a 128 MiB or 1 GiB image and qemu-img next to QEMU")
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
