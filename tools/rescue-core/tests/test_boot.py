"""Fault-inject before graphical or console startup. Run after building the release binary.

Only a fresh RAM filesystem and the locked kernel are used. There is no
attached disk, adapter, credential, service or host filesystem in the VM.
"""

import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

CORE = Path(__file__).resolve().parents[1]
TARGET = CORE.parents[1] / "target"
CACHE = TARGET / "core-cache"
QEMU = shutil.which("qemu-system-x86_64")
APP = Path(os.environ.get("CARGO_TARGET_DIR", TARGET)) / "x86_64-unknown-linux-musl/release/kernaid-rescue-core"


def load(name):
    spec = importlib.util.spec_from_file_location(name, CORE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Hold both the child and its supervisor. Unlike a simple sleep in insmod,
# this also prevents the driver's four-second watchdog from making progress.
SHIM = b"""#!/bin/busybox sh
if [ "$1" = insmod ] && [ "$2" = /modules/e1000e.ko ]; then
    echo INJECTED_NET_STALL >/dev/ttyS0
    kill -STOP "$PPID"
    exec /bin/busybox sleep 120
fi
exec /bin/busybox "$@"
"""

BLOCKED_LSBLK = b"""#!/bin/busybox sh
echo INJECTED_DISK_STALL >/dev/ttyS0
exec /bin/busybox sleep 120
"""

@unittest.skipUnless(QEMU and APP.is_file() and (CACHE / "mini.iso").is_file(),
                     "needs QEMU and local Rescue Core build")
class BootTests(unittest.TestCase):
    def exercise(self, disk_stall, graphical=False):
        build, smoke = load("build"), load("smoke")
        files = {
            "usr/bin/busybox": SHIM,
            "usr/bin/kernaid-rescue-core": APP.read_bytes(),
            "usr/bin/lsblk": BLOCKED_LSBLK if disk_stall else
                b"""#!/bin/busybox sh\necho '{"blockdevices":[]}'\n""",
            "modules/net": b"/modules/e1000e.ko\n",
            "modules/input": b"",
            "modules/storage": b"",
        }
        for name in ("init", "dhcp", "net-up"):
            files[name] = (CORE / name).read_text().encode()
        if graphical:
            # Use the release input stack and fonts, without importing an ISO.
            packed = build.collect({name: build.fetch(CACHE, name) for name in build.LOCK})
            files["modules/input"] = packed["modules/input"]
            for path in files["modules/input"].decode().splitlines():
                files[path[1:]] = packed[path[1:]]
            for path in build.UI_FONTS:
                files[path] = packed[path]
        with build.payload(build.fetch(CACHE, "busybox-static")) as deb:
            for entry in deb:
                if entry.name.removeprefix("./") == "usr/bin/busybox":
                    files["bin/busybox"] = deb.extractfile(entry).read()
                    break
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            iso = build.pycdlib.PyCdlib()
            iso.open(str(build.fetch(CACHE, "mini.iso")))
            try:
                iso.get_file_from_iso(local_path=str(work / "linux"), rr_path="/linux")
            finally:
                iso.close()
            (work / "initrd.gz").write_bytes(build.ramdisk(files))
            serial = work / "serial.log"
            serial.touch()
            cmd = [QEMU, "-accel", "tcg", "-m", "256", "-nic", "none", "-display", "none",
                   "-qmp", "stdio", "-serial", "file:serial.log", "-monitor", "none",
                   "-no-reboot", "-kernel", "linux", "-initrd", "initrd.gz",
                   "-append", "console=tty0 quiet panic=1"]
            if graphical:
                cmd[-1] += " kernaid.gui vga=0x318"
            with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as guest:
                try:
                    monitor = smoke.Monitor(guest, work, time.monotonic() + 40)
                    monitor.wait_for("INJECTED_NET_STALL")
                    ui = "KERNAID_GUI" if graphical else "KERNAID_CORE"
                    if disk_stall:
                        monitor.wait_for("INJECTED_DISK_STALL")
                        ready = ui + "_INVENTORY_UNAVAILABLE"
                    else:
                        ready = ui + "_READY mode=bios secure=n/a choices=0"
                    monitor.wait_for(ready)
                    press = monitor.key if graphical else monitor.type_line
                    press("d")
                    monitor.wait_for("KERNAID_GUI_DRIVERS" if graphical else "KERNAID_DRIVERS")
                    offset = serial.stat().st_size
                    press("esc" if graphical else "")
                    monitor.wait_for(ready, offset)
                    if disk_stall:
                        offset = serial.stat().st_size
                        press("r")
                        monitor.wait_for(ready, offset)
                        self.assertEqual(serial.read_bytes().count(b"INJECTED_DISK_STALL"), 1)
                    monitor.command("quit")
                    guest.wait(timeout=5)
                finally:
                    if guest.poll() is None:
                        guest.kill()
                        guest.wait(timeout=5)

    def test_suspended_ethernet_driver_worker(self):
        self.exercise(False)

    def test_suspended_network_and_disk_workers(self):
        self.exercise(True)

    def test_graphics_with_suspended_network_and_disk_workers(self):
        self.exercise(True, graphical=True)
