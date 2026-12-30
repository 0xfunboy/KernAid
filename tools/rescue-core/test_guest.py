"""Run the Rescue binary's Rust unit tests on its own kernel and musl target.

The VM has a disposable RAM disk only. Test code has neither a real device,
an assistant profile, a network interface nor a shared host directory.
"""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import build


INIT = b"""#!/usr/bin/busybox sh
bb=/usr/bin/busybox
$bb mount -t devtmpfs devtmpfs /dev
exec </dev/null >/dev/ttyS0 2>&1
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
export PATH=/usr/bin HOME=/tmp
if /tests --test-threads=1; then echo KERNAID_UNIT_OK; fi
$bb poweroff -f
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=build.REPO / "target/core-cache")
    parser.add_argument("--windows-lab", action="store_true", help="Include the private offline handlers on a RAM disk")
    args = parser.parse_args()
    qemu = shutil.which("qemu-system-x86_64")
    if not qemu:
        parser.error("qemu-system-x86_64 is required")
    cargo = subprocess.run(
        ["cargo", "test", "--no-run", "--locked", "--release", "--message-format=json",
         *(["--features", "rescue-windows-offline-lab"] if args.windows_lab else []),
         "--target", build.TARGET, "-p", "kernaid-linux-pack", "--bin", build.APP],
        cwd=build.REPO, stdout=subprocess.PIPE,
    )
    tests = []
    for msg in map(json.loads, cargo.stdout.splitlines()):
        if msg["reason"] == "compiler-message":
            print(msg["message"]["rendered"])
        if (msg["reason"] == "compiler-artifact" and msg["target"]["name"] == build.APP
                and msg["profile"]["test"] and msg.get("executable")):
            tests.append(Path(msg["executable"]))
    cargo.check_returncode()
    if len(tests) != 1 or not tests[0].is_file():
        raise RuntimeError("expected exactly one compiled test binary")
    files = {"tests": tests[0].read_bytes(), "init": INIT}
    with build.payload(build.fetch(args.cache, "busybox-static")) as deb:
        for entry in deb:
            if entry.name.removeprefix("./") == "usr/bin/busybox" and entry.isfile():
                files["usr/bin/busybox"] = deb.extractfile(entry).read()
                break
    with tempfile.TemporaryDirectory(prefix="kernaid-unit-") as work:
        iso = build.pycdlib.PyCdlib()
        iso.open(str(build.fetch(args.cache, "mini.iso")))
        try:
            iso.get_file_from_iso(local_path=str(Path(work, "linux")), rr_path="/linux")
        finally:
            iso.close()
        Path(work, "tests.gz").write_bytes(build.ramdisk(files))
        guest = subprocess.run([
            qemu, "-accel", "tcg", "-m", "384", "-nic", "none", "-display", "none",
            "-serial", "stdio", "-monitor", "none", "-no-reboot", "-kernel", "linux",
            "-initrd", "tests.gz", "-append", "console=ttyS0 quiet panic=1",
        ], cwd=work, stdout=subprocess.PIPE, timeout=100, check=True)
    print(guest.stdout.decode("utf-8", errors="replace"))
    if (b"KERNAID_UNIT_OK" not in guest.stdout or not re.search(
            rb"test result: ok\. [1-9]\d* passed; 0 failed; 0 ignored", guest.stdout)):
        raise RuntimeError("the complete Rescue unit suite did not pass")


if __name__ == "__main__":
    main()
