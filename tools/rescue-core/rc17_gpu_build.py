"""Rebuild RC17 probe from locked GLSL and C sources, or run the CPU-only QEMU check.

No host GPU, networking, data disks or credential profiles. Regeneration is a
separate engineering step; integrating a new helper requires a fresh SHA-256 pin.
"""
import argparse
import base64
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import build
import rc17_gpu as gpu
from rescue_paths import LINUX
from usb import ordinary, require, sha


QEMU = Path(r"D:\ailab\TestData\KernAid-0.2.0\Roadmap\P91-Evidence\USB-Tools\tools\qemu\qemu-system-x86_64.exe")
ZIG = Path(r"D:\ailab\KernAid-RC10-Lab\Wof\zig-x86_64-windows-0.15.2\zig.exe")
ZIG_PIN = "d408dd38eed3e5204af841bcebf70502a4dbbb8399a3a3262be55059370bc018"
QEMU_PIN = "47d57a6072e0bb3bd98f87926eb129eb1736dfe818c67b3b81ef7ce4edd0b3cd"
CACHE = LINUX / "packages"
INIT = b"""#!/usr/bin/busybox sh
bb=/usr/bin/busybox
$bb mount -t devtmpfs devtmpfs /dev
exec </dev/null >/dev/ttyS0 2>&1
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
export PATH=/usr/bin HOME=/tmp LANG=C
$bb chmod 1777 /tmp
"""


def exercise(files, init):
    require(sha(ordinary(QEMU).read_bytes()) == QEMU_PIN, "unknown QEMU")
    files["init"] = INIT + init + b"\n$bb poweroff -f\n"
    with build.payload(gpu.cached("busybox-static")) as data:
        for member in data:
            if member.isfile() and member.name.removeprefix("./") == "usr/bin/busybox":
                files["usr/bin/busybox"] = data.extractfile(member).read()
                break
    with tempfile.TemporaryDirectory(dir=gpu.WORK, prefix="vk-") as temp:
        iso = build.pycdlib.PyCdlib()
        iso.open(str(gpu.cached("mini.iso")))
        try:
            iso.get_file_from_iso(local_path=str(Path(temp, "linux")), rr_path="/linux")
        finally:
            iso.close()
        Path(temp, "guest.gz").write_bytes(build.ramdisk(files))
        guest = subprocess.run([QEMU, "-accel", "tcg", "-cpu", "max", "-smp", "2",
                                "-m", "1280", "-nic", "none", "-display", "none",
                                "-monitor", "none", "-serial", "stdio", "-no-reboot",
                                "-kernel", "linux", "-initrd", "guest.gz",
                                "-append", "console=ttyS0 quiet panic=1"],
                               cwd=temp, stdout=subprocess.PIPE, timeout=180, check=True)
    return guest.stdout.replace(b"\r", b"")


def shader(objects):
    files = {path: data for path, data in objects.items() if path in
             {"lib/libc.so.6", "lib/libstdc++.so.6", "lib/libgcc_s.so.1", "lib/libm.so.6"}}
    files["lib64/ld-linux-x86-64.so.2"] = objects["lib/ld-linux-x86-64.so.2"]
    files["patterns.comp"] = ordinary(gpu.HERE / "patterns.comp").read_bytes()
    with build.payload(gpu.package(CACHE, "glslang-tools")) as data:
        for member in data:
            if member.isfile() and member.name.removeprefix("./") == "usr/bin/glslang":
                files["usr/bin/glslang"] = data.extractfile(member).read()
                break
    report = exercise(files, b"""
if /usr/bin/glslang -V /patterns.comp -o /tmp/p.spv; then
    echo SPIRV_START
    $bb base64 /tmp/p.spv
    echo SPIRV_END
    $bb sha256sum /tmp/p.spv
fi
""")
    text = re.search(rb"SPIRV_START\n([A-Za-z0-9+/=\n]+)SPIRV_END\n([a-f0-9]{64})", report)
    require(text, "missing glslang output")
    data = base64.b64decode(text[1].replace(b"\n", b""), validate=True)
    require(sha(data) == text[2].decode("ascii") and data[:4] == b"\x03\x02\x23\x07"
            and 1000 < len(data) < 32768 and len(data) % 4 == 0, "SPIR-V readback")
    return data


SPV = "075c94d002a6b3e053a9ba62d93538b8fbe86b499eaaf0de67ac635cdd4e7ed9"


def compile_probe(objects, spv, *, software=False):
    require(sha(ordinary(ZIG).read_bytes()) == ZIG_PIN and sha(spv) == SPV, "compiler or shader drift")
    variants = {"probe": []}
    if software:
        variants.update(cpu=["-DKA_LAB_SOFTWARE"], bad=["-DKA_LAB_SOFTWARE", "-DKA_LAB_MISMATCH"])
    with tempfile.TemporaryDirectory(dir=gpu.WORK, prefix="cc-") as temp:
        dest = Path(temp)
        with build.payload(gpu.package(CACHE, "libvulkan-dev")) as data:
            for entry in data:
                n = entry.name.removeprefix("./usr/include/")
                if entry.isfile() and re.fullmatch(r"(vulkan|vk_video)/[a-zA-Z0-9._]+\.h", n):
                    header = dest / "include" / n
                    header.parent.mkdir(exist_ok=True, parents=True)
                    header.write_bytes(data.extractfile(entry).read())
        words = struct.unpack(f"<{len(spv)//4}I", spv)
        values = ",".join(f"0x{i:08x}" for i in words)
        (dest / "shader.h").write_text(f"static const uint32_t shader[]={{ {values} }};\n", encoding="ascii")
        (dest / "probe.c").write_bytes(ordinary(gpu.HERE / "probe.c").read_bytes())
        (dest / "libvulkan.so.1").write_bytes(objects["lib/libvulkan.so.1"])
        for name, flags in variants.items():
            env = dict(os.environ, TEMP=str(gpu.WORK), TMP=str(gpu.WORK),
                       ZIG_GLOBAL_CACHE_DIR=str(gpu.WORK / "zig-cache"),
                       ZIG_LOCAL_CACHE_DIR=str(gpu.WORK / "zig-local"), SOURCE_DATE_EPOCH="1795252581")
            subprocess.run([ZIG, "cc", "-target", "x86_64-linux-gnu.2.41", "-std=gnu11",
                            "-Iinclude", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie",
                            "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", "-Wl,-z,relro",
                            "-Wl,-z,now", "-Wl,-z,noexecstack", "-s", "-o", "result", *flags,
                            "probe.c", "libvulkan.so.1"], cwd=temp, env=env, timeout=180, check=True)
            blob = ordinary(dest / "result").read_bytes()
            require(blob.startswith(b"\x7fELF") and 0 < len(blob) < 1 << 20, "bad probe build")
            digest = sha(blob)
            print(name, digest, len(blob), flush=True)
            if name == "probe":
                require(digest == gpu.HELPER_PIN, "unreviewed helper, verify its digest before pinning")
            (dest / "result").replace(gpu.WORK / name)


def smoke_test():
    # QEMU standard VGA, no PCI passthrough. Probe driver linkage against
    # the exact kernel and dependencies while keeping real hardware untouched.
    order = " ".join(dict.fromkeys(" ".join(gpu.ORDERS.values()).split()))
    payload = {**gpu.objects(CACHE), **gpu.modules(), "probe": ordinary(gpu.WORK / "probe").read_bytes()}
    files = {gpu.PREFIX + path: body for path, body in payload.items()}
    report = exercise(files, b"""
gpu=/run/kernaid-gpu
for n in """ + order.encode("ascii") + b"""; do
    if ! test -d /sys/module/$n; then
        $bb insmod $gpu/modules/$n.ko || echo BAD_MODULE_$n
    fi
    if test -d /sys/module/$n; then
        echo LOADED_$n
    fi
done
export VK_DRIVER_FILES=$gpu/icd/intel_icd.json:$gpu/icd/radeon_icd.json
export VK_ICD_FILENAMES=$VK_DRIVER_FILES MESA_SHADER_CACHE_DISABLE=true
$gpu/lib/ld-linux-x86-64.so.2 --library-path $gpu/lib $gpu/probe
echo NO_DEVICE_$?
""")
    print(report.decode("ascii", "replace")[:2000])
    require(b"BAD_MODULE" not in report and b"NO_DEVICE_20\n" in report
            and all(b"LOADED_" + n.encode("ascii") + b"\n" in report for n in order.split()),
            "Vulkan kernel modules or no-device check failed")


def self_test():
    libs = gpu.objects(CACHE, drivers=("lvp",))
    files = {gpu.PREFIX + path: body for path, body in libs.items()}
    for n in ("cpu", "bad", "probe"):
        files[gpu.PREFIX + n] = ordinary(gpu.WORK / n).read_bytes()
    receipt = exercise(files, b"""
gpu=/run/kernaid-gpu
export VK_DRIVER_FILES=$gpu/icd/lvp_icd.json VK_ICD_FILENAMES=$gpu/icd/lvp_icd.json
export MESA_SHADER_CACHE_DISABLE=true LP_NUM_THREADS=1
for n in probe cpu bad; do
    $gpu/lib/ld-linux-x86-64.so.2 --library-path $gpu/lib $gpu/$n
    echo "$n"_"$?"
done
""")
    print(receipt.decode("ascii", "replace")[:2000])
    require(b"probe_20\n" in receipt and b"KA_CPU_ONLY 1 4 0\ncpu_42\n" in receipt
            and b"KA_CPU_ONLY 1 4 1\nbad_22\n" in receipt and b"KA_VK_1" not in receipt,
            "CPU test failed, not qualified for integration")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="Run the independent negative CPU controls")
    opts = parser.parse_args()
    require(all(sha(ordinary(gpu.HERE / n).read_bytes()) == d for n, d in gpu.SOURCES.items()),
            "unexpected GPU source or package list")
    closure = gpu.objects(CACHE)
    compile_probe(closure, shader(closure), software=opts.self_test)
    if opts.self_test:
        self_test()
        smoke_test()
