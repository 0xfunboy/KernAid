"""RC17 optical/USB GPU payload from pinned files, completely offline.

The two Debian index digests below bind the same trixie InRelease as RC6.
Mesa ANV + RADV only. Lavapipe is confined to the RAM-only build self-test.
No capsule, BIOS flasher, network manager or script is staged.
"""
from io import BytesIO
import json
import lzma
from pathlib import Path
import re

from elftools.elf.elffile import ELFFile

import build
from rc16_wifi import cached, KERNEL
from usb import ordinary, require, sha


HERE = Path(__file__).with_name("rc17_gpu")
WORK = Path("D:/ailab/KernAid-RC17-Lab/GPU")
LOCK = json.loads((HERE / "debian.lock.json").read_text(encoding="ascii"))
MAIN = "be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412"
NONFREE = "a6805dc5ddda1c8038f410f59be9e3442810deb8f499d2a14c2df5cc50bba311"
PREFIX = "run/kernaid-gpu/"
DRIVERS = ("intel", "radeon")
FIRMWARE = {"firmware-amd-graphics": "amdgpu", "firmware-intel-graphics": "i915"}
GCC = {"libgcc-s1", "libstdc++6"}
ORDERS = {
    "i915": "drm drm_kms_helper rc_core cec drm_display_helper wmi video ttm drm_buddy i2c_algo_bit i915",
    "amdgpu": ("drm gpu_sched ttm drm_kms_helper rc_core cec drm_display_helper amdxcp drm_suballoc_helper "
                "drm_exec wmi video drm_ttm_helper drm_buddy i2c_algo_bit crc16 amdgpu"),
}
HELPER_PIN = "025615696c930d97a60702750a9ec5e2dd7d6d1023e8ff6603df0fcf2b955cef"
SOURCES = {
    "patterns.comp": "657385341adab9fad46342c1f6e4fcc8550d6fa34f9486dc1b65c00b4ba4cb9e",
    "probe.c": "477f2caff198f207a53bc8562796ffeac0c99db14c1d1f54f85a16a483ad5291",
    "debian.lock.json": "27d3b088edcc729412fe8e1e69e6a8a5cbde2c6dda92c068eb2204949318108f",
}


def package(cache, name):
    pin = LOCK[name]
    rel = Path(pin["Filename"]).name
    path = cache / rel
    if not path.exists():
        path = WORK / rel
    ordinary(path)
    require(path.stat().st_size == int(pin["Size"]) <= 96 << 20 and
            sha(path.read_bytes()) == pin["SHA256"], "unexpected GPU package " + name)
    return path


def objects(cache, drivers=DRIVERS):
    """Retain the complete dynamic ELF dependency closure and original ICD manifests."""
    objects = {}
    manifest = {}
    copyright_files = {}
    needed = {f"libvulkan_{driver}.so" for driver in drivers} | {"libvulkan.so.1"}
    for package_name in sorted(LOCK):
        if package_name in FIRMWARE or package_name == "glslang-tools":
            continue
        with build.payload(package(cache, package_name)) as data:
            for item in data:
                if not item.isfile():
                    continue
                path = item.name.removeprefix("./")
                name = Path(path).name
                if path == f"usr/share/doc/{package_name}/copyright":
                    copyright_files["doc/" + package_name + ".txt"] = data.extractfile(item).read()
                if path.startswith("usr/share/vulkan/icd.d/") and name in {f"{v}_icd.json" for v in drivers}:
                    body = data.extractfile(item).read()
                    shared = json.loads(body)["ICD"]["library_path"]
                    require(shared == "libvulkan_" + name[:-9] + ".so", "unexpected Vulkan ICD")
                    manifest["icd/" + name] = body
                if path.startswith("usr/lib/x86_64-linux-gnu/") and ".so" in name:
                    body = data.extractfile(item).read()
                    if not body.startswith(b"\x7fELF"):
                        continue
                    elf = ELFFile(BytesIO(body))
                    dynamic = elf.get_section_by_name(".dynamic")
                    if not dynamic:
                        continue
                    soname = next((t.soname for t in dynamic.iter_tags("DT_SONAME")), name)
                    require(soname not in objects, "duplicate GPU object")
                    objects[soname] = (package_name, body, build.dependencies(body))
        require("doc/" + package_name + ".txt" in copyright_files or package_name in GCC,
                "missing GPU notice " + package_name)
    require(len(manifest) == len(drivers), "missing Vulkan ICD")
    selected = {}
    while needed:
        lib = needed.pop()
        if lib in selected:
            continue
        require(lib in objects, "missing Vulkan dependency " + lib)
        package_name, body, deps = objects[lib]
        selected[lib] = body
        needed.update(deps)
    require("doc/gcc-14-base.txt" in copyright_files, "missing GCC notice")
    return {**{"lib/" + name: body for name, body in selected.items()}, **manifest, **copyright_files}


def firmware():
    """Resolve in-package firmware aliases to independent bytes. No external symlinks."""
    result = {}
    for package_name, driver in FIRMWARE.items():
        prefix = "usr/lib/firmware/" + driver + "/"
        output = "firmware/" + driver + "/"
        aliases = {}
        with build.payload(package(WORK, package_name)) as data:
            for item in data:
                path = item.name.removeprefix("./")
                if path == f"usr/share/doc/{package_name}/copyright" and item.isfile():
                    result["doc/" + package_name + ".txt"] = data.extractfile(item).read()
                if not path.startswith(prefix) or item.isdir():
                    continue
                name = path[len(prefix):]
                require(re.fullmatch(r"[a-zA-Z0-9._+-]+\.bin", name) and output + name not in result,
                        "unexpected GPU firmware path")
                if item.issym():
                    aliases[name] = item.linkname
                else:
                    require(item.isfile() and item.size > 0, "missing GPU firmware bytes")
                    result[output + name] = data.extractfile(item).read()
        require("doc/" + package_name + ".txt" in result, "missing firmware notice")
        for name, target in aliases.items():
            require("/" not in target and output + target in result and output + name not in result,
                    "external GPU firmware alias")
            result[output + name] = result[output + target]
    return result


def modules():
    files = {}
    required = {name for order in ORDERS.values() for name in order.split()}
    with build.payload(cached(KERNEL)) as data:
        for item in data:
            if not item.isfile() or not item.name.endswith(".ko.xz"):
                continue
            name = Path(item.name).name[:-6].replace("-", "_")
            if name in required:
                dest = f"modules/{name}.ko"
                require(dest not in files, "duplicate GPU module")
                files[dest] = lzma.decompress(data.extractfile(item).read())
    for order in ORDERS.values():
        previous = set()
        for name in order.split():
            module = files[f"modules/{name}.ko"]
            rows = ELFFile(BytesIO(module)).get_section_by_name(".modinfo").data().split(b"\0")
            require(module.endswith(b"~Module signature appended~\n") and
                    any(row.startswith(b"vermagic=6.12.117+deb13-amd64 ") for row in rows), "wrong GPU module")
            deps, = [row[8:].decode("ascii").replace("-", "_") for row in rows if row.startswith(b"depends=")]
            require(all(not dep or dep in previous for dep in deps.split(",")), "wrong GPU module order")
            previous.add(name)
    return files


def add(files, cache):
    require(all(sha(ordinary(HERE / n).read_bytes()) == d for n, d in SOURCES.items()),
            "unexpected GPU sources")
    probe = ordinary(WORK / "probe").read_bytes()
    require(0 < len(probe) < 1 << 20 and sha(probe) == HELPER_PIN, "bad GPU helper")
    items = objects(ordinary(cache, directory=True))
    require(all("lib/" + lib in items for lib in build.dependencies(probe)), "unresolved helper")
    items.update(modules())
    items.update(firmware())
    items["probe"] = probe
    items["doc/pins.json"] = json.dumps(dict(packages=LOCK, kernel=build.LOCK[KERNEL], helper=HELPER_PIN,
                                            sources=SOURCES), sort_keys=True).encode("ascii")
    require("lib/libvulkan_lvp.so" not in items and not any("lvp_icd" in p for p in items)
            and sum(map(len, items.values())) < 435 << 20, "unexpected GPU runtime")
    for path, body in items.items():
        target = PREFIX + path
        require(target not in files and len(target) <= 240 and re.fullmatch(r"[a-zA-Z0-9._+/-]+", target)
                and not {"", ".", ".."}.intersection(target.split("/"))
                and 0 < len(body) <= 180 << 20, "bad GPU member")
        files[target] = body
