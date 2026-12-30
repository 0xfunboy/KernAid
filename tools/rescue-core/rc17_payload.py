"""Independent, read-only GPU extent after EFI. The booted index is authoritative."""
import json
import re

import usb
from usb import require, sha
from usb_single import LAYOUT

INDEX = "etc/kernaid-gpu17.json"
MAGIC = b"KA-RC17-GPU!".ljust(512, b"\0")
OFFSET = LAYOUT.data * 512 + (usb.GPU_FIRST - 2) * LAYOUT.cluster
PREFIX = "run/kernaid-gpu/"


def audit(index, blob, at):
    import rc17_gpu
    offset, entries = json.loads(index)
    require(at == offset == OFFSET and blob[:512] == MAGIC and 512 < len(blob) <= 435 << 20,
            "invalid GPU extent")
    require(0 < len(entries) <= 2048 and len(index) <= 768 << 10, "bad GPU index")
    names = set()
    pos = 512
    for name, length, digest in entries:
        require(name.startswith(PREFIX) and name not in names and len(name) <= 240
                and re.fullmatch(r"[a-zA-Z0-9._+/-]+", name)
                and not {"", ".", ".."}.intersection(name.split("/"))
                and "lvp" not in name and "lavapipe" not in name, "unsafe GPU path")
        require(0 < length <= 180 << 20 and pos + length <= len(blob)
                and sha(blob[pos:pos+length]) == digest, "changed GPU member")
        if name == PREFIX + "probe":
            require(digest == rc17_gpu.HELPER_PIN, "unexpected Vulkan helper")
        names.add(name)
        pos += length
    required = ("probe", "lib/libvulkan_intel.so", "lib/libvulkan_radeon.so",
                "modules/i915.ko", "modules/amdgpu.ko", "doc/pins.json")
    require(pos == len(blob) and all(PREFIX + p in names for p in required), "incomplete GPU extent")
    return dict(sha256=sha(blob), bytes=pos, files=len(entries))


def add(files, windows, cache):
    import rc17_gpu
    parts = {}
    rc17_gpu.add(parts, cache)
    entries = [[path, len(body), sha(body)] for path, body in sorted(parts.items())]
    require(INDEX not in files and usb.GPU_TOOLS not in windows, "duplicate GPU payload")
    index = json.dumps([OFFSET, entries], separators=(",", ":")).encode("ascii")
    blob = MAGIC + b"".join(parts[name] for name, _, _ in entries)
    audit(index, memoryview(blob), OFFSET)
    files[INDEX] = index
    windows[usb.GPU_TOOLS] = blob
