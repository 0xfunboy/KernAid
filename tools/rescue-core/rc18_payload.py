"""Wi-Fi tools for RC18. Use only a pinned, contiguous read-only volume extent."""
import json

import rc18_wifi
import usb
from usb import require, sha
from usb_single import LAYOUT


INDEX = "etc/kernaid-wifi18.json"
MAGIC = b"KA-RC18-WIFI".ljust(512, b"\0")
OFFSET = LAYOUT.data * usb.SECTOR + (usb.WIFI_FIRST - 2) * LAYOUT.cluster


def _index(entries):
    return json.dumps([OFFSET, entries], separators=(",", ":")).encode("ascii")


def audit(index, blob, at):
    require(len(index) <= 64 << 10 and 512 < len(blob) <= 54 << 20 and blob[:512] == MAGIC,
            "invalid Wi-Fi extent")
    offset, entries = json.loads(index)
    require(at == offset == OFFSET == 943948288 and index == _index(entries),
            "unexpected Wi-Fi index or offset")
    rc18_wifi.audit(entries)
    pos = 512
    for _, length, digest in entries:
        require(pos + length <= len(blob) and sha(blob[pos:pos+length]) == digest,
                "changed Wi-Fi member")
        pos += length
    require(pos == len(blob), "unexpected Wi-Fi trailer")
    return dict(sha256=sha(blob), bytes=pos, files=len(entries))


def add(files, windows, cache):
    require(INDEX not in files and usb.WIFI_TOOLS not in windows, "duplicate Wi-Fi payload")
    parts = {}
    rc18_wifi.add(parts, cache)
    entries = [[path, len(body), sha(body)] for path, body in sorted(parts.items())]
    index = _index(entries)
    blob = MAGIC + b"".join(parts[name] for name, _, _ in entries)
    audit(index, memoryview(blob), OFFSET)
    files[INDEX] = index
    windows[usb.WIFI_TOOLS] = blob
