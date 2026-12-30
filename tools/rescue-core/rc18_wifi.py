"""RC18 Wi-Fi client from signed-index-pinned Trixie amd64 packages.

All build inputs are local. Only lab_ap, called separately by the diskless
simulator, can append the access-point program. No package scripts run.
"""
from io import BytesIO
import json
import lzma
from pathlib import Path

from elftools.elf.elffile import ELFFile

import rc6_packages
from usb import ordinary, read_file, require, sha


WORK = Path("D:/ailab/KernAid-RC18-Lab/WiFi")
PREFIX = "run/kernaid-wifi/"
LOCK = Path(__file__).with_suffix(".lock.json")
LOCK_SHA256 = "105cd0e5378b943c495838611c6aff0db40ceba89205e534592a5df8d59ac628"
MANIFEST_SHA256 = "75c8547d1eaee20fa16b6f5d6a4279d6a6748d422ac85db742c920e3ae30ca38"
LOADER = "ld-linux-x86-64.so.2"
DEB_LIB = "usr/lib/x86_64-linux-gnu/"
LICENSES = {"Apache-2.0", "Artistic", "BSD", "CC0-1.0", "GPL-1", "GPL-2",
            "GPL-3", "LGPL-2", "LGPL-2.1", "LGPL-3"}


def _lock():
    raw = read_file(LOCK, 64 << 10)
    require(sha(raw) == LOCK_SHA256, "Wi-Fi package lock changed")
    lock = json.loads(raw)
    index = lock["index"]
    require(index["Filename"] == "main/binary-amd64/Packages.xz"
            and index["SHA256"] == rc6_packages.LOCK["Debian"][index["Filename"]],
            "unexpected Debian Wi-Fi index")
    return lock


def _archive(cache, pin):
    rel = Path(pin["Filename"]).name
    local = cache / rel
    data = read_file(local if local.exists() else WORK / rel, 12 << 20)
    require(pin["Architecture"] == "amd64" and len(data) == pin["Size"]
            and sha(data) == pin["SHA256"], "unexpected Wi-Fi package")
    return rc6_packages.deb(data)


def verify_index(cache):
    """Recheck lock provenance from the original offline, signed RC6 metadata."""
    cache = ordinary(cache, directory=True)
    lock = _lock()
    release = read_file(cache / "InRelease", 1 << 20)
    archive = read_file(cache / "Packages.xz", 24 << 20)
    index = lock["index"]
    row = [index["SHA256"], str(len(archive)), index["Filename"]]
    require(sha(release) == rc6_packages.LOCK["Debian"]["sha256"]
            and sha(archive) == index["SHA256"]
            and any(line.split() == row for line in release.decode().splitlines()),
            "unexpected archived Wi-Fi index")
    pending = lock["packages"]
    for stanza in lzma.decompress(archive).decode().split("\n\n"):
        pkg = stanza.partition("\n")[0].removeprefix("Package: ")
        if pkg in pending:
            fields = stanza.splitlines()
            require(all(f"{k}: {v}" in fields for k, v in pending.pop(pkg).items()),
                    "changed Wi-Fi package metadata")
    require(not pending, "Wi-Fi package not in the signed index")


def _elf(data):
    elf = ELFFile(BytesIO(data))
    require(elf.header.e_machine == "EM_X86_64" and elf.elfclass == 64 and elf.little_endian,
            "incorrect Wi-Fi ELF architecture")
    dynamic = elf.get_section_by_name(".dynamic")
    require(dynamic is not None, "expected dynamic Wi-Fi object")
    return dynamic


def _check_deps(files):
    required = {PREFIX + "bin/wpa_supplicant", PREFIX + "lib/" + LOADER}
    require(required <= files.keys(), "missing client or dynamic loader")
    for path, data in files.items():
        if path.startswith((PREFIX + "bin/", PREFIX + "lib/")):
            deps = _elf(data).iter_tags("DT_NEEDED")
            require(all(PREFIX + "lib/" + tag.needed in files for tag in deps),
                    "unresolved Wi-Fi dependency")


def _client(cache):
    cache = ordinary(cache, directory=True)
    lock = _lock()
    packages = lock["packages"]
    del packages["hostapd"]
    notices = {f"usr/share/doc/{pkg}/copyright": "doc/" + pkg + ".txt" for pkg in packages}
    notices.update({"usr/share/common-licenses/" + name: "doc/" + name for name in LICENSES})
    objects, files = {}, {}
    for pkg, pin in packages.items():
        with _archive(cache, pin) as archive:
            for entry in archive:
                if not entry.isfile():
                    continue
                path = entry.name.removeprefix("./")
                if path in notices:
                    name = PREFIX + notices[path]
                elif path == "usr/sbin/wpa_supplicant" and pkg == "wpasupplicant":
                    name = PREFIX + "bin/wpa_supplicant"
                elif path.startswith(DEB_LIB) and "/" not in path[len(DEB_LIB):] and ".so" in path:
                    data = archive.extractfile(entry).read()
                    sonames = [tag.soname for tag in _elf(data).iter_tags("DT_SONAME")]
                    require(len(sonames) == 1 and sonames[0] not in objects, "ambiguous Wi-Fi library")
                    objects[sonames[0]] = data
                    continue
                else:
                    continue
                require(name not in files, "duplicate Wi-Fi member")
                files[name] = archive.extractfile(entry).read()
    require(all(PREFIX + path in files for path in notices.values()), "missing Wi-Fi license")
    pending = [files[PREFIX + "bin/wpa_supplicant"]]
    while pending:
        for tag in _elf(pending.pop()).iter_tags("DT_NEEDED"):
            path = PREFIX + "lib/" + tag.needed
            if path not in files:
                require(tag.needed in objects, "missing Wi-Fi dependency")
                files[path] = objects[tag.needed]
                pending.append(files[path])
    _check_deps(files)
    files[PREFIX + "doc/pins.json"] = json.dumps(lock, sort_keys=True).encode("ascii")
    return files


def _manifest(files):
    return [[path, len(data), sha(data)] for path, data in sorted(files.items())]


def audit(entries):
    """Compare the exact ordered client manifest, including every individual digest."""
    require(isinstance(entries, (list, tuple)) and 0 < len(entries) <= 256, "bad Wi-Fi index")
    manifest = json.dumps(entries, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    require(sha(manifest) == MANIFEST_SHA256 and sum(size for _, size, _ in entries) <= 54 << 20,
            "unexpected Wi-Fi client or private lab files")


def add(files, cache):
    require(not any(k.startswith(PREFIX) for k in files), "existing Wi-Fi tree")
    staged = _client(cache)
    audit(_manifest(staged))
    files.update(staged)


def lab_ap(files, cache):
    """Extend an already verified simulator tree. The AP reuses the client libraries."""
    audit(_manifest({k: v for k, v in files.items() if k.startswith(PREFIX)}))
    selected = {"usr/sbin/hostapd": "bin/hostapd", "usr/share/doc/hostapd/copyright": "doc/hostapd.txt"}
    extra = {}
    with _archive(ordinary(cache, directory=True), _lock()["packages"]["hostapd"]) as archive:
        for entry in archive:
            name = selected.get(entry.name.removeprefix("./"))
            if name and entry.isfile():
                extra[PREFIX + name] = archive.extractfile(entry).read()
    require(len(extra) == len(selected), "incomplete lab radio tools")
    _check_deps({**files, **extra})
    files.update(extra)
