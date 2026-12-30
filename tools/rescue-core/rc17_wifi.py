"""Extend the offline, on-demand RC16 radio group for private bench tests.

Debian Trixie's signed InRelease is pinned in rc6_packages.lock.json. Its
non-free-firmware/binary-amd64 index pins the two packages below. The builder
never fetches or executes package content. Driver firmware is copied unchanged
into the live initramfs, not installed on a target disk or flashed.
"""
from io import BytesIO
import json
import lzma
from pathlib import Path

from elftools.elf.elffile import ELFFile

import build
import rc16_wifi
from usb import ordinary, require, sha


INDEX = "non-free-firmware/binary-amd64/Packages.xz"
INDEX_SHA256 = "a6805dc5ddda1c8038f410f59be9e3442810deb8f499d2a14c2df5cc50bba311"
PACKAGES = {
    "firmware-iwlwifi": (
        "pool/non-free-firmware/f/firmware-nonfree/firmware-iwlwifi_20250410-2_all.deb",
        "ec0e18c0214abb1402b244c41e8f6769ffb3f4d75486536c007c5bef95f08cf5",
        (
            "iwlwifi-cc-a0-77.ucode",
            "iwlwifi-ty-a0-gf-a0-89.ucode",
            "iwlwifi-ty-a0-gf-a0.pnvm",
            "iwlwifi-QuZ-a0-hr-b0-77.ucode",
            "iwlwifi-so-a0-gf-a0-89.ucode",
            "iwlwifi-so-a0-gf-a0.pnvm",
        ),
    ),
    "firmware-mediatek": (
        "pool/non-free-firmware/f/firmware-nonfree/firmware-mediatek_20250410-2_all.deb",
        "957f82d72d413f4577f45bfad03237b1dd6f8693eddc226ac452f9c5d4187012",
        (
            "mediatek/WIFI_MT7922_patch_mcu_1_1_hdr.bin",
            "mediatek/WIFI_RAM_CODE_MT7922_1.bin",
            "mediatek/WIFI_MT7961_patch_mcu_1_2_hdr.bin",
            "mediatek/WIFI_RAM_CODE_MT7961_1.bin",
            "mediatek/WIFI_MT7961_patch_mcu_1a_2_hdr.bin",
            "mediatek/WIFI_RAM_CODE_MT7961_1a.bin",
        ),
    ),
}
EXTRA = ("iwlwifi", "iwlmvm", "mt76", "mt76_connac_lib", "mt792x_lib",
         "mt7921_common", "mt7921e", "mt76_usb", "mt792x_usb", "mt7921u")
ORDER_SHA256 = "d409bedc715c784e7dc9b59ab19d085a9ab55dc4a98171788070c2b36ae2819c"
NOTES = "usr/share/doc/kernaid/wifi.json"
NOTICES = frozenset(f"usr/share/doc/{pkg}/copyright" for pkg in PACKAGES)
FIRMWARE = frozenset("lib/firmware/" + name for _, _, names in PACKAGES.values() for name in names)
MODULES = frozenset("modules/" + name + ".ko" for name in EXTRA)
AUDIT_FILES = FIRMWARE | MODULES | NOTICES | {NOTES, "modules/wifi", "modules/input",
                                              "modules/storage", "modules/net"}
PAYLOAD_SHA256 = "320a7568395480063f2cc9599a4ce9e6783882836b0308f7a56b193b34a2b20b"


def _payload_digest(files):
    rows = (f"{sha(files[name])}  {name}\n" for name in sorted(FIRMWARE | MODULES | NOTICES | {NOTES}))
    return sha("".join(rows).encode("ascii"))


def audit(files):
    """Verify every new initrd object, its provenance and absence from boot."""
    require(AUDIT_FILES <= set(files), "missing RC17 Wi-Fi payload")
    require(sha(files["modules/wifi"]) == ORDER_SHA256, "unexpected Wi-Fi driver sequence")
    require(_payload_digest(files) == PAYLOAD_SHA256, "changed RC17 wireless component")
    for group in ("input", "storage", "net"):
        boot = files["modules/" + group]
        radios = MODULES | {"modules/cfg80211.ko", "modules/mac80211.ko"}
        require(all(name.encode("ascii") not in boot for name in radios),
                "radio stack must only load on demand")


def _drivers(files):
    found = {}
    with build.payload(rc16_wifi.cached(rc16_wifi.KERNEL)) as data:
        for member in data:
            if not member.name.endswith(".ko.xz"):
                continue
            name = Path(member.name).name[:-6].replace("-", "_")
            if name in EXTRA:
                require(member.isfile() and name not in found, "ambiguous RC17 radio module")
                found[name] = lzma.decompress(data.extractfile(member).read())
    require(set(found) == set(EXTRA), "missing RC17 radio modules")
    loaded = {Path(path).stem for path in files["modules/wifi"].decode("ascii").splitlines()}
    declared = set()
    for name in EXTRA:
        body = found[name]
        meta = ELFFile(BytesIO(body)).get_section_by_name(".modinfo").data().split(b"\0")
        require(body.endswith(b"~Module signature appended~\n")
                and b"name=" + name.encode("ascii") in meta
                and any(row.startswith(b"vermagic=6.12.117+deb13-amd64 ") for row in meta),
                "wrong module or Linux version")
        for row in meta:
            if row.startswith(b"depends="):
                deps = row[8:].decode("ascii").replace("-", "_").split(",")
                require(all(dep in loaded for dep in deps if dep), "unresolved radio dependency")
            if row.startswith(b"firmware="):
                declared.add("lib/firmware/" + row[9:].decode("ascii"))
        loaded.add(name)
        files[f"modules/{name}.ko"] = body
    require(FIRMWARE <= declared and
            all(path in FIRMWARE for path in declared if path.startswith("lib/firmware/mediatek/")),
            "wireless firmware does not match the selected drivers")


def _firmware(files, cache):
    for pkg, (url, digest, names) in PACKAGES.items():
        doc = f"usr/share/doc/{pkg}/copyright"
        paths = {"./usr/lib/firmware/" + name: "lib/firmware/" + name for name in names}
        paths["./" + doc] = doc
        with build.payload(rc16_wifi.verified(cache, url, digest)) as data:
            for entry in data:
                if entry.name in paths:
                    dest = paths[entry.name]
                    require(entry.isfile() and 0 < entry.size <= 4 << 20 and dest not in files,
                            "unexpected radio firmware or notice")
                    files[dest] = data.extractfile(entry).read()
        require(set(paths.values()) <= set(files), "missing radio firmware or notice")


def add(files, cache):
    """Assemble from verified package inputs. Commit the group only after audit."""
    cache = ordinary(cache, directory=True)
    staged = dict(files)
    rc16_wifi.add(staged, cache)
    require(not (FIRMWARE | MODULES | NOTICES).intersection(staged), "unexpected existing Wi-Fi files")
    _drivers(staged)
    _firmware(staged, cache)
    staged["modules/wifi"] += "".join(f"/modules/{name}.ko\n" for name in EXTRA).encode("ascii")
    info = json.loads(staged[NOTES])
    info["modules"].extend(EXTRA)
    info["copyright"].extend("/" + path for path in sorted(NOTICES))
    info["debian"][INDEX] = INDEX_SHA256
    for pkg, (url, digest, names) in PACKAGES.items():
        info["packages"][pkg] = {"Filename": url, "SHA256": digest, "firmware": names}
    staged[NOTES] = json.dumps(info, sort_keys=True).encode("ascii")
    audit(staged)
    files.update(staged)
