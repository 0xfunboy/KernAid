"""RC16 private-lab radio support. All assembly is offline and in memory.

Trixie main archives are from https://deb.debian.org/debian/ using the
Packages.xz digest in rc6_packages.lock.json. Versions, SHA256 and upstream
paths below are exact. Copy each package's full Debian copyright file.
The existing Debian kernel 6.12.117 and non-free Realtek 20250410-2 device
firmware are independently pinned by debian.lock.json. Firmware goes to
the driver's volatile load path only. No capsule, flash utility, supplicant
or Wi-Fi credentials are installed. Distribution needs its own review.
"""
from io import BytesIO
import json
import lzma
from pathlib import Path

from elftools.elf.elffile import ELFFile

import build
from usb import REPO, ordinary, require, sha


# No fetch or use of host packages if a pinned input is unavailable.
PACKAGES = {
    "iw": (
        "pool/main/i/iw/iw_6.9-1_amd64.deb",
        "61c0848fe4c98718f1f1ad7526ae4858d91f85e3139f0e723bed4bc2aa729422",
        {"usr/sbin/iw": "usr/sbin/iw"},
    ),
    "libnl-3-200": (
        "pool/main/libn/libnl3/libnl-3-200_3.7.0-2_amd64.deb",
        "ce5c153953016be42def7b105f37d55eae07a9608d1dfe6bcb03cc017fc384cb",
        {"usr/lib/x86_64-linux-gnu/libnl-3.so.200.26.0": "lib/libnl-3.so.200"},
    ),
    "libnl-genl-3-200": (
        "pool/main/libn/libnl3/libnl-genl-3-200_3.7.0-2_amd64.deb",
        "8f2f81ef4c6f8636f0b0cb2ff40b3c54a497d121f49c485620ae43c94782cd94",
        {"usr/lib/x86_64-linux-gnu/libnl-genl-3.so.200.26.0": "lib/libnl-genl-3.so.200"},
    ),
    "wireless-regdb": (
        "pool/main/w/wireless-regdb/wireless-regdb_2026.09.03-1~deb13u1_all.deb",
        "a38e446ad81bc015c15d99e17af6c76ad1bafe507d2f28b869cbbbba86f94d55",
        {"usr/lib/firmware/regulatory.db-debian": "lib/firmware/regulatory.db",
         "usr/lib/firmware/regulatory.db.p7s-debian": "lib/firmware/regulatory.db.p7s"},
    ),
}
KERNEL = "linux-image-6.12.117+deb13-amd64"
ROOTS = """rtw88_8821ce rtw88_8822be rtw88_8822ce rtw88_8723de
rtw88_8821cu rtw88_8822bu rtw88_8822cu rtw88_8723du ath9k ath5k
rtw89_8851be rtw89_8852ae rtw89_8852be rtw89_8852bte rtw89_8852ce
rtw89_8922ae ccm cmac gcm aesni_intel""".split()


def verified(directory, rel, digest):
    path = ordinary(Path(directory) / Path(rel).name)
    require(path.stat().st_size <= 120 << 20 and sha(path.read_bytes()) == digest,
            "wrong wireless package " + path.name)
    return path


def cached(name):
    pin = build.LOCK[name]
    return verified(REPO / "target/core-cache", pin["Filename"], pin["SHA256"])


def runtime(cache):
    items = {}
    for package, (source, digest, manifest) in PACKAGES.items():
        doc = f"usr/share/doc/{package}/copyright"
        required = {**manifest, doc: doc}
        with build.payload(verified(cache, source, digest)) as data:
            for member in data:
                dest = required.get(member.name.removeprefix("./"))
                if dest:
                    require(member.isfile() and member.size > 0 and dest not in items,
                            "unexpected radio runtime file")
                    items[dest] = data.extractfile(member).read()
        require(set(required.values()) <= set(items), "missing radio binary or notice")
    return items


def drivers(items):
    modules = {}
    notice = f"usr/share/doc/{KERNEL}/copyright"
    with build.payload(cached(KERNEL)) as data:
        for member in data:
            if member.isfile() and member.name.endswith(".ko.xz"):
                key = Path(member.name).name[:-6].replace("-", "_")
                modules.setdefault(key, []).append(data.extractfile(member).read())
            elif member.isfile() and member.name.removeprefix("./") == notice:
                items[notice] = data.extractfile(member).read()
    require(items.get(notice), "missing Linux license")
    order, blobs = [], set()

    def include(name):
        if not name or name in order:
            return
        require(len(modules.get(name, [])) == 1, "unknown or ambiguous Wi-Fi dependency")
        body = lzma.decompress(modules[name][0])
        info = ELFFile(BytesIO(body)).get_section_by_name(".modinfo").data().split(b"\0")
        require(any(row.startswith(b"vermagic=6.12.117+deb13-amd64 ") for row in info)
                and body.endswith(b"~Module signature appended~\n"), "unexpected Wi-Fi module")
        for row in info:
            if row.startswith(b"depends="):
                for dep in row[8:].decode("ascii").replace("-", "_").split(","):
                    include(dep)
            if row.startswith(b"firmware="):
                blobs.add("lib/firmware/" + row[9:].decode("ascii"))
        items[f"modules/{name}.ko"] = body
        order.append(name)

    for name in ROOTS:
        include(name)
    with build.payload(cached("firmware-realtek")) as data:
        for member in data:
            dest = member.name.removeprefix("./usr/")
            if dest in blobs and dest.startswith(("lib/firmware/rtw88/", "lib/firmware/rtw89/")):
                require(member.isfile() and member.size > 0 and dest not in items,
                        "unexpected radio firmware")
                items[dest] = data.extractfile(member).read()
    require(blobs <= set(items), "missing Wi-Fi firmware or signed regulatory database")
    require("modules/cfg80211.ko" in items and "modules/mac80211.ko" in items,
            "Wi-Fi stack incomplete")
    # Pinned Debian PKCS#7 contains the same signer certificate embedded in
    # cfg80211. The kernel enforces the signature at regulatory database load.
    cert = items["lib/firmware/regulatory.db.p7s"][60:765]
    require(sha(cert) == "ad11bb00699579f996de3582ca75d19365b1906c4b524d1c1fcd705de7f0b936"
            and cert in items["modules/cfg80211.ko"], "regdb certificate mismatch")
    items["modules/wifi"] = "".join(f"/modules/{name}.ko\n" for name in order).encode("ascii")
    require(sha(items["modules/wifi"]) == "67315083558c08f481f754e0d20e3ca4fa60329223a1322a8b664f8707ea3532",
            "unexpected Wi-Fi driver list for hardware.rs")
    return order


def add(files, cache):
    """Add the on-demand group without touching any of the three boot lists."""
    items = runtime(ordinary(cache, directory=True))
    order = drivers(items)
    for name in ("usr/sbin/iw", "lib/libnl-3.so.200", "lib/libnl-genl-3.so.200"):
        for library in build.dependencies(items[name]):
            require("lib/" + library in items or "lib/" + library in files,
                    "missing radio shared library")
    require("lib64/ld-linux-x86-64.so.2" in files
            and "usr/share/doc/firmware-realtek/copyright" in files,
            "missing Debian runtime or Realtek license")
    require(all(applet in files["usr/bin/busybox"] for applet in (b"insmod\0", b"timeout\0")),
            "missing radio module loader or timeout")
    for group in ("input", "storage", "net"):
        boot = files["modules/" + group].decode("ascii").splitlines()
        require(all(f"/modules/{name}.ko" not in boot for name in ROOTS + ["cfg80211", "mac80211"]),
                "Wi-Fi must not start during boot")
    source = {
        "debian": json.loads((build.HERE / "rc6_packages.lock.json").read_text(
            encoding="utf-8"))["Debian"],
        "packages": {name: {"Filename": row[0], "SHA256": row[1]}
                     for name, row in PACKAGES.items()},
        "kernel": build.LOCK[KERNEL],
        "firmware": build.LOCK["firmware-realtek"],
        "use": "Private lab only. Read-only link measurements. No scans or association.",
        "modules": order,
        "copyright": [f"/usr/share/doc/{pkg}/copyright" for pkg in (*PACKAGES, KERNEL, "firmware-realtek")],
    }
    items["usr/share/doc/kernaid/wifi.json"] = json.dumps(source, sort_keys=True).encode("ascii")
    for dest in files.keys() & items.keys():
        require(items[dest] == files[dest], "conflicting radio or shared USB module")
    files.update(items)
