"""RC6 secondary RAM payload. No installation or extraction to the host filesystem.

Prepare the cache with rc6_packages.py --cache PATH --fetch. Source inputs
are locked too. The Talos binaries and source were verified against the
publisher's detached signatures and release digests. Debian package and
source digests come from the Trixie InRelease signed 2026-11-21, with the
archive key fingerprint and both index digests recorded in the lock file.
The resulting dict never includes freshclam state, a database or credentials.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import tarfile
import urllib.request

from elftools.elf.elffile import ELFFile

LOCK = json.loads(Path(__file__).with_suffix(".lock.json").read_text(encoding="utf-8"))
BASE = "run/rescue/"
CT = "usr/local/"
DEB = "usr/lib/x86_64-linux-gnu/"
BINS = {
    **{CT + "bin/" + name: "bin/" + name for name in ("clamscan", "freshclam", "sigtool")},
    **{"usr/bin/" + name: "bin/" + name for name in ("ntfs-3g", "ntfs-3g.probe", "ntfsls", "ntfscat")},
}
LAB = {"usr/sbin/mkntfs": "bin/mkntfs", "usr/sbin/ntfscp": "bin/ntfscp"}
LIBS = {
    DEB + "libntfs-3g.so.89.0.0": "lib/libntfs-3g.so.89",
    DEB + "libstdc++.so.6.0.33": "lib/libstdc++.so.6",
    **{DEB + name: "lib/" + name for name in (
        "ld-linux-x86-64.so.2", "libc.so.6", "libm.so.6", "libgcc_s.so.1",
    )},
    CT + "lib/libclamav.so.12.1.0": "lib/libclamav.so.12",
    CT + "lib/libclammspack.so.0.8.0": "lib/libclammspack.so.0",
    CT + "lib/libclamunrar.so.12.1.0": "lib/libclamunrar.so.12",
    CT + "lib/libclamunrar_iface.so.12.1.0": "lib/libclamunrar_iface.so.12",
    CT + "lib/libfreshclam.so.4.0.0": "lib/libfreshclam.so.4",
}
NOTICES = {
    **{"usr/share/doc/" + name + "/copyright": "licenses/" + name + ".txt"
       for name in ("gcc-14-base", "libc6", "ntfs-3g", "libntfs-3g89t64", "base-files")},
    **{"usr/share/common-licenses/" + name: "licenses/" + name for name in (
        "GPL-2", "GPL-3", "LGPL-2", "LGPL-2.1", "LGPL-3", "BSD", "Artistic", "Apache-2.0",
    )},
}
CLAM_NOTICES = {
    "COPYING.txt", "README.md", "libclammspack/COPYING.LIB",
    *("COPYING/COPYING." + part for part in (
        "LGPL", "regex", "file", "YARA", "llvm", "zlib", "getopt", "bzip2",
        "curl", "lzma", "unrar", "pcre",
    )),
}


def checked(cache, rel, fetch=False):
    item = LOCK["files"][rel]
    path = cache / rel
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError(f"{rel}: linked input")
    if fetch and not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(item["url"], timeout=180) as stream:
            if not stream.geturl().startswith("https://"):
                raise ValueError("untrusted redirect")
            data = stream.read(item["bytes"] + 1)
        if len(data) != item["bytes"] or sha256(data).hexdigest() != item["sha256"]:
            raise ValueError(f"{rel}: wrong download")
        with path.open("xb") as out:
            out.write(data)
    if not path.is_file() or path.stat().st_size != item["bytes"]:
        raise ValueError(f"{rel}: invalid input")
    data = path.read_bytes()
    if sha256(data).hexdigest() != item["sha256"]:
        raise ValueError(f"{rel}: wrong digest")
    return data


def deb(data):
    """Parse only the exact, digest-checked bytes, ignoring package scripts."""
    stream = BytesIO(data)
    if stream.read(8) != b"!<arch>\n":
        raise ValueError("bad package")
    while header := stream.read(60):
        size = int(header[48:58])
        if size < 0 or size > len(data):
            raise ValueError("bad package length")
        if header.startswith(b"data.tar."):
            return tarfile.open(fileobj=BytesIO(stream.read(size)), mode="r|*")
        stream.seek(size + size % 2, 1)
    raise ValueError("missing package data")


def check_elf(files):
    for name, data in files.items():
        if not name.startswith((BASE + "bin/", BASE + "lib/")):
            continue
        elf = ELFFile(BytesIO(data))
        if elf.header.e_machine != "EM_X86_64" or elf.elfclass != 64:
            raise ValueError(f"{name}: wrong architecture")
        dynamic = elf.get_section_by_name(".dynamic")
        if not dynamic:
            raise ValueError(f"{name}: dynamic ELF expected")
        for tag in dynamic.iter_tags("DT_NEEDED"):
            if BASE + "lib/" + tag.needed not in files:
                raise ValueError(f"{name}: need {tag.needed}")
        for tag in dynamic.iter_tags("DT_SONAME"):
            if name != BASE + "lib/" + tag.soname:
                raise ValueError(f"{name}: unexpected library name")


def collect(cache: Path, *, lab=False):
    """Return exact relative paths for the RC6 staging root. Never follow tar links."""
    cache = Path(cache)
    layout = {**BINS, **LIBS, **NOTICES, CT + "etc/certs/clamav.crt": "certs/clamav.crt"}
    if lab:
        layout.update(LAB)
    files = {}

    def add(name, archive, member):
        key = BASE + name
        if key in files or not member.isfile() or not 1 <= member.size <= 32 << 20:
            raise ValueError(f"invalid or duplicate payload file: {name}")
        files[key] = archive.extractfile(member).read()

    for rel in LOCK["files"]:
        if not rel.endswith(".deb"):
            continue
        with deb(checked(cache, rel)) as archive:
            for member in archive:
                path = member.name.removeprefix("./")
                if path in layout:
                    add(layout[path], archive, member)
    src = checked(cache, "sources/clamav-1.5.5.tar.gz")
    with tarfile.open(fileobj=BytesIO(src), mode="r|gz") as archive:
        for member in archive:
            name = member.name.removeprefix("clamav-1.5.5/")
            if name in CLAM_NOTICES:
                add("licenses/clamav/" + name.split("/")[-1], archive, member)
    expected = {BASE + x for x in layout.values()}
    expected.update(BASE + "licenses/clamav/" + x.split("/")[-1] for x in CLAM_NOTICES)
    if set(files) != expected:
        raise ValueError(f"missing protected payload items: {sorted(expected - set(files))}")
    check_elf(files)
    files[BASE + "licenses/sources.json"] = json.dumps(LOCK, sort_keys=True, indent=2).encode() + b"\n"
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--fetch", action="store_true", help="download missing pinned files only")
    args = parser.parse_args()
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda rel: len(checked(args.cache, rel, args.fetch)), LOCK["files"]))
    for lab in (False, True):
        files = collect(args.cache, lab=lab)
        print(f"PASS lab={lab}, {len(files)} files, {sum(map(len, files.values()))} bytes, ELF closure complete")


if __name__ == "__main__":
    main()
