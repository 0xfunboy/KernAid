"""RC10 only. Build and stage the read-only NTFS-3G WOF plugin.

The Linux FUSE driver is the same locked Debian binary used by RC6.
This optional plugin is built from upstream v1.1, not a Debian binary.
The ordinary add() path is offline, verifies all inputs and never compiles.
"""
from hashlib import sha512
from io import BytesIO
import json
from pathlib import Path
import tarfile

from elftools.elf.elffile import ELFFile

import rc6_packages as packages
from usb import read_file, require, sha


ROOT = Path(r"D:\ailab\KernAid-RC10-Lab\Wof")
LOCK = json.loads(Path(__file__).with_suffix(".lock.json").read_text(encoding="utf-8"))
NAME = "ntfs-3g-system-compression"
SO = "ntfs-plugin-80000017.so"
TARGET = "usr/lib/x86_64-linux-gnu/ntfs-3g/" + SO
DOC = "usr/share/doc/" + NAME + "/"
RELEASE = f"sources/{NAME}-1.1.tar.gz"
TAG = f"sources/{NAME}-v1.1.git.tar.gz"
DEV = "ntfs-3g-dev_2022.10.3-5+deb13u3_amd64.deb"
ZIG = "zig-x86_64-windows-0.15.2.zip"
LIB = "libntfs-3g.so.89"
HEADERS = "ERRNO LIMITS STDARG STDDEF STDLIB STRING SYS_TYPES TIME STDINT STDIO SYS_STAT ENDIAN BYTESWAP".split()
CONFIG = "".join(f"#define HAVE_{name}_H 1\n" for name in HEADERS).encode("ascii")
SOURCES = ("aligned_malloc decompress_common lzx_common lzx_decompress plugin "
           "system_compression xpress_decompress").split()
CC = ["cc", "-target", "x86_64-linux-gnu.2.36", "-std=gnu99", "-D_FILE_OFFSET_BITS=64",
      "-DHAVE_CONFIG_H=1", "-Iinclude", "-O2", "-fPIC", "-fstack-protector-strong",
      "-D_FORTIFY_SOURCE=2", "-shared", "-Wl,-z,relro", "-Wl,-z,now", "-Wl,-z,noexecstack",
      "-Wl,--no-undefined", "-Wl,-soname," + SO, "-s", "-o", SO,
      *(f"src/{name}.c" for name in SOURCES), LIB]


def checked(rel, root=ROOT):
    pin = LOCK["files"][rel]
    data = read_file(root / rel, pin["bytes"])
    require(len(data) == pin["bytes"] and sha(data) == pin["sha256"], "unexpected WOF input: " + rel)
    return data


def source_tree(body):
    tree = {}
    prefix = NAME + "-1.1/"
    with tarfile.open(fileobj=BytesIO(body), mode="r|gz") as archive:
        for member in archive:
            if not member.name.startswith(prefix):
                continue
            rel = member.name[len(prefix):]
            if rel in ("COPYING", "README.md", "Makefile.am", "configure.ac") or rel.startswith("src/"):
                require(member.isfile() and 0 < member.size <= 1 << 20 and rel not in tree
                        and ".." not in rel and "\\" not in rel and ":" not in rel, "invalid source")
                tree[rel] = archive.extractfile(member).read()
    require(all(f"src/{name}.c" in tree for name in SOURCES), "incomplete WOF source")
    return tree


def sources():
    tag = checked(TAG)
    require(sha512(tag).hexdigest() == LOCK["upstream"]["tagSha512"], "tag source digest mismatch")
    tree = source_tree(tag)
    require(tree == source_tree(checked(RELEASE)), "tag and publisher release differ")
    return tag, tree


def runtime(cache):
    wanted = {"usr/bin/ntfs-3g": "ntfs-3g", packages.DEB + LIB + ".0.0": LIB,
              packages.DEB + "libc.so.6": "libc.so.6"}
    items = {}
    for rel in LOCK["debian"]["dependencies"]:
        with packages.deb(packages.checked(Path(cache), rel)) as archive:
            for member in archive:
                name = wanted.get(member.name.removeprefix("./"))
                if name:
                    require(member.isfile() and name not in items, "bad Debian runtime")
                    items[name] = archive.extractfile(member).read()
    require(set(items) == set(wanted.values()), "incomplete runtime")
    require(b"/usr/lib/x86_64-linux-gnu/ntfs-3g/ntfs-plugin-%08lx.so\0" in items["ntfs-3g"],
            "the NTFS driver expects a different plugin path")
    return items


def symbols(blob, defined):
    table = ELFFile(BytesIO(blob)).get_section_by_name(".dynsym")
    return {s.name for s in table.iter_symbols() if s.name and
            (s.entry.st_shndx != "SHN_UNDEF") == defined}


def check_plugin(blob, libraries):
    elf = ELFFile(BytesIO(blob))
    require(elf.elfclass == 64 and elf.header.e_machine == "EM_X86_64"
            and elf.header.e_type == "ET_DYN" and elf.little_endian, "wrong WOF plugin ABI")
    dynamic = elf.get_section_by_name(".dynamic")
    require({t.needed for t in dynamic.iter_tags("DT_NEEDED")} == {LIB, "libc.so.6"}
            and [t.soname for t in dynamic.iter_tags("DT_SONAME")] == [SO]
            and not any(t.entry.d_tag in ("DT_RPATH", "DT_RUNPATH") for t in dynamic.iter_tags()),
            "unexpected WOF library dependency")
    require("init" in symbols(blob, True) and
            not (symbols(blob, False) - symbols(libraries[LIB], True) - symbols(libraries["libc.so.6"], True)),
            "unresolved plugin entry point or symbol")


def add(files, cache):
    """Call after rc7_fat.add(files) only for release 0.1.0-rc.10."""
    plugin = checked(SO)
    check_plugin(plugin, runtime(cache))
    tag, tree = sources()
    build = ("Unmodified upstream sources, Linux x86-64, Zig 0.15.2.\n"
             "Extract the enclosed tag archive. In its top directory copy config.h into include/.\n"
             "Extract usr/include/ntfs-3g from the pinned Debian dev package into include/ntfs-3g.\n"
             "Copy libntfs-3g.so.89.0.0 from the matching Debian runtime as libntfs-3g.so.89.\n"
             "Use SOURCE_DATE_EPOCH=1795252581 and run\nzig " + " ".join(CC) + "\n"
             "The initramfs destination is /" + TARGET + "\n")
    pins = dict(LOCK, DebianRuntime={k: packages.LOCK["files"][k]
                                    for k in LOCK["debian"]["dependencies"]})
    stage = {TARGET: plugin, DOC + "COPYING": tree["COPYING"], DOC + "README.md": tree["README.md"],
             DOC + Path(TAG).name: tag, DOC + "config.h": CONFIG, DOC + "BUILD.txt": build.encode("ascii"),
             DOC + "sources.json": (json.dumps(pins, sort_keys=True, indent=2) + "\n").encode("ascii")}
    require(not set(stage).intersection(files), "existing WOF entry")
    files.update(stage)


def signed_debian(work, cache):
    """Repeat the archive authentication used when pinning the RC6 inputs."""
    import lzma
    import os
    import re
    import shutil
    import subprocess

    def tool(name):
        bundled = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git/usr/bin" / (name + ".exe")
        return str(bundled) if bundled.is_file() else shutil.which(name) or name

    rings = []
    for key in ("trixie", "release-13", "archive-key-12"):
        (work / (key + ".asc")).write_bytes(checked(key + ".asc"))
        subprocess.run([tool("gpg"), "--no-options", "--homedir", ".", "--batch", "--output",
                        key + ".gpg", "--dearmor", key + ".asc"], check=True, cwd=work, timeout=30)
        rings += ["--keyring", "./" + key + ".gpg"]
    trust = packages.LOCK["Debian"]
    release = read_file(ROOT / "InRelease", 1 << 20)
    require(sha(release) == trust["sha256"], "unexpected Trixie InRelease")
    (work / "InRelease").write_bytes(release)
    result = subprocess.run([tool("gpgv"), "--homedir", ".", *rings, "--status-fd", "1",
                             "InRelease"], check=True, cwd=work, timeout=30, stdout=subprocess.PIPE)
    signers = {line.decode("ascii").split()[-1] for line in result.stdout.splitlines()
               if line.startswith(b"[GNUPG:] VALIDSIG ")}
    required = {LOCK["debian"][key] for key in ("archiveKey", "stableKey", "previousKey")}
    require(signers == required and trust["archiveKey"] in signers, "unexpected Debian signer")

    def stanza(rel, package):
        data = read_file(ROOT / Path(rel).name, 20 << 20)
        short = sha(data)
        require(short == trust[rel] and re.search(
            rf"^ {short}\s+{len(data)} {re.escape(rel)}$", release.decode("utf-8"), re.M),
            "index not covered by the signed release")
        block = re.search(rb"^Package: " + re.escape(package.encode()) + rb"\n(?:[^\n]+\n)+",
                          lzma.decompress(data), re.M)
        require(block and "\nVersion: " + LOCK["debian"]["version"] + "\n" in block[0].decode(),
                "unexpected NTFS package version")
        return block[0].decode()

    dev = stanza("main/binary-amd64/Packages.xz", "ntfs-3g-dev")
    pin = LOCK["files"][DEV]
    require("Architecture: amd64" in dev and f"SHA256: {pin['sha256']}\n" in dev
            and f"Size: {pin['bytes']}\n" in dev and f"Filename: pool/main/n/ntfs-3g/{DEV}\n" in dev,
            "development package not covered by index")
    source = stanza("main/source/Sources.xz", "ntfs-3g")
    for rel in packages.LOCK["files"]:
        if rel.startswith("sources/ntfs-3g_"):
            data = packages.checked(cache, rel)
            require(f" {sha(data)} {len(data)} {Path(rel).name}\n" in source, "wrong NTFS source")
            if not (ROOT / rel).exists():
                with (ROOT / rel).open("xb") as out:
                    out.write(data)
            require(read_file(ROOT / rel, len(data)) == data, "source copy mismatch")


def rebuild(cache):
    """Cross-compile in a fresh directory, without WSL, package scripts or host installation."""
    import os
    import subprocess
    from tempfile import TemporaryDirectory
    from zipfile import ZipFile

    with TemporaryDirectory(prefix="build-", dir=ROOT) as folder:
        work = Path(folder)
        signed_debian(work, cache)
        _, tree = sources()
        (work / "src").mkdir()
        for path, body in tree.items():
            if path.startswith("src/"):
                (work / path).write_bytes(body)
        hdr = work / "include" / "ntfs-3g"
        hdr.mkdir(parents=True)
        with packages.deb(checked(DEV)) as archive:
            for member in archive:
                if member.name.startswith("./usr/include/ntfs-3g/") and member.name.endswith(".h"):
                    require(member.isfile(), "nonregular NTFS header")
                    with (hdr / Path(member.name).name).open("xb") as stream:
                        stream.write(archive.extractfile(member).read())
        (work / "include/config.h").write_bytes(CONFIG)
        libraries = runtime(cache)
        (work / LIB).write_bytes(libraries[LIB])
        compiler = Path(ZIG).stem
        with ZipFile(BytesIO(checked(ZIG))) as archive:
            for member in archive.infolist():
                path = Path(member.filename)
                require(not path.drive and not path.root and ".." not in path.parts
                        and ":" not in member.filename and path.parts[0] == compiler, "bad Zig member")
                if member.is_dir() or path.parts[1] not in ("zig.exe", "lib", "LICENSE"):
                    continue
                dest = work / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open("xb") as output:
                    output.write(archive.read(member))
        (work / "temp").mkdir()
        env = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(work / "zig-global"),
                   ZIG_LOCAL_CACHE_DIR=str(work / "zig-local"), ZIG_LIB_DIR=str(work / compiler / "lib"),
                   TEMP=str(work / "temp"), TMP=str(work / "temp"), SOURCE_DATE_EPOCH="1795252581")
        subprocess.run([str(work / compiler / "zig.exe"), *CC], check=True, cwd=work,
                       timeout=240, env=env)
        plugin = checked(SO, work)
        check_plugin(plugin, libraries)
        if not (ROOT / SO).exists():
            with (ROOT / SO).open("xb") as output:
                output.write(plugin)
        require(checked(SO) == plugin, "rebuild does not reproduce the cached plugin")


def prepare(cache):
    """Populate only missing, pinned files in the private lab directory."""
    from urllib.request import urlopen
    from usb import ordinary

    ordinary(ROOT.parent, directory=True)
    ROOT.mkdir(exist_ok=True)
    ordinary(ROOT, directory=True)
    (ROOT / "sources").mkdir(exist_ok=True)
    ordinary(ROOT / "sources", directory=True)
    for name in ("InRelease", "Packages.xz", "Sources.xz"):
        if not (ROOT / name).exists():
            data = read_file(cache / name, 20 << 20)
            with (ROOT / name).open("xb") as stream:
                stream.write(data)
    for name, pin in LOCK["files"].items():
        if name == SO:
            continue
        if not (ROOT / name).exists():
            with urlopen(pin["url"], timeout=180) as stream:
                require(stream.geturl().startswith("https://"), "insecure redirect")
                data = stream.read(pin["bytes"] + 1)
            require(len(data) == pin["bytes"] and sha(data) == pin["sha256"], "WOF source mismatch")
            with (ROOT / name).open("xb") as output:
                output.write(data)
        checked(name)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True, help="existing RC6 Debian package cache")
    parser.add_argument("--fetch", action="store_true", help="fetch missing, pinned upstream archives")
    parser.add_argument("--rebuild", action="store_true", help="verify Debian signatures and reproduce plugin")
    args = parser.parse_args()
    if args.fetch:
        prepare(args.cache)
    if args.rebuild:
        rebuild(args.cache)
    files = {}
    add(files, args.cache)
    print("WOF verified", sha(files[TARGET]), len(files), "entries")
