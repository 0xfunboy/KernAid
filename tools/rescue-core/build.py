"""Build the x86-64 KernAid Rescue AI ISO without root, chroot or loop devices."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
from io import BytesIO
import json
import lzma
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import urllib.request

from elftools.elf.elffile import ELFFile
import pycdlib

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
LOCK = json.loads((HERE / "debian.lock.json").read_text())
TARGET = "x86_64-unknown-linux-musl"
APP = "kernaid-rescue-core"
RELEASE = "0.1.0-rc.6"
BASE = "https://deb.debian.org/debian/"
PROGRAMS = {
    "usr/bin/busybox", "usr/bin/lsblk", "usr/sbin/smartctl", "usr/sbin/nvme",
    "usr/sbin/e2fsck", "usr/bin/ntfsfix", "usr/sbin/blockdev", "usr/bin/curl",
}
# No disk filesystem drivers, swap activation, array assembly or automounters.
# Kernel-built-in modules need no explicit insmod.
INPUT = """
evdev efivarfs virtio_pci virtio_input
xhci_pci ehci_pci ohci_pci uhci_hcd hid_generic usbhid hid_apple hid_microsoft
hid_logitech_hidpp hid_logitech_dj hid_logitech hid_lenovo hid_cherry hid_asus
hid_chicony hid_ite hid_corsair intel_lpss_pci intel_lpss_acpi
i2c_hid_acpi i2c_designware_platform hyperv_keyboard hid_hyperv
psmouse hid_multitouch elan_i2c synaptics_i2c appletouch bcm5974 hid_magicmouse
""".split()
STORAGE = """
sd_mod virtio_blk virtio_scsi vmd nvme ahci ata_piix usb_storage uas
ata_generic pata_amd pata_jmicron pata_marvell pata_sis sata_sil sata_sil24 sata_nv sata_via
pata_via sdhci_pci sdhci_acpi mmc_block rtsx_pci_sdmmc
megaraid_sas mpt3sas hpsa smartpqi aacraid vmw_pvscsi hv_storvsc
mptsas mptspi sym53c8xx megaraid_mbox xen_blkfront
""".split()
NETWORK = (HERE / "net-drivers").read_text().split()
GROUPS = {"input": INPUT, "storage": STORAGE, "net": NETWORK}
UI_FONTS = {"usr/share/fonts/opentype/inter/Inter-Regular.otf",
            "usr/share/fonts/opentype/inter/Inter-SemiBold.otf",
            "usr/share/doc/fonts-inter/copyright"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fetch(cache, name):
    item = LOCK[name]
    rel = item["Filename"]
    path = cache / Path(rel).name
    if not path.exists():
        with urllib.request.urlopen(BASE + rel, timeout=100) as response:
            data = response.read(150 * 1024 * 1024)
        if digest(data) != item["SHA256"]:
            raise ValueError(f"{name}: download hash mismatch")
        path.write_bytes(data)
    if digest(path.read_bytes()) != item["SHA256"]:
        raise ValueError(f"{name}: cached hash mismatch")
    return path


def payload(archive):
    """Read the data member of a verified Debian ar archive without extracting paths."""
    with archive.open("rb") as stream:
        if stream.read(8) != b"!<arch>\n":
            raise ValueError("not a Debian archive")
        while header := stream.read(60):
            size = int(header[48:58])
            if header.startswith(b"data.tar."):
                return tarfile.open(fileobj=BytesIO(stream.read(size)), mode="r|*")
            stream.seek(size + size % 2, 1)
    raise ValueError("missing Debian payload")


def dependencies(binary):
    dynamic = ELFFile(BytesIO(binary)).get_section_by_name(".dynamic")
    return [t.needed for t in dynamic.iter_tags("DT_NEEDED")] if dynamic else []


def collect(inputs):
    files, libs, modules, links = {}, {}, {}, {}
    builtins, firmware = set(), {}
    for package, archive in inputs.items():
        if package == "mini.iso":
            continue
        with payload(archive) as tar:
            for item in tar:
                path = item.name.removeprefix("./")
                name = Path(path).name
                if path in PROGRAMS | UI_FONTS and item.isfile():
                    files[path] = tar.extractfile(item).read()
                elif path.endswith(".ko.xz"):
                    modules[name[:-6].replace("-", "_")] = tar.extractfile(item).read()
                elif name == "modules.builtin" and item.isfile():
                    builtins.update(Path(p).stem.replace("-", "_") for p in
                                    tar.extractfile(item).read().decode().splitlines())
                elif package.startswith("firmware-") and item.isfile():
                    if path.startswith("usr/lib/firmware/"):
                        firmware[path.removeprefix("usr/lib/firmware/")] = tar.extractfile(item).read()
                    elif path == f"usr/share/doc/{package}/copyright":
                        files[path] = tar.extractfile(item).read()
                elif path.startswith("usr/lib/") and ".so" in name:
                    if item.issym():
                        links[name] = Path(item.linkname).name
                    elif item.isfile():
                        libs[name] = tar.extractfile(item).read()
    missing = (PROGRAMS | UI_FONTS) - set(files)
    if missing:
        raise ValueError(f"missing tools or fonts: {missing}")
    todo = ["ld-linux-x86-64.so.2"]
    for program in sorted(PROGRAMS):
        todo.extend(dependencies(files[program]))
    while todo:
        name = todo.pop()
        dest = "lib64/" + name if name.startswith("ld-linux") else "lib/" + name
        if dest not in files:
            data = libs[links.get(name, name)]
            files[dest] = data
            todo.extend(dependencies(data))

    def driver(name, order):
        name = name.replace("-", "_")
        dest = "modules/" + name + ".ko"
        if name in builtins or "/" + dest in order:
            return
        if name not in modules:
            raise ValueError(f"driver is neither built in nor packaged: {name}")
        if dest not in files:
            files[dest] = lzma.decompress(modules[name])
        info = ELFFile(BytesIO(files[dest])).get_section_by_name(".modinfo").data()
        for attr in info.split(b"\0"):
            if attr.startswith(b"depends="):
                for dep in attr[8:].decode().split(","):
                    if dep:
                        driver(dep, order)
            if attr.startswith((b"firmware=rtl_nic/", b"firmware=tigon/", b"firmware=bnx2/")):
                blob = attr[9:].decode("ascii")
                if blob not in firmware:
                    raise ValueError(f"{name}: missing firmware {blob}")
                files["lib/firmware/" + blob] = firmware[blob]
        order.append("/" + dest)

    # Each worker gets its own dependency closure. Shared modules occur once
    # in the archive and can be requested by either worker without a barrier.
    for group, names in GROUPS.items():
        order = []
        for name in names:
            driver(name, order)
        files["modules/" + group] = ("\n".join(order) + "\n").encode()
    for name in NETWORK:
        if any(f"/modules/{name}.ko\n".encode() in files["modules/" + group]
               for group in ("input", "storage")):
            raise ValueError(f"network module on the nonet boot path: {name}")
    return files


def ramdisk(files):
    """Sorted newc archive, uid/gid 0 and fixed mtime. Never import host metadata."""
    out = bytearray()

    def add(name, mode, data=b"", major=0, minor=0):
        name = name.encode("ascii") + b"\0"
        fields = [len(out) + 1, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name), 0]
        out.extend(b"070701" + b"".join(f"{n:08x}".encode() for n in fields) + name)
        out.extend(bytes(-len(out) % 4))
        out.extend(data)
        out.extend(bytes(-len(out) % 4))

    dirs = {"dev", "proc", "sys", "run", "etc", "tmp", "bin", "sbin"}
    for path in files:
        dirs.update(p.as_posix() for p in Path(path).parents if p != Path("."))
    for name in sorted(dirs):
        add(name, stat.S_IFDIR | 0o755)
    add("dev/console", stat.S_IFCHR | 0o600, major=5, minor=1)
    add("dev/null", stat.S_IFCHR | 0o666, major=1, minor=3)
    for name, data in sorted(files.items()):
        add(name, stat.S_IFREG | (0o400 if name.endswith(".key") else 0o755), data)
    add("TRAILER!!!", 0)
    return gzip.compress(bytes(out), compresslevel=6, mtime=0)


def remaster(template, initrd, lab=False):
    """Replace only fixed-length data extents. Keep signed boot chain, MBR and ESP."""
    iso = pycdlib.PyCdlib()
    iso.open(str(template))
    image = bytearray(template.read_bytes())

    def replace(name, data, padding=b" "):
        record = iso.get_record(rr_path=name)
        start = record.extent_location() * 2048
        if len(data) > record.data_length:
            raise ValueError(f"{name}: exceeds verified extent ({len(data)} bytes)")
        image[start:start + record.data_length] = data.ljust(record.data_length, padding)

    params = "ro noresume panic=0 quiet loglevel=3 console=tty0"
    edition = "AI Lab" if lab else "AI"
    bios = f"menu title KernAid Rescue {edition} {RELEASE}   |   BIOS\n"
    efi = "set timeout=4\nset default=0\nset color_highlight=black/cyan\n"
    for entry, title, extra in [
        ("start", "KernAid grafico" if not lab else "Laboratorio in RAM", "kernaid.gui" if not lab else ""),
        *([("gpu", "Diagnostica GPU Intel / AMD", "kernaid.gui kernaid.gpu")]
          if not lab and RELEASE in ("0.1.0-rc.17", "0.1.0-rc.18", "0.1.0-rc.19", "0.1.0-rc.20", "0.1.0-rc.21", "0.1.0-rc.22", "0.1.0-rc.23") else []),
        ("nonet", "Emergenza - testo senza rete", "kernaid.nonet"),
        ("text", "Console testuale con rete", ""),
        ("safe", "Testo - video compatibile e attesa USB", "nomodeset kernaid.wait"),
        ("trace", "Avvio dettagliato", "ignore_loglevel"),
    ]:
        args = f"{params} {extra}".strip()
        vga = " vga=0x318" if extra.startswith("kernaid.gui") else ""
        gfx = " set gfxpayload=keep\n" if extra.startswith("kernaid.gui") else ""
        bios += f"label {entry}\n menu label {title}\n kernel linux\n append initrd=initrd.gz {args}{vga}\n"
        efi += f"menuentry 'KernAid {edition} {RELEASE} | {title}' {{\n{gfx} linux /linux {args}\n initrd /initrd.gz\n}}\n"
    replace("/initrd.gz", initrd, b"\0")
    replace("/boot/grub/grub.cfg", efi.encode())
    replace("/isolinux.cfg", b"ui vesamenu.c32\nprompt 0\ntimeout 40\nontimeout start\ninclude menu.cfg\n")
    replace("/menu.cfg", bios.encode())
    iso.close()
    return bytes(image)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=REPO / "target/core-cache")
    parser.add_argument("--out", type=Path, default=REPO / "target/core")
    parser.add_argument("--lab", action="store_true", help="separate disposable RAM fixture exercise")
    parser.add_argument("--private-testing", action="store_true", help="local restricted test medium only")
    args = parser.parse_args()
    args.cache.mkdir(parents=True, exist_ok=True)
    args.out.mkdir(parents=True, exist_ok=True)
    if args.private_testing:
        if args.out.resolve().is_relative_to(REPO) or any(args.out.iterdir()):
            raise ValueError("use a new private directory outside the repository")
        if os.name == "posix" and args.out.stat().st_mode & 0o077:
            raise ValueError("use a private directory with mode 0700")
    options = ["--features", "fixture-repair-lab"] if args.lab else []
    subprocess.run(["cargo", "build", "--locked", "--release", "--target", TARGET,
                    "-p", "kernaid-linux-pack", "--bin", APP, *options], cwd=REPO, check=True)
    with ThreadPoolExecutor(5) as pool:
        inputs = dict(zip(LOCK, pool.map(lambda name: fetch(args.cache, name), LOCK)))
    files = collect(inputs)
    from transport import add_transport
    add_transport(files, inputs)
    # Cargo runs from REPO and interprets relative target directories there.
    cargo_target = REPO / (os.environ.get("CARGO_TARGET_DIR") or "target")
    files["usr/bin/" + APP] = (cargo_target / TARGET / "release" / APP).read_bytes()
    if (b"KERNAID_LAB_PREVIEW" in files["usr/bin/" + APP]) != args.lab:
        raise ValueError("unexpected repair lab surface")
    for script in ("init", "dhcp", "net-up"):
        files[script] = (HERE / script).read_bytes().replace(b"\r\n", b"\n")
    if args.private_testing:
        key_path = Path(os.environ["KERNAID_PRIVATE_GEMROUTER_KEY_FILE"])
        if key_path.is_symlink() or not key_path.is_file() or key_path.resolve().is_relative_to(REPO):
            raise ValueError("invalid private test credential path")
        key = key_path.read_bytes().strip()
        if not 1 <= len(key) <= 4096 or any(c < 33 or c > 126 for c in key):
            raise ValueError("invalid private test credential")
        files["etc/kernaid-assistant/gemrouter.key"] = key
    initrd = ramdisk(files)
    print(f"RAM disk {len(initrd)} bytes, {len(files)} files")
    image = remaster(inputs["mini.iso"], initrd, args.lab)
    edition = "AI-Lab" if args.lab else "AI"
    if args.private_testing:
        edition += "-PRIVATE-testing"
    output = args.out / f"KernAid-Rescue-{edition}-{RELEASE}-amd64.iso"
    with os.fdopen(os.open(output, os.O_CREAT | os.O_WRONLY |
            (os.O_EXCL if args.private_testing else os.O_TRUNC) | getattr(os, "O_BINARY", 0), 0o600), "wb") as stream:
        stream.write(image)
    checksum = f"{digest(image)}  {output.name}\n"
    output.with_suffix(".iso.sha256").write_text(checksum, encoding="ascii", newline="\n")
    print(checksum.strip())


if __name__ == "__main__":
    main()
