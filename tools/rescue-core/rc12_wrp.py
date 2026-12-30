"""RC12 lab only. Reversible WRP fault on an exact detached full copy.

python -B rc12_wrp.py --case sfc  --inject --attempt 1   # Integrity.vhdx
python -B rc12_wrp.py --case dism --inject --attempt 1   # Component.vhdx
python -B rc12_wrp.py --case both --inject --attempt 1   # Integrity.vhdx

Without --inject the entire pass is read-only. Each case must start with
its own byte-for-byte clone of the pinned, healthy RC11 installation.
Never attach the source. Never boot a copy left with pending.json and no
result.json. In that case preserve it for inspection and retry on a new clone.
Rollback is by switching back to the untouched, verified source copy.

The guest renames one directory entry in place per resource. Both hardlinks
and file data stay on the original NTFS file. No ACL or servicing changes.
Verify the fault and the actual repair separately in Windows.
"""
import argparse
from dataclasses import dataclass
from hashlib import file_digest, sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import build
import rc6_fixture as lab
import rc6_packages as packages
import rc10_wof as wof
from rc8_win10_boot import QEMU, IMG, PINS, tool

LAB = Path(r"D:\ailab\KernAid-RC12-Lab")
BASE = "92d0952438978826a9d9d3754ac847fe2d3f9975d127a5cd22a40c602753727d"
PROBE = "a53f1f223ef5d1236569e7749a990af54d74d8d77675af38bc2932d8abdca8ee"


@dataclass(frozen=True)
class Resource:
    app: str
    component: str
    size: int
    digest: str
    store: bool

    @property
    def paths(self):
        leaf = self.app + ".exe.mui"
        component = f"amd64_microsoft-windows-{self.app}.resources_31bf3856ad364e35_{self.component}"
        return "Windows/System32/it-IT/" + leaf, f"Windows/WinSxS/{component}/{leaf}"


SFC = Resource("charmap", "10.0.26100.8457_it-it_0fb00c1871fb24c0", 16384,
               "38e0ce94344094b1c6608e41148acd5f4cb54c7572896527ea5fc79f3145bc55", False)
DISM = Resource("cleanmgr", "10.0.26100.8115_it-it_866423c812bfa29e", 15872,
                "2086678b2db1ef601eb1b2e0bb409ce10247b2314780ae6bbdb352ab0786cc6b", True)
CASES = {"sfc": (SFC,), "dism": (DISM,), "both": (SFC, DISM)}
DISKS = {"sfc": "Integrity.vhdx", "dism": "Component.vhdx", "both": "Integrity.vhdx"}

# Don't widen another reader's allowlist in a shared interpreter.
_spec = spec_from_file_location("_wrp_reader", Path(__file__).with_name("rc10_readback.py"))
io = module_from_spec(_spec)
_spec.loader.exec_module(io)
io.LAB, io.ALLOWED = LAB, tuple(set(DISKS.values()))
require = io.require


def verify_probe(item):
    """Only compiled-in paths reach the guest, never strings from a probe."""
    data = lab.verify(LAB / "Prove/WRP-Probe.json", PROBE)
    evidence = [e for e in json.loads(data) if e["Leaf"] == item.app + ".exe.mui"]
    require(len(evidence) == 1, "missing or ambiguous guest resource")
    e = evidence[0]
    require(e["Protected"] is True and e["SHA256"].lower() == item.digest and e["Bytes"] == item.size
            and sorted(e["Links"]) == sorted("\\" + p.replace("/", "\\") for p in item.paths),
            "unexpected WRP protection, bytes or links")


def identity(disk, expected=None):
    with io.detached(disk) as source:
        pin = file_digest(source, "sha256").hexdigest()
        require(expected is None or pin == expected, "not a pristine standalone lab copy")
        with io.vhdx(io.reader(), source) as read:
            io.windows_partition(read)  # CRC, both GPTs, 4 expected types, plain NTFS in entry 3.
            head = read(0, 34 * 512)
            first, final = struct.unpack_from("<QQ", head, 2 * 512 + 2 * 128 + 32)
            return pin, (head, read(first * 512, 512), first, final - first + 1)


def ensure_standalone(disk, work):
    io.regular(disk)
    info = json.loads(tool([IMG, "info", "-f", "vhdx", "--output=json", disk], work))
    require(info["format"] == "vhdx" and info["virtual-size"] == io.DISK_SIZE
            and not info.get("backing-filename") and not info.get("full-backing-filename")
            and not info.get("encrypted"), "unexpected backing disk")


def inputs():
    """Minimal keyless initrd, only the pinned NTFS runtime and WOF reader."""
    kernel, files = lab.unpack_iso()
    cache = lab.ROOT / "packages"
    lib = packages.DEB
    names = {lib + "ld-linux-x86-64.so.2": "lib/ld-linux-x86-64.so.2",
             lib + "libc.so.6": "lib/libc.so.6", lib + "libntfs-3g.so.89.0.0": "lib/libntfs-3g.so.89",
             "usr/bin/ntfs-3g": "bin/ntfs-3g", "usr/bin/ntfs-3g.probe": "bin/ntfs-3g.probe",
             "usr/bin/ntfsinfo": "bin/ntfsinfo"}
    for package in wof.LOCK["debian"]["dependencies"]:
        with packages.deb(packages.checked(cache, package)) as archive:
            for entry in archive:
                wanted = names.pop(entry.name.removeprefix("./"), None)
                if wanted:
                    require(entry.isfile() and 0 < entry.size <= 4 << 20, "bad NTFS runtime")
                    files[packages.BASE + wanted] = archive.extractfile(entry).read()
    require(not names, "incomplete NTFS runtime")
    packages.check_elf(files)
    plugin = files[wof.TARGET] = wof.checked(wof.SO)
    wof.check_plugin(plugin, {k: files[packages.BASE + "lib/" + k] for k in (wof.LIB, "libc.so.6")})
    return kernel, files


INIT = lab.INIT[:lab.INIT.index(b"testdisk()")] + rb"""
open_ntfs() {
    : >/run/pairs
    tool ntfs-3g -o "$1,norecover,nodev,nosuid,noexec,noatime" /dev/vda3 /mnt
    $bb grep -q "^/dev/vda3 /mnt fuseblk $1,nosuid,nodev,noexec," /proc/self/mounts
}
close_ntfs() {
    $bb sync
    $bb umount /mnt
    $bb sleep 1
    # NTFS-3G includes 8.3 DOS aliases in st_nlink. Count real FILE_NAME
    # entries separately on the unmounted volume, before any write lease.
    while read -r record count; do
        stage=mft
        tool ntfsinfo -t -i "$record" /dev/vda3 >/run/attributes
        stage=namespaces
        $bb awk -v expected="$count" '
            $1 == "Namespace:" {
                if ($2 == "DOS" && NF == 2) dos++
                else if ($2 == "Win32" || $2 == "POSIX") real++
                else invalid++
            }
            END { exit (invalid || real != 2 || real + dos != expected) }
        ' /run/attributes
    done </run/pairs
}
absent() {
    [ ! -e "$1" ] && [ ! -L "$1" ] || return 1
}
verify_file() {
    stage=$label-kind
    [ ! -L "$1" ] && [ -f "$1" ] || return 1
    stage=$label-length
    [ "$($bb stat -c %s "$1")" = "$length" ]
    links="$($bb stat -c %h "$1")"
    stage=$label-links-$links
    [ "$links" -ge 2 ] && [ "$links" -le 4 ] || return 1
    stage=$label-hash
    [ "$($bb sha256sum "$1" | $bb cut -c1-64)" = "$expected" ]
}
pair() {
    stage=absence
    absent "$2"
    label=peer
    verify_file "$peer"
    peer_links="$links"
    label=target
    verify_file "$1"
    [ "$links" = "$peer_links" ]
    stage=inode
    inode="$($bb stat -c %i "$peer")"
    [ "$inode" -gt 16 ]
    [ "$inode" = "$($bb stat -c %i "$1")" ]
    [ "$prior" = 0 ] || [ "$inode" = "$prior" ] || return 1
    echo "$inode $links" >>/run/pairs
}
resource() {
    mode="$1"
    component="$2"
    target="$3"
    peer="$4"
    saved="$5"
    length="$6"
    expected="$7"
    prior="$8"
    n=0
    for dir in /mnt/Windows /mnt/Windows/System32 /mnt/Windows/System32/it-IT \
               /mnt/Windows/WinSxS "$component"; do
        n=$((n + 1))
        stage=dir-$n
        [ ! -L "$dir" ] && [ -d "$dir" ] || return 1
    done
    stage=pending
    absent /mnt/Windows/WinSxS/pending.xml
    stage=reboot
    absent /mnt/Windows/WinSxS/reboot.xml
    case "$mode" in
      pristine) pair "$target" "$saved" ;;
      missing) pair "$saved" "$target" ;;
      inject)
        [ "$phase" = inject ]
        [ "$readonly" = 0 ]
        pair "$target" "$saved"
        [ "$prior" = "$inode" ]
        echo WRP_RENAME_START
        stage=rename
        $bb mv -n "$target" "$saved"
        pair "$saved" "$target"
        ;;
      *) return 1 ;;
    esac
    echo "WRP_PAIR=$mode:$inode"
}
trial() {
    set -eu
    stage=boot
    trap 'echo WRP_STOP=$stage' EXIT
    $bb insmod /modules/virtio_blk.ko
    $bb sleep 1
    [ -b /dev/vda3 ]
    [ "$($bb cat /sys/block/vda/serial)" = "KA-RC12-WRP" ]
    [ "$($bb cat /sys/block/vda/size)" = 209715200 ]
    [ "$($bb cat /sys/block/vda/ro)" = "$readonly" ]
    [ "$($bb cat /sys/block/vda/vda3/start)" = "$first" ]
    [ "$($bb cat /sys/block/vda/vda3/size)" = "$sectors" ]
    $bb dd if=/dev/vda of=/run/gpt bs=512 count=34
    $bb cmp /run/gpt /gpt
    $bb dd if=/dev/vda3 of=/run/vbr bs=512 count=1
    $bb cmp /run/vbr /vbr
    echo WRP_GEOMETRY_OK
    $bb mkdir /mnt
    open_ntfs ro
    echo WRP_RO_OK
    if [ "$phase" = missing ]; then
        all_pairs missing
    else
        all_pairs pristine
    fi
    close_ntfs
    if [ "$phase" = inject ]; then
        tool ntfs-3g.probe --readwrite /dev/vda3
        echo WRP_CLEAN_OK
        open_ntfs rw
        all_pairs pristine
        all_pairs inject
        : >/run/pairs
        all_pairs missing
        close_ntfs
        tool ntfs-3g.probe --readwrite /dev/vda3
        echo WRP_RENAME_OK
    fi
    trap - EXIT
    echo "WRP_VERIFIED=$phase"
}
"""


def init(case, phase, prior, first, sectors):
    require(phase in ("pristine", "inject", "missing") and
            (not prior if phase == "pristine" else len(prior) == len(CASES[case])
             and all(16 < n < 1 << 63 for n in prior)), "unverified file")
    values = dict(phase=phase, first=first, sectors=sectors, readonly=int(phase != "inject"))
    require(all(re.fullmatch(r"[a-z0-9]+", str(v)) for v in values.values()), "unsafe init input")
    args = "".join(f"{key}={value}\n" for key, value in values.items()) + "all_pairs() {\n"
    for index, item in enumerate(CASES[case]):
        live, component = item.paths
        target, peer = (component, live) if item.store else (live, component)
        saved = target.rsplit("/", 1)[0] + "/KARC12WR.SAV"
        fields = ["/mnt/" + path for path in (component.rsplit("/", 1)[0], target, peer, saved)]
        fields.extend((str(item.size), item.digest, str(prior[index] if prior else 0)))
        require(all(re.fullmatch(r"[a-zA-Z0-9._/-]+", v) for v in fields), "unsafe resource")
        args += '    resource "$1" ' + " ".join(fields) + "\n"
    return INIT + args.encode("ascii") + b"}\n(trial)\n$bb poweroff -f\n"


def receipt(output, case, phase, prior):
    events = [v for v in output.replace(b"\r", b"").splitlines() if v.startswith(b"WRP_")]
    if events and re.fullmatch(rb"WRP_STOP=[a-z0-9-]{1,24}", events[-1]):
        raise ValueError(f"{phase} halted after {len(events)-1} lab events, " + events[-1].decode("ascii"))
    pairs = [re.fullmatch(rb"WRP_PAIR=(pristine|missing):([1-9][0-9]{1,18})", v)
             for v in events[2:2 + len(CASES[case])]]
    ids = tuple(int(m[2]) for m in pairs if m)
    require(len(set(ids)) == len(CASES[case]) and all(16 < n < 1 << 63 for n in ids)
            and (not prior or ids == prior), f"{phase} identity failure after {len(events)} lab events")
    pristine = [f"WRP_PAIR=pristine:{n}".encode("ascii") for n in ids]
    missing = [f"WRP_PAIR=missing:{n}".encode("ascii") for n in ids]
    expected = [b"WRP_GEOMETRY_OK", b"WRP_RO_OK"] + (missing if phase == "missing" else pristine)
    if phase == "inject":
        expected += [b"WRP_CLEAN_OK"] + pristine
        for inode in ids:
            expected += [b"WRP_RENAME_START", f"WRP_PAIR=inject:{inode}".encode("ascii")]
        expected += missing + [b"WRP_RENAME_OK"]
    expected += [b"WRP_VERIFIED=" + phase.encode("ascii")]
    require(events == expected, f"{phase} halted after {len(events)} lab events")
    return ids


def boot(case, work, files, geometry, phase, prior=()):
    """New kernel and RAM for every pass. Only the middle run gets write access."""
    disk = LAB / DISKS[case]
    io.regular(disk)
    head, vbr, first, sectors = geometry
    data = dict(files, init=init(case, phase, prior, first, sectors), gpt=head, vbr=vbr)
    ram = phase + ".gz"
    io.save(work, ram, build.ramdisk(data))
    ro = "off" if phase == "inject" else "on"
    args = [QEMU, "-no-user-config", "-nodefaults", "-no-reboot", "-nic", "none", "-display", "none",
            "-monitor", "none", "-serial", "stdio", "-accel", "tcg", "-m", "1024", "-kernel", "linux",
            "-initrd", ram, "-append", "console=ttyS0 quiet panic=1",
            "-drive", f"if=none,file={disk.as_posix()},format=vhdx,readonly={ro},id=fixture",
            "-device", "virtio-blk-pci,drive=fixture,serial=KA-RC12-WRP"]
    result = subprocess.run(args, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW, timeout=100)
    require(result.returncode == 0, "offline guest error")
    ids = receipt(result.stdout, case, phase, prior)
    print("WRP", phase, "verified", flush=True)
    return ids


def run(case, inject, attempt):
    require(os.name == "nt" and case in CASES and 1 <= attempt <= 99, "invalid Windows lab pass")
    disk = LAB / DISKS[case]
    io.regular(LAB, True)
    for item in CASES[case]:
        verify_probe(item)
    for program in (QEMU, IMG):
        lab.verify(program, PINS[program])
    for folder in (LAB / "tmp", LAB / "Observed"):
        folder.mkdir(exist_ok=True)
        io.regular(folder, True)
    os.environ["TMP"] = os.environ["TEMP"] = str(LAB / "tmp")
    operation = "inject" if inject else "inspect"
    out = io.private_output(f"wrp-{case}-{operation}-{attempt}")
    kernel, files = inputs()
    with tempfile.TemporaryDirectory(dir=LAB / "tmp", prefix="wrp-") as directory:
        work = Path(directory)
        io.save(work, "linux", kernel)
        before, geometry = identity(disk, BASE)
        ensure_standalone(disk, work)
        ids = boot(case, work, files, geometry, "pristine")
        require(identity(disk, BASE)[1] == geometry, "read-only check changed the fixture")
        items = [dict(protected=True, bytes=item.size, sha256=item.digest, links=2, inode=inode,
                      target=item.paths[int(item.store)], parked_leaf="KARC12WR.SAV")
                 for item, inode in zip(CASES[case], ids, strict=True)]
        result = dict(case=case, operation=operation, disk=disk.name, before=before, probe=PROBE,
                      resources=items, rollback="untouched parent", network=False,
                      kernel_sha256=sha256(kernel).hexdigest())
        after = before
        if inject:
            io.save(out, "pending.json", json.dumps(result, indent=2).encode("ascii"))
            boot(case, work, files, geometry, "inject", ids)
            ensure_standalone(disk, work)
            boot(case, work, files, geometry, "missing", ids)
            after, final = identity(disk)
            require(after != before and final == geometry, "missing write or boot geometry changed")
        result.update(after=after, targets_missing=inject, peers_verified=True,
                      original_bytes_retained=True, windows_repair_verified=False)
        io.save(out, "result.json", json.dumps(result, indent=2).encode("ascii"))
        print("PASS", json.dumps(result))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--case", required=True, choices=CASES)
    cli.add_argument("--inject", action="store_true", help="park the fixed WRP resources on a fresh lab copy")
    cli.add_argument("--attempt", type=int, default=1)
    args = cli.parse_args()
    run(args.case, args.inject, args.attempt)
