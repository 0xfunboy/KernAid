"""Build the isolated Microsoft Windows PE x64 lab disk. No mounted disks."""
from binascii import crc32
from hashlib import sha256
import json
from struct import pack_into
import os
from uuid import UUID

from rc8_win10_export import ROOT, WIM, BCD, BOOT, SDI, check_regular, require, digest, validate_wim
from usb import long_entries, short_entry

IMAGE = ROOT / "WinPE10.img"
INDEX = ROOT / "WinPE10.json"
RE = ROOT / "RE"
RECOVERY_WIM = RE / "Winre.wim"
RECOVERY_IMAGE = RE / "WinRE10.img"
RECOVERY_INDEX = RE / "WinRE10.json"
RECOVERY_WIM_PIN = "1fd86338e468f90b96c00ed39fb840c1b98e1c94c0466797e4bb2ce3c8904c2a"
DISK_ID = "c57e09c1-f58a-45bf-94cf-8ef8890d1020"
ESP_ID = "bac2dab1-976d-4113-ac98-8e59b56ec11f"
ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
START = 2048
SECTORS = 600 * 2048
LAST = START + SECTORS + 2048 - 1
TOTAL = (LAST + 1) * 512
FAT = 1200
CLUSTER = 4096
MAX = (SECTORS - 32 - 2*FAT) // 8
DATA = (START + 32 + 2*FAT)*512


def gpt(f):
    mbr = bytearray(512)
    pack_into("<8BII", mbr, 446, 0, 0, 2, 0, 0xee, 255, 255, 255, 1, LAST)
    mbr[510:] = b"\x55\xaa"
    f.write(mbr)
    table = bytearray(16384)
    pack_into("<16s16sQQQ72s", table, 0, UUID(ESP).bytes_le, UUID(ESP_ID).bytes_le,
              START, START+SECTORS-1, 0, "WinPE x64".encode("utf-16le"))
    for current, other, lba in ((1, LAST, 2), (LAST, 1, LAST-32)):
        header = bytearray(512)
        pack_into("<8sIIIIQQQQ16sQIII", header, 0, b"EFI PART", 0x10000, 92, 0, 0,
                  current, other, 34, LAST - 33, UUID(DISK_ID).bytes_le, lba, 128, 128, crc32(table))
        pack_into("<I", header, 16, crc32(header[:92]))
        f.seek(current*512)
        f.write(header)
        f.seek(lba*512)
        f.write(table)


def boot_sector(f, next_cluster):
    vbr = bytearray(512)
    vbr[0:11] = b"\xeb\x58\x90MSWIN4.1"
    pack_into("<HBHBHHBHHHIIIHHIHH", vbr, 11, 512, 8, 32, 2, 0, 0,
              0xf8, 0, 63, 255, START, SECTORS, FAT, 0, 0, 2, 1, 6)
    pack_into("<BBBI11s8s", vbr, 64, 0x80, 0, 0x29, 0x10100723, b"PE10-UEFI  ", b"FAT32   ")
    vbr[510:] = b"\x55\xaa"
    info = bytearray(512)
    info[:4] = b"RRaA"
    pack_into("<4sII", info, 484, b"rrAa", MAX - (next_cluster - 2), next_cluster)
    info[510:] = b"\x55\xaa"
    for lba in (START, START + 6):
        f.seek(lba*512)
        f.write(vbr)
        f.write(info)


BOOT_PIN = "c9e35a2dcc23fbe1a60e4ca5cadae4da3813ad4440c5837c7326c4794324d7fc"
BCD_PIN = "bff472748d463452679b3912c6e3317c23f310fc60d580c988f00237f2ab157f"
BAD_PIN = "46efaac8268a206c962b4a78cc9556af9b1ffac46a934af0ef979d73bf1d7a08"
SDI_PIN = "cd2c00ce027687ce4a8bdc967f26a8ab82f651c9becd703658ba282ec49702bd"
PE_PIN = "8cbf3975ef8075ffb97d53c363da927b76daaf0c40a3a6fd01aceb451b69f919"


def pe_hash():
    # WIMGAPI generates a new 16-byte GUID on each export. Pin all other
    # bytes, including every PE executable and all of the WIM metadata.
    h = sha256()
    with WIM.open("rb") as f:
        h.update(f.read(24))
        f.read(16)
        h.update(bytes(16))
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def build(recovery=False):
    check_regular(ROOT, folder=True)
    image, index, media = (RECOVERY_IMAGE, RECOVERY_INDEX, RECOVERY_WIM) if recovery else (IMAGE, INDEX, WIM)
    check_regular(image.parent, folder=True)
    require(not os.path.lexists(image) and not os.path.lexists(index), "existing WinPE disk")
    wim = validate_wim(media, recovery)
    require(digest(BOOT) == BOOT_PIN and digest(BCD) == BCD_PIN and digest(SDI) == SDI_PIN
            and (wim["sha256"] == RECOVERY_WIM_PIN if recovery else pe_hash() == PE_PIN),
            "unexpected PE files")
    dirs = ["", "EFI", "EFI/BOOT", "EFI/Microsoft", "EFI/Microsoft/BOOT", "BOOT", "SOURCES"]
    files = {"EFI/Microsoft/BOOT/BCD": BCD, "EFI/Microsoft/BOOT/BOOTMGFW.EFI": BOOT,
             "EFI/BOOT/BOOTX64.EFI": BOOT, "BOOT/BOOT.SDI": SDI, "SOURCES/BOOT.WIM": media}
    toc = {}
    fat = bytearray(FAT * 512)
    pack_into("<II", fat, 0, 0x0ffffff8, 0xffffffff)
    next_cluster = 2
    for path in dirs + list(files):
        size = files[path].stat().st_size if path in files else 0
        count = max(1, (size + CLUSTER - 1) // CLUSTER)
        toc[path] = dict(start=next_cluster, offset=DATA+(next_cluster-2)*CLUSTER, bytes=size)
        end = next_cluster + count
        require(end <= MAX+2, "ESP space exhausted")
        while next_cluster < end:
            link = next_cluster + 1 if next_cluster < end - 1 else 0x0fffffff
            pack_into("<I", fat, next_cluster*4, link)
            next_cluster += 1
    with image.open("xb") as f:
        gpt(f)
        boot_sector(f, next_cluster)
        f.seek((START + 32)*512)
        f.write(fat)
        f.write(fat)
        for directory in dirs:
            entries = bytearray()
            if directory:
                parent = directory.rpartition("/")[0]
                entries += short_entry(b".          ", 0x10, toc[directory]["start"], 0)
                entries += short_entry(b"..         ", 0x10, toc[parent]["start"] if parent else 0, 0)
            else:
                entries += short_entry(b"PE10-UEFI  ", 8, 0, 0)
            for path, e in toc.items():
                base, _, name = path.rpartition("/")
                if not name or base != directory:
                    continue
                stem, _, ext = name.partition(".")
                if name == "Microsoft":
                    alias = b"MICROS~1   "
                    entries.extend(b"".join(long_entries(name, alias)))
                else:
                    alias = stem.encode().ljust(8) + ext.encode().ljust(3)
                entry = short_entry(alias, 0x10 if path in dirs else 0x20, e["start"] & 65535, e["bytes"])
                pack_into("<H", entry, 20, e["start"] >> 16)
                entries.extend(entry)
            require(len(entries) < CLUSTER, "directory overflow")
            f.seek(toc[directory]["offset"])
            f.write(entries)
        for path, source in files.items():
            f.seek(toc[path]["offset"])
            evidence = sha256()
            with source.open("rb") as stream:
                while block := stream.read(1 << 20):
                    f.write(block)
                    evidence.update(block)
            pin = {media: wim["sha256"], BOOT: BOOT_PIN, BCD: BCD_PIN, SDI: SDI_PIN}[source]
            require(evidence.hexdigest() == pin, "source changed during build")
            toc[path]["sha256"] = pin
        f.flush()
        os.fsync(f.fileno())
    require(image.stat().st_size == TOTAL, "wrong disk size")
    record = dict(sha256=digest(image), size=TOTAL, entries=toc,
                  partition=ESP_ID, disk=DISK_ID, type=wim["name"] + ", single ESP")
    with index.open("x", encoding="ascii") as f:
        json.dump(record, f, indent=2)
    print(record["sha256"], "BCD offset", toc["EFI/Microsoft/BOOT/BCD"]["offset"])


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--recovery", action="store_true")
    build(parser.parse_args().recovery)
