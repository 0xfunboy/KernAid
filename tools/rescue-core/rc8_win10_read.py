"""Independent bounded FAT32 readback through qemu-img, including the BCD rollback store."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import tempfile

from rc8_win10_boot import BCD_PIN, BAD_PIN, IMG, OFFSET, tool, require, check_regular
from rc8_win10_disk import (BOOT_PIN, DATA, START, SECTORS, FAT, CLUSTER, MAX, TOTAL,
                            DISK_ID, ESP_ID, IMAGE, RECOVERY_IMAGE)


def inspect(disk, undo=False, image=IMAGE):
    check_regular(disk)
    require(image in (IMAGE, RECOVERY_IMAGE), "unapproved parent")
    check_regular(image)
    work = disk.parent
    with tempfile.TemporaryDirectory(dir=work, prefix="sectors-") as temp:
        raw = Path(temp) / "sectors.bin"

        def read(at, size):
            require(at % 512 == 0 and size % 512 == 0 and 0 <= at < at + size <= TOTAL
                    and size <= (4 << 20), "unbounded FAT read")
            tool([IMG, "dd", "-f", "qcow2", "bs=512", f"count={(at+size)//512}", f"skip={at//512}",
                  "if=" + disk.name, "of=" + str(raw)], work)
            check_regular(raw)
            data = raw.read_bytes()
            raw.unlink()
            require(len(data) == size, "unexpected sector count")
            return data

        def value(data, offset):
            return unpack_from("<I", data, offset)[0]

        def verify_delta():
            # Only the FSInfo allocation hints, the journal FAT entries and
            # data, two parent directories and the exact injected four-byte
            # fault can differ from the immutable, pinned GPT image.
            size = 478564566 if image == RECOVERY_IMAGE else 431315940
            free = 8695808 + ((size + CLUSTER - 1) // CLUSTER) * CLUSTER
            first = (free - DATA)//CLUSTER + 2
            allowed = [(START*512 + 1000, 8), (DATA+3*CLUSTER, 2*CLUSTER),
                       (OFFSET, 4), (free, 16*CLUSTER)]
            for fat_lba in (START+32, START+32+FAT):
                allowed.append((fat_lba*512+first*4, 16*4))
            spans = json.loads(tool([IMG, "map", "-f", "qcow2", "--output=json", disk], work))
            pos = changed = 0
            with image.open("rb") as baseline:
                for span in spans:
                    at, size = span["start"], span["length"]
                    require(at == pos and size > 0 and at + size <= TOTAL, "bad block map")
                    pos += size
                    if span["depth"] == (3 if undo else 2):
                        require(span["offset"] == at and span["data"], "wrong parent extent")
                        continue
                    baseline.seek(at)
                    original = baseline.read(size) if size <= 4 << 20 else b""
                    require(len(original) == size, "unexpected overlay extent")
                    after = read(at, size)
                    for i, (old, new) in enumerate(zip(original, after)):
                        if old != new:
                            require(any(left <= at+i < left+length for left, length in allowed),
                                    "unexpected change outside the BCD transaction")
                            changed += 1
            require(pos == TOTAL and changed > 0, "missing block evidence")
            return changed

        from binascii import crc32
        from uuid import UUID
        from rc8_win10_disk import ESP
        gpt = read(0, 34*512)
        end = read(TOTAL-33*512, 33*512)
        table = gpt[1024:]
        require(table == end[:-512] and table[:16] == UUID(ESP).bytes_le
                and table[16:32] == UUID(ESP_ID).bytes_le
                and unpack_from("<QQ", table, 32) == (START, START + SECTORS - 1)
                and not any(table[128:]), "wrong partition")
        for header in (gpt[512:1024], end[-512:]):
            require(header[:8] == b"EFI PART" and header[56:72] == UUID(DISK_ID).bytes_le
                    and value(header, 12) == 92
                    and crc32(header[:16] + bytes(4) + header[20:92]) == value(header, 16)
                    and unpack_from("<III", header, 80) == (128, 128, crc32(table)), "bad GPT")
        bpb = read(START*512, 512)
        require(unpack_from("<HBHB", bpb, 11) == (512, 8, 32, 2)
                and value(bpb, 32) == SECTORS and value(bpb, 36) == FAT and value(bpb, 44) == 2,
                "unexpected FAT32 geometry")
        fat = read((START+32)*512, FAT*512)
        require(fat == read((START+32+FAT)*512, FAT*512), "FAT copies diverge")
        seen = set()

        def chain(n, size):
            require(1 <= size <= 2 << 20, "unexpected payload size")
            clusters = []
            remaining = (size + CLUSTER - 1) // CLUSTER
            for _ in range(remaining):
                require(2 <= n < MAX+2 and n not in seen, "overlap or loop")
                seen.add(n)
                clusters.append(n)
                n = value(fat, n*4) & 0x0fffffff
            require(n >= 0x0ffffff8, "wrong chain length")
            # This lab always writes contiguous files, even when renamed.
            require(clusters[-1] == clusters[0] + remaining - 1 and
                    clusters == list(range(clusters[0], clusters[0]+remaining)), "fragmented fixture")
            return read(DATA + (clusters[0]-2)*CLUSTER, remaining*CLUSTER)[:size]

        def directory(n):
            entries = chain(n, CLUSTER)
            listing = {}
            for pos in range(0, len(entries), 32):
                row = entries[pos:pos+32]
                if row[0] == 0:
                    break
                if row[0] in (0xe5, 0x2e) or row[11] & 8:
                    continue
                alias = row[:11].decode("ascii").upper()
                name = (alias[:8].rstrip() + "." + alias[8:].rstrip()).rstrip(".")
                require(name not in listing, "duplicate alias")
                i = unpack_from("<H", row, 20)[0] << 16 | unpack_from("<H", row, 26)[0]
                listing[name] = (i, value(row, 28), row[11])
            return listing

        def child(parent, name):
            i, size, mode = parent[name]
            require(mode & 16 and size == 0, "expected directory")
            return directory(i)

        def data(parent, name):
            i, size, mode = parent[name]
            require(not (mode & 16), "expected file")
            return chain(i, size)

        efi = child(directory(2), "EFI")
        alt = child(efi, "BOOT")
        ms = child(child(efi, "MICROS~1"), "BOOT")
        store = child(ms, "KA-BCD8")
        evidence = {"changed_bytes_from_clean_disk": verify_delta()}
        for folder, name, pin in [(ms, "BCD", BAD_PIN if undo else BCD_PIN),
                                  (ms, "BOOTMGFW.EFI", BOOT_PIN),
                                  (alt, "BOOTX64.EFI", BOOT_PIN),
                                  (store, "BEFORE.BIN", BAD_PIN),
                                  (store, "AFTER.BIN", BCD_PIN),
                                  (store, "READY.BIN" if undo else "HELD.BIN",
                                   BCD_PIN if undo else BAD_PIN)]:
            fingerprint = sha256(data(folder, name)).hexdigest()
            require(fingerprint == pin, "unexpected digest for " + name)
            evidence[name] = fingerprint
        log = data(store, "LOG.TXT")
        require(log == (b"AVUR" if undo else b"AV"), "unexpected BCD journal")
        evidence["journal"] = log.decode()
        return evidence
