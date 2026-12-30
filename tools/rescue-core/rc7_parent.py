"""Read the pinned, powered-off KernAid-LAB checkpoint's EFI partition only.

No VHD attachment or VM control. Only the VHDX directory, primary GPT and
the ESP are read. The original C: partition is out of bounds. The output
contains a real lab BCD and must remain in the private lab, never on a USB.
By default verify only. --stage creates fixed files if absent and never
overwrites an existing file. The 322 MiB GPT image is a test fixture, not
a copy of an installed or bootable Windows system.
"""
import argparse
from binascii import crc32
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
from struct import pack_into, unpack_from
import subprocess
from uuid import UUID

SOURCE = Path(r"D:\ailab\VMs\KernAid-LAB\Disks\KernAid-LAB_507D8C43-0D3A-4179-8E45-AE88C3D807A9.avhdx")
OUT = Path(r"D:\ailab\KernAid-USB-RC7-P91\Sources\LabBoot")
SOURCE_ID = (215776378083566377, 3659174697832343, 19667091456, 1797855635174421900)
DIRECTORY_SHA = "441548a969bcd090531ddf18935756b2ccbd66b77ae1a1b7a5a1def96792f26c"
GPT_SHA = "661b16d3859fc44c3f9c21ab5de16707580ea0b458a6646f510c25ae6a76507d"
ESP_SHA = "b8207217c26db3eaf619b3a7637b676275d142b27075f50c5ab6d83d97db12cc"
BOOT_SHA = "25d8869e3c79083ae62c698a9db9030748e3267bd53593357447f3f72761d1f2"
BCD_SHA = "de81168a7d05bdb238a728a3a76f07bfe79798e0e2282766dc01e948669fedb4"
PART_ID = "1a203fd8-2d6a-49bd-a486-88f03218c3d3"
DISK_ID = "a40cf346-d7d6-4ccc-9f7f-c9c81dc41160"
START = 2048
END = 657407
SECTOR = 512
BLOCK = 2 << 20
CAPACITY = 322 << 20
LAST = CAPACITY // SECTOR - 1


def require(value, message):
    if not value:
        raise ValueError(message)


def ordinary(path, directory=False):
    for p in (path, *path.parents):
        s = p.lstat()
        require(not s.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT, "unexpected link")
        if p == path and not directory:
            require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1, "expected ordinary file")
        else:
            require(stat.S_ISDIR(s.st_mode), "expected ordinary directory")
    return path


def identity(f):
    s = os.fstat(f.fileno())
    require((s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns) == SOURCE_ID,
            "unexpected checkpoint or changed source")


def source_data():
    # The pinned 4 MiB directory includes both headers, metadata and the
    # full BAT. There is no pending log or partial/inherited ESP block.
    with ordinary(SOURCE).open("rb", buffering=0) as f:
        identity(f)
        directory = f.read(4 << 20)
        require(sha256(directory).hexdigest() == DIRECTORY_SHA, "unexpected VHDX metadata")

        def segment(begin, stop):
            require((begin, stop) in ((0, 34*SECTOR), (START*SECTOR, (END+1)*SECTOR)),
                    "only GPT and ESP allowed")
            while begin < stop:
                block, within = divmod(begin, BLOCK)
                number = block + block // 2048
                entry, = unpack_from("<Q", directory, (3 << 20) + number*8)
                length = min(BLOCK - within, stop - begin)
                if entry in (1, 2):
                    # Undefined/zero with no backing bytes maps to zero.
                    yield bytes(length)
                else:
                    require(entry & 0xfffff == 6 and entry - 6 >= len(directory),
                            "unexpected BAT allocation")
                    f.seek(entry - 6 + within)
                    part = f.read(length)
                    require(len(part) == length, "short VHDX read")
                    yield part
                begin += length

        gpt = b"".join(segment(0, 34*SECTOR))
        require(sha256(gpt).hexdigest() == GPT_SHA, "unexpected primary GPT")
        require(str(UUID(bytes_le=gpt[568:584])) == DISK_ID
                and str(UUID(bytes_le=gpt[1040:1056])) == PART_ID
                and unpack_from("<QQ", gpt, 1056) == (START, END), "different disk or ESP")
        esp = b"".join(segment(START*SECTOR, (END+1)*SECTOR))
        identity(f)
    require(sha256(esp).hexdigest() == ESP_SHA, "unexpected ESP")
    return gpt, esp


def efi_file(esp, path):
    bps, spc, reserved, fats = unpack_from("<HBHB", esp, 11)
    spf, root = unpack_from("<I4xI", esp, 36)
    require((bps, spc, reserved, fats, spf, root) == (512, 8, 6926, 2, 633, 2),
            "unexpected FAT32 layout")
    start = (reserved + fats * spf) * bps
    cluster = bps * spc

    def chain(index):
        result = bytearray()
        seen = set()
        while index < 0x0ffffff8:
            at = start + (index - 2) * cluster
            require(2 <= index and at + cluster <= len(esp) and index not in seen and len(seen) < 2048,
                    "invalid cluster")
            seen.add(index)
            result += esp[at:at+cluster]
            a, b = [unpack_from("<I", esp, (reserved + n * spf) * bps + 4*index)[0]
                    for n in range(2)]
            require(a == b, "conflicting FAT copies")
            index = a & 0x0fffffff
        return result

    current = root
    for i, name in enumerate(path):
        match = []
        entries = chain(current)
        for pos in range(0, len(entries), 32):
            row = entries[pos:pos+32]
            if not row[0]:
                break
            if row[:11] == name and not row[11] & 8:
                match.append(row)
        require(len(match) == 1 and bool(match[0][11] & 16) == (i+1 < len(path)), "ambiguous path")
        entry = match[0]
        current = unpack_from("<H", entry, 20)[0] * 65536 + unpack_from("<H", entry, 26)[0]
    length = unpack_from("<I", entry, 28)[0]
    data = chain(current)
    require(0 <= len(data) - length < cluster, "unexpected allocation")
    return bytes(data[:length])


def gpt_blocks(original):
    # Preserve the partition identifier, starting sector, size and flags.
    # This isolated clone must never be attached with the original disk.
    mbr = bytearray(original[:SECTOR])
    pack_into("<I", mbr, 458, LAST)
    table = original[1024:1152].ljust(32*SECTOR, b"\0")

    def header(here, other, partition_lba):
        h = bytearray(original[512:1024])
        pack_into("<I", h, 16, 0)
        pack_into("<QQQQ", h, 24, here, other, 34, LAST - 33)
        pack_into("<Q", h, 72, partition_lba)
        pack_into("<I", h, 88, crc32(table))
        pack_into("<I", h, 16, crc32(h[:92]))
        return bytes(h)

    first = (mbr + header(1, LAST, 2) + table).ljust(START*SECTOR, b"\0")
    last = (table + header(LAST, 1, LAST-32)).rjust(CAPACITY-(END+1)*SECTOR, b"\0")
    return first, last


def stage(name, chunks):
    path = OUT / name
    if not os.path.lexists(path):
        with path.open("xb") as target:
            for data in chunks:
                require(target.write(data) == len(data), "short test image write")
            target.flush()
            os.fsync(target.fileno())
    checksum = sha256()
    with ordinary(path).open("rb") as f:
        for data in chunks:
            for i in range(0, len(data), BLOCK):
                part = data[i:i+BLOCK]
                require(f.read(len(part)) == part, "existing file differs")
                checksum.update(part)
        require(not f.read(1), "unexpected trailing data")
    return checksum.hexdigest()


def verify_signature():
    script = r"""
$ErrorActionPreference='Stop'
$path='D:\ailab\KernAid-USB-RC7-P91\Sources\LabBoot\bootmgfw.efi'
$signature=Get-AuthenticodeSignature -FilePath $path
$info=(Get-Item -LiteralPath $path).VersionInfo
if($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
   $signature.SignerCertificate.Thumbprint -ne 'F3ED77AFE4B3AF38DB5D53CD9D2BA28B9AB65CD1' -or
   $info.ProductVersion -ne '10.0.28000.367' -or
   (Get-FileHash -LiteralPath $path).Hash -ne '25D8869E3C79083AE62C698A9DB9030748E3267BD53593357447F3F72761D1F2'){
    throw 'Unexpected boot manager signature or identity.'
}
"""
    shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    subprocess.run([shell, "-NonInteractive", "-Command", script], stdin=subprocess.DEVNULL,
                   env={k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"},
                   check=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--stage", action="store_true")
    args = parser.parse_args()
    require(os.name == "nt", "Windows lab only")
    gpt, esp = source_data()
    ms = [b"EFI        ", b"MICROS~1   ", b"BOOT       "]
    loader = efi_file(esp, [*ms, b"BOOTMGFWEFI"])
    fallback = efi_file(esp, [b"EFI        ", b"BOOT       ", b"BOOTX64 EFI"])
    bcd = efi_file(esp, [*ms, b"BCD        "])
    require(loader == fallback and len(loader) == 3087200 and sha256(loader).hexdigest() == BOOT_SHA
            and sha256(bcd).hexdigest() == BCD_SHA, "unexpected boot files")
    report = dict(esp_sha256=ESP_SHA, esp_guid=PART_ID, boot_sha256=BOOT_SHA,
                  loader_bytes=len(loader), matching_fallback=True, bcd_sha256=BCD_SHA)
    if args.stage:
        ordinary(OUT.parent, directory=True)
        if not os.path.lexists(OUT):
            OUT.mkdir()
        ordinary(OUT, directory=True)
        require(stage("bootmgfw.efi", (loader,)) == BOOT_SHA, "boot manager mismatch")
        verify_signature()
        first, last = gpt_blocks(gpt)
        report.update(authenticode="Microsoft Windows", version="10.0.28000.367",
                      gpt_sha256=stage("gpt.img", (first, esp, last)), gpt_bytes=CAPACITY)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
