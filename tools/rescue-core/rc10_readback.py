"""Independent, offline RC10 lab readback. Run only on a detached, stopped guest.

No mount, disk conversion, registry import or guest-controlled output paths.
The read-only handle denies any other open. Only explicitly named artifacts
are retained, under a fresh private directory. The report contains hashes,
counts, numeric service values and fixed labels, never registry strings.
"""
import argparse
from contextlib import contextmanager
import ctypes as c
from hashlib import sha256
import json
import msvcrt
import os
from pathlib import Path
import re
import stat
import struct
import tempfile
import uuid
from zlib import crc32

LAB = Path(r"D:\ailab\KernAid-RC10-Lab")
DLL = Path(r"D:\ailab\TestData\KernAid-0.2.0\Roadmap\P91-Evidence\USB-Tools\tools\7z\7z.dll")
DLL_PIN = "78bf6b668d75801e3aa180b4ccb16e6d8395fba80dec8a065055bb6f8dfabb82"
ALLOWED = ("Windows11.vhdx", "Fault.vhdx", "Work.vhdx", "Repair.vhdx", "Rollback.vhdx")
MIB = 1 << 20
DISK_SIZE = 100 << 30
SYSTEM32 = "Windows\\System32\\"
CONFIG = SYSTEM32 + "config\\"
BINS = {
    "spoolsv.exe": (991232, "e570cdefbb4a75bcbe9a5c4389f5c17c57c3a18016c0107f701ae000b720a4d1"),
    "SearchIndexer.exe": (1118208, "4bcb53929a984ae8bc3e3be7a755059fcdbf92c882b980ba6b92db2d488d4f14"),
}
WOF = ":WofCompressedData"
# Raw ADS observed on this installation, independently of the verified
# Microsoft file digests above. Refuse to decompress any other payload.
XPRESS8K = {
    "spoolsv.exe": (484680, "ec669a66f15518a8f4c77a878d8d1eb3fb385dc6f1ead779bbb35b0859a7d188"),
    "SearchIndexer.exe": (609928, "7b96a8f4906c7f6316f36d417d3ac6b8cc39387bcf8f8bfb8db9a10ef9caf889"),
}
STORES = {"Spooler": "KernAid-SVC-v1", "WSearch": "KernAid-SEARCH-v1"}
JOURNAL = {"SYSTEM.before": 128 * MIB, "plan.v1": 8192, "phases.v1": 256}
REGISTRY = {"SYSTEM": 128 * MIB, "SYSTEM.LOG1": 128 * MIB, "SYSTEM.LOG2": 128 * MIB}
P, U32, U64, HR = c.c_void_p, c.c_uint32, c.c_uint64, c.c_long
TEXT = c.c_wchar_p
kernel = c.WinDLL("kernel32", winmode=0x800, use_last_error=True)
advapi = c.WinDLL("advapi32", winmode=0x800, use_last_error=True)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def regular(path, directory=False):
    for entry in (path, *path.parents):
        s = entry.lstat()
        require(not s.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT, "linked lab path")
        if entry != path or directory:
            require(stat.S_ISDIR(s.st_mode), "unexpected directory")
        else:
            require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1, "unexpected file")


def win(dll, name, result, *params):
    fn = getattr(dll, name)
    fn.argtypes = params
    fn.restype = result
    return fn


def private_output(test):
    parent = LAB / "Observed"
    regular(parent, True)
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}", test)
            and not os.path.isreserved(test), "invalid test identifier")
    dest = parent / test
    # Explicit protected DACL, inherited by files. OW is the owner, not a
    # grant to virtual-machine identities inherited from the VHDX directory.
    security = P()
    convert = win(advapi, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                  c.c_int, TEXT, U32, c.POINTER(P), P)
    acl = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"
    if not convert(acl, 1, c.byref(security), None):
        raise c.WinError(c.get_last_error())

    class Attributes(c.Structure):
        _fields_ = [("length", U32), ("descriptor", P), ("inherit", c.c_int)]

    try:
        attrs = Attributes(c.sizeof(Attributes), security, 0)
        if not win(kernel, "CreateDirectoryW", c.c_int, TEXT, P)(str(dest), c.byref(attrs)):
            raise c.WinError(c.get_last_error())
    finally:
        win(kernel, "LocalFree", P, P)(security)
    regular(dest, True)
    return dest


@contextmanager
def detached(path):
    require(path.parent == LAB and path.name in ALLOWED, "wrong disk")
    regular(path)
    create = win(kernel, "CreateFileW", P, TEXT, U32, U32, P, U32, U32, P)
    # GENERIC_READ, share = 0, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT.
    handle = create(str(path), 0x80000000, 0, None, 3, 0x00200000, None)
    if handle == P(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        win(kernel, "CloseHandle", c.c_int, P)(handle)
        raise
    with os.fdopen(fd, "rb") as stream:
        regular(path)
        start = os.fstat(fd)
        require(stat.S_ISREG(start.st_mode) and start.st_nlink == 1 and
                os.path.samestat(start, path.stat()) and 8 * MIB <= start.st_size <= DISK_SIZE + (1 << 30),
                "unexpected disk identity")
        yield stream
        end = os.fstat(fd)
        require((start.st_size, start.st_mtime_ns) == (end.st_size, end.st_mtime_ns), "source changed")


def abi(*params):
    return c.WINFUNCTYPE(HR, P, *params)


def method(pointer, slot, *params):
    table = c.cast(pointer, c.POINTER(c.POINTER(P))).contents
    return abi(*params)(table[slot])


class Input:
    """Bounded, seekable, read-only view for the pinned 7-Zip handlers."""
    def __init__(self, size, read_at):
        pos = 0

        @abi(P, c.POINTER(P))
        def no_extension(_self, _iid, out):
            out[0] = None  # In particular, never open another file or parent disk.
            return -2147467262

        @abi()
        def ref(_self):
            return 1

        @abi(P, U32, c.POINTER(U32))
        def read(_self, dest, length, done):
            nonlocal pos
            try:
                take = min(length, max(0, size - pos), 8 * MIB)
                if take:
                    data = read_at(pos, take)
                    if len(data) != take:
                        return -1
                    c.memmove(dest, data, take)
                    pos += take
                if done:
                    done[0] = take
                return 0
            except Exception:
                return -1

        @abi(c.c_int64, U32, c.POINTER(U64))
        def seek(_self, delta, origin, out):
            nonlocal pos
            if origin > 2:
                return -1
            new = (0, pos, size)[origin] + delta
            if not 0 <= new <= size:
                return -1
            pos = new
            if out:
                out[0] = pos
            return 0

        self.keep = (no_extension, ref, ref, read, seek)
        self.table = (P * len(self.keep))(*(c.cast(f, P) for f in self.keep))
        self.vtable = c.cast(self.table, P)
        self.addr = c.cast(c.pointer(self.vtable), P)


class Variant(c.Structure):
    _fields_ = [("vt", c.c_uint16), ("reserved", c.c_uint16 * 3), ("data", P), ("more", P)]


def iid(suffix):
    return uuid.UUID("23170f69-40c1-278a-0000-000" + suffix + "0000").bytes_le


@contextmanager
def query(obj, suffix):
    out = P()
    require(method(obj, 0, P, P)(obj, iid(suffix), c.byref(out)) == 0 and out.value,
            "missing reader interface")
    try:
        yield out
    finally:
        method(out, 2)(out)


class Archive:
    """Use IInArchiveGetStream instead of unpacking the virtual disk."""
    def __init__(self, dll, kind, source):
        cls = uuid.UUID(f"23170f69-40c1-278a-1000-000110{kind}0000").bytes_le
        self.obj = P()
        self.source = source
        require(dll.CreateObject(cls, iid("60060"), c.byref(self.obj)) == 0 and self.obj.value,
                "reader unavailable")
        self.get = method(self.obj, 6, U32, U32, P)
        self.clear = win(c.windll.ole32, "PropVariantClear", HR, P)

    def __enter__(self):
        try:
            require(method(self.obj, 3, P, P, P)(self.obj, self.source.addr, None, None) == 0,
                    "archive open failed")
            count = U32()
            require(method(self.obj, 5, P)(self.obj, c.byref(count)) == 0 and
                    1 <= count.value <= 2_000_000, "unexpected item count")
            self.count = count.value
            return self
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *_):
        method(self.obj, 4)(self.obj)
        method(self.obj, 2)(self.obj)

    def prop(self, index, key):
        value = Variant()
        try:
            if index is None:
                status = method(self.obj, 8, U32, P)(self.obj, key, c.byref(value))
            else:
                status = self.get(self.obj, index, key, c.byref(value))
            require(status == 0, "archive metadata unavailable")
            if value.vt == 0:
                return None
            if value.vt == 8:
                return c.wstring_at(value.data) if value.data else ""
            require(value.vt in (11, 19, 21), "unknown metadata type")
            return value.data or 0
        finally:
            self.clear(c.byref(value))

    @contextmanager
    def stream(self, index):
        with query(self.obj, "60040") as getter:
            seq = P()
            status = method(getter, 3, U32, P)(getter, index, c.byref(seq))
            require(status == 0 and seq.value, "missing or dependent data stream")
            try:
                yield seq
            finally:
                method(seq, 2)(seq)


def read_exact(stream, n):
    require(0 <= n <= 128 * MIB, "read exceeds permitted length")
    buffer, pos = c.create_string_buffer(n), 0
    read = method(stream, 3, P, U32, P)
    while pos < n:
        done = U32()
        status = read(stream, c.byref(buffer, pos), min(n - pos, 8 * MIB), c.byref(done))
        require(status == 0 and 0 < done.value <= n - pos, "short stream")
        pos += done.value
    return buffer.raw


@contextmanager
def vhdx(dll, file):
    def physical(offset, length):
        file.seek(offset)
        return file.read(length)
    require(physical(0, 8) == b"vhdxfile", "not a VHDX")
    source = Input(os.fstat(file.fileno()).st_size, physical)
    with Archive(dll, "c4", source) as archive:
        require(archive.count == 1 and archive.prop(0, 7) == DISK_SIZE, "wrong virtual size")
        require(not any(archive.prop(None, key) for key in (71, 55, 73)), "VHDX errors or pending log")
        with archive.stream(0) as seq, query(seq, "30003") as full:
            seek = method(full, 4, c.c_int64, U32, P)

            def read(offset, length):
                require(0 <= offset <= DISK_SIZE - length, "outside virtual disk")
                pos = U64()
                require(seek(full, offset, 0, c.byref(pos)) == 0 and pos.value == offset, "VHDX seek")
                return read_exact(full, length)
            yield read


def reader():
    regular(DLL)
    require(c.sizeof(P) == 8 and digest(DLL.read_bytes()) == DLL_PIN, "unverified 7-Zip library")
    return c.WinDLL(str(DLL), winmode=0x800)


def windows_partition(read):
    sector = 512
    last = DISK_SIZE // sector - 1
    mbr = read(0, sector)
    require(mbr[510:] == b"\x55\xaa" and mbr[450] == 0xee, "missing protective MBR")

    def header(lba, mirror, array_lba):
        page = read(lba * sector, sector)
        magic, version, length, crc, reserved, here, other, low, high, guid, entries, count, size, array_crc = (
            struct.unpack_from("<8sIIIIQQQQ16sQIII", page))
        require(magic == b"EFI PART" and (version, length, reserved) == (65536, 92, 0)
                and crc32(page[:16] + bytes(4) + page[20:length]) == crc
                and (here, other, entries, count, size) == (lba, mirror, array_lba, 128, 128)
                and 34 <= low < high <= last - 33 and guid != bytes(16), "invalid GPT header")
        table = read(entries * sector, count * size)
        require(crc32(table) == array_crc, "GPT table checksum")
        return low, high, guid, table

    primary = header(1, last, 2)
    require(primary == header(last, 1, last - 32), "different GPT copies")
    low, high, _, table = primary
    types = ("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "e3c9e316-0b5c-4db8-817d-f92df00215ae",
             "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", "de94bba4-06d1-4d40-a16a-bfd50179d6ac")
    seen, offsets, previous = set(), [], low - 1
    for i, expected in enumerate(types):
        kind, guid, first, final = struct.unpack_from("<16s16sQQ", table, i * 128)
        require(kind == uuid.UUID(expected).bytes_le and guid not in seen and guid != bytes(16)
                and previous < first <= final <= high, "unexpected partition map")
        seen.add(guid)
        previous = final
        offsets.append((first * sector, (final - first + 1) * sector))
    require(not any(table[512:]) and offsets[0][1] == 320 * MIB and offsets[1][1] == 16 * MIB
            and 99990 * MIB <= offsets[2][1] <= 100010 * MIB, "unexpected partition sizes")
    start, size = offsets[2]
    boot = read(start, sector)
    require(boot[3:11] == b"NTFS    " and boot[510:] == b"\x55\xaa" and
            struct.unpack_from("<H", boot, 11)[0] == sector and
            0 <= size - sector * (1 + struct.unpack_from("<Q", boot, 40)[0]) < MIB,
            "partition 3 is not the expected plain NTFS volume")
    return Input(size, lambda offset, length: read(start + offset, length))


def collect(archive):
    wanted = {CONFIG + k: v for k, v in REGISTRY.items()}
    for name in BINS:
        wanted[SYSTEM32 + name] = 8 * MIB
        wanted[SYSTEM32 + name + WOF] = 8 * MIB
    for folder in STORES.values():
        for name, limit in JOURNAL.items():
            wanted[CONFIG + folder + "\\" + name] = limit
    dirs = {r"Windows", SYSTEM32[:-1], CONFIG[:-1], *(CONFIG + x for x in STORES.values())}
    by_name = {s.casefold(): s for s in (*wanted, *dirs)}
    found, sparse = {}, set()
    # Only metadata is enumerated. No other user or OS file is opened.
    for index in range(archive.count):
        path = (archive.prop(index, 3) or "").casefold()
        name = by_name.get(path)
        if name is None or archive.prop(index, 65):
            continue
        attr = archive.prop(index, 9) or 0
        compact = (attr == 0x620 and name.removesuffix(WOF) in (SYSTEM32 + b for b in BINS))
        if compact and not name.endswith(WOF):
            sparse.add(name)
        require(name not in found and bool(archive.prop(index, 6)) == (name in dirs)
                and (compact or not attr & 0x4400)
                and bool(archive.prop(index, 63)) == name.endswith(WOF),
                "duplicate, linked or encrypted target")
        found[name] = index
    require(all(n in found for n in (r"Windows", SYSTEM32[:-1], CONFIG[:-1], CONFIG + "SYSTEM",
                                    *(SYSTEM32 + b for b in BINS))), "missing system entry")
    require(sparse == {name.removesuffix(WOF) for name in found if name.endswith(WOF)},
            "inconsistent WOF stream")
    files = {}
    for name, limit in wanted.items():
        if name not in found:
            continue
        index = found[name]
        length = archive.prop(index, 7)
        require(length is not None and 0 <= length <= limit, "unexpected NTFS size")
        if length == 0:
            files[name] = b""
        else:
            with archive.stream(index) as stream:
                files[name] = read_exact(stream, length)
    return files, {s for s, d in STORES.items() if CONFIG + d in found}


def save(directory, name, data):
    regular(directory, True)
    path = directory / name
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    regular(path)
    require(path.read_bytes() == data, "private copy verification failed")


def native_service_state(hive, directory):
    """Offreg sees an independent scratch copy, never the source or its logs."""
    require(4096 <= len(hive) <= REGISTRY["SYSTEM"] and hive[:4] == b"regf", "invalid SYSTEM")
    off = c.WinDLL("offreg.dll", winmode=0x800)
    load = win(off, "OROpenHive", U32, TEXT, P)
    get = win(off, "ORGetValue", U32, P, TEXT, TEXT, P, P, P)
    close = win(off, "ORCloseHive", U32, P)
    with tempfile.TemporaryDirectory(dir=directory, prefix="offreg-") as temp:
        save(Path(temp), "app.dat", hive)
        handle = P()
        status = load(str(Path(temp) / "app.dat"), c.byref(handle))
        require(status == 0 and handle.value, "offline hive open failed")
        try:
            def dword(path, name):
                kind, length, value = U32(), U32(4), U32()
                status = get(handle, path, name, c.byref(kind), c.byref(value), c.byref(length))
                require(status == 0 and kind.value == 4 and length.value == 4, "offline REG_DWORD missing")
                return value.value
            current = dword("Select", "Current")
            active = "ControlSet%03d\\Services\\" % current
            return dict(current=current, default=dword("Select", "Default"),
                        spooler=dword(active + "Spooler", "Start"),
                        wsearch=dword(active + "WSearch", "Start"))
        finally:
            close(handle)


def evidence(data):
    return {"bytes": len(data), "sha256": digest(data)}


def binary_evidence(name, files):
    """Observe the ordinary data or the pinned Compact OS stream in memory.

    The NTFS archive handler returns holes for WOF files. This verifies the
    compressed stream and its decoded content, not the Windows reparse driver.
    """
    size, pin = BINS[name]
    data = files[SYSTEM32 + name]
    if SYSTEM32 + name + WOF not in files:
        return dict(**evidence(data), expected=len(data) == size and digest(data) == pin)
    blob = files[SYSTEM32 + name + WOF]
    result = dict(expected=False, compressed=evidence(blob))
    if len(data) != size or any(data) or (len(blob), digest(blob)) != XPRESS8K[name]:
        return result
    ntdll = c.WinDLL("ntdll", winmode=0x800)
    decompress = win(ntdll, "RtlDecompressBufferEx", HR, c.c_ushort, P, U32, P, U32, P, P)
    step = 8192
    count = (size + step - 1) // step
    table = (count - 1) * 4
    offsets = [0, *struct.unpack_from(f"<{count - 1}I", blob), len(blob) - table]
    output = bytearray()
    work = c.create_string_buffer(MIB)
    for left, right in zip(offsets, offsets[1:]):
        amount = min(step, size - len(output))
        require(0 <= left < right <= len(blob) - table and right - left <= amount, "bad WOF block")
        block = blob[table + left:table + right]
        if len(block) == amount:
            output.extend(block)
            continue
        buf, done = c.create_string_buffer(amount), U32()
        # COMPRESSION_FORMAT_XPRESS_HUFF. A final short block must request
        # only its remaining logical length, not an entire 8 KiB page.
        status = decompress(4, buf, amount, block, len(block), c.byref(done), work)
        require(status == 0 and done.value == amount, "WOF decompression failed")
        output.extend(buf.raw)
    result.update(**evidence(output), compression="XPRESS8K", expected=len(output) == size and digest(output) == pin)
    return result


def journal_report(service, entries, folder, active, logs):
    report = {name: evidence(data) for name, data in entries.items()}
    phases = entries.get("phases.v1", b"")
    # Keep every completed apply/verify/undo/restore cycle when a later
    # technician request reuses the same immutable, validated backup.
    valid = len(phases) <= 256 and re.fullmatch(rb"(?:AVUR)*A(?:V(?:UR?)?)?", phases)
    report["phases"] = phases.decode("ascii") if valid else "unknown"
    report["plan_valid"] = False
    if "SYSTEM.before" not in entries:
        return report
    original = entries["SYSTEM.before"]
    report["service_before"] = native_service_state(original, folder)
    plan = re.fullmatch(rb"KernAid.windows.service.v1\nfile=[a-f0-9]{64}:[0-9]+:[0-9]+\n"
                        rb"bytes=([0-9]{1,10})\nbefore=([a-f0-9]{64})\nafter=([a-f0-9]{64})\n"
                        rb"service=(Spooler|WSearch)\nstart_offset=([0-9]{1,10})\n"
                        rb"((?:log1=[a-f0-9]{64}\nlog2=[a-f0-9]{64}\n)?)",
                        entries.get("plan.v1", b""))
    suffix = b""
    if any(logs):
        suffix = f"log1={digest(logs[0])}\nlog2={digest(logs[1])}\n".encode("ascii")
    report["log_binding_matches"] = bool(plan and plan[6] == suffix)
    if plan and plan[4] == service.encode() and int(plan[1]) == len(original) and plan[2] == digest(original).encode():
        pos = int(plan[5])
        if original[pos:pos+4] == b"\4\0\0\0":
            changed = original[:pos] + b"\2" + original[pos+1:]
            expected = dict(report["service_before"])
            expected[service.lower()] = 2
            report["plan_valid"] = (report["log_binding_matches"] and
                                    report["service_before"][service.lower()] == 4 and
                                    plan[3] == digest(changed).encode() and
                                    native_service_state(changed, folder) == expected)
            report["active_matches_before"] = active == original
            report["active_matches_after"] = active == changed
    return report


def run(disk, test):
    require(disk in ALLOWED, "wrong disk")
    dll = reader()
    with detached(LAB / disk) as file, vhdx(dll, file) as read:
        with Archive(dll, "d9", windows_partition(read)) as archive:
            files, stores = collect(archive)
        result = dict(disk=disk, virtual_bytes=DISK_SIZE, partition=3, registry={}, binaries={}, journals={})
    output = private_output(test)
    for name in REGISTRY:
        data = files.get(CONFIG + name)
        result["registry"][name] = None
        if data is not None:
            save(output, name, data)
            result["registry"][name] = evidence(data)
    logs = tuple(files.get(CONFIG + "SYSTEM.LOG" + n, b"") for n in ("1", "2"))
    for service, name in STORES.items():
        entries = {item: files[CONFIG + name + "\\" + item] for item in JOURNAL
                   if CONFIG + name + "\\" + item in files}
        if service in stores or entries:
            folder = output / name
            folder.mkdir()
            for item, data in entries.items():
                save(folder, item, data)
            result["journals"][service] = journal_report(service, entries, folder, files[CONFIG + "SYSTEM"], logs)
    for name in BINS:
        result["binaries"][name] = binary_evidence(name, files)
    hive = files[CONFIG + "SYSTEM"]
    result["service"] = native_service_state(hive, output)
    result["sequence_matches"] = hive[4:8] == hive[8:12]
    result["raw_hive_no_replay"] = True
    payload = json.dumps(result, indent=2, sort_keys=True)
    save(output, "readback.json", payload.encode("ascii"))
    return payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disk", required=True, choices=ALLOWED)
    parser.add_argument("--test", required=True)
    args = parser.parse_args()
    try:
        print(run(args.disk, args.test))
    except OSError as error:
        raise SystemExit(f"Readback unavailable (OS {getattr(error, 'winerror', None) or error.errno})")
    except ValueError as error:
        raise SystemExit(str(error))
