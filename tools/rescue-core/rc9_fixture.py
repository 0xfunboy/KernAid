"""Isolated Windows 11 service fixture for the private QEMU lab.

The installed fixture, source and all test outputs stay in the private lab.
The default path verifies ordinary files and does not start a VM. Only
--bootstrap explicitly creates a new, nonbootable NTFS disk through a
keyless offline QEMU builder. It refuses to overwrite an existing image.
No host mount, registry import, Windows install or arbitrary disk target.
Never add extracted Microsoft files to the USB or a public distribution.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess as sp

from rc6_eval_fixture import DLL, DLL_HASH, ITEMS, ISO_HASH, OUTPUT, require
from rc6_fixture import check_regular, verify
from rescue_paths import WINPE

ROOT = WINPE / "ServiceLab3"
BASE = OUTPUT / "fixture.img"
SYSTEM = ROOT / "SYSTEM"
FAILED = ROOT / "SYSTEM.failed"
SEVEN = DLL.with_name("7z.exe")
SEVEN_PIN = "94205cfc054dd3bbeb978905bc619a65b3f04e9e73bb2717841110b6f46d962e"
BASE_PIN = "42da4369e4cc1c44b7c3ed795fafe28464ae28d335cb1fd360fb854d12f6d6e2"
HIVE_PATH, HIVE_SIZE, HIVE_PIN = ITEMS[92574]


def archive(path, member):
    check_regular(path)
    verify(SEVEN, SEVEN_PIN)
    verify(DLL, DLL_HASH)
    return sp.check_output([SEVEN, "e", "-so", path, member], creationflags=sp.CREATE_NO_WINDOW,
                           stdin=sp.DEVNULL, timeout=30)


def fresh(path, data):
    if not os.path.lexists(path):
        with path.open("xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    require(verify(path, sha256(data).hexdigest()) == data, "unexpected file")


def extract():
    check_regular(ROOT.parent, folder=True)
    ROOT.mkdir(exist_ok=True)
    check_regular(ROOT, folder=True)
    verify(BASE, BASE_PIN)
    receipt = OUTPUT / "evaluation.json"
    check_regular(receipt)
    record = json.loads(receipt.read_text("utf-8"))
    require(record["fixture_sha256"] == BASE_PIN and record["source_iso"] == ISO_HASH
            and record["wim_index"] == 1 and record["verified_factory_files"]
            and record["verified_after_fault"] and record["files"]["92574"][2] == HIVE_PIN,
            "wrong Evaluation image provenance")
    data = archive(BASE, HIVE_PATH)
    require(len(data) == HIVE_SIZE and sha256(data).hexdigest() == HIVE_PIN, "unverified SYSTEM")
    fresh(SYSTEM, data)
    print("Verified Windows 11 Enterprise Evaluation SYSTEM", HIVE_PIN)
    return data


def native_service_state(hive):
    """Use only the system's offline registry reader on an isolated scratch copy."""
    import ctypes as c
    import tempfile
    require(len(hive) == HIVE_SIZE, "wrong SYSTEM length")
    off = c.WinDLL("offreg.dll", winmode=0x800)
    word, p, text = c.c_uint32, c.c_void_p, c.c_wchar_p

    def entry(label, *signature):
        call = getattr(off, label)
        call.argtypes = signature
        call.restype = word

        def invoke(*args):
            status = call(*args)
            if status:
                raise c.WinError(status)
        return invoke

    load = entry("OROpenHive", text, c.POINTER(p))
    query = entry("ORGetValue", p, text, text, c.POINTER(word), p, c.POINTER(word))
    close = entry("ORCloseHive", p)
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="readback-") as temp:
        path = Path(temp) / "app.dat"
        fresh(path, hive)
        handle = p()
        load(str(path), c.byref(handle))
        try:
            def dword(path, name):
                kind, length, value = word(), word(4), word()
                query(handle, path, name, c.byref(kind), c.byref(value), c.byref(length))
                require(kind.value == 4 and length.value == 4, "expected REG_DWORD")
                return value.value
            current = dword("Select", "Current")
            active = "ControlSet%03d\\Services\\" % current
            return dict(current=current, default=dword("Select", "Default"),
                        spooler=dword(active + "Spooler", "Start"),
                        wsearch=dword(active + "WSearch", "Start"))
        finally:
            close(handle)


# Private C3 disk. The Windows files come from the same Evaluation media.
DISK_SIZE = 192 << 20
BINARIES = {
    "spoolsv.exe": (991232, "e570cdefbb4a75bcbe9a5c4389f5c17c57c3a18016c0107f701ae000b720a4d1"),
    "SearchIndexer.exe": (1118208, "4bcb53929a984ae8bc3e3be7a755059fcdbf92c882b980ba6b92db2d488d4f14"),
}
IMAGE = ROOT / "fixture.img"
HIVE_AT = 26517504
START_AT = 4955556
CLEAN_DISK = "12ff0286cbbfb5d2d962d588d3395718b96ae22c6e0d98b88116feb055281cc6"
FAULT_DISK = "bb70a23c397d53f0fe9f35c59332644cd31a26b5ca75c9cbb10659a0e4b8c08c"
FAULT_PIN = "552b21b3efecc991512e59ce8145a4f66c46c13d4a98dbff2889f12d86e08021"
STORE = "Windows\\System32\\config\\KernAid-SVC-v1\\"
FILES = ("SYSTEM.before", "plan.v1", "phases.v1")
STATES = ("fault", "repaired", "undone")

SERVICES = ("Spooler", "WSearch", "Both")
STORES = {"Spooler": STORE, "WSearch": "Windows\\System32\\config\\KernAid-SEARCH-v1\\"}
START_OFFSETS = {"Spooler": START_AT, "WSearch": 4763020}
DISK_PINS = {
    "Spooler": FAULT_DISK,
    "WSearch": "3b7149926d567406889fbcaf0f1a40f89b2fdda33acb8a894505df7abb890385",
    "Both": "76b309bc7279ea0120d79e90bdf95e5023858e7db2e9d986df3938117c89bc6f",
}
HIVE_PINS = {
    "Healthy": HIVE_PIN, "Spooler": FAULT_PIN,
    "WSearch": "b7ffdd97d1548e3456ffaad50793f993b9e9bf1ddc4c29ceafd103cbb3d9cb05",
    "Both": "0df58d1d6869520601e00cfa6e8238b4c6225562ed3554350c17d88cfd509461",
}
DOUBLE_STATES = ("fault", "spooler-repaired", "repaired", "search-undone", "undone")


def location(service):
    require(service in SERVICES, "unrecognized fixture")
    return ROOT if service == "Spooler" else ROOT / service


def expected_hive(profile):
    data = bytearray(verify(SYSTEM, HIVE_PIN))
    for name, pos in START_OFFSETS.items():
        require(data[pos:pos+4] == b"\x02\0\0\0" and data[pos+12:pos+17] == b"Start",
                "wrong service field")
        if profile in ("Both", name):
            data[pos] = 4
    require(sha256(data).hexdigest() == HIVE_PINS[profile], "invalid reference hive")
    return bytes(data)


def expected_state(service, state):
    """Return the complete active hive profile and every independent rollback store."""
    require(service in SERVICES and state in (DOUBLE_STATES if service == "Both" else STATES),
            "unknown phase for this service")
    if state == "fault":
        return service, {}
    if service != "Both":
        return ("Healthy" if state == "repaired" else service,
                {service: (service, "AV" if state == "repaired" else "AVUR")})
    journals = {"Spooler": ("Both", "AVUR" if state == "undone" else "AV")}
    if state != "spooler-repaired":
        journals["WSearch"] = ("WSearch", "AV" if state == "repaired" else "AVUR")
    active = {"spooler-repaired": "WSearch", "repaired": "Healthy",
              "search-undone": "WSearch", "undone": "Both"}
    return active[state], journals


def verify_plan(plan, service, initial):
    """Reconstruct the signed-off change from the original, not the current SYSTEM."""
    header, identity, rest = plan.split(b"\n", 2)
    require(header == b"KernAid.windows.service.v1"
            and re.fullmatch(rb"file=[a-f0-9]{64}:[0-9]+:[0-9]+", identity), "wrong plan identity")
    require(service in ("Spooler", "WSearch") and initial in (service, "Both"), "wrong service")
    restored = "WSearch" if initial == "Both" else "Healthy"
    expected = (f"bytes={HIVE_SIZE}\nbefore={HIVE_PINS[initial]}\nafter={HIVE_PINS[restored]}\n"
                f"service={service}\nstart_offset={START_OFFSETS[service]}\n")
    require(rest == expected.encode("ascii"), "plan does not match the authorized service edit")
    return identity


def create_variant(service):
    """Fork the pinned reduced disk in memory. Change only the selected Start fields."""
    require(service in ("WSearch", "Both"), "use create() for Spooler")
    check_regular(ROOT, folder=True)
    directory = location(service)
    directory.mkdir(exist_ok=True)
    check_regular(directory, folder=True)
    source = bytearray(verify(IMAGE, FAULT_DISK))
    require(source[HIVE_AT:HIVE_AT+HIVE_SIZE] == expected_hive("Spooler"),
            "unexpected base SYSTEM stream")
    source[HIVE_AT:HIVE_AT+HIVE_SIZE] = expected_hive(service)
    require(sha256(source).hexdigest() == DISK_PINS[service], "unexpected disk mutation")
    image = directory / "fixture.img"
    fresh(image, source)
    record = readback(image, "fault", service)
    record.update(source_iso=ISO_HASH, wim_index=1, rc6_image=BASE_PIN, clean_image=CLEAN_DISK,
                  clean_hive=HIVE_PIN, ntfs_offset=HIVE_AT, original_start=2, bootable=False,
                  changed_bytes={k: v for k, v in START_OFFSETS.items() if service in (k, "Both")},
                  service_binaries=BINARIES)
    fresh(directory / "fixture.json", json.dumps(record, indent=2).encode("ascii"))
    return record


def inventory(disk):
    """Bound and reject ambiguous paths prior to any extraction via 7-Zip."""
    check_regular(disk)
    verify(SEVEN, SEVEN_PIN)
    verify(DLL, DLL_HASH)
    out = sp.check_output([SEVEN, "l", "-ba", "-slt", "-sccUTF-8", disk],
                          timeout=20, creationflags=sp.CREATE_NO_WINDOW, stdin=sp.DEVNULL)
    listing = {}
    for block in out.decode("utf-8").replace("\r", "").split("\n\n"):
        pairs = dict(line.split(" = ", 1) for line in block.splitlines() if " = " in line)
        name = pairs.get("Path", "")
        if not name or name.startswith("[SYSTEM]\\") or name == "[SYSTEM]":
            continue
        require(name.casefold() not in listing and ":" not in name
                and pairs.get("Alternate Stream") != "+" and "L" not in pairs.get("Attributes", ""),
                "ambiguous NTFS entry")
        listing[name.casefold()] = int(pairs["Size"] or -1)
    return listing


def readback(disk, state, service="Spooler"):
    profile, journals = expected_state(service, state)
    check_regular(disk)
    require(disk.is_relative_to(ROOT) and ".." not in disk.parts and disk.suffix == ".img"
            and disk.stat().st_size == DISK_SIZE, "expected a C3 service lab disk")
    image = location(service) / "fixture.img"
    original = verify(image, DISK_PINS[service])
    raw = disk.read_bytes()
    require(raw[:1048576+512] == original[:1048576+512] and raw[-512:] == original[-512:],
            "partition or NTFS boot sector changed")
    if state == "fault":
        require(raw == original, "unexpected starting disk")
    listing = inventory(disk)
    for extension in (".LOG", ".LOG1", ".LOG2"):
        require(listing.get((HIVE_PATH + extension).casefold(), 0) == 0,
                "unexpected SYSTEM transaction log")
    # Check every user-visible entry, including previously existing directories.
    expected = set(inventory(image).items())
    for name in journals:
        store = STORES[name].casefold()
        require(listing.get(store + "system.before") == HIVE_SIZE
                and 0 < listing.get(store+"plan.v1", 0) <= 8192
                and 0 < listing.get(store+"phases.v1", 0) <= 256, "incomplete backup")
        expected.add((store[:-1], -1))
        expected.update((path, listing[path]) for path in (store+n.casefold() for n in FILES))
    require(expected == set(listing.items()), "unexpected NTFS change")
    wanted = HIVE_PINS[profile]
    data = archive(disk, HIVE_PATH)
    require(len(data) == HIVE_SIZE and sha256(data).hexdigest() == wanted, "wrong SYSTEM digest")
    require(data == expected_hive(profile), "unexpected change outside selected Start values")
    evidence = native_service_state(data)
    require(evidence == dict(current=1, default=1,
                             spooler=4 if profile in ("Spooler", "Both") else 2,
                             wsearch=4 if profile in ("WSearch", "Both") else 2),
            "Windows disagrees about service state")
    result = dict(state=state, disk_sha256=sha256(raw).hexdigest(), system_sha256=wanted,
                  service=evidence, no_pending_system_logs=True)
    for key in (87107, 92886, 103127):
        path, _, digest = ITEMS[key]
        require(sha256(archive(disk, path)).hexdigest() == digest, "unrelated file changed")
    result["verified_executables"] = {}
    for name, (size, pin) in BINARIES.items():
        path = "Windows\\System32\\" + name
        require(listing.get(path.casefold()) == size, "missing or truncated service image")
        body = archive(disk, path)
        require(len(body) == size and sha256(body).hexdigest() == pin, "service executable changed")
        result["verified_executables"][name] = pin
    stores, identities = {}, set()
    for name, (initial, log) in journals.items():
        backup, plan, phases = [archive(disk, STORES[name] + n) for n in FILES]
        require(backup == expected_hive(initial), "backup is not this service's pre-change SYSTEM")
        require(phases == log.encode("ascii"), "unexpected service journal state")
        identities.add(verify_plan(plan, name, initial))
        stores[name] = dict(backup_sha256=sha256(backup).hexdigest(),
                            plan_sha256=sha256(plan).hexdigest(), phases=log)
    require(len(identities) <= 1, "service backups belong to different Windows volumes")
    if service == "Both":
        result["journals"] = stores
    elif stores:
        result.update(stores[service])
    return result


CATALOGS = {
    "spoolsv.exe": ("02", "8fd0a5e6e9de066446b090749998e5fa3739cefddbc5385c0d38c84541aaef9f"),
    "SearchIndexer.exe": ("0410", "fbc943848826f205637944ff56d4d65876b1aab914759cd14474c4e311965286"),
}


def catalog_member(path, catalog):
    """Ask WinVerifyTrust to verify this PE against the explicit ISO catalog.

    Never add a catalog to the host catalog store or import a certificate.
    The SHA256 catalog member digest is distinct from the ordinary file SHA256.
    """
    import ctypes as c
    import msvcrt
    import uuid

    trust = c.WinDLL("wintrust.dll", winmode=0x800, use_last_error=True)
    pointer, dword, text = c.c_void_p, c.c_uint32, c.c_wchar_p

    class Catalog(c.Structure):
        _fields_ = [
            ("size", dword), ("version", dword), ("catalog", text), ("tag", text),
            ("file", text), ("handle", pointer), ("hash", pointer), ("length", dword),
            ("ctl", pointer), ("admin", pointer),
        ]

    class Request(c.Structure):
        _fields_ = [
            ("size", dword), ("policy", pointer), ("client", pointer), ("ui", dword),
            ("revocation", dword), ("choice", dword), ("catalog", c.POINTER(Catalog)),
            ("state_action", dword), ("state", pointer), ("url", pointer), ("flags", dword),
            ("context", dword), ("settings", pointer),
        ]

    def entry(name, *signature):
        call = getattr(trust, name)
        call.argtypes = signature
        call.restype = c.c_int

        def invoke(*args):
            if not call(*args):
                raise c.WinError(c.get_last_error())
        return invoke

    open_admin = entry("CryptCATAdminAcquireContext2", c.POINTER(pointer), pointer, text, pointer, dword)
    calc = entry("CryptCATAdminCalcHashFromFileHandle2", pointer, pointer, c.POINTER(dword), pointer, dword)
    release = entry("CryptCATAdminReleaseContext", pointer, dword)
    check = trust.WinVerifyTrust
    check.argtypes = pointer, pointer, c.POINTER(Request)
    check.restype = c.c_long
    action = uuid.UUID("00AAC56B-CD44-11D0-8CC2-00C04FC295EE").bytes_le
    ctx = pointer()
    open_admin(c.byref(ctx), None, "SHA256", None, 0)
    try:
        with path.open("rb") as binary:
            handle = msvcrt.get_osfhandle(binary.fileno())
            length = dword(32)
            digest = (c.c_ubyte * 32)()
            calc(ctx, handle, c.byref(length), digest, 0)
            require(length.value == 32, "wrong catalog member digest size")
            tag = bytes(digest).hex().upper()
            item = Catalog(c.sizeof(Catalog), 0, str(catalog), tag, str(path), handle,
                           c.cast(digest, pointer), 32, None, ctx)
            # WTD_UI_NONE, WTD_CHOICE_CATALOG, VERIFY then CLOSE, cache only.
            request = Request(c.sizeof(Request), None, None, 2, 0, 2, c.pointer(item), 1,
                              None, None, 0x1000, 0, None)
            try:
                status = check(-1, action, c.byref(request))
                require(status == 0, f"WinVerifyTrust error {status & 0xffffffff:08x}")
            finally:
                request.state_action = 2
                check(-1, action, c.byref(request))
            return tag.lower()
    finally:
        release(ctx, 0)


def verify_media():
    """Private, repeatable source proof. Retain the report, never the temporary catalogs."""
    import tempfile
    import rc7_sources as src

    check_regular(ROOT.parent, folder=True)
    ROOT.mkdir(exist_ok=True)
    check_regular(ROOT, folder=True)
    check_regular(src.ms.ISO)
    system = "Windows\\System32\\"
    wanted = {name: system + name for name in BINARIES}
    for name, (package, _) in CATALOGS.items():
        wanted[name + ".cat"] = (
            system + "CatRoot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\"
            "Microsoft-Windows-Client-Desktop-Required-Package" + package
            + "~31bf3856ad364e35~amd64~~10.0.26100.9457.cat")
    with src.ms.ISO.open("rb") as f:
        require(src.ms.sha256_file(f) == ISO_HASH, "unexpected Windows 11 ISO")
        f.seek(0)
        start, size = src.ms.wim_extent(f)
        # Reuse the pinned RC7 read-only 7-Zip adapter in this CLI process.
        # Only these four exact paths in the single-image ISO can be read.
        old = src.REQUIRED, src.allowed
        try:
            src.REQUIRED = wanted
            src.allowed = lambda p, n, i: p if n == i == 1 and p in wanted.values() else None
            files = src.extract(f, start, size, 1, 1)
        finally:
            src.REQUIRED, src.allowed = old
    require(set(files) == set(wanted.values()), "unexpected ISO content")
    shell = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    command = r"""
$ErrorActionPreference='Stop'
$env:PSModulePath="$PSHOME\Modules"
$p=[Console]::In.ReadToEnd()
$cat=Get-AuthenticodeSignature -LiteralPath $p
if($cat.Status -ne 'Valid' -or
   $cat.SignerCertificate.GetNameInfo('SimpleName',$false) -ne 'Microsoft Windows' -or
   $cat.TimeStamperCertificate.GetNameInfo('SimpleName',$false) -ne 'Microsoft Time-Stamp Service'){
    throw 'unexpected Microsoft catalog signature'
}
[PSCustomObject]@{
  status=$cat.Status.ToString()
  signer=$cat.SignerCertificate.GetNameInfo('SimpleName',$false)
  timestamp_signer=$cat.TimeStamperCertificate.GetNameInfo('SimpleName',$false)
  thumbprint=$cat.SignerCertificate.Thumbprint
} | ConvertTo-Json -Compress
"""
    proof = dict(source_iso=ISO_HASH, wim_index=1, files={})
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="catalog-") as temp:
        check_regular(Path(temp), folder=True)
        for name, (size, pin) in BINARIES.items():
            body = files[wanted[name]]
            require(len(body) == size and sha256(body).hexdigest() == pin, "unexpected executable")
            source = wanted[name + ".cat"]
            data = files[source]
            require(sha256(data).hexdigest() == CATALOGS[name][1], "unexpected catalog")
            catalog = Path(temp) / (name + ".cat")
            fresh(catalog, data)
            fresh(ROOT / name, body)
            member = catalog_member(ROOT / name, catalog)
            signer = json.loads(sp.check_output([shell, "-NoProfile", "-NoLogo", "-NonInteractive",
                                                 "-Command", command], input=str(catalog).encode("ascii"),
                                                timeout=50, creationflags=sp.CREATE_NO_WINDOW))
            verify(ROOT / name, pin)
            proof["files"][name] = dict(path=wanted[name], size=size, sha256=pin, catalog=source,
                                        catalog_sha256=CATALOGS[name][1], member_sha256=member,
                                        winverifytrust_status=0, catalog_signature=signer)
    fresh(ROOT / "catalog-proof.json", json.dumps(proof, indent=2).encode("ascii"))
    return proof


def new_disk():
    """Format one fresh private fixture in a keyless, disconnected Linux builder."""
    import struct
    import tempfile
    import build
    import rc6_fixture as lab
    import rc6_packages
    from rc6_eval_fixture import INIT

    check_regular(ROOT, folder=True)
    require(not os.path.lexists(IMAGE), "do not replace an existing lab disk")
    verify_media()
    verify(lab.QEMU, lab.QEMU_SHA)
    verify(BASE, BASE_PIN)
    data = extract()
    failed = expected_hive("Spooler")
    fresh(FAILED, failed)
    require(native_service_state(data) == dict(current=1, default=1, spooler=2, wsearch=2),
            "unsupported SYSTEM profile")
    payload = {"factory/SYSTEM": failed}
    for key in (87107, 92886, 103127):
        rel, n, pin = ITEMS[key]
        body = archive(BASE, rel)
        if key == 92886:
            from rc6_eval_fixture import FAULT
            require(body.endswith(FAULT) and len(body) == n + len(FAULT), "unexpected RC6 suffix")
            body = body[:n]
        require(len(body) == n and sha256(body).hexdigest() == pin, "unverified Microsoft input")
        payload["factory/"+Path(rel).name] = body
    for name, (size, pin) in BINARIES.items():
        binary = verify(ROOT / name, pin)
        require(len(binary) == size, "unexpected service image size")
        payload["factory/"+name] = binary
    kernel, base = lab.unpack_iso()
    packages = rc6_packages.collect(lab.ROOT / "packages", lab=True)
    required = ("lib/libntfs-3g.so.89", "lib/libc.so.6", "lib/ld-linux-x86-64.so.2",
                "bin/ntfs-3g", "bin/ntfs-3g.probe", "bin/mkntfs")
    for item in required:
        name = "run/rescue/" + item
        base[name] = packages[name]
    # The prefix includes disk identity checks and one exact mkntfs target.
    # No copy of a Windows installation is ever attached. No USB installer.
    stage = INIT.split(b"    target=/mnt/Windows/System32/drivers/etc/hosts")[0]
    stage = (stage.replace(b"262144", b"393216").replace(b"260096", b"391168")
             .replace(b"KA-RC6-EVAL", b"KA-RC9-SVC"))
    stage += rb"""    s=/mnt/Windows/System32
    $bb cp /factory/hosts "$s/drivers/etc/hosts"
    $bb cp /factory/spoolsv.exe "$s/spoolsv.exe"
    $bb cp /factory/SearchIndexer.exe "$s/SearchIndexer.exe"
    close_target
    tool ntfs-3g.probe --readwrite /dev/vda1
    open_target ro
    verify_untouched
    $bb cmp /factory/hosts "$s/drivers/etc/hosts"
    $bb cmp /factory/spoolsv.exe "$s/spoolsv.exe"
    $bb cmp /factory/SearchIndexer.exe "$s/SearchIndexer.exe"
    $bb df -k /mnt
    close_target
    echo RC9_SERVICE_DISK_READY
}
(trial)
$bb poweroff -f
"""
    mbr = bytearray(512)
    mbr[:32] = os.urandom(32)
    mbr[440:444] = os.urandom(4)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, bytes.fromhex("202100"), 7,
                     bytes.fromhex("feffff"), 2048, DISK_SIZE // 512 - 2048)
    mbr[510:] = b"\x55\xaa"
    base.update(payload)
    base.update({"init": stage, "mbr": bytes(mbr)})
    require(b'KA-RC9-SVC' in stage and stage.count(b'mkntfs') == 1
            and b'393216' in stage and b'391168' in stage, "bad builder")
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="builder-") as temp:
        work = Path(temp)
        check_regular(work, folder=True)
        fresh(work / "linux", kernel)
        fresh(work / "ram.gz", build.ramdisk(base))
        disk = work / "fresh.img"
        with disk.open("xb") as target:
            target.write(mbr)
            target.truncate(DISK_SIZE)
        check_regular(disk)
        result = sp.run([
            str(lab.QEMU), "-no-user-config", "-nodefaults", "-no-reboot", "-nic", "none", "-display", "none",
            "-monitor", "none", "-serial", "stdio", "-accel", "tcg", "-m", "1024", "-kernel", "linux",
            "-initrd", "ram.gz", "-append", "console=ttyS0 quiet panic=1",
            "-drive", "if=none,file=fresh.img,format=raw,id=only_fixture",
            "-device", "virtio-blk-pci,drive=only_fixture,serial=KA-RC9-SVC",
        ], cwd=work, stdout=sp.PIPE, stderr=sp.STDOUT, stdin=sp.DEVNULL,
            creationflags=sp.CREATE_NO_WINDOW, timeout=100)
        markers = result.stdout.replace(b"\r", b"").splitlines()
        print(result.stdout[-750:].decode(errors="replace"), flush=True)
        require(result.returncode == 0 and b"RC9_SERVICE_DISK_READY" in markers,
                "NTFS guest verification failed")
        check_regular(disk)
        raw = disk.read_bytes()
        require(len(raw) == DISK_SIZE and raw[:512] == mbr and raw[1048579:1048587] == b"NTFS    ",
                "bad output geometry")
        offset = raw.find(failed)
        require(offset > 1048576 and offset == raw.rfind(failed), "noncontiguous test hive")
        for name, (size, pin) in BINARIES.items():
            body = archive(disk, "Windows\\System32\\"+name)
            require(len(body) == size and sha256(body).hexdigest() == pin, "service executable readback failed")
        # The disk identity and timestamps are intentionally fresh. The runner
        # accepts no new build until all disk hashes have been reviewed.
        disk.rename(IMAGE)
        print("SYSTEM offset", offset)
        for profile in HIVE_PINS:
            test = bytearray(raw)
            test[offset:offset+HIVE_SIZE] = expected_hive(profile)
            print(profile, sha256(test).hexdigest(), flush=True)


def create():
    check_regular(ROOT, folder=True)
    data = verify(SYSTEM, HIVE_PIN)
    require(native_service_state(data) == dict(current=1, default=1, spooler=2, wsearch=2),
            "wrong Windows service profile")
    raw = bytearray(verify(IMAGE, FAULT_DISK))
    failed = verify(FAILED, FAULT_PIN)
    require(raw.find(failed) == raw.rfind(failed) == HIVE_AT, "fragmented test hive")
    raw[HIVE_AT+START_AT] = 2
    require(sha256(raw).hexdigest() == CLEAN_DISK, "wrong synthetic baseline")
    record = readback(IMAGE, "fault")
    record.update(source_iso=ISO_HASH, wim_index=1, rc6_image=BASE_PIN, clean_image=CLEAN_DISK,
                  clean_hive=HIVE_PIN, changed_byte=START_AT, ntfs_offset=HIVE_AT,
                  original_start=2, bootable=False, service_binaries=BINARIES)
    fresh(ROOT / "fixture.json", json.dumps(record, indent=2).encode("ascii"))
    return record


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootstrap", action="store_true", help="build a new isolated disk for pin review in an empty stage")
    parser.add_argument("--verify-media", action="store_true", help="verify the two ISO executables against their signed Microsoft catalogs")
    parser.add_argument("--service", choices=SERVICES, default="Spooler")
    parser.add_argument("--check", choices=DOUBLE_STATES)
    parser.add_argument("--image", type=Path)
    args = parser.parse_args()
    if args.bootstrap:
        require(not args.check and not args.image and not args.verify_media and args.service == "Spooler",
                "bootstrapping must be separate")
        check_regular(ROOT.parent, folder=True)
        ROOT.mkdir(exist_ok=True)
        new_disk()
        raise SystemExit(0)
    if args.verify_media:
        require(not args.check and not args.image, "media verification is a separate step")
        print(json.dumps(verify_media(), indent=2))
        raise SystemExit(0)
    require(bool(args.check) == bool(args.image), "--check requires --image")
    result = (readback(args.image, args.check, args.service) if args.check else
              create() if args.service == "Spooler" else create_variant(args.service))
    print(json.dumps(result, indent=2))
