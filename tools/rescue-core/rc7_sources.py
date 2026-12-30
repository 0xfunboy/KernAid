"""Build the private, edition-bound x64 EFI library from local Microsoft media.

The pinned Evaluation ISO is the only default input. For Windows 10 supply
--win10-iso NAME.iso --index N, using the exact Windows 10 22H2 Italian
x64 Microsoft ISO under D:\\ailab\\ISO. Its digest is pinned below.
Alternatively, --win10-esd PATH selects the fixed Italian Professional
image inside the verified 22H2 consumer ESD. No download, mount,
installation, guest access or system file lookup takes place. Files remain
under the restricted lab Sources directory. Never use these bytes in a
public release. The source profile is evidence, not permission to repair.
"""
import argparse
import ctypes as c
from dataclasses import dataclass
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import uuid
from xml.etree import ElementTree as ET

import rc6_eval_fixture as ms
from rc6_eval_fixture import Callback, HR, P, U32, U64, Variant, abi, require

SOURCES = Path(r"D:\ailab\KernAid-USB-RC7-P91\Sources")
KERNEL = "ntoskrnl.exe"
EFI = ("winload.efi", "winresume.efi", "bootmgfw.efi")
REQUIRED = {
    KERNEL: r"Windows\System32\ntoskrnl.exe",
    EFI[0]: r"Windows\System32\winload.efi",
    EFI[1]: r"Windows\System32\winresume.efi",
    EFI[2]: r"Windows\Boot\EFI\bootmgfw.efi",
}
# Component versions differ even on pristine media. Never infer the EFI
# revision from the advertised Windows build number or the kernel version.
PINS = {
    KERNEL: ("10.0.26100.9457", ms.ITEMS[87107][2]),
    EFI[0]: ("10.0.26100.9444", "1c1a978448b8e0fc2284c13d6e55fde8bf9827dca432cdc8a9be66c2e729adda"),
    EFI[1]: ("10.0.26100.9444", "2778889f6151155b06d689ad827a4510342536fe998c0beefbc8ce63f3f743a3"),
    EFI[2]: ("10.0.28000.367", "4bb32c300df0815d8b6c54a0d3793ae1d78fcdc07f8e2b9f831289b2eb109092"),
}
MAX_FILE = 32 << 20
# https://www.microsoft.com/it-it/software-download/windows10ISO
# "Italiano a 64 bit", 22H2. A newer release needs its own review.
WIN10_IT_SHA256 = "99d0376562919567f0bdddcd43721cca6b2834fc4ef93e0db9f05ed26ab1a3de"
# Microsoft Media Creation Tool catalog. CAB is pinned by digest, not
# treated as a signed statement. The legacy SHA-1 in the product record is
# an additional transport check, not an Authenticode or SHA-256 substitute.
CATALOG_URL = "https://download.microsoft.com/download/7/9/c/79cbc22a-0eea-4a0d-89c0-054a1b3aa8e0/products.cab"
CATALOG = SOURCES / "Microsoft10"
CATALOG_CAB = "7677dd6247c5768737b643911894374939aac5ae2dea158c272511fdd2ac52bf"
CATALOG_XML = "76fcc8eeacb7da966441a7e0ac8b79cc095f13682abb92ee5a614c52f72ce54c"
ESD_NAME = "19045.3803.231204-0204.22h2_release_svc_refresh_CLIENTCONSUMER_RET_x64FRE_it-it.esd"
ESD_SIZE = 4098070638
ESD_SHA1 = "f69dd8994b155b7c326f2f55d5fb04e9493d7cdb"
ESD_SHA256 = "94262a83e0acaa9241f7c303154831ba4c7e2fa8987745a9f6980f441c6b7234"
ESD_INDEX = 8
ESD_XML = "7f0093c14241420afa8cf93fb8e57c158d3340d2e7b4d3de2fe130f78b4263ff"
ESD_MANIFEST_SHA256 = "a4de7db23e5ffe58def135dddf47de9626bf1bae16668fe181bcd02848275f24"


@dataclass(frozen=True)
class Media:
    family: str
    iso: Path
    digest: str
    index: int


EVALUATION = Media("w11", ms.ISO, ms.ISO_HASH, 1)


def windows10(name, digest, index):
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_. ()-]{0,175}\.[iI][sS][oO]", name)
            and not re.fullmatch(r"CON|PRN|AUX|NUL|COM\d|LPT\d", name.split(".")[0].strip().upper()),
            "supply the ISO basename from the lab ISO folder")
    require(digest.lower() == WIN10_IT_SHA256, "unsupported Windows 10 ISO digest")
    require(type(index) is int and 1 <= index <= 64, "invalid install.wim index")
    return Media("w10", ms.ISO.parent / name, digest.lower(), index)


def windows10_esd(path):
    """The pinned ESD is a WIM container, never a mounted or copied ISO."""
    location = Path(path)
    if location == Path(ESD_NAME):
        location = CATALOG / ESD_NAME
    require(location == CATALOG / ESD_NAME, "unexpected Windows 10 ESD location")
    require(re.fullmatch(r"[a-f0-9]{64}", ESD_SHA256), "ESD digest not yet pinned")
    return Media("w10", location, ESD_SHA256, ESD_INDEX)


def catalog_record(xml):
    root = ET.fromstring(xml)
    matches = [
        item for item in root.iter("File")
        if (item.findtext("Architecture"), item.findtext("LanguageCode"), item.findtext("Edition"))
        == ("x64", "it-it", "Professional")
    ]
    require(root.tag == "MCT" and len(matches) == 1, "ambiguous Microsoft catalog entry")
    record = matches[0]
    require(record.findtext("FileName") == ESD_NAME and record.findtext("Size") == str(ESD_SIZE)
            and record.findtext("Sha1") == ESD_SHA1, "unexpected Windows 10 ESD catalog")


def check_esd(media, profile):
    ms.lab.verify(CATALOG / "products.cab", CATALOG_CAB)
    catalog_record(ms.lab.verify(CATALOG / "products.xml", CATALOG_XML))
    require(os.fstat(media.fileno()).st_size == ESD_SIZE, "incomplete Windows 10 ESD")
    full, catalog_check = sha256(), sha1(usedforsecurity=False)
    while block := media.read(8 << 20):
        full.update(block)
        catalog_check.update(block)
    require(full.hexdigest() == profile.digest == ESD_SHA256 and catalog_check.hexdigest() == ESD_SHA1,
            "Windows 10 ESD integrity check failed")


def parse_metadata(xml, count, profile):
    text = xml.decode("utf-16")
    require("<!" not in text, "unexpected XML directive")
    root = ET.fromstring(text)
    images = root.findall("IMAGE")
    require(root.tag == "WIM" and len(images) == count and
            {i.get("INDEX") for i in images} == {str(j + 1) for j in range(count)},
            "ambiguous WIM inventory")
    image = next((i for i in images if i.get("INDEX") == str(profile.index)), None)
    require(image is not None, "WIM index not present")
    windows = image.find("WINDOWS")
    require(windows is not None and windows.findtext("ARCH") == "9"
            and windows.findtext("INSTALLATIONTYPE") == "Client"
            and windows.findtext("PRODUCTTYPE") == "WinNT"
            and windows.findtext("VERSION/MAJOR") == "10"
            and windows.findtext("VERSION/MINOR") == "0", "expected x64 Windows client")
    build = int(windows.findtext("VERSION/BUILD", "-1"))
    revision = int(windows.findtext("VERSION/SPBUILD", "-1"))
    edition = windows.findtext("EDITIONID", "")
    language = windows.findtext("LANGUAGES/DEFAULT", "")
    require(re.fullmatch("[a-zA-Z0-9]{2,64}", edition) and re.fullmatch(r"[a-zA-Z-]{4,24}", language)
            and 0 <= revision <= 65535, "invalid WIM edition or revision")
    if profile == EVALUATION:
        require((build, revision, edition, language) == (26300, 9457, "EnterpriseEval", "it-IT"),
                "unexpected Windows 11 profile")
    else:
        require(profile.family == "w10" and language == "it-IT" and 19041 <= build <= 19045
                and image.findtext("NAME", "").startswith("Windows 10 "), "expected Windows 10 image")
    result = dict(family=profile.family, architecture="amd64", edition=edition, language=language,
                  build=f"10.0.{build}.{revision}", wim_index=profile.index)
    if profile.iso.suffix.lower() == ".esd":
        require(profile == windows10_esd(profile.iso) and count == 9
                and (build, revision, edition) == (19041, 3803, "Professional"),
                "wrong Windows 10 Professional ESD index")
        result.update(esd_sha256=profile.digest, catalog_cab_sha256=CATALOG_CAB,
                      catalog_xml_sha256=CATALOG_XML, catalog_sha1=ESD_SHA1,
                      catalog_url=CATALOG_URL, media_release="22H2")
    else:
        result["iso_sha256"] = profile.digest
    return result


def wim(media, profile):
    if profile == EVALUATION:
        start, length = ms.wim_extent(media)
    elif profile.iso.suffix.lower() == ".esd":
        start, length = 0, ESD_SIZE
    else:
        iso = ms.build.pycdlib.PyCdlib()
        iso.open_fp(media)
        try:
            part = iso.udf_main_descs.partitions[0].part_start_location
            record = iso.get_record(udf_path="/sources/install.wim")
            start = (part + record.alloc_descs[0].log_block_num) * 2048
            length = 0
            for desc in record.alloc_descs:
                require((part + desc.log_block_num) * 2048 == start + length,
                        "fragmented WIM not supported")
                length += desc.extent_length
            require(start > 0 and length > 208 and start + length <= os.fstat(media.fileno()).st_size,
                    "invalid WIM extent")
        finally:
            iso.close()
    media.seek(start)
    header = media.read(208)
    count = struct.unpack_from("<I", header, 44)[0]
    require(header[:8] == b"MSWIM\0\0\0" and struct.unpack_from("<HH", header, 40) == (1, 1)
            and 1 <= count <= 64, "expected a single unspanned WIM")
    flags, offset, size = struct.unpack_from("<QQQ", header, 72)
    require(flags >> 56 == 2 and (flags & ((1 << 56) - 1)) == size
            and 0 < size <= 1 << 20 and offset + size <= length, "unsupported WIM XML")
    media.seek(start + offset)
    xml = media.read(size)
    if profile.iso.suffix.lower() == ".esd":
        require((offset, size) == (4098032312, 20740) and sha256(xml).hexdigest() == ESD_XML,
                "unexpected Windows 10 ESD metadata")
    return start, length, count, parse_metadata(xml, count, profile)


def allowed(path, count, index):
    """Select literal factory files, excluding deltas below WinSxS\\*\\r."""
    prefix = f"{index}\\"
    if path.startswith(prefix):
        path = path[len(prefix):]
    elif count != 1:
        return None
    if path in REQUIRED.values() or path in (r"Windows\System32\Boot\winload.efi",
                                            r"Windows\System32\Boot\winresume.efi"):
        return path
    if re.fullmatch(r"Windows\\WinSxS\\amd64_microsoft-windows-[a-z0-9.-]{1,90}_31bf3856ad364e35_"
                    r"10\.0\.\d{4,5}\.\d{1,5}_none_[0-9a-f]{16}\\(?:winload|winresume|bootmgfw)\.efi",
                    path):
        return path
    return None


def extract(media, start, length, count, index):
    """Read the exact index via RC6's pinned 7-Zip ABI. Never unpack paths to disk."""
    ms.lab.verify(ms.DLL, ms.DLL_HASH)
    handler = c.WinDLL(str(ms.DLL), winmode=0x800)
    archive = P()
    cls = uuid.UUID("23170f69-40c1-278a-1000-000110e60000")
    iid = uuid.UUID("23170f69-40c1-278a-0000-000600600000")
    require(handler.CreateObject(cls.bytes_le, iid.bytes_le, c.byref(archive)) == 0 and archive.value,
            "WIM reader unavailable")

    def method(slot, *params):
        vtable = c.cast(archive, c.POINTER(c.POINTER(P))).contents
        return abi(*params)(vtable[slot])

    pos = 0

    @abi(P, U32, c.POINTER(U32))
    def read(_self, dest, requested, done):
        nonlocal pos
        try:
            media.seek(start + pos)
            block = media.read(min(requested, length - pos, 8 << 20))
            if block:
                c.memmove(dest, block, len(block))
            pos += len(block)
            if done:
                done[0] = len(block)
            return 0
        except (ValueError, OSError):
            return -1

    @abi(c.c_int64, U32, c.POINTER(U64))
    def seek(_self, delta, origin, out):
        nonlocal pos
        if origin > 2:
            return -1
        new = (0, pos, length)[origin] + delta
        if not 0 <= new <= length:
            return -1
        pos = new
        if out:
            out[0] = pos
        return 0

    entries, outputs, done_items = {}, {}, []
    current = None

    @abi(P, U32, c.POINTER(U32))
    def write(_self, src, amount, done):
        if current not in outputs or len(outputs[current]) + amount > MAX_FILE:
            return -1
        outputs[current].extend(c.string_at(src, amount))
        if done:
            done[0] = amount
        return 0

    writer = Callback(write)

    @abi(U32, c.POINTER(P), HR)
    def get_stream(_self, item, out, mode):
        nonlocal current
        if item not in entries or item in outputs or mode != 0:
            return -1
        current = item
        outputs[item] = bytearray()
        out[0] = writer.addr
        return 0

    @abi(U64)
    def total(_self, _size):
        return 0

    @abi(P)
    def progress(_self, _done):
        return 0

    @abi(HR)
    def prepare(_self, mode):
        return mode

    @abi(HR)
    def result(_self, code):
        if code != 0:
            return -1
        done_items.append(current)
        return 0

    stream = Callback(read, seek)
    notify = Callback(total, progress, get_stream, prepare, result)
    try:
        require(method(3, P, P, P)(archive, stream.addr, None, None) == 0, "cannot open install.wim")
        n = U32()
        require(method(5, c.POINTER(U32))(archive, c.byref(n)) == 0 and 4 <= n.value <= 4_000_000,
                "invalid WIM count")
        get = method(6, U32, U32, c.POINTER(Variant))
        for item in range(n.value):
            value = Variant()
            try:
                require(get(archive, item, 3, c.byref(value)) == 0, "WIM directory inaccessible")
                if value.vt != 8 or not value.data:
                    continue
                path = allowed(c.wstring_at(value.data), count, index)
                if path:
                    require(path not in entries.values() and len(entries) < 20, "ambiguous WIM source")
                    entries[item] = path
            finally:
                c.windll.ole32.PropVariantClear(c.byref(value))
        require(set(REQUIRED.values()).issubset(entries.values()), "incomplete EFI set")
        selection = (U32 * len(entries))(*entries)
        status = method(7, c.POINTER(U32), U32, HR, P)(archive, selection, len(entries), 0, notify.addr)
        require(status == 0 and done_items == list(entries), "incomplete WIM extraction")
    finally:
        method(4)(archive)
        method(2)(archive)
    return {path: bytes(outputs[i]) for i, path in entries.items()}


VERIFY = r"""
$ErrorActionPreference='Stop'
$env:PSModulePath="$PSHOME\Modules"
$root=[Console]::In.ReadToEnd()
$names=@('winload.efi','winresume.efi','bootmgfw.efi')
if([IO.File]::Exists([IO.Path]::Combine($root,'ntoskrnl.exe'))){$names=@('ntoskrnl.exe')+$names}
$results=foreach($name in $names){
    $file=Get-Item -LiteralPath ([IO.Path]::Combine($root,$name))
    $sig=Get-AuthenticodeSignature -LiteralPath $file.FullName
    if($sig.Status -ne 'Valid' -or $sig.SignatureType -ne 'Authenticode' -or !$sig.IsOSBinary){
        throw 'missing trusted Windows signature'
    }
    $signer=$sig.SignerCertificate.GetNameInfo('SimpleName',$false)
    if($signer -ne 'Microsoft Windows' -or $file.VersionInfo.CompanyName -ne 'Microsoft Corporation'){
        throw 'wrong Windows publisher'
    }
    [PSCustomObject]@{
        name=$name
        version=$file.VersionInfo.ProductVersion
        signer=$signer
        certificate_sha256=[BitConverter]::ToString(
            [Security.Cryptography.SHA256]::Create().ComputeHash($sig.SignerCertificate.RawData)
        ).Replace('-','').ToLowerInvariant()
        sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        bytes=$file.Length
        signature='Authenticode'
        status='Valid'
    }
}
ConvertTo-Json -InputObject $results -Compress
"""


def authenticate(directory):
    shell = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    proc = subprocess.run([str(shell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", VERIFY],
                          input=str(directory).encode("ascii"), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=90, creationflags=subprocess.CREATE_NO_WINDOW)
    require(proc.returncode == 0, "Microsoft Authenticode validation failed")
    return json.loads(proc.stdout)


def validate(profile, metadata, originals, signatures):
    require(len(signatures) == len(REQUIRED) and {f["name"] for f in signatures} == set(REQUIRED),
            "missing or duplicated verification")
    by_name = {}
    for entry in signatures:
        name = entry["name"]
        data = originals[REQUIRED[name]]
        digest = sha256(data).hexdigest()
        require(512 <= len(data) <= MAX_FILE and data[:2] == b"MZ", "invalid Windows binary")
        pe = struct.unpack_from("<I", data, 60)[0]
        require(64 <= pe <= len(data) - 128 and data[pe:pe+6] == b"PE\0\0\x64\x86"
                and struct.unpack_from("<H", data, pe + 24)[0] == 0x20b, "expected PE32+ for amd64")
        require(entry["sha256"] == digest and entry["bytes"] == len(data)
                and re.fullmatch(r"10\.0\.[0-9]{4,5}\.[0-9]{1,5}", entry["version"])
                and entry["status"] == "Valid" and entry["signer"] == "Microsoft Windows"
                and entry["signature"] == "Authenticode"
                and re.fullmatch("[a-f0-9]{64}", entry["certificate_sha256"]),
                "signature not bound to the reference file")
        if profile == EVALUATION:
            require((entry["version"], digest) == PINS[name], "unexpected Evaluation component")
        else:
            require(profile.family == "w10" and metadata["family"] == "w10", "unexpected Windows family")
            if name == KERNEL:
                require(10240 <= int(entry["version"].split(".")[2]) <= 19045, "wrong kernel generation")
        aliases = sorted(path.replace("\\", "/") for path, alternate in originals.items()
                         if path != REQUIRED[name] and path.endswith("\\" + name) and alternate == data)
        by_name[name] = dict(entry, path=REQUIRED[name].replace("\\", "/"), matching_paths=aliases)
    return dict(schema="KernAid.windows.efi.sourcelibrary.v1", private_lab_only=True,
                source=metadata, kernel=by_name.pop(KERNEL), files=by_name)


def trusted(profile, *, retain_kernel=False):
    require(os.name == "nt" and c.sizeof(P) == 8, "use the x64 Windows lab")
    esd = profile.iso.suffix.lower() == ".esd"
    if esd:
        require(profile == windows10_esd(profile.iso), "wrong Windows 10 ESD profile")
    else:
        require(profile == EVALUATION or profile == windows10(profile.iso.name, profile.digest, profile.index),
                "wrong profile path")
    ms.lab.check_regular(SOURCES, folder=True)
    ms.lab.check_regular(profile.iso)
    with profile.iso.open("rb") as media:
        if esd:
            check_esd(media, profile)
        else:
            require(ms.sha256_file(media) == profile.digest, "ISO does not match the trusted digest")
        media.seek(0)
        start, length, count, metadata = wim(media, profile)
        originals = extract(media, start, length, count, profile.index)
    with tempfile.TemporaryDirectory(dir=SOURCES, prefix="inspect-") as temp:
        stage = Path(temp)
        ms.lab.check_regular(stage, folder=True)
        for name, path in REQUIRED.items():
            with (stage / name).open("xb") as out:
                out.write(originals[path])
        signatures = authenticate(stage)
    manifest = validate(profile, metadata, originals, signatures)
    files = {name: originals[REQUIRED[name]] for name in EFI}
    files["manifest.json"] = json.dumps(manifest, sort_keys=True, indent=2).encode("ascii") + b"\n"
    if esd and ESD_MANIFEST_SHA256:
        require(sha256(files["manifest.json"]).hexdigest() == ESD_MANIFEST_SHA256,
                "ESD extraction does not match the reviewed manifest")
    if esd and retain_kernel:
        # A local fixture input only. Never return the kernel to the USB builder.
        keep = CATALOG / KERNEL
        if not os.path.lexists(keep):
            with tempfile.TemporaryDirectory(dir=CATALOG, prefix="kernel-") as temp:
                work = Path(temp) / KERNEL
                with work.open("xb") as file:
                    file.write(originals[REQUIRED[KERNEL]])
                    file.flush()
                    os.fsync(file.fileno())
                ms.lab.verify(work, manifest["kernel"]["sha256"])
                work.rename(keep)
        ms.lab.verify(keep, manifest["kernel"]["sha256"])
    return files


def check_cache(directory, expected):
    ms.lab.check_regular(directory, folder=True)
    require({p.name for p in directory.iterdir()} == set(expected), "unexpected EFI cache contents")
    for item, blob in expected.items():
        path = directory / item
        ms.lab.check_regular(path)
        with path.open("rb") as stream:
            require(stream.read(len(blob) + 1) == blob, "EFI cache mismatch")


def esd_cache(profile):
    """Revalidate the pinned private component set without replaying a 4 GB solid archive."""
    require(profile == windows10_esd(profile.iso), "wrong cached Windows 10 profile")
    directory = SOURCES / "w10"
    ms.lab.check_regular(directory, folder=True)
    manifest_path = directory / "manifest.json"
    ms.lab.check_regular(manifest_path)
    require(manifest_path.stat().st_size <= 16 << 10, "oversized EFI manifest")
    manifest_raw = ms.lab.verify(manifest_path, ESD_MANIFEST_SHA256)
    manifest = json.loads(manifest_raw)
    require(manifest["source"]["esd_sha256"] == profile.digest
            and manifest["source"]["wim_index"] == ESD_INDEX
            and manifest["private_lab_only"] is True, "wrong Windows 10 source")
    expected = {"manifest.json": manifest_raw}
    for name in EFI:
        record = manifest["files"][name]
        path = directory / name
        ms.lab.check_regular(path)
        require(path.stat().st_size == record["bytes"] <= MAX_FILE, "EFI component size mismatch")
        expected[name] = ms.lab.verify(path, record["sha256"])
    check_cache(directory, expected)
    signatures = authenticate(directory)
    require(len(signatures) == len(EFI) and {s["name"] for s in signatures} == set(EFI),
            "incomplete EFI signature set")
    for record in signatures:
        known = manifest["files"][record["name"]]
        require(all(known[key] == value for key, value in record.items()),
                "EFI signature no longer matches approved component")
    return expected


def prepare(profile):
    """Populate only an absent profile. Existing files are always checked in place."""
    expected = trusted(profile, retain_kernel=True)
    directory = SOURCES / profile.family
    if not os.path.lexists(directory):
        with tempfile.TemporaryDirectory(dir=SOURCES, prefix="build-") as temp:
            stage = Path(temp) / profile.family
            stage.mkdir()
            for item, blob in expected.items():
                with (stage / item).open("xb") as file:
                    file.write(blob)
                    file.flush()
                    os.fsync(file.fileno())
            check_cache(stage, expected)
            stage.rename(directory)
    check_cache(directory, expected)
    return expected


def collect(win10=None):
    """Private builder only. Never infer a Windows 10 profile from an existing cache."""
    profiles = [EVALUATION]
    if win10 is not None:
        require(win10.family == "w10", "Windows 10 needs an explicit media profile")
        profiles.append(win10)
    files = {}
    for profile in profiles:
        if profile.iso.suffix.lower() == ".esd":
            expected = esd_cache(profile)
        else:
            expected = trusted(profile)
            check_cache(SOURCES / profile.family, expected)
        for name, blob in expected.items():
            files[f"run/rescue/boot/{profile.family}/{name}"] = blob
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--win10-iso", help="basename under the lab ISO directory")
    choice.add_argument("--win10-esd", help="verified Microsoft 22H2 consumer ESD under Sources/Microsoft10")
    parser.add_argument("--index", type=int, help="exact WIM index to stage")
    args = parser.parse_args()
    if (args.win10_iso is None) != (args.index is None):
        parser.error("supply the ISO name and WIM index together")
    profile = EVALUATION if args.win10_iso is None else windows10(args.win10_iso, WIN10_IT_SHA256, args.index)
    if args.win10_esd is not None:
        profile = windows10_esd(args.win10_esd)
    files = prepare(profile)
    print("PASS", profile.family, sorted(files), sha256(files["manifest.json"]).hexdigest())
