"""Export just the Microsoft PE image, without running Windows Setup."""
from contextlib import ExitStack
from hashlib import file_digest, sha256
from pathlib import Path
import ctypes as c
import json
import os
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from rc8_win10_fetch import ROOT, ESD, src, require, check_regular

SPARSE_PIN = "f823911a5f21948d6fb2a6e6d195c44fe3e97ac8284d428c246351c229947f61"
SEVEN = src.ms.DLL.parent / "7z.exe"
SEVEN_HASH = "94205cfc054dd3bbeb978905bc619a65b3f04e9e73bb2717841110b6f46d962e"
WIM = ROOT / "boot.wim"
BCD = ROOT / "BCD"
BOOT = ROOT / "bootmgfw.efi"
SDI = ROOT / "boot.sdi"


def digest(path):
    check_regular(path)
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def source():
    check_regular(ROOT, folder=True)
    require(digest(ESD) == SPARSE_PIN, "unexpected PE resource bytes")
    require(digest(SEVEN) == SEVEN_HASH and digest(src.ms.DLL) == src.ms.DLL_HASH,
            "unexpected extractor")


def read(path):
    out = subprocess.check_output([str(SEVEN), "e", "-tWIM", "-so", str(ESD), path],
                                  timeout=100, creationflags=subprocess.CREATE_NO_WINDOW)
    require(0 < len(out) <= 16 << 20, "unexpected media file size")
    return out


def media():
    for path, target in [(r"1\efi\microsoft\boot\bcd", BCD),
                         (r"1\efi\boot\bootx64.efi", BOOT), (r"1\boot\boot.sdi", SDI)]:
        data = read(path)
        if not os.path.lexists(target):
            with target.open("xb") as f:
                f.write(data)
        require(digest(target) == sha256(data).hexdigest(), "media file mismatch")
        print(target.name, len(data), digest(target), flush=True)
    require(BCD.read_bytes().startswith(b"regf") and BOOT.read_bytes().startswith(b"MZ"),
            "invalid boot files")
    shell = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    script = src.VERIFY.replace("'winload.efi','winresume.efi',", "")
    result = subprocess.check_output([shell, "-NoLogo", "-NoProfile", "-NonInteractive",
                                      "-Command", script], input=str(ROOT).encode("ascii"),
                                     timeout=90, creationflags=subprocess.CREATE_NO_WINDOW)
    sig = json.loads(result)
    require(sig["sha256"] == digest(BOOT) and sig["name"] == BOOT.name, "wrong boot loader")
    print(sig, flush=True)
    return sig


def export():
    api = c.WinDLL("wimgapi.dll", winmode=0x800, use_last_error=True)
    p, u, s = c.c_void_p, c.c_uint32, c.c_wchar_p

    def entry(label, result, *parameters):
        fn = getattr(api, label)
        fn.restype = result
        fn.argtypes = parameters

        def invoke(*args):
            value = fn(*args)
            if not value:
                raise RuntimeError(label) from c.WinError(c.get_last_error())
            return value
        return invoke

    create = entry("WIMCreateFile", p, s, u, u, u, u, c.POINTER(u))
    close = entry("WIMCloseHandle", c.c_int, p)
    temp_path = entry("WIMSetTemporaryPath", c.c_int, p, s)
    load = entry("WIMLoadImage", p, p, u)
    copy = entry("WIMExportImage", c.c_int, p, p, u)
    boot = entry("WIMSetBootImage", c.c_int, p, u)
    require(not os.path.lexists(WIM), "use a fresh PE stage")
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="pe-") as temp, ExitStack() as stack:
        check_regular(Path(temp), folder=True)
        handle = create(str(ESD), 0x80000000, 3, 0, 0, None)
        stack.callback(close, handle)
        temp_path(handle, temp)
        image = load(handle, 2)
        stack.callback(close, image)
        output = create(str(WIM), 0x40000000, 1, 0, 2, None)
        stack.callback(close, output)
        temp_path(output, temp)
        print("Exporting PE index 2", flush=True)
        copy(image, output, 0)
        boot(output, 1)
    print("boot.wim", WIM.stat().st_size, digest(WIM), flush=True)


def validate_wim(path=WIM, recovery=False):
    check_regular(path)
    with path.open("rb") as f:
        head = f.read(208)
        require(head[:8] == b"MSWIM\0\0\0" and struct.unpack_from("<I", head, 44) == (1,)
                and struct.unpack_from("<I", head, 120) == (1,), "invalid bootable WIM")
        _, offset, size = struct.unpack_from("<QQQ", head, 72)
        require(0 < size < 1048576, "invalid WIM metadata")
        f.seek(offset)
        xml = f.read(size).decode("utf-16")
    require("<!" not in xml, "unexpected XML directive")
    image, = ET.fromstring(xml).findall("IMAGE")
    expected = "Microsoft Windows Recovery Environment (x64)" if recovery else "Microsoft Windows PE (x64)"
    require(image.findtext("NAME") == expected
            and image.findtext("WINDOWS/ARCH") == "9"
            and image.findtext("WINDOWS/INSTALLATIONTYPE") == "WindowsPE",
            "expected the x64 PE index, never Setup")
    return dict(name=image.findtext("NAME"), sha256=digest(path), bytes=path.stat().st_size)


if __name__ == "__main__":
    source()
    signed = media()
    export()
    with (ROOT / "export.json").open("x", encoding="ascii") as f:
        json.dump({"esd_sha256": src.ESD_SHA256, "pe_index": 2, "wim": validate_wim(),
                   "boot": signed, "bcd": digest(BCD), "sdi": digest(SDI)}, f, indent=2)
