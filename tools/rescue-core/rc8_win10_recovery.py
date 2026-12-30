"""Read the unmodified Windows 10 Pro WinRE payload from the pinned sparse ESD.

The ESD contains a shared Winre.wim referenced by index 8. This tool neither
mounts nor installs Windows, and never starts any code from the archive.
"""
from hashlib import file_digest
import json
import os
import subprocess as sp
from rc8_win10_export import (SEVEN, SEVEN_HASH, ESD, src, digest, validate_wim,
                               check_regular, require)
from rc8_win10_disk import RE, RECOVERY_WIM, RECOVERY_WIM_PIN

RECOVERY_ESD = RE / ESD.name
RECOVERY_PIN = "241b7fb2eb3fd2879c722e1df5fa736360c4c4a23de3eb1e41b4ba1d9764d31f"
PATH = r"8\Windows\System32\Recovery\Winre.wim"
WIM_LENGTH = 478564566
WIM_RESOURCE = "8e216864322941eb499e584e4d79aaa61993c1cd"


def extract():
    check_regular(RE, folder=True)
    require(digest(RECOVERY_ESD) == RECOVERY_PIN, "unverified recovery source bytes")
    require(digest(SEVEN) == SEVEN_HASH and digest(src.ms.DLL) == src.ms.DLL_HASH, "unexpected extractor")
    if not os.path.lexists(RECOVERY_WIM):
        with RECOVERY_WIM.open("xb") as target:
            sp.run([SEVEN, "e", "-tWIM", "-so", RECOVERY_ESD, PATH], stdout=target, timeout=100,
                   creationflags=sp.CREATE_NO_WINDOW, check=True)
    check_regular(RECOVERY_WIM)
    with RECOVERY_WIM.open("rb") as f:
        require(os.fstat(f.fileno()).st_size == WIM_LENGTH
                and file_digest(f, "sha1").hexdigest() == WIM_RESOURCE,
                "unexpected .wim resource")
    print("WinRE SHA-256", digest(RECOVERY_WIM), flush=True)
    require(digest(RECOVERY_WIM) == RECOVERY_WIM_PIN, "WinRE hash mismatch")
    wim = validate_wim(RECOVERY_WIM, True)
    ini = sp.check_output([SEVEN, "e", "-tWIM", "-so", RECOVERY_WIM,
                           r"Windows\System32\winpeshl.ini"], timeout=45,
                          creationflags=sp.CREATE_NO_WINDOW)
    require(ini == b"[LaunchApp]\r\nAppPath=X:\\sources\\recovery\\recenv.exe\r\n",
            "unexpected recovery launcher")
    with (RE / "recovery.json").open("x", encoding="ascii") as f:
        json.dump({"esd_sha256": src.ESD_SHA256, "resource": PATH, "index": 8, "wim": wim,
                   "sha256_sparse": RECOVERY_PIN}, f, indent=2)


if __name__ == "__main__":
    extract()
