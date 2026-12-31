"""Create a sparse, authenticated WinPE source for one isolated RC8 lab.

Stream the exact, already pinned RC7 ESD. Keep only the extents needed by
the media and PE indexes plus WIM metadata. No Windows installation or
boot configuration is touched. The sparse file is never a full ESD.
"""
from concurrent.futures import ThreadPoolExecutor
import argparse
from hashlib import sha256
from pathlib import Path
import ctypes
import json
import msvcrt
import os
import time
import urllib.request

import rc7_sources as src
from rc6_eval_fixture import require
from rc6_fixture import check_regular
from rescue_paths import WINPE

ROOT = WINPE / "Win10"
PART = ROOT / "resources.part"
ESD = ROOT / "resources.sparse.esd"
MANIFEST = ROOT / "ranges.json"
URL = ("http://dl.delivery.mp.microsoft.com/filestreamingservice/files/"
       "562507fc-4cbb-4a8c-a350-7a2d6a7f949a/" + src.ESD_NAME)
# Solid folders 1..3 and compressed directory metadata only. The remaining
# OS payloads are discarded while calculating the full SHA-256.
EXTENTS = ((0, 425466440 + 508),
           (3793050064, 32), (3839079740, 48), (3967814530, 32),
           (4037318038, 28), (4068053856, 28),
           (3784081562, 5280810), (3830238266, 5074784),
           (3958636524, 5334772), (4028320104, 5130138),
           (4058847936, 5334930), (4089056604, src.ESD_SIZE - 4089056604))
CHUNK = 8 << 20


def sparse(stream, part):
    check_regular(part)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    done = ctypes.c_uint()
    # FSCTL_SET_SPARSE on this new unlinked-to-anything-else lab file only.
    ok = kernel.DeviceIoControl(ctypes.c_void_p(msvcrt.get_osfhandle(stream.fileno())),
                                0x900c4, None, 0, None, 0, ctypes.byref(done), None)
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    stream.truncate(src.ESD_SIZE)


class LocalOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("unapproved ESD redirect")


def fetch(first):
    stop = min(first + CHUNK, src.ESD_SIZE)
    request = urllib.request.Request(URL, headers={"Range": f"bytes={first}-{stop-1}"})
    for trial in range(4):
        try:
            with urllib.request.build_opener(LocalOnly).open(request, timeout=40) as response:
                require(response.status == 206 and response.geturl() == URL and
                        response.headers["Content-Range"] == f"bytes {first}-{stop-1}/{src.ESD_SIZE}",
                        "unexpected Microsoft response")
                data = response.read(stop - first + 1)
                require(len(data) == stop - first, "short range")
                return data
        except (OSError, IOError, ValueError):
            if trial == 3:
                raise
            time.sleep(2**trial)


def main(recovery=False):
    check_regular(ROOT, folder=True)
    root = ROOT / "RE" if recovery else ROOT
    check_regular(root, folder=True)
    esd, manifest, part = (root / p.name for p in (ESD, MANIFEST, PART))
    # LZMS blocks 114 through 121 of the fourth solid group cover the
    # single Winre.wim shared by the client indexes, including Pro.
    extents = EXTENTS + (((3242229126, 516298972),) if recovery else ())
    require(not any(os.path.lexists(p) for p in (esd, manifest, part)), "use a fresh stage")
    src.ms.lab.verify(src.CATALOG / "products.cab", src.CATALOG_CAB)
    src.catalog_record(src.ms.lab.verify(src.CATALOG / "products.xml", src.CATALOG_XML))
    start = time.monotonic()
    evidence = sha256()
    checks = [sha256() for _ in extents]
    with part.open("xb") as local, ThreadPoolExecutor(4) as executor:
        sparse(local, part)
        pending = {}
        for first in range(0, src.ESD_SIZE, CHUNK):
            for point in range(first, min(first + CHUNK * 5, src.ESD_SIZE), CHUNK):
                if point not in pending:
                    pending[point] = executor.submit(fetch, point)
            data = pending.pop(first).result()
            evidence.update(data)
            for i, (offset, size) in enumerate(extents):
                left = max(first, offset)
                right = min(first + len(data), offset + size)
                if left < right:
                    block = memoryview(data)[left-first:right-first]
                    local.seek(left)
                    local.write(block)
                    checks[i].update(block)
            if first % (256 << 20) == 0:
                print("Verified stream offset", first, "elapsed", round(time.monotonic() - start, 1),
                      flush=True)
        require(evidence.hexdigest() == src.ESD_SHA256, "ESD SHA-256 mismatch")
        local.flush()
        os.fsync(local.fileno())
    part.rename(esd)
    ranges = [[a, n, h.hexdigest()] for (a, n), h in zip(extents, checks)]
    with manifest.open("x", encoding="ascii") as f:
        json.dump({"source": src.ESD_NAME, "esd_sha256": evidence.hexdigest(),
                   "ranges": ranges, "source_size": src.ESD_SIZE,
                   "stored_bytes": sum(n for _, n in extents)}, f, indent=2)
    print("PASS source verified", evidence.hexdigest(),
          "stored", sum(n for _, n in extents), "bytes", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--recovery", action="store_true")
    main(parser.parse_args().recovery)
