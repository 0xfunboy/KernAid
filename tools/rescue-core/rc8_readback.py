"""Audit the two lab images in place, without exposing profile data."""
import json
from pathlib import Path
import rc7_readback as verifier

ROOT = Path("D:/ailab/KernAid-RC8")
EDITIONS = {
    "Laboratorio-PRIVATO/KernAid-USB-PRIVATE-RC8-P91-x64.img": "1752dc3fa6b8cefec259dc74da65c506cf5810595cccdbdb85e0ecbb41f43e77",
    "Senza-chiave/KernAid-USB-RC8-P91-x64.img": "c27f687fa91277c1489abdfd1593bc8547bf90274ccf8c16cf02408b49ca8787",
}

if __name__ == "__main__":
    verifier.ROOT = ROOT
    print(json.dumps([verifier.audit(ROOT / p, h, "PRIVATE" in p) for p,h in EDITIONS.items()], indent=2))
