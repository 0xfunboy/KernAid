"""Audit the two lab images in place, without exposing profile data."""
import json
from pathlib import Path
import rc7_readback as verifier

ROOT = Path("D:/ailab/KernAid-RC9")
EDITIONS = {
    "Laboratorio-PRIVATO/KernAid-USB-PRIVATE-RC9-P91-x64.img": "b9d92996155bf89e11d23c4b428a2a8220258bc230083e285a9bfae6a5421a1d",
    "Senza-chiave/KernAid-USB-RC9-P91-x64.img": "e6a402cc8892df20f2b0cd140b9a052f9b46e8810a6dc895b52c51bda549090b",
}

if __name__ == "__main__":
    verifier.ROOT = ROOT
    print(json.dumps([verifier.audit(ROOT / p, h, "PRIVATE" in p) for p,h in EDITIONS.items()], indent=2))
