r"""Audit RC15/P96 offline with independent SHA256 pins.

--build J1 --private-sha256 ... checks a single lab image.
--final D:\ailab\KernAid-RC15 --private-sha256 ... --keyless-sha256 ... checks both editions.
"""
from pathlib import Path

import rc14_media

LAB = Path("D:/ailab/KernAid-RC15-Lab")
PRIVATE = "KernAid-USB-PRIVATE-RC15-P96-x64.img"
KEYLESS = "KernAid-USB-RC15-P96-x64.img"


def audit(path, digest, private, proofs=None):
    return rc14_media.audit(path, digest, private, proofs, rc15=True)


def main():
    rc14_media.inspect_release(__doc__, LAB, "J", PRIVATE, KEYLESS, audit)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Never pass guest-controlled paths or profile content to the console.
        reason = str(error) if type(error) is ValueError else type(error).__name__
        raise SystemExit("Media audit failed: " + reason)
