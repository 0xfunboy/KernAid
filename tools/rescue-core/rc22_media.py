r"""Audit RC22/P97 offline with independent SHA256 pins.

--build R1 --private-sha256 ... checks a single lab image.
--final D:\ailab\KernAid-RC22 --private-sha256 ... --keyless-sha256 ... checks both editions.
"""
from pathlib import Path

import rc14_media

LAB = Path("D:/ailab/KernAid-RC22-Lab")
PRIVATE = "KernAid-USB-PRIVATE-RC22-P97-x64.img"
KEYLESS = "KernAid-USB-RC22-P97-x64.img"


def audit(path, digest, private, proofs=None):
    return rc14_media.audit(path, digest, private, proofs, rc22=True)


def main():
    rc14_media.inspect_release(__doc__, LAB, "R", PRIVATE, KEYLESS, audit)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        reason = str(error) if type(error) is ValueError else type(error).__name__
        raise SystemExit("Media audit failed: " + reason)
