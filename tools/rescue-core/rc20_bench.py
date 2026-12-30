"""Fixed identities of two independent Windows installations testing RC20/21.

The second bench can compare RC20 O3 and RC21 O4. No directory, device
name or effective USB pin comes from guest evidence.
"""
from pathlib import Path
import re

RC20 = Path("D:/ailab/KernAid-RC20-Lab")
RC21 = Path("D:/ailab/KernAid-RC21-Lab")
O3_SHA256 = "acbeeea70a686d955ddeacda0d4318f2b769f0fc853d786aaaffe86b5b8b01fe"
O4_SHA256 = "9442452e4dedfc456605f374b414a13bacb5b66b7c67d26d8c765bd95bfddb8a"
RC20_IMAGE = "KernAid-USB-PRIVATE-RC20-P97-x64.img"
RC21_IMAGE = "KernAid-USB-PRIVATE-RC21-P97-x64.img"


def add_option(cli):
    cli.add_argument("--rc21-lab", action="store_true",
                     help="use only the fresh RC21 lab with pinned RC20 O3 or RC21 O4 media")


def check_build(lab, build, pin):
    """Return the sole eligible basename before accessing any files."""
    if lab == RC20 and build != "O4":
        return RC20_IMAGE
    if lab == RC21:
        if build == "O3" and pin == O3_SHA256:
            return RC20_IMAGE
        if (build == "O4" and pin == O4_SHA256 and pin != O3_SHA256
                and re.fullmatch(r"[a-f0-9]{64}", pin) and pin != "0" * 64):
            return RC21_IMAGE
    raise ValueError("unexpected lab or media identity")


def check_receipt(lab, build, receipt):
    check_identity(lab, receipt)
    if receipt.get("build") != build:
        raise ValueError("receipt from a different build")
    check_build(lab, build, receipt["usb_sha256"])


def identity(lab):
    if lab == RC20:
        return {}  # Preserve original RC20 receipts and their committed hashes.
    if lab == RC21:
        return {"bench": lab.name}
    raise ValueError("unknown Windows installation")


def check_identity(lab, receipt):
    expected = identity(lab)
    if not isinstance(receipt, dict) or ("bench" in receipt) != bool(expected) or (
            expected and receipt["bench"] != expected["bench"]):
        raise ValueError("receipt from a different Windows installation")
