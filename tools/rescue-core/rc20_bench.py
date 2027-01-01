"""Fixed identities of Windows installations and power-cut copies testing RC20 through RC24.

The second bench can compare RC20 O3 and RC21 O4. No directory, device
name or effective USB pin comes from guest evidence.
"""
from pathlib import Path
import re
from rescue_paths import RC23_LAB, RC23_RELEASE, RC24_LAB

RC20 = Path("D:/ailab/KernAid-RC20-Lab")
RC21 = Path("D:/ailab/KernAid-RC21-Lab")
RC22 = Path("D:/ailab/KernAid-RC22-Lab")
RC23 = RC23_LAB
RC24 = RC24_LAB
RC23_IMAGE = "KernAid-USB-PRIVATE-RC23-P97-x64.img"
RC23_PRIVATE = RC23_RELEASE / "Laboratorio-PRIVATO" / RC23_IMAGE
RC23_BUILDS = {
    "R1": "bd647e6a6c38bd89295e92e52d7fbc8d41b7adb7bad3dd8c2f34bba7d3f31f4a",
    "R2": "51836d24b93070e0a7f3310588ba894663383eb97cefd8df1cd8760e0ea03740",
}
RC22_IMAGE = "KernAid-USB-PRIVATE-RC22-P97-x64.img"
RC22_BUILDS = {"R1": "bc3c1711ce83eba18b3c96f266a8d20d4c7db4f7e46effbd507b5fe2799a2473"}
O3_SHA256 = "acbeeea70a686d955ddeacda0d4318f2b769f0fc853d786aaaffe86b5b8b01fe"
O4_SHA256 = "9442452e4dedfc456605f374b414a13bacb5b66b7c67d26d8c765bd95bfddb8a"
RC20_IMAGE = "KernAid-USB-PRIVATE-RC20-P97-x64.img"
RC21_IMAGE = "KernAid-USB-PRIVATE-RC21-P97-x64.img"


def add_option(cli):
    cli.add_argument("--rc21-lab", action="store_true",
                     help="use only the fresh RC21 lab with pinned RC20 O3 or RC21 O4 media")


def check_build(lab, build, pin):
    """Return the sole eligible basename before accessing any files."""
    if lab == RC24:
        if build != "R2":
            raise ValueError("the fresh bench only accepts published RC23 R2 media")
        return check_build(RC23, build, pin)
    if lab == RC23:
        if (build in RC23_BUILDS and pin == RC23_BUILDS[build]
                and re.fullmatch("[0-9a-f]{64}", pin)
                and pin not in ("0" * 64, O3_SHA256, O4_SHA256, *RC22_BUILDS.values())):
            return RC23_IMAGE
        raise ValueError("unapproved RC23 media")
    if lab == RC22:
        if build == "O4":
            return check_build(RC21, build, pin)
        if (build in RC22_BUILDS and pin == RC22_BUILDS[build]
                and re.fullmatch("[0-9a-f]{64}", pin) and pin not in ("0" * 64, O3_SHA256, O4_SHA256)):
            return RC22_IMAGE
    if lab == RC20 and re.fullmatch("O[1-9][0-9]?", build) and build != "O4":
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
    if lab == RC23:
        # A receipt is bound to the installation, never a renamed folder.
        return {"bench": "KernAid-RC23-Lab"}
    if lab == RC24:
        return {"bench": "KernAid-RC24-Lab"}
    if lab in (RC21, RC22):
        return {"bench": lab.name}
    raise ValueError("unknown Windows installation")


def check_identity(lab, receipt):
    expected = identity(lab)
    if not isinstance(receipt, dict) or ("bench" in receipt) != bool(expected) or (
            expected and receipt["bench"] != expected["bench"]):
        raise ValueError("receipt from a different Windows installation")
