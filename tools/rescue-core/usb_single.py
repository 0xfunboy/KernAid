"""Repackage the verified RC5 boot area with the matching signed Windows launcher.

Run on the Windows release host. Supply an original 128 MiB RC5-P25 .img,
KernAid.exe and a new .img output. Use --private-testing only for the private
pair. The 1 GiB result is a raw image. This tool never opens a USB device.
"""
import argparse
import os
from pathlib import Path
import struct
import subprocess

import usb
from usb import require


LAYOUT = usb.Fat16Layout(sectors=(960 << 20) // usb.SECTOR, spc=32, fat_sectors=240, hidden_efi=True)
BASE_SHA256 = {
    False: "a88fb6c477eff452a78d8b9918b0cbe87fbafb3c296419fc120834f74c5e92ab",
    True: "4f55d3186359d84ff4e0fa89260948010f54eaf8be1d93088aca773b69e308e4",
}
# Signed release receipts, keyed by edition. Signing alone cannot distinguish
# a private launcher containing a provider profile from the public launcher.
LAUNCHER_SHA256 = {
    False: "dbc0b4aeb15e0193df0e1740a3fe13413829efd75344c45ef795a80efc6b41bc",
    True: "9d099ec834ebb3f5f5052c4be0a5aaa253e416c7ae04946886b411d020d1543b",
}


# P93 is accepted only by the explicit RC12 build and its independent reader.
P93_SHA256 = {
    False: "f7b06c2fddd57d604821b48724efabbd2b6c315bdead79246bd89c55d3185027",
    True: "a9b95b2efacbcccd08d5e87362d33e551cbf3edf8785a1649eea69a762b64aa8",
}


P94_SHA256 = {
    False: "7b9ece3fac78a5de3b0fc1d7716220f99c90c7da9824e6751ae21097dde56477",
    True: "5eaa89d617df6491245c62decb0f9226a707b55efafb624a22e4c5da6daee151",
}


P95_SHA256 = {
    False: "77d07d3e1f3a45905b7fd0aaec5d6f9f39a4385127e18a89e0a02bc3928a4d63",
    True: "076f29f4288a0c4dd6d89b7e2a2f18f01ed23455bf886aa14e0fd07ad56f10cb",
}


P96_SHA256 = {
    False: "d248511e3a26d7b9710dc1b854e8f50a1ff3da55041a007ac276156e6d7e756f",
    True: "e2fc38ef59cef27099e60fbd913c9ec66a2f4c9554cc91fea79739504d49ad78",
}


P97_SHA256 = {
    False: "a53dff1239bdc68125376fd12a439741078fc9125ada90b0e26985ae3e37697f",
    True: "685e705c978092bc1347a77edce202805e859411c89d78d3a41ddb81c97b4357",
}


def launcher_sha256(private, *, p93=False, p94=False, p95=False, p96=False, p97=False):
    choices = [pins for selected, pins in ((p93, P93_SHA256), (p94, P94_SHA256),
                                          (p95, P95_SHA256), (p96, P96_SHA256),
                                          (p97, P97_SHA256)) if selected]
    require(len(choices) <= 1, "ambiguous launcher version")
    return (choices[0] if choices else LAUNCHER_SHA256)[private]


def boot_area(original, private):
    require(len(original) == usb.SIZE and usb.sha(original) == BASE_SHA256[private],
            "expected the pinned RC5-P25 image for this edition")
    # Discard the previous Windows partition in its entirety, including slack.
    prefix = original[:usb.ISO_SIZE]
    require(usb.rescue_prefix(prefix) == prefix, "unexpected base MBR")
    return prefix


def signed_launcher(exe, private, *, p93=False, p94=False, p95=False, p96=False, p97=False):
    require(os.name == "nt" and exe.name == "KernAid.exe", "expected KernAid.exe on the Windows build host")
    data = usb.read_file(exe, usb.EFI_OFFSET * LAYOUT.cluster)
    require(usb.sha(data) == launcher_sha256(private, p93=p93, p94=p94, p95=p95, p96=p96, p97=p97),
            "signed launcher does not match the release receipt for this edition")
    files = {exe.name: data}
    usb.verify_publisher(exe.parent, files, single=True)
    return files


def build(base, exe, out, *, private_testing=False):
    base = usb.ordinary(base)
    exe = usb.ordinary(exe)
    out = Path(out).absolute()
    usb.ordinary(out.parent, directory=True)
    require(base.suffix.lower() == ".img" and out.suffix.lower() == ".img" and
            ":" not in out.name and not os.path.lexists(out), "supply the base image and a new local .img filename")
    require(all(("PRIVATE" in p.name.upper()) == private_testing for p in (base, out)),
            "base and output names must match the selected edition")
    if private_testing:
        require(not any(p.resolve().is_relative_to(usb.REPO) for p in (base, exe, out)),
                "private inputs and output must be outside the repository")
    prefix = boot_area(usb.read_file(base, usb.SIZE), private_testing)
    files = signed_launcher(exe, private_testing)
    return usb.write_image(prefix, files, out, LAYOUT)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--private-testing", action="store_true")
    args = parser.parse_args()
    try:
        digest = build(**vars(args))
    except ValueError as exc:
        message = str(exc) if type(exc) is ValueError else "input format rejected"
        parser.exit(1, "USB build refused: " + message + "\n")
    except (OSError, struct.error, subprocess.SubprocessError, OverflowError):
        parser.exit(1, "USB build failed. Check local files, signatures and available space.\n")
    print(f"{digest}  {args.out.name}")


if __name__ == "__main__":
    main()
