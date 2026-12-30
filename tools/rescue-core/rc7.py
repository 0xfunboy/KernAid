"""RC7 dual USB. The private boot library stays in the evaluation lab."""
import argparse
import os,json
from pathlib import Path
import build,usb,rc6,rc7_fat
from usb import require,sha
from usb_single import LAYOUT,signed_launcher

def library(args):
    import rc7_sources,rc7_parent
    win10 = None
    if args.win10_iso:
        win10=rc7_sources.windows10(args.win10_iso,rc7_sources.WIN10_IT_SHA256,args.win10_index)
    if args.win10_esd:
        win10=rc7_sources.windows10_esd(args.win10_esd)
    tools=rc7_sources.collect(win10)
    for family in ["w11","w10"]:
        name="run/rescue/boot/"+family+"/"
        if name+"manifest.json" in tools:
            data=json.loads(tools[name+"manifest.json"])
            tools[name+"kernel.sha256"]=data["kernel"]["sha256"].encode("ascii")
    rc7_parent.verify_signature()
    matched=usb.read_file(rc7_parent.OUT/"bootmgfw.efi",8<<20)
    require(sha(matched)==rc7_parent.BOOT_SHA, "unexpected evaluation boot manager")
    tools["run/rescue/boot/lab/bootmgfw.efi"]=matched
    return tools

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "cache", "launcher", "definitions", "binary", "out"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--private-profile", type=Path)
    parser.add_argument("--win10-iso")
    parser.add_argument("--win10-esd")
    parser.add_argument("--win10-index",type=int)
    args = parser.parse_args()
    private = args.private_profile is not None
    out = args.out.absolute()
    require(out.suffix == ".img" and ("PRIVATE" in out.name) == private and
            not os.path.lexists(out) and not out.resolve().is_relative_to(usb.REPO), "select fresh restricted output")
    usb.ordinary(out.parent, directory=True)
    require((args.win10_iso is None)==(args.win10_index is None) and (not args.win10_iso or private),"need explicit private profile and WIM index")
    require(not args.win10_esd or (private and not args.win10_iso), "ESD is private and exclusive")
    files = rc6.baseline(args.source)
    rc7_fat.add(files)
    windows = signed_launcher(usb.ordinary(args.launcher), private)
    pack, pins = rc6.payload(args.cache, args.definitions, len(windows["KernAid.exe"]), library(args) if private else None)
    windows[usb.RESCUE_TOOLS] = pack
    files["etc/kernaid-rescue6.json"] = pins
    files["etc/passwd"] = b"root:x:0:0:root:/root:/bin/false\nclamav:x:65534:65534:scanner:/tmp:/bin/false\n"
    files["etc/group"] = b"root:x:0:\nclamav:x:65534:\n"
    app = usb.read_file(args.binary, 8 << 20)
    require((b"KA_RC6_WRITER" in app) == private and b"KERNAID_LAB_PREVIEW" not in app,
            "wrong offline capability for edition")
    require(b"KERNAID_OFFLINE" in app and b"winload.efi" in app
            and (b"KERNAID_BOOT_APPLY_OK" in app) == private
            and (b"KERNAID_BOOT_UNDO_OK" in app) == private, "wrong boot capability for edition")
    files["usr/bin/"+build.APP] = app
    files["init"] = (build.HERE/"init").read_bytes().replace(b"\r\n",b"\n")
    profile = None
    if private:
        require(not args.private_profile.resolve().is_relative_to(usb.REPO), "private input must be outside source")
        profile = usb.read_file(args.private_profile,4096)
        require(all(33 <= c <= 126 for c in profile), "invalid private profile")
        files[usb.PROFILE_MEMBER.decode("ascii")] = profile
    build.RELEASE="0.1.0-rc.7"
    initrd = build.ramdisk(files)
    print("initrd", len(initrd), "pack", len(pack), flush=True)
    iso = build.remaster(build.fetch(usb.REPO/"target/core-cache", "mini.iso"), initrd)
    usb.verify_iso(iso, sha(iso), profile)
    digest = usb.write_image(iso, windows, out, LAYOUT)
    with out.open("rb") as f:
        f.seek(usb.ISO_SIZE + json.loads(pins)[0])
        require(sha(f.read(len(pack))) == sha(pack), "auxiliary pack mismatch")
    print(digest, out.name)


if __name__ == "__main__":
    main()
