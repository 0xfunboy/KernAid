"""RC8 dual USB. The private boot library stays in the evaluation lab."""
import argparse
import os,json
from pathlib import Path
import usb
from usb import require,sha
from usb_single import LAYOUT,signed_launcher

RELEASES = {f"0.1.0-rc.{version}": version for version in range(8, 24)}
ASSET_PINS = {
    19: {
        "private": "d984a909356d7fa9d18a101725d24e7df1f350666a35d1a88b6510b0f267aa61",
        "public": "c90a7b20966dc3af6e0a4d6c0108f2eed9467f77cd32770be661acc37f38c17a",
    },
    22: {
        "private": "bc3c1711ce83eba18b3c96f266a8d20d4c7db4f7e46effbd507b5fe2799a2473",
        "public": "2d36d169847c8b7f9a93ed8885a167add96cb1a34aaa5b070253ec582fa7bdf1",
    },
    23: {
        "private": "51836d24b93070e0a7f3310588ba894663383eb97cefd8df1cd8760e0ea03740",
        "public": "e9de34341a7c88ff4a355862af98f0adeb3042acebc4874016c1c5b33aeca855",
    },
}


def verify_release(app, private, release):
    require(release in RELEASES, "unknown image version")
    rc = RELEASES[release]
    for version in range(10, max(RELEASES.values()) + 1):
        badge = f"RESCUE   /   RC{version}".encode("ascii")
        require((badge in app) == (rc == version), "wrong UI release")
    require((b"KERNAID_BATCH_" in app) == (private and rc >= 20),
            "wrong Full Auto capability for edition")
    if rc >= 19:
        require(all(marker in app for marker in (b"KERNAID_WORKLIST_READY", b"KERNAID_WORKLIST_SCOPE")),
                "offline case navigation missing")
    if rc >= 18:
        require(all(marker in app for marker in (b"KernAid P97", release.encode("ascii"), b"KERNAID_GUI_RAM_RESULT",
                    b"KERNAID_GUI_GPU_RESULT", b"KERNAID_GPU_PACK_OK", b"KERNAID_WIFI_PACK_OK",
                    b"KERNAID_GUI_WLAN_CONNECTED")), "Wi-Fi features missing")
    if rc == 17:
        require(all(marker in app for marker in (b"KernAid P97", b"0.1.0-rc.17", b"KERNAID_GUI_RAM_RESULT",
                    b"KERNAID_GUI_WIFI_RESULT", b"KERNAID_GUI_GPU_RESULT", b"KERNAID_GPU_PACK_OK")), "RC17 features missing")
    if rc == 16:
        require(all(marker in app for marker in (b"KernAid P97", b"0.1.0-rc.16",
                b"KERNAID_GUI_HARDWARE_READY", b"KERNAID_GUI_SSD_RESULT")), "hardware console not found")
    if rc == 15:
        require(b"KernAid P96" in app and b"0.1.0-rc.15" in app, "wrong Windows handoff or console")
    if rc >= 13:
        for marker in (b"KERNAID_EXPORT_VERIFIED", b"KERNAID_QUARANTINE_VERIFIED", b"KERNAID_QUARANTINE_RESTORED"):
            require((marker in app) == private, "wrong data/AV capability for edition")
    if rc >= 12:
        require(all(marker in app for marker in (b"KERNAID_SPECIALISTS_OK", b"KERNAID_REVIEW_DONE",
                    b"KERNAID_LEARN_RESULTS")), "incomplete RC12 assistant")
    for operation in ("ETHERNET", "PROXY"):
        for verb in ("APPLY", "UNDO"):
            marker = f"KERNAID_{operation}_{verb}_OK".encode("ascii")
            require((marker in app) == (private and rc >= 11),
                    "wrong network capability for edition")


def pinned_rc19_assets(path, private, files, windows):
    return _pinned_assets(19, path, private, files, windows)


def pinned_rc22_assets(path, private, files, windows):
    return _pinned_assets(22, path, private, files, windows)


def pinned_rc23_assets(path, private, files, windows):
    return _pinned_assets(23, path, private, files, windows)


def _pinned_assets(source_rc, path, private, files, windows):
    """Audit the whole source before staging the same-edition asset allowlist."""
    import rc14_media as media
    require(source_rc in ASSET_PINS and type(private) is bool, "unknown asset source or edition")
    digest = ASSET_PINS[source_rc]["private" if private else "public"]
    version = {f"rc{source_rc}": True}
    image = memoryview(usb.read_file(path, 1 << 30))
    report = media.scan(image, digest, private, **version)
    require(report["private"] is private and report["sha256"] == digest, "unexpected asset source")
    staged = media.initrd(image, private, **version)
    assets, extents = {}, {}
    for name in (media.SO, media.TAG, *(media.DOC + f for f in
                 ("BUILD.txt", "README.md", "COPYING", "config.h", "sources.json"))):
        require(name not in files, "duplicate WOF asset")
        assets[name] = staged[name]
    import rc17_payload, rc18_payload
    for name, tool, section in ((usb.GPU_TOOLS, rc17_payload, "gpu"),
                                (usb.WIFI_TOOLS, rc18_payload, "wifi")):
        require(tool.INDEX not in files and name not in windows, "duplicate auxiliary pack")
        assets[tool.INDEX] = staged[tool.INDEX]
        at = usb.ISO_SIZE + tool.OFFSET
        data = bytes(image[at:at+report[section]["bytes"]])
        require(len(data) == report[section]["bytes"] and sha(data) == report[section]["sha256"],
                "changed auxiliary pack")
        extents[name] = data
    offset, entries = json.loads(staged[media.INDEX])
    start = usb.ISO_SIZE + offset
    pos = start + 512
    boot = {}
    for name, length, expected in entries:
        if name.startswith("run/rescue/boot/"):
            data = bytes(image[pos:pos+length])
            require(name not in boot and len(data) == length and sha(data) == expected, "changed boot reference")
            boot[name] = data
        pos += length
    require(sha(image[start:pos]) == report["linux"]["sha256"] and len(boot) == (11 if private else 0),
            "wrong boot partition or references")
    files.update(assets)
    windows.update(extents)
    return boot


def arguments(rc, argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "cache", "launcher", "definitions", "binary", "out"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--private-profile", type=Path)
    assets = parser.add_mutually_exclusive_group()
    assets.add_argument("--assets-from-rc19", type=Path)
    assets.add_argument("--assets-from-rc22", type=Path, help="RC23 only, matching pinned RC22 edition")
    assets.add_argument("--assets-from-rc23", type=Path, help="rebuild RC23 from the matching audited RC23 edition")
    parser.add_argument("--win10-iso")
    parser.add_argument("--win10-esd")
    parser.add_argument("--win10-index",type=int)
    args = parser.parse_args(argv)
    args.asset_source = next((v for v in ASSET_PINS if getattr(args, f"assets_from_rc{v}") is not None), None)
    if args.asset_source is not None:
        require(args.win10_iso is None and args.win10_esd is None and args.win10_index is None,
                "pinned assets cannot be combined with other Windows media")
        if args.asset_source in (22, 23):
            require(rc == 23, f"pinned RC{args.asset_source} assets require RC23")
        else:
            require(rc in (20, 21, 22, 23), "pinned RC19 assets require RC20, RC21, RC22 or RC23")
    return args


def main(release="0.1.0-rc.8"):
    require(release in RELEASES, "unknown image version")
    rc = RELEASES[release]
    args = arguments(rc)
    pinned = args.asset_source is not None
    import build, rc6, rc7_fat
    from rc7 import library
    private = args.private_profile is not None
    out = args.out.absolute()
    require(out.suffix == ".img" and ("PRIVATE" in out.name) == private and
            not os.path.lexists(out) and not out.resolve().is_relative_to(usb.REPO), "select fresh restricted output")
    usb.ordinary(out.parent, directory=True)
    require((args.win10_iso is None)==(args.win10_index is None) and (not args.win10_iso or private),"need explicit private profile and WIM index")
    require(not args.win10_esd or (private and not args.win10_iso), "ESD is private and exclusive")
    files = rc6.baseline(args.source)
    rc7_fat.add(files)
    if rc >= 10 and not pinned:
        import rc10_wof
        rc10_wof.add(files, args.cache)
    if rc >= 17:
        import rc17_wifi
        rc17_wifi.add(files, args.cache)
    elif rc >= 16:
        import rc16_wifi
        rc16_wifi.add(files, args.cache)
    windows = signed_launcher(usb.ordinary(args.launcher), private,
                              p93=rc == 12, p94=rc == 13, p95=rc == 14, p96=rc == 15, p97=rc >= 16)
    extents = {}
    if args.assets_from_rc23 is not None:
        refs = pinned_rc23_assets(args.assets_from_rc23, private, files, extents)
    elif args.assets_from_rc22 is not None:
        refs = pinned_rc22_assets(args.assets_from_rc22, private, files, extents)
    elif args.assets_from_rc19 is not None:
        refs = pinned_rc19_assets(args.assets_from_rc19, private, files, extents)
    else:
        refs = library(args) if private else None
    pack, pins = rc6.payload(args.cache, args.definitions, len(windows["KernAid.exe"]), refs)
    windows[usb.RESCUE_TOOLS] = pack
    windows.update(extents)  # FAT order is part of the boot contract.
    files["etc/kernaid-rescue6.json"] = pins
    if rc >= 17 and not pinned:
        import rc17_payload
        rc17_payload.add(files, windows, args.cache)
    if rc >= 18:
        import rc18_payload
        if not pinned:
            rc18_payload.add(files, windows, args.cache)
        for script in ("net-up", "dhcp"):
            files[script] = usb.read_file(build.HERE / script, 64 << 10).replace(b"\r\n", b"\n")
    files["etc/passwd"] = b"root:x:0:0:root:/root:/bin/false\nclamav:x:65534:65534:scanner:/tmp:/bin/false\n"
    files["etc/group"] = b"root:x:0:\nclamav:x:65534:\n"
    app = usb.read_file(args.binary, 8 << 20)
    require((b"KA_RC6_WRITER" in app) == private and b"KERNAID_LAB_PREVIEW" not in app,
            "wrong offline capability for edition")
    require(b"KERNAID_OFFLINE" in app and b"winload.efi" in app
            and (b"KERNAID_BOOT_APPLY_OK" in app) == private
            and (b"KERNAID_BOOT_UNDO_OK" in app) == private, "wrong boot capability for edition")
    require(b"KERNAID_BCD_INSPECT_OK" in app and (b"KERNAID_BCD_APPLY_OK" in app) == private
            and (b"KERNAID_BCD_UNDO_OK" in app) == private, "wrong BCD capability for edition")
    for marker in (b"KERNAID_SERVICE_APPLY_OK", b"KERNAID_SERVICE_UNDO_OK",
                   b"KERNAID_SEARCH_APPLY_OK", b"KERNAID_SEARCH_UNDO_OK"):
        require((marker in app) == (private and release != "0.1.0-rc.8"),
                "wrong service capability for edition")
    verify_release(app, private, release)
    files["usr/bin/"+build.APP] = app
    files["init"] = (build.HERE/"init").read_bytes().replace(b"\r\n",b"\n")
    profile = None
    if private:
        require(not args.private_profile.resolve().is_relative_to(usb.REPO), "private input must be outside source")
        profile = usb.read_file(args.private_profile,4096)
        require(all(33 <= c <= 126 for c in profile), "invalid private profile")
        files[usb.PROFILE_MEMBER.decode("ascii")] = profile
    build.RELEASE=release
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
