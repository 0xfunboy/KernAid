"""Exercise the keyless RC17–23 USB, BIOS GPU boot and extended RAM under QEMU TCG.

python -B tools/rescue-core/rc17_endurance.py --sha256 KEYLESS_USB_SHA256 --attempt 1

No NIC or target disk. Interact only by QMP keyboard, framebuffer and serial
events from the installed Rescue UI. Each attempt needs a fresh directory.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import time

from rc9_trial import (IMG, PINS, QEMU, check_regular, digest, guest, require,
                       screenshot, tool)
from rc17_review import check_drives, event, press
import rc17_media
import rc18_media
import rc19_media
import rc20_media
import rc21_media
import rc22_media
import rc23_media
from rescue_paths import RC23_LAB, RC23_RELEASE

RAM_MIB = 1280
USB_BYTES = 128_000_000_000


def isolated(m):
    # Unlike the UEFI trial there are no pflash drives. Count raw insertions
    # too, before accepting the usual qcow2 identity and zero-write checks.
    drives = [d for d in m.command("query-block") if "inserted" in d]
    require(len(drives) == 1 and drives[0]["device"] == "boot" and drives[0]["removable"],
            "expected one removable USB drive and no other disk")
    check_drives(m)


def exercise(m):
    # The shared helper locates the actual vesamenu frame. Demand proof
    # that the second entry, not the four-second default, reached Linux.
    deadline = m.deadline
    m.deadline = min(deadline, time.monotonic() + 40)
    try:
        m.choose_entry("bios", 1)
    finally:
        m.deadline = deadline
    m.rc12_watch = True
    initial, _ = event(m, "KERNAID_GUI_READY mode=bios", budget=150)
    require(0 <= initial.find(b"KERNAID_GPU_BOOT_REQUEST") <
            initial.find(b"KERNAID_GPU_BOOT_UNAVAILABLE"), "GPU boot entry not verified")
    event(m, "KERNAID_NET state=no-device", budget=35)
    isolated(m)
    info, _ = press(m, "f6", "KERNAID_GUI_HARDWARE_READY", 35)
    rows = re.search(rb"KERNAID_GUI_HARDWARE_READY rows=(\d+)", info)
    require(rows and int(rows[1]) >= 5, "incomplete hardware diagnostics")
    press(m, "m", "KERNAID_GUI_RAM_READY")
    screenshot(m, "ram-selection")

    started = time.monotonic()
    _, cursor = press(m, "3", "KERNAID_GUI_RAM_STARTED")
    screenshot(m, "ram-running")
    # The app limits the workload to 480 seconds of guest time. Allow
    # additional host time for TCG, then fail closed on timeout or stop.
    row, cursor = event(m, "KERNAID_RAM_TEST state=", cursor, 560)
    elapsed = round(time.monotonic() - started, 2)
    result = re.search(rb"KERNAID_RAM_TEST state=pass mib=(\d+) passes=12\r?\n\Z", row)
    require(result and (4096 if RAM_MIB > 4096 else 256) < int(result[1]) <= RAM_MIB - 384 and int(result[1]) % 16 == 0,
            "extended memory test did not complete 12 passes on the expected memory sample")
    event(m, "KERNAID_GUI_RAM_RESULT", cursor, 15)
    screenshot(m, "ram-pass")
    isolated(m)

    # QEMU standard VGA has no eligible hardware Vulkan render node. A
    # positive GPU or VRAM verdict would invalidate the entire trial.
    press(m, "esc", "KERNAID_GUI_HARDWARE_READY")
    press(m, "g", "KERNAID_GUI_GPU_READY")
    _, cursor = press(m, "ret", "KERNAID_GUI_GPU_STARTED")
    row, cursor = event(m, "KERNAID_GPU_TEST state=", cursor, 30)
    require(row.rstrip(b"\r\n").endswith(b"KERNAID_GPU_TEST state=unsupported"),
            "unexpected verdict for virtual standard VGA")
    event(m, "KERNAID_GUI_GPU_RESULT", cursor, 15)
    screenshot(m, "gpu-unsupported")
    press(m, "esc", "KERNAID_GUI_HARDWARE_READY")
    isolated(m)
    serial = (m.work / "serial.log").read_bytes()
    for kind in (b"RAM", b"GPU"):
        require(serial.count(b"KERNAID_GUI_" + kind + b"_STARTED") ==
                serial.count(b"KERNAID_" + kind + b"_TEST state=") ==
                serial.count(b"KERNAID_GUI_" + kind + b"_RESULT") == 1,
                "missing or repeated hardware run")
    require(not re.search(rb"KERNAID_(?:NET state=ready|AI_|TOOL_|LEARN_|OFFLINE_|NTFS_MOUNT|"
                          rb"GPU_PACK_OK|GUI_UNAVAILABLE|CORE_READY)", serial), "unexpected guest activity")
    return dict(bios_entry=2, network="no-device", hardware_rows=int(rows[1]), written_bytes=0,
                ram=dict(level=3, state="pass", mib=int(result[1]), passes=12, seconds=elapsed),
                gpu=dict(adapter="QEMU standard VGA", state="unsupported"),
                serial_sha256=sha256(serial).hexdigest())


def run(pin, attempt, *, rc18=False, rc19=False, rc20=False, rc21=False, rc22=False, rc23=False):
    require(re.fullmatch("[a-f0-9]{64}", pin) and 1 <= attempt <= 99, "invalid pin or attempt")
    require(sum((rc18, rc19, rc20, rc21, rc22, rc23)) <= 1, "ambiguous release")
    if rc23:
        media, release, tag = rc23_media, "KernAid-RC23", "R2key"
    elif rc22:
        media, release, tag = rc22_media, "KernAid-RC22", "R1key"
    elif rc21:
        media, release, tag = rc21_media, "KernAid-RC21", "O4key"
    elif rc20:
        media, release, tag = rc20_media, "KernAid-RC20", "O3key"
    elif rc19:
        media, release, tag = rc19_media, "KernAid-RC19", "N2key"
    elif rc18:
        media, release, tag = rc18_media, "KernAid-RC18", "M2key"
    else:
        media, release, tag = rc17_media, "KernAid-RC17", "L3key"
    lab = media.LAB
    expected = RC23_LAB if rc23 else Path("D:/ailab") / (release + "-Lab")
    require(lab == expected, "unexpected lab directory")
    check_regular(lab, folder=True)
    master = lab / tag / media.KEYLESS
    if not master.exists():
        bundle = RC23_RELEASE if rc23 else lab.parent / release
        master = bundle / "Senza-chiave" / media.KEYLESS
    check_regular(master)
    for folder in (lab / "tmp", lab / "Prove"):
        folder.mkdir(exist_ok=True)
        check_regular(folder, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(lab / "tmp")
    require(all(digest(x) == PINS[x] for x in (QEMU, IMG)), "unexpected lab tools")
    media.audit(master, pin, False)
    work = lab / "Prove" / f"{tag}-endurance-{attempt}"
    work.mkdir()
    check_regular(work, folder=True)
    usb = work / "removable.qcow2"
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
          usb.name, str(USB_BYTES)], work)
    check_regular(usb)
    overlay_pin = digest(usb)
    info = json.loads(tool([IMG, "info", "-f", "qcow2", "--output=json", usb], work))
    require(info["virtual-size"] == USB_BYTES and info["format"] == "qcow2"
            and info["backing-filename-format"] == "raw"
            and Path(info["full-backing-filename"]).samefile(master), "wrong USB parent")
    args = ["-no-user-config", "-machine", "pc,i8042=off", "-m", str(RAM_MIB),
            "-vga", "std", "-nic", "none", "-serial", "file:serial.log",
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
            "-device", "usb-kbd"]
    (work / "serial.log").touch(exist_ok=False)
    try:
        with guest(work, args, 860) as monitor:
            try:
                isolated(monitor)
                require(monitor.command("query-memory-size-summary")["base-memory"] == RAM_MIB << 20,
                        "unexpected VM memory")
                proof = exercise(monitor)
            except Exception:
                if monitor.process.poll() is None:
                    monitor.deadline = time.monotonic() + 8
                    try:
                        screenshot(monitor, "failure")
                    except Exception:
                        # During BIOS POST the framebuffer can be smaller
                        # than the UI minimum. Preserve the original failure.
                        pass
                raise
    finally:
        require(digest(master) == pin and digest(usb) == overlay_pin, "USB or read-only overlay changed")
    result = dict(build=tag, attempt=attempt, usb_sha256=pin, overlay_sha256=overlay_pin,
                  step="endurance", guest_ram_mib=RAM_MIB, exercise=proof)
    with (work / "result.json").open("x", encoding="ascii") as f:
        json.dump(result, f, indent=2)
    print("RESCUE ENDURANCE PASS", json.dumps(result))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--attempt", type=int, default=1)
    cli.add_argument("--large", action="store_true", help="6.25 GiB VM, require a sample larger than 4 GiB")
    version = cli.add_mutually_exclusive_group()
    version.add_argument("--rc18", action="store_true")
    version.add_argument("--rc19", action="store_true")
    version.add_argument("--rc20", action="store_true")
    version.add_argument("--rc21", action="store_true")
    version.add_argument("--rc22", action="store_true")
    version.add_argument("--rc23", action="store_true")
    cfg = cli.parse_args()
    if cfg.large:
        RAM_MIB = 6400
    run(cfg.sha256.lower(), cfg.attempt, rc18=cfg.rc18, rc19=cfg.rc19, rc20=cfg.rc20, rc21=cfg.rc21, rc22=cfg.rc22, rc23=cfg.rc23)
