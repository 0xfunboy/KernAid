"""Disposable WinPE 10 exercise under QEMU. Never attach a host volume or NIC.

The WinRE test in a fresh private lab uses rc8_win10_fetch.py --recovery,
rc8_win10_recovery.py and rc8_win10_disk.py --recovery. The separately
verified media files BCD, bootmgfw.efi and boot.sdi must be in ROOT.
Do not delete or overwrite a previous test. The two WIM images, their
compressed source and all the disk fixtures are strictly local to the lab.

Run this script with --recovery and "clean", then "inject", then "broken".
Use rc8_win10_trial.py --recovery --attempt 3 to repair the fault copy,
then this script with "repaired --recovery --trial 3 --attempt 3".
Use rc8_win10_trial.py --recovery --attempt 3 --undo on a further copy
and check with "undone --recovery --trial 3 --attempt 3".
"""
import argparse
from contextlib import contextmanager
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import time

from PIL import Image
import smoke
from rc8_win10_disk import (BCD, BCD_PIN, BAD_PIN, IMAGE, RECOVERY_IMAGE, ROOT, TOTAL,
                            digest, check_regular, require)

TOOLS = Path(r"D:\ailab\TestData\KernAid-0.2.0\Roadmap\P91-Evidence\USB-Tools\tools")
QEMU = TOOLS / "qemu/qemu-system-x86_64.exe"
IMG = QEMU.with_name("qemu-img.exe")
IO = QEMU.with_name("qemu-io.exe")
CODE = TOOLS / "usr/share/OVMF/OVMF_CODE_4M.fd"
VARS = CODE.with_name("OVMF_VARS_4M.fd")
PINS = {
    QEMU: "47d57a6072e0bb3bd98f87926eb129eb1736dfe818c67b3b81ef7ce4edd0b3cd",
    IMG: "9d930582d0d574bb106d89982c547688e10b8f356192d302cc3d0ae4e8674534",
    IO: "2b4bce81239a3982d3e274a1409251a8c67b26876ff07e5ce921017e2d42da9a",
    CODE: "624e06de18b4fa535e90db7160d00d3d07d206422b89999bf1e27d920264e4e0",
    VARS: "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e",
    IMAGE: "0049bfdfcd63123153d9e71f417414fb9e69152bf41ea3568ce43bd2e8154299",
    RECOVERY_IMAGE: "d743d1d909b900e262db3344b050357f4e5dc108d41dbfa58c413111bc976d63",
    BCD: BCD_PIN,
}
OFFSET = 2322432
USB_SHA = "1752dc3fa6b8cefec259dc74da65c506cf5810595cccdbdb85e0ecbb41f43e77"
USB = ROOT.parent / "B3/KernAid-USB-PRIVATE-RC8-P91-x64.img"
FAULT_PINS = {
    IMAGE: "60de245323c7d35b2d2618e6ee357ea663c16beaf58a5dae8f31295589bd427c",
    RECOVERY_IMAGE: "fec6d5798149141b4086012912363eca8a4aabd447da545c59d764432a059351",
}
RE_LAYOUT = "7d2d1840ce249dc4494e5dce989f5514046cec7c09e84edb781c19d529bc3e13"
RE_OPTIONS = "5c0e5f01646c2e13a7be4b1446dd1cd4859127a9ad6683747f455c20df2f942e"
BCD_ERROR = "3ba065122f7bbd87ac67538554826130331b6abc9e178d6212a4f44680cfa075"


def preflight(image):
    require(image in (IMAGE, RECOVERY_IMAGE), "unapproved lab image")
    check_regular(image.parent, folder=True)
    require(all(digest(path) == PINS[path] for path in (QEMU, IMG, IO, CODE, VARS, image, BCD)),
            "unapproved lab input")
    with image.open("rb") as f:
        f.seek(OFFSET)
        require(f.read(16384) == BCD.read_bytes(), "unexpected starting BCD")
    require(image.stat().st_size == TOTAL, "wrong disk size")


def tool(command, work):
    check_regular(work, folder=True)
    return sp.check_output(command, cwd=work, timeout=50, creationflags=sp.CREATE_NO_WINDOW)


def confirm_disk(disk, parent):
    check_regular(disk)
    info = json.loads(tool([IMG, "info", "-f", "qcow2", "--output=json", disk], disk.parent))
    require(info["virtual-size"] == TOTAL and Path(info["full-backing-filename"]) == parent
            and info["backing-filename-format"] == ("raw" if parent in (IMAGE, RECOVERY_IMAGE) else "qcow2")
            and info["format"] == "qcow2" and not info.get("encrypted"), "unexpected backing image")


def overlay(parent, disk):
    require(disk.is_relative_to(ROOT) and not os.path.lexists(disk), "use a fresh lab directory")
    check_regular(parent)
    kind = "raw" if parent in (IMAGE, RECOVERY_IMAGE) else "qcow2"
    # Keep a disposable BCD overlay portable with its adjacent immutable base.
    backing = parent.name if kind == "raw" and parent.parent == disk.parent else parent
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", kind, "-b", backing, disk], disk.parent)
    confirm_disk(disk, parent)


def read_bcd(disk, expected):
    work = disk.parent
    out = work / (disk.stem + "-" + expected[:8] + ".bcd")
    require(not os.path.lexists(out), "existing receipt")
    # This pinned QEMU version applies count before skip.
    tool([IMG, "dd", "-f", "qcow2", "bs=512", f"count={OFFSET//512+32}", f"skip={OFFSET//512}",
          "if=" + disk.name, "of=" + out.name], work)
    require(digest(out) == expected, "BCD failed readback")


def inject(image):
    root = image.parent
    fault = root / "fault.qcow2"
    overlay(image, fault)
    read_bcd(fault, BCD_PIN)
    with (root / "fault.bin").open("xb") as f:
        f.write(b"bad!")
    tool([IO, "-f", "qcow2", "-c", f"write -s fault.bin {OFFSET} 4", fault.name], root)
    read_bcd(fault, BAD_PIN)
    require(digest(image) == PINS[image], "the parent changed")
    print("fault overlay", digest(fault), flush=True)


@contextmanager
def guest(work, args, budget):
    check_regular(work, folder=True)
    with (work / "qemu.log").open("xb") as errors:
        process = sp.Popen([QEMU, "-accel", "tcg", "-cpu", "max", "-smp", "2",
                            "-display", "none", "-monitor", "none", "-qmp", "stdio",
                            "-no-reboot", "-boot", "strict=on", *args],
                           cwd=work, creationflags=sp.CREATE_NO_WINDOW,
                           stdin=sp.PIPE, stdout=sp.PIPE, stderr=errors)
        try:
            monitor = smoke.Monitor(process, work, time.monotonic() + budget)
            try:
                yield monitor
            finally:
                if process.poll() is None:
                    monitor.command("quit")
        finally:
            try:
                process.wait(timeout=8)
            except sp.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def firmware(work):
    shutil.copyfile(CODE, work / "code.fd")
    shutil.copyfile(VARS, work / "vars.fd")
    return ["-drive", "if=pflash,unit=0,format=raw,readonly=on,file=code.fd",
            "-drive", "if=pflash,unit=1,format=raw,file=vars.fd"]


def trial_dir(root, number):
    return root / ("rescue" if number == 1 else f"rescue-{number}")


def receipt(disk, parent, undo):
    confirm_disk(disk, parent)
    work = disk.parent
    result = work / "result.json"
    check_regular(result)
    require(result.stat().st_size <= 8192, "oversized receipt")
    record = json.loads(result.read_text("ascii"))
    trial = work.parent if undo else work
    require(trial == trial_dir(trial.parent, record["trial"]),
            "receipt does not identify this lab trial")
    require(record["usb_sha256"] == USB_SHA and record["overlay_sha256"] == digest(disk)
            and record["before"] == (BCD_PIN if undo else BAD_PIN)
            and record["after"] == (BAD_PIN if undo else BCD_PIN)
            and record["independent_fat"]["journal"] == ("AVUR" if undo else "AV")
            and record["gemrouter"] is (not undo)
            and record["parent_sha256"] == digest(parent), "unbound or wrong B3 trial receipt")
    boot = work / "removable.qcow2"
    check_regular(boot)
    info = json.loads(tool([IMG, "info", "-f", "qcow2", "--output=json", boot], work))
    require(Path(info["full-backing-filename"]) == USB
            and info["backing-filename-format"] == "raw", "wrong USB parent")


def provenance(image, case, trial):
    root = image.parent
    fault = root / "fault.qcow2"
    fixed = trial_dir(root, trial) / "fixture.qcow2"
    undo = fixed.parent / "undo/fixture.qcow2"
    layers = [image]
    if case != "clean":
        confirm_disk(fault, image)
        require(digest(fault) == FAULT_PINS[image], "unexpected fault overlay")
        layers.append(fault)
    if case in ("repaired", "undone"):
        receipt(fixed, fault, False)
        layers.append(fixed)
        if case == "undone":
            receipt(undo, fixed, True)
            layers.append(undo)
        from rc8_win10_read import inspect
        inspect(layers[-1], undo=case == "undone", image=image)
    return layers


def record_chain(image, case, attempt, trial):
    layers = provenance(image, case, trial)
    work = image.parent / f"{case}-{attempt}"
    boot = work / "boot.qcow2"
    confirm_disk(boot, layers[-1])
    layers.append(boot)
    record = dict(case=case, trial=trial if case in ("repaired", "undone") else None,
                  usb_sha256=USB_SHA if case in ("repaired", "undone") else None,
                  ancestors=[dict(file=str(p.relative_to(ROOT)), sha256=digest(p)) for p in layers])
    with (work / "chain.json").open("x", encoding="ascii") as f:
        json.dump(record, f, indent=2)


def observe(image, case, attempt, seconds, trial):
    root = image.parent
    parent = provenance(image, case, trial)[-1]
    work = root / f"{case}-{attempt}"
    work.mkdir()
    overlay(parent, work / "boot.qcow2")
    old_parent = digest(parent)
    args = ["-m", "2560", "-nic", "none", "-machine", "q35", *firmware(work),
            "-drive", "if=none,id=boot,format=qcow2,file=boot.qcow2",
            "-device", "ide-hd,drive=boot,bus=ide.0,bootindex=1"]
    with guest(work, args, seconds+30) as m:
        start = time.monotonic()
        disks = [i for i in m.command("query-block") if i["device"] == "boot"]
        require(len(disks) == 1 and disks[0]["inserted"]["image"]["virtual-size"] == TOTAL,
                "unexpected WinPE volume")
        last = None
        for elapsed in range(10, seconds+1, 10):
            time.sleep(max(0, start+elapsed-time.monotonic()))
            if m.process.poll() is not None:
                break
            frame = m.screenshot(None, "frame")
            current = sha256(frame).hexdigest()
            if current != last:
                with Image.open(BytesIO(frame)) as screen:
                    screen.save(work / f"{elapsed:03}.png")
                last = current
                print(case, elapsed, current[:12], flush=True)
            if image == RECOVERY_IMAGE and case in ("clean", "repaired") and current == RE_LAYOUT:
                # This exact framebuffer is Windows RE's keyboard page with
                # Italian highlighted. Never interact with unknown prompts.
                require(sha256(m.screenshot(None, "verify")).hexdigest() == RE_LAYOUT,
                        "WinRE keyboard prompt changed")
                m.key("ret")
                time.sleep(6)
                options_frame = m.screenshot(None, "options")
                with Image.open(BytesIO(options_frame)) as options:
                    options.save(work / "options.png")
                require(sha256(options_frame).hexdigest() == RE_OPTIONS,
                        "WinRE did not display the expected recovery options")
                break
            if case in ("broken", "undone") and current == BCD_ERROR:
                break
            if (work / "observed").is_file():
                break
    require(digest(parent) == old_parent and digest(image) == PINS[image], "parent changed")
    record_chain(image, case, attempt, trial)
    if image == RECOVERY_IMAGE:
        expected = RE_LAYOUT if case in ("clean", "repaired") else BCD_ERROR
        require(last == expected, "missing expected WinRE framebuffer")
        print("Matched reference framebuffer", expected)
    print("Inspect the PNGs for WinPE or BCD error. No pass inferred from elapsed time.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("case", choices=["clean", "inject", "broken", "repaired", "undone"])
    parser.add_argument("--recovery", action="store_true")
    parser.add_argument("--trial", type=int, choices=range(1, 9), default=1)
    parser.add_argument("--attempt", type=int, choices=range(1, 11), default=1)
    parser.add_argument("--seconds", type=int, choices=range(20, 481, 10), default=180)
    cfg = parser.parse_args()
    disk = RECOVERY_IMAGE if cfg.recovery else IMAGE
    preflight(disk)
    if cfg.case == "inject":
        inject(disk)
    else:
        observe(disk, cfg.case, cfg.attempt, cfg.seconds, cfg.trial)
