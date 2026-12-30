#!/usr/bin/env python3
"""RC7 USB tests on throwaway copies in the Windows lab.

--case boot uses F3, a local read, GemRouter and a verified link-down
transition before the local T/S plan. --case boot-offline starts with no NIC.
For --case boot-rollback pass the successful first trial's fixture.img.
No attached VM, host disk or mounted Windows partition is ever opened.
The ESP test image contains a lab BCD. Do not copy it to a distribution.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from struct import pack, unpack_from
import subprocess
import sys
import time

import rc6_trial as base
import rc7_parent as layout
import smoke
from usb import ordinary, require

GPT = layout.OUT / "gpt.img"
PRISTINE = "c2f17dea822010cc4a4349710c19ed19b74a296db7837b2fbcd11a7bdc98e5f1"
NTFS = "4c0a4e6ea7f2c2a0d44dd326159956fa8eea5479a7bb6aae4518508c96aeb328"
LOADER = b"BOOTMGFWEFI"
SAVED = b"KA-TEST SAV"
ROW = 8_347_776
MS = (b"EFI        ", b"MICROS~1   ", b"BOOT       ")
STORE = MS + (b"KA-RC7     ",)
START = layout.START * 512
END = (layout.END + 1) * 512
LIVE = {"boot", "repair-live"}
BOOT = {"boot", "boot-offline", "boot-rollback", "boot-refuse", "boot-cancel"}
WRITES = {"repair", "repair-live", "rollback", "boot", "boot-offline", "boot-rollback"}
NETWORK = LIVE | {"advice", "update"}
CHAT = {**base.CHAT, "repair-live": "ripara windows update",
        **{case: "windows non parte" for case in BOOT}, "boot-rollback": "ripristina avvio windows"}


def directories(esp, path):
    """Independently identify the short-name entry, including directory chains."""
    bps, spc, reserved, fats = unpack_from("<HBHB", esp, 11)
    spf, start = unpack_from("<I4xI", esp, 36)
    require((bps, spc, reserved, fats, spf, start) == (512, 8, 6926, 2, 633, 2),
            "unexpected FAT32 geometry")
    data = (reserved + fats * spf) * bps
    fat = reserved * bps
    length = spf * bps
    require(esp[fat:fat+length] == esp[fat+length:fat+2*length], "FAT copies differ")
    cluster = bps * spc

    def entries(index):
        seen = set()
        result = {}
        while index < 0x0ffffff8:
            at = data + (index - 2) * cluster
            require(2 <= index and at + cluster <= len(esp) and index not in seen and len(seen) < 128,
                    "invalid directory cluster")
            seen.add(index)
            for pos in range(at, at + cluster, 32):
                row = esp[pos:pos+32]
                if not row[0]:
                    return result
                if row[0] == 0xe5 or row[11] & 8:
                    continue
                name = bytes(row[:11])
                require(name not in result, "duplicate directory member")
                result[name] = pos
            index = unpack_from("<I", esp, fat + 4*index)[0] & 0x0fffffff
        return result

    current = entries(start)
    for name in path:
        pos = current.get(name)
        require(pos is not None and esp[pos+11] & 16, "directory missing")
        index = (unpack_from("<H", esp, pos+20)[0] << 16) | unpack_from("<H", esp, pos+26)[0]
        current = entries(index)
    return current


def invariant(esp):
    require(sha256(layout.efi_file(esp, MS + (b"BCD        ",))).hexdigest() == layout.BCD_SHA,
            "BCD changed")
    fallback = layout.efi_file(esp, (b"EFI        ", b"BOOT       ", b"BOOTX64 EFI"))
    require(sha256(fallback).hexdigest() == layout.BOOT_SHA, "fallback changed")
    return fallback


def pristine():
    path = ordinary(GPT)
    require(path.stat().st_size == layout.CAPACITY, "unexpected isolated GPT size")
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == PRISTINE, "unexpected GPT fixture hash")
    return raw


def fault_image(raw):
    """RAM only. Replace the short name at one pinned and independently resolved offset."""
    require(sha256(raw).hexdigest() == PRISTINE, "refuse any other input")
    image = bytearray(raw)
    esp = memoryview(image)[START:END]
    require(sha256(esp).hexdigest() == layout.ESP_SHA, "ESP mismatch")
    fallback = invariant(esp)
    before = directories(esp, MS)
    require(LOADER in before and SAVED not in before and STORE[-1] not in before and
            START + before[LOADER] == ROW and image[ROW-21] != 15 and image[ROW+11] == 32,
            "ambiguous boot entry")
    require(layout.efi_file(esp, MS + (LOADER,)) == fallback, "loader not as expected")
    image[ROW:ROW+11] = SAVED
    after = directories(esp, MS)
    require(LOADER not in after and START + after[SAVED] == ROW and
            layout.efi_file(esp, MS + (SAVED,)) == fallback, "fault not established")
    require(memoryview(image)[:ROW] == memoryview(raw)[:ROW]
            and memoryview(image)[ROW+11:] == memoryview(raw)[ROW+11:],
            "fault modified bytes outside the short name")
    return image


def readback(raw, original, undo=False):
    require(len(raw) == layout.CAPACITY and raw[:START] == original[:START]
            and raw[END:] == original[END:], "partition geometry changed")
    esp = memoryview(raw)[START:END]
    fallback = invariant(esp)
    main = directories(esp, MS)
    backup = directories(esp, STORE)
    require(SAVED in main and layout.efi_file(esp, MS + (SAVED,)) == fallback,
            "saved lab original was changed")
    require((LOADER in main) == (not undo) and (b"READY   BIN" in backup) == undo,
            "unexpected restored loader placement")
    active = STORE + (b"READY   BIN",) if undo else MS + (LOADER,)
    require(layout.efi_file(esp, active) == fallback and
            layout.efi_file(esp, STORE + (b"BEFORE  BIN",)) == fallback,
            "restored loader or backup differs from signed lab loader")
    plan = layout.efi_file(esp, STORE + (b"PLAN    TXT",))
    journal = layout.efi_file(esp, STORE + (b"LOG     TXT",))
    stable = sha256(original[START:START+512] + pack("<QQ",len(raw),len(esp)) + b"2048\n").hexdigest()
    expected = ("KernAid.windows.boot.v1\nkind=esp\n"
                f"volume={stable}\nprevious=absent\nreference={layout.BOOT_SHA}\nbytes=3087200\n").encode()
    require(plan == expected, "plan mismatch")
    require(journal == (b"AVUR" if undo else b"AV"), "unexpected recovery journal")
    return dict(plan_sha256=sha256(plan).hexdigest(), journal=journal.decode("ascii"),
                backup_matches=True, saved_file_unchanged=True, boot_sha256=layout.BOOT_SHA,
                bcd_sha256=layout.BCD_SHA, loader_present=not undo, ready_present=undo)


def stage_fault(fixture):
    # This file was created with exclusive create by smoke.stage in a fresh
    # test directory. Both the pristine image and its master stay untouched.
    raw = pristine()
    faulty = fault_image(raw)
    require(not fixture.samefile(GPT) and base.digest(fixture) == PRISTINE, "wrong local copy")
    with ordinary(fixture).open("r+b") as output:
        output.seek(ROW)
        require(output.read(11) == LOADER, "loader row mismatch")
        output.seek(ROW)
        require(output.write(SAVED) == 11, "short lab write")
        output.flush()
        os.fsync(output.fileno())
    fault_digest = sha256(faulty).hexdigest()
    require(base.digest(fixture) == fault_digest, "fault differs from the verified RAM copy")
    return fault_digest


def live_review(m, expected):
    serial = m.work / "serial.log"
    start = serial.stat().st_size
    m.key("g")
    m.wait_for("KERNAID_OFFLINE_ADVICE", start)
    base.screenshot(m, "question")
    m.key("ret")
    m.wait_for("KERNAID_AI_CONFIRM", start)
    base.screenshot(m, "preview")
    m.key("s")
    m.wait_for("KERNAID_AI_ANSWER_OK", start)
    events = base.complete_event(m, f"KERNAID_OFFLINE_CHAT_PLAN action={expected}", start)
    require(b"KERNAID_TOOL_PLAN source=gemrouter" in events and b"KERNAID_TOOL_DONE id=" in events
            and b"KERNAID_OFFLINE_START" not in events, "expected live observations only")
    base.screenshot(m, "advice")
    # Use the same QMP link control as the replug smoke test. Do not even
    # prepare a local plan until Rescue independently observes carrier loss.
    down = serial.stat().st_size
    m.command("set_link", name="lan", up=False)
    base.complete_event(m, "KERNAID_NET state=no-link", down)
    base.screenshot(m, "offline")
    network_stays_down(serial, down)
    require(base.writes(m) == 0, "write before offline planning")
    return down


def network_stays_down(serial, down):
    if down is None:
        return
    states = re.findall(rb"KERNAID_NET state=(\S+)", serial.read_bytes()[down:])
    require(b"no-link" in states and all(s == b"no-link" for s in states[states.index(b"no-link"):]),
            "guest link returned during local repair")


def exercise(m, args):
    case = args.case
    if case not in BOOT | {"repair-live"} and not (args.chat and case in ("repair", "cancel")):
        return base.exercise(m, args)
    esp = case in BOOT
    undo = case == "boot-rollback"
    refuse = case == "boot-refuse"
    cancel = case in ("boot-cancel", "cancel")
    initial = "ready" if case in LIVE else "no-device"
    action = ("boot-" if esp else "") + ("recovery" if undo else "plan")
    change = ("boot-" if esp else "") + ("undo" if undo else "apply")
    serial = m.work / "serial.log"
    firmware = "bios" if args.mode == "bios" else "uefi"
    ready = f"mode={firmware}" + (" secure=1" if args.mode == "secure" else "")
    m.wait_for("KERNAID_GUI_READY " + ready)
    m.wait_for("KERNAID_NET state=" + initial)
    base.screenshot(m, "dashboard")
    offset = serial.stat().st_size
    m.key("f3")
    m.wait_for("KERNAID_AI_PREVIEW", offset)
    m.type_line(CHAT[case])
    menu = base.complete_event(m, "KERNAID_OFFLINE_TARGETS count=", offset)
    require(re.search(rb"KERNAID_OFFLINE_TARGETS count=1\r?\n", menu)
            and b"KERNAID_AI_CONFIRM" not in menu, "expected one local volume")
    base.screenshot(m, "volumes")
    offset = serial.stat().st_size
    m.key("1")
    m.wait_for("KERNAID_OFFLINE_SELECTED index=0", offset)
    down = None
    if not undo:
        m.wait_for("KERNAID_OFFLINE_START action=inspect", offset)
        inspection = base.complete_event(m, "KERNAID_OFFLINE_REPORT action=inspect ", offset)
        require(b"action=inspect apply=0 undo=0" in inspection and b"KERNAID_OFFLINE_FAILED" not in inspection
                and b"KERNAID_OFFLINE_CONFIRM" not in inspection, "failed initial diagnosis")
        if esp:
            require(b"KERNAID_EFI_MOUNT write=0 code=0" in inspection, "ESP not checked read-only")
        if not refuse:
            m.wait_for(f"KERNAID_OFFLINE_NEXT action={action}", offset)
        base.screenshot(m, "diagnosis")
        if case in LIVE:
            down = live_review(m, action)
    else:
        base.screenshot(m, "windows")
    require(base.writes(m) == 0, "fixture changed during diagnosis")
    network_stays_down(serial, down)
    offset = serial.stat().st_size
    m.key("b" if undo else "t" if esp else "p")
    m.wait_for(f"KERNAID_OFFLINE_START action={action}", offset)
    report = base.complete_event(m, f"KERNAID_OFFLINE_REPORT action={action} ", offset)
    require(base.writes(m) == 0, "write before plan confirmation")
    if refuse:
        require(b"KERNAID_OFFLINE_PLAN_DISABLED" in report and b"apply=0 undo=0" in report,
                "no proof of disabled writer")
        m.key("s")
    else:
        expected = "apply=0 undo=1" if undo else "apply=1 undo=0"
        require(f"action={action} {expected}".encode() in report, "plan not verified")
        m.wait_for(f"KERNAID_OFFLINE_CONFIRM action={change}", offset)
        base.screenshot(m, "plan")
        # Always review to the end before confirming. The plan is still
        # inspected and bound to the exact disposable copy by the application.
        for _ in range(10):
            m.key("down")
        base.screenshot(m, "plan-end")
        require(base.writes(m) == 0, "write before single-use confirmation")
        network_stays_down(serial, down)
        offset = serial.stat().st_size
        if cancel:
            m.key("esc")
            time.sleep(0.5)
            m.key("s")
        else:
            m.key("s")
            m.wait_for(f"KERNAID_OFFLINE_START action={change}", offset)
            result = base.complete_event(m, f"KERNAID_OFFLINE_REPORT action={change} ", offset)
            marker = ("KERNAID_BOOT_" if esp else "KERNAID_OFFLINE_") + ("UNDO_OK" if undo else "APPLY_OK")
            require(marker.encode() in result, "unverified operation")
            if esp:
                require(b"KERNAID_EFI_MOUNT write=1 code=0" in result
                        and result.rfind(b"KERNAID_EFI_MOUNT write=0 code=0") >
                        result.index(b"KERNAID_EFI_MOUNT write=1 code=0"), "no read-only verification")
    base.screenshot(m, "result")
    changed = base.writes(m)
    require((changed > 0) == (case in WRITES), "unexpected writes")
    smoke.check_fallback(m, "KERNAID_CORE_READY " + ready, True)
    base.screenshot(m, "console")
    network_stays_down(serial, down)
    require(changed == base.writes(m), "write after handoff")
    log = serial.read_bytes()
    expected = ([] if undo else [b"inspect"]) + [action.encode()]
    if case in WRITES:
        expected.append(change.encode())
    require(re.findall(rb"KERNAID_OFFLINE_START action=([^\s]+)", log) == expected,
            "unexpected operation sequence")
    require(log.count(b"KERNAID_AI_ANSWER_OK") == int(case in LIVE)
            and log.count(b"KERNAID_AI_CONFIRM") == int(case in LIVE), "unexpected remote activity")
    return dict(local_chat=CHAT[case], verified_reply=case in LIVE, saw_link_down=down is not None,
                cancelled=cancel, write_bytes=changed)


def boot(args, work):
    options = argparse.Namespace(**vars(args))
    if args.case in LIVE:
        # Only the two hash-pinned lab images are accepted by run().
        options.case = "advice"
    cmd = base.command(options, work)
    (work / "serial.log").touch(exist_ok=False)
    with (work / "qemu.log").open("xb") as err, subprocess.Popen(
        cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=err, creationflags=base.HIDDEN
    ) as guest:
        monitor = None
        try:
            monitor = smoke.Monitor(guest, work, time.monotonic() + args.timeout)
            base.verify_drives(monitor, work / "fixture.img")
            observed = exercise(monitor, args)
            monitor.command("quit")
            require(guest.wait(timeout=10) == 0, "guest did not exit cleanly")
            return observed
        except Exception:
            if monitor is not None and guest.poll() is None:
                monitor.deadline = time.monotonic() + 5
                try:
                    monitor.screenshot(work, "failure")
                except Exception:
                    pass
            raise
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait(timeout=10)


def damage(medium, master):
    from usb import ISO_SIZE
    from usb_single import LAYOUT

    require(master.name == "KernAid-USB-RC7-P91-x64.img" and not medium.samefile(master),
            "fault injection requires the temporary keyless image copy")
    with ordinary(medium).open("r+b") as output:
        data = ISO_SIZE + LAYOUT.data * 512
        for cluster in range(1, 29998):
            output.seek(data + cluster * LAYOUT.cluster)
            if output.read(12) in (b"KA-RC6-TOOLS", b"KA-RC7-TOOLS"):
                break
        else:
            raise ValueError("missing auxiliary tools")
        output.seek(data + cluster * LAYOUT.cluster + 512 + 1024)
        byte = output.read(1)[0]
        output.seek(-1, 1)
        output.write(bytes([byte ^ 1]))
    return base.digest(medium)


def run(args):
    require(os.name == "nt", "Windows lab only")
    for p in (args.iso, args.fixture):
        require(ordinary(p).is_relative_to(base.LAB) and p.suffix.lower() == ".img",
                "supply raw .img files under the lab")
    require(args.iso != args.fixture and args.iso.stat().st_size == 1 << 30,
            "expected the RC7 dual USB and a distinct raw fixture")
    require(ordinary(args.work.parent, directory=True).is_relative_to(base.LAB)
            and re.fullmatch(r"[a-zA-Z0-9._-]{1,80}", args.work.name)
            and not os.path.lexists(args.work), "choose a fresh lab work directory")
    case = args.case
    if case in BOOT and case != "boot-rollback":
        require(ordinary(args.fixture) == GPT and base.digest(args.fixture) == PRISTINE,
                "only the pinned isolated GPT input is allowed")
    if case in NETWORK - BOOT:
        require(base.digest(args.fixture) == NTFS, "unapproved network fixture")
    args.work.mkdir()
    work = ordinary(args.work, directory=True)
    medium, fixture = work / "rescue.iso", work / "fixture.img"
    started = time.monotonic()
    master = smoke.stage(args.iso, medium)
    source = smoke.stage(args.fixture, fixture)
    staged = master
    before = source
    try:
        if case in BOOT:
            require(fixture.stat().st_size == layout.CAPACITY, "expected ESP-only disk")
            if case == "boot-rollback":
                receipt = ordinary(args.fixture.with_name("receipt.json"))
                require(receipt.stat().st_size < 4096 and args.fixture.name == "fixture.img",
                        "expected previous repair receipt")
                proof = json.loads(receipt.read_text(encoding="utf-8"))
                require(proof["case"] in ("boot", "boot-offline") and proof["usb"] == master
                        and proof["after"] == source and proof["pristine"] == PRISTINE
                        and proof["journal"] == "AV", "invalid previous repair chain")
                readback(fixture.read_bytes(), pristine())
            else:
                require(source == PRISTINE, "changed GPT input")
                before = stage_fault(fixture)
                require(before == "758523534b43e6a3d1a817787b6cb66c909700c284f164beb715f2f015510ec7",
                        "unexpected staged fault")
        if case in NETWORK - BOOT:
            require(source == NTFS, "changed network fixture")
        if case == "damaged":
            staged = damage(medium, args.iso)
            require(master != staged, "failed to damage the disposable copy")
        observed = boot(args, work)
        if staged != master:
            observed["damaged_copy_sha256"] = staged
        final = base.digest(fixture)
        require((before != final) == (case in WRITES), "unexpected fixture change")
        if case in BOOT:
            observed["pristine"] = PRISTINE
            if case in WRITES:
                observed.update(readback(fixture.read_bytes(), pristine(), case == "boot-rollback"))
        result = dict(case=case, mode=args.mode, seconds=round(time.monotonic()-started, 1),
                      usb=master, before=before, after=final, **observed)
    finally:
        require(base.digest(args.iso) == master and base.digest(args.fixture) == source,
                "source changed during run")
        require(base.digest(medium) == staged, "read-only USB copy modified")
        overlay = work / "removable.qcow2"
        if overlay.exists():
            ordinary(overlay).unlink()
        ordinary(medium).unlink()
    with (work / "receipt.json").open("x", encoding="utf-8") as file:
        json.dump(result, file, indent=2)
    print("PASS", json.dumps(result), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--iso", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--qemu", required=True, type=Path)
    parser.add_argument("--mode", required=True, choices=["bios", "uefi", "secure"])
    parser.add_argument("--ovmf-dir", type=Path)
    parser.add_argument("--case", required=True, choices=sorted(BOOT | LIVE | set(base.CASES)))
    parser.add_argument("--chat", action="store_true", help="enter from chat for hosts repair tests")
    parser.add_argument("--timeout", type=int, default=390)
    args = parser.parse_args()
    if args.chat and args.case not in CHAT:
        parser.error("this trial has no chat prompt")
    if args.mode != "bios" and not args.ovmf_dir:
        parser.error("--ovmf-dir is required for UEFI and Secure Boot")
    if not 30 <= args.timeout <= 1800:
        parser.error("timeout outside safe range")
    run(args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL {error}")
