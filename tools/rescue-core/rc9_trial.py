"""Two Windows service trials on independent reduced NTFS copies, QEMU UEFI only.

Example: rc9_trial.py --build C3 --sha256 <verified-private-USB-digest>
Runs both passes by default. A fresh --attempt is required to repeat.
Choose --service WSearch for the isolated Windows Search fault, or
--service Both for Spooler, WSearch, undo WSearch and finally undo Spooler.
For Both, --stage repair runs the first two passes and --stage undo the last two.
The chat diagnosis has a virtual NIC. The local plan starts only after
verified carrier loss. A separate VM without a NIC exercises undo.
"""
import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
import re
import time

from PIL import Image, ImageChops

from rc7_trial import base, live_review, network_stays_down
from rc8_win10_boot import CODE, VARS, QEMU, IMG, PINS, firmware, digest, guest, tool
from rc9_fixture import ROOT, SERVICES, check_regular, location, require, readback, verify
from rescue_paths import AILAB

CHAT = "ripara servizio di stampa"
UNDO = "annulla riparazione servizio di stampa"
MEDIA = "KernAid-USB-PRIVATE-RC9-P91-x64.img"
LINK_CHAT = {
    "ethernet": ("ripara scheda ethernet di windows", "annulla riparazione scheda ethernet"),
    "proxy": ("ripara proxy winhttp di windows update", "annulla riparazione proxy winhttp"),
}


def screenshot(m, name):
    time.sleep(0.55)
    with Image.open(BytesIO(m.screenshot(None, name))) as frame:
        require(frame.width >= 800 and frame.height >= 540, "unexpected framebuffer")
        with (m.work / (name + ".png")).open("xb") as stream:
            frame.save(stream, format="PNG")


def compact_captures(work):
    # The shared live-review helper uses native QEMU PPMs. Keep lossless PNGs.
    for name in ("question", "preview", "advice", "offline"):
        raw = work / (name + ".ppm")
        if not raw.is_file():
            continue
        check_regular(raw)
        png = raw.with_suffix(".png")
        with Image.open(raw) as frame:
            with png.open("xb") as out:
                frame.save(out, format="PNG")
            with Image.open(png) as final:
                require(frame.size == final.size and ImageChops.difference(frame, final).getbbox() is None,
                        "screenshot changed during conversion")
        raw.unlink()


def command_for(service, undo):
    if service in LINK_CHAT:
        return LINK_CHAT[service][1 if undo else 0]
    if service == "WSearch":
        return ("annulla riparazione servizio di ricerca" if undo else "ripara servizio di ricerca")
    require(service == "Spooler", "expected a single requested service")
    return UNDO if undo else CHAT


def exercise(m, undo, service="Spooler", *, installed=False):
    serial = m.work / "serial.log"
    command = command_for(service, undo)
    if service in LINK_CHAT:
        require(installed, "network work requires an installed Windows lab")
        prefix = service
    else:
        prefix = "search" if service == "WSearch" else "service"
    plan = prefix + ("-recovery" if undo else "-plan")
    action = prefix + ("-undo" if undo else "-apply")
    m.wait_for("KERNAID_GUI_READY mode=uefi")
    m.wait_for("KERNAID_NET state=" + ("no-device" if undo else "ready"))
    screenshot(m, "dashboard")
    offset = serial.stat().st_size
    m.key("f3")
    m.wait_for("KERNAID_AI_PREVIEW", offset)
    m.type_line(command)
    menu = base.complete_event(m, "KERNAID_OFFLINE_TARGETS count=", offset)
    choices = rb"KERNAID_OFFLINE_TARGETS count=3\r?\n" if installed else rb"KERNAID_OFFLINE_TARGETS count=1\r?\n"
    require(re.search(choices, menu)
            and b"KERNAID_AI_CONFIRM" not in menu and b"KERNAID_LOCAL_GUIDE" not in menu,
            "chat did not reach expected volume layout")
    screenshot(m, "volumes")
    offset = serial.stat().st_size
    m.key("2" if installed else "1")
    m.wait_for("KERNAID_OFFLINE_SELECTED index=" + ("1" if installed else "0"), offset)
    down = None
    if not undo:
        report = base.complete_event(m, "KERNAID_OFFLINE_REPORT action=inspect ", offset)
        require(b"action=inspect apply=0 undo=0" in report and b"KERNAID_OFFLINE_INSPECT_OK" in report
                and b"KERNAID_NTFS_MOUNT write=0 code=0" in report and base.writes(m) == 0,
                "initial inspection must be read only")
        if installed:
            time.sleep(1)
            require(b"KERNAID_OFFLINE_NEXT action=" + plan.encode() in serial.read_bytes()[offset:],
                    "no eligible plan for the installed target")
        m.wait_for("KERNAID_OFFLINE_NEXT action=" + plan, offset)
        screenshot(m, "diagnosis")
        down = live_review(m, plan)
    else:
        screenshot(m, "selected")
    network_stays_down(serial, down)
    require(base.writes(m) == 0, "write before local planning")
    offset = serial.stat().st_size
    m.key("u" if undo else "p")
    m.wait_for("KERNAID_OFFLINE_START action=" + plan, offset)
    report = base.complete_event(m, "KERNAID_OFFLINE_REPORT action=" + plan + " ", offset)
    controls = "apply=0 undo=1" if undo else "apply=1 undo=0"
    require(f"action={plan} {controls}".encode() in report and b"KERNAID_OFFLINE_FAILED" not in report,
            "offline plan not verified")
    m.wait_for("KERNAID_OFFLINE_CONFIRM action=" + action, offset)
    screenshot(m, "plan")
    for _ in range(10):
        m.key("down")
    screenshot(m, "plan-end")
    network_stays_down(serial, down)
    before = serial.read_bytes()
    require(base.writes(m) == 0 and b"KERNAID_NTFS_MOUNT write=1" not in before
            and before.count(b"KERNAID_OFFLINE_CONFIRM action=") == 1, "premature local write")
    offset = len(before)
    m.key("s")
    m.wait_for("KERNAID_OFFLINE_START action=" + action, offset)
    report = base.complete_event(m, "KERNAID_OFFLINE_REPORT action=" + action + " ", offset)
    screenshot(m, "result")
    marker = ("KERNAID_" + prefix.upper() + ("_UNDO_OK" if undo else "_APPLY_OK")).encode()
    rw = b"KERNAID_NTFS_MOUNT write=1 code=0"
    ro = b"KERNAID_NTFS_MOUNT write=0 code=0"
    require(marker in report and report.count(rw) == 1 and report.rfind(ro) > report.index(rw)
            and b"KERNAID_OFFLINE_FAILED" not in report, "missing post-action read-only verification")
    network_stays_down(serial, down)
    writes = base.writes(m)
    log = serial.read_bytes()
    sequence = ([] if undo else [b"inspect"]) + [plan.encode(), action.encode()]
    require(re.findall(rb"KERNAID_OFFLINE_START action=(\S+)", log) == sequence and writes > 0
            and log.count(b"KERNAID_AI_ANSWER_OK") == log.count(b"KERNAID_AI_CONFIRM") == int(not undo),
            "unexpected operation sequence")
    if undo:
        require(b"KERNAID_NET state=ready" not in log and b"KERNAID_TOOL_PLAN source=gemrouter" not in log,
                "unexpected remote activity during undo")
    return dict(local_chat=command, gemrouter=not undo, no_virtual_nic=undo,
                saw_link_down=down is not None, written_bytes=writes,
                serial_sha256=sha256(log).hexdigest(),
                observations=[i.decode() for i in re.findall(rb"KERNAID_TOOL_DONE id=([a-z0-9_-]+)", log)])


def receipt(path):
    check_regular(path)
    require(path.stat().st_size <= 16384, "oversized service receipt")
    return json.loads(path.read_text("ascii"))


def sequence(service):
    """Each step consumes the immediately preceding disk, never a sibling."""
    if service == "Both":
        return [
            ("repair-spooler", "Spooler", False, "spooler-repaired"),
            ("repair-search", "WSearch", False, "repaired"),
            ("undo-search", "WSearch", True, "search-undone"),
            ("undo-spooler", "Spooler", True, "undone"),
        ]
    require(service in ("Spooler", "WSearch"), "unsupported service")
    return [("repair", service, False, "repaired"), ("undo", service, True, "undone")]


def compare_transition(service, selected, undo, before, after):
    """Check that the requested service alone changed and that prior stores survived."""
    for name in ("Spooler", "WSearch"):
        start, end = before["service"][name.lower()], after["service"][name.lower()]
        if name == selected:
            require((start, end) == ((2, 4) if undo else (4, 2)), "wrong target transition")
        else:
            require(start == end, "unrelated service changed")
    if service != "Both":
        if undo:
            require(before["plan_sha256"] == after["plan_sha256"], "undo changed the original plan")
        return
    old, new = before["journals"], after["journals"]
    require(set(new) == set(old) | {selected} and (selected in old) == undo,
            "refusing an existing or conflicting service transaction")
    for name, previous in old.items():
        expected = dict(previous)
        if name == selected:
            require(undo and previous["phases"] == "AV", "not an active repair")
            expected["phases"] = "AVUR"
        require(new[name] == expected, "prior service backup, plan or journal changed")
    if not undo:
        require(new[selected]["backup_sha256"] == before["system_sha256"],
                "second backup must belong to its own pre-change state")


def parent_state(job, service, index, build, pin, attempt):
    """Revalidate the whole chain before authorizing a second action or either undo."""
    disk = location(service) / "fixture.img"
    before = readback(disk, "fault", service)
    for folder, target, undo, state in sequence(service)[:index]:
        work = job / folder
        record = receipt(work / "result.json")
        exercise = record["exercise"]
        require(record["usb_sha256"] == pin and record["build"] == build and record["attempt"] == attempt
                and record["before"] == before and exercise["local_chat"] == command_for(target, undo)
                and exercise["gemrouter"] == (not undo) and exercise["saw_link_down"] == (not undo)
                and exercise["no_virtual_nic"] == undo and exercise["written_bytes"] > 0,
                "previous action does not belong to this trial")
        disk = work / "fixture.img"
        after = readback(disk, state, service)
        require(record["after"] == after, "parent changed since verification")
        compare_transition(service, target, undo, before, after)
        before = after
    return disk, before


def medium(build, keyless=False):
    """Reuse a released, digest-checked medium after build staging is removed."""
    require(re.fullmatch(r"[CD][1-9][0-9]?", build), "invalid build identity")
    name = MEDIA.replace("PRIVATE-", "") if keyless else MEDIA
    series = "KernAid-RC10" if build.startswith("D") else "KernAid-RC9"
    if build.startswith("D"):
        name = name.replace("RC9-", "RC10-")
    staging = AILAB / "KernAid-RC10-Lab" if build.startswith("D") else ROOT.parent
    candidate = staging / (build + ("key" if keyless else "")) / name
    if not candidate.exists():
        edition = "Senza-chiave" if keyless else "Laboratorio-PRIVATO"
        candidate = AILAB / series / edition / name
    check_regular(candidate)
    return candidate


def vm_pass(work, master, fixture, offline, run):
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
          "removable.qcow2", "128000000000"], work)
    network = ["-nic", "none"] if offline else [
        "-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan"]
    args = ["-m", "4096", "-machine", "q35,smm=on,i8042=off", *firmware(work),
            "-serial", "file:serial.log", *network,
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
            "-device", "usb-kbd", "-drive", "if=none,id=fixture,format=raw,file=fixture.img",
            "-device", "virtio-blk-pci,drive=fixture"]
    (work / "serial.log").touch(exist_ok=False)
    with guest(work, args, 240) as m:
        base.verify_drives(m, fixture)
        try:
            proof = run(m)
        except Exception:
            if m.process.poll() is None:
                m.deadline = time.monotonic() + 6
                screenshot(m, "failure")
            raise
    return proof


def refusal_trial(build, pin, attempt, reason):
    """Negative trials use the same keyboard, writable virtual disk and USB controller."""
    from rc9_fixture import BINARIES, archive
    require(re.fullmatch(r"[CD][1-9][0-9]?", build) and re.fullmatch(r"[a-f0-9]{64}", pin)
            and 1 <= attempt <= 99, "invalid build identity")
    require(all(digest(p) == PINS[p] for p in (CODE, VARS, QEMU, IMG)), "unexpected lab tools")
    keyless = reason == "keyless"
    master = medium(build, keyless)
    require(digest(master) == pin, "USB hash mismatch")
    baseline = location("Both") / "fixture.img"
    before = readback(baseline, "fault", "Both")
    out = AILAB / "KernAid-RC10-Lab" / "Prove" if build.startswith("D") else ROOT
    check_regular(out, folder=True)
    work = out / f"{build}-{attempt}-refuse-{reason}"
    work.mkdir()
    check_regular(work, folder=True)
    fixture = work / "fixture.img"
    raw = verify(baseline, before["disk_sha256"])
    if reason == "binary":
        # Reproduce a file integrity error only on the unbootable NTFS test copy.
        exe = verify(ROOT / "spoolsv.exe", BINARIES["spoolsv.exe"][1])
        require(raw.count(exe) == 1, "service executable not contiguous")
        start = raw.index(exe)
        raw = raw[:start] + bytes(len(exe)) + raw[start+len(exe):]
    with fixture.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    expected = sha256(raw).hexdigest()
    require(digest(fixture) == expected, "copy mismatch")
    if reason == "binary":
        require(archive(fixture, r"Windows\System32\spoolsv.exe") == bytes(len(exe)),
                "wrong service fixture")
    command = "ripara servizio di stampa e servizio di ricerca" if reason == "ambiguous" else CHAT

    def refuse(m):
        m.wait_for("KERNAID_GUI_READY mode=uefi")
        m.wait_for("KERNAID_NET state=no-device")
        m.key("f3")
        m.wait_for("KERNAID_AI_PREVIEW")
        m.type_line(command)
        m.wait_for("KERNAID_OFFLINE_TARGETS count=1")
        m.key("1")
        m.wait_for("KERNAID_OFFLINE_REPORT action=inspect apply=0 undo=0")
        screenshot(m, "diagnosis")
        m.key("p")
        time.sleep(2)
        log = (work / "serial.log").read_bytes()
        if b"KERNAID_OFFLINE_START action=service-plan" in log:
            m.wait_for("KERNAID_OFFLINE_REPORT action=service-plan apply=0 undo=0")
        screenshot(m, "result")
        log = (work / "serial.log").read_bytes()
        require(b"KERNAID_OFFLINE_INSPECT_OK" in log and b"KERNAID_OFFLINE_NEXT" not in log
                and b"KERNAID_OFFLINE_CONFIRM" not in log and b"KERNAID_NTFS_MOUNT write=1" not in log
                and b"KERNAID_AI_CONFIRM" not in log and b"KERNAID_OFFLINE_FAILED" not in log
                and base.writes(m) == 0, "unexpected failed check, proposal or write")
        return {"chat": command, "reason": reason, "usb_sha256": pin,
                "written_bytes": 0, "fixture_sha256": expected, "confirmed": False}

    proof = vm_pass(work, master, fixture, True, refuse)
    require(digest(master) == pin and digest(fixture) == expected
            and digest(baseline) == before["disk_sha256"], "changed disk")
    with (work / "result.json").open("x", encoding="ascii") as f:
        json.dump(proof, f, indent=2)
    print("PASS", reason, json.dumps(proof))


def run_step(build, pin, attempt, service, index):
    require(re.fullmatch(r"[CD][1-9][0-9]?", build) and re.fullmatch(r"[a-f0-9]{64}", pin)
            and 1 <= attempt <= 99, "invalid build identity")
    master = medium(build)
    require(all(digest(p) == PINS[p] for p in (CODE, VARS, QEMU, IMG)), "unexpected lab tools")
    require(digest(master) == pin, "USB hash mismatch")
    root = location(service)
    check_regular(root, folder=True)
    job = root / f"{build}-{attempt}"
    folder, target, undo, state = sequence(service)[index]
    if index == 0:
        job.mkdir()
    check_regular(job, folder=True)
    work = job / folder
    require(not os.path.lexists(work), "attempt already used, refusing to reapply")
    baseline, before = parent_state(job, service, index, build, pin, attempt)
    if service == "Both":
        require((target in before["journals"]) == undo, "conflicting target journal")
        if undo:
            require(before["journals"][target]["phases"] == "AV", "target is not armed for undo")
        if index == 3:
            require(before["journals"]["WSearch"]["phases"] == "AVUR",
                    "restore the later Windows Search transaction first")
    work.mkdir()
    check_regular(work, folder=True)
    fixture = work / "fixture.img"
    with fixture.open("xb") as f:
        f.write(verify(baseline, before["disk_sha256"]))
        f.flush()
        os.fsync(f.fileno())
    require(digest(fixture) == before["disk_sha256"], "copy mismatch")
    proof = vm_pass(work, master, fixture, undo, lambda m: exercise(m, undo, target))
    compact_captures(work)
    require(digest(master) == pin and digest(baseline) == before["disk_sha256"], "changed parent")
    after = readback(fixture, state, service)
    compare_transition(service, target, undo, before, after)
    record = dict(build=build, usb_sha256=pin, attempt=attempt, exercise=proof, before=before, after=after)
    if service != "Spooler":
        record.update(profile=service, selected=target, step=index+1)
    with (work / "result.json").open("x", encoding="ascii") as f:
        json.dump(record, f, indent=2)
    print("PASS", work.name, json.dumps(record), flush=True)


def execute(build, pin, attempt, undo, service="Spooler"):
    for index, (_, _, rollback, _) in enumerate(sequence(service)):
        if rollback == undo:
            run_step(build, pin, attempt, service, index)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--build", required=True, help="e.g. C3 or D3")
    cli.add_argument("--sha256", required=True, help="SHA256 of the approved master")
    cli.add_argument("--attempt", type=int, default=1)
    cli.add_argument("--stage", choices=("both", "repair", "undo"), default="both")
    cli.add_argument("--service", choices=SERVICES, default="Spooler")
    cli.add_argument("--refuse", choices=("binary","ambiguous","keyless"))
    cfg = cli.parse_args()
    if cfg.refuse:
        refusal_trial(cfg.build, cfg.sha256.lower(), cfg.attempt, cfg.refuse)
        raise SystemExit(0)
    for rollback in (False, True):
        if cfg.stage in ("both", "undo" if rollback else "repair"):
            execute(cfg.build, cfg.sha256.lower(), cfg.attempt, rollback, cfg.service)
