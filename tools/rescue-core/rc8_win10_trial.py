"""Live read-only GemRouter review, then isolated local BCD transaction on a QCOW2 copy."""
import argparse
import json
import re
from io import BytesIO

from PIL import Image
from rc7_trial import base, live_review, network_stays_down
from rc8_win10_boot import (
    BCD_PIN, BAD_PIN, IMAGE, RECOVERY_IMAGE, TOTAL, IMG, PINS, require, digest, tool, trial_dir,
    preflight, confirm_disk, overlay, guest, firmware, receipt, USB_SHA, USB, FAULT_PINS,
)
from rc8_win10_read import inspect



def frame(m, name):
    with Image.open(BytesIO(m.screenshot(None, name))) as image:
        image.save(m.work / (name + ".png"))


def exercise(m):
    serial = m.work / "serial.log"
    m.wait_for("KERNAID_GUI_READY mode=uefi")
    m.wait_for("KERNAID_NET state=ready")
    frame(m, "dashboard")
    offset = serial.stat().st_size
    m.key("f3")
    m.wait_for("KERNAID_AI_PREVIEW", offset)
    m.type_line("ripara bcd")
    menu = base.complete_event(m, "KERNAID_OFFLINE_TARGETS count=", offset)
    require(re.search(rb"KERNAID_OFFLINE_TARGETS count=1\r?\n", menu)
            and b"KERNAID_AI_CONFIRM" not in menu, "expected exactly one EFI volume")
    frame(m, "volumes")
    offset = serial.stat().st_size
    m.key("1")
    m.wait_for("KERNAID_OFFLINE_SELECTED index=0", offset)
    report = base.complete_event(m, "KERNAID_OFFLINE_REPORT action=inspect ", offset)
    require(b"action=inspect apply=0 undo=0" in report and b"KERNAID_BCD_INSPECT_OK" in report
            and b"KERNAID_EFI_MOUNT write=0 code=0" in report and base.writes(m) == 0,
            "expected BCD inspection in read-only mode")
    m.wait_for("KERNAID_OFFLINE_NEXT action=boot-plan", offset)
    frame(m, "diagnosis")
    down = live_review(m, "boot-plan")
    offset = serial.stat().st_size
    m.key("t")
    plan = base.complete_event(m, "KERNAID_OFFLINE_REPORT action=boot-plan ", offset)
    require(b"action=boot-plan apply=1 undo=0" in plan, "expected validated plan")
    m.wait_for("KERNAID_OFFLINE_CONFIRM action=boot-apply", offset)
    frame(m, "plan")
    for _ in range(10):
        m.key("down")
    frame(m, "plan-end")
    network_stays_down(serial, down)
    require(base.writes(m) == 0, "write before approval")
    offset = serial.stat().st_size
    m.key("s")
    result = base.complete_event(m, "KERNAID_OFFLINE_REPORT action=boot-apply ", offset)
    frame(m, "result")
    require(b"KERNAID_BCD_APPLY_OK" in result and b"KERNAID_EFI_MOUNT write=1 code=0" in result
            and result.rfind(b"KERNAID_EFI_MOUNT write=0 code=0") >
            result.index(b"KERNAID_EFI_MOUNT write=1 code=0"), "missing post-repair verification")
    network_stays_down(serial, down)
    log = serial.read_bytes()
    require(re.findall(rb"KERNAID_OFFLINE_START action=(\S+)", log) == [b"inspect", b"boot-plan", b"boot-apply"]
            and log.count(b"KERNAID_AI_ANSWER_OK") == log.count(b"KERNAID_AI_CONFIRM") == 1
            and base.writes(m) > 0, "unexpected tool sequence")
    return dict(chat="ripara bcd", gemrouter=True, offline_before_plan=True,
                fixture_writes=base.writes(m))


def rollback(m):
    serial = m.work / "serial.log"
    m.wait_for("KERNAID_GUI_READY mode=uefi")
    m.wait_for("KERNAID_NET state=no-device")
    m.key("f3")
    m.wait_for("KERNAID_AI_PREVIEW")
    m.type_line("ripristina il bcd dal backup")
    menu = base.complete_event(m, "KERNAID_OFFLINE_TARGETS count=", 0)
    require(re.search(rb"KERNAID_OFFLINE_TARGETS count=1\r?\n", menu)
            and b"KERNAID_AI_CONFIRM" not in menu, "expected exactly one EFI volume")
    m.key("1")
    m.wait_for("KERNAID_OFFLINE_SELECTED index=0")
    frame(m, "selected")
    offset = serial.stat().st_size
    m.key("b")
    plan = base.complete_event(m, "KERNAID_OFFLINE_REPORT action=boot-recovery ", offset)
    require(b"action=boot-recovery apply=0 undo=1" in plan, "expected verified backup")
    m.wait_for("KERNAID_OFFLINE_CONFIRM action=boot-undo", offset)
    frame(m, "plan")
    for _ in range(10):
        m.key("down")
    frame(m, "plan-end")
    require(base.writes(m) == 0, "write before approval")
    offset = serial.stat().st_size
    m.key("s")
    result = base.complete_event(m, "KERNAID_OFFLINE_REPORT action=boot-undo ", offset)
    frame(m, "result")
    require(b"KERNAID_BCD_UNDO_OK" in result and b"KERNAID_EFI_MOUNT write=1 code=0" in result
            and result.rfind(b"KERNAID_EFI_MOUNT write=0 code=0") >
            result.index(b"KERNAID_EFI_MOUNT write=1 code=0"), "missing post-rollback verification")
    log = serial.read_bytes()
    require(re.findall(rb"KERNAID_OFFLINE_START action=(\S+)", log) == [b"boot-recovery", b"boot-undo"]
            and b"KERNAID_AI_CONFIRM" not in log and b"KERNAID_NET state=ready" not in log
            and base.writes(m) > 0, "unexpected tool sequence")
    return dict(chat="ripristina il bcd dal backup", gemrouter=False, no_nic=True,
                fixture_writes=base.writes(m))


def rescue(image, attempt, undo):
    preflight(image)
    fault = image.parent / "fault.qcow2"
    test = trial_dir(image.parent, attempt)
    work = test / "undo" if undo else test
    fixture = work / "fixture.qcow2"
    require(digest(USB) == USB_SHA and digest(fault) == FAULT_PINS[image], "unverified input")
    confirm_disk(fault, image)
    parent = test / "fixture.qcow2" if undo else fault
    if undo:
        receipt(parent, fault, False)
        inspect(parent, image=image)
    prior = digest(parent)
    work.mkdir()
    overlay(parent, fixture)
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", USB,
          "removable.qcow2", "128000000000"], work)
    network = ["-nic", "none"] if undo else ["-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan"]
    args = ["-m", "4096", "-machine", "q35,smm=on,i8042=off", *firmware(work),
            "-serial", "file:serial.log", *network,
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,bootindex=1,removable=on",
            "-device", "usb-kbd", "-drive", "if=none,id=fixture,format=qcow2,file=fixture.qcow2",
            "-device", "virtio-blk-pci,drive=fixture"]
    (work / "serial.log").touch(exist_ok=False)
    with guest(work, args, 220) as m:
        disks = {i["device"]: i for i in m.command("query-block")}
        require(disks["boot"]["removable"] and disks["boot"]["inserted"]["ro"]
                and disks["boot"]["inserted"]["image"]["virtual-size"] == 128000000000
                and disks["fixture"]["inserted"]["image"]["virtual-size"] == TOTAL
                and not disks["fixture"]["inserted"]["ro"], "wrong QEMU targets")
        try:
            proof = rollback(m) if undo else exercise(m)
        except Exception:
            frame(m, "failure")
            raise
    require(digest(USB) == USB_SHA and digest(fault) == FAULT_PINS[image]
            and digest(parent) == prior and digest(image) == PINS[image], "parent changed")
    proof["independent_fat"] = inspect(fixture, undo, image)
    proof.update(usb_sha256=USB_SHA, before=BCD_PIN if undo else BAD_PIN,
                 after=BAD_PIN if undo else BCD_PIN, overlay_sha256=digest(fixture),
                 trial=attempt, parent_sha256=prior, source_sha256=PINS[image])
    with (work / "result.json").open("x", encoding="ascii") as f:
        json.dump(proof, f, indent=2)
    print(proof)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--attempt", type=int, choices=range(1, 9), default=1)
    parser.add_argument("--recovery", action="store_true")
    parser.add_argument("--undo", action="store_true")
    cfg = parser.parse_args()
    rescue(RECOVERY_IMAGE if cfg.recovery else IMAGE, cfg.attempt, cfg.undo)
