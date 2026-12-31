"""Observe one headless UEFI boot of the repaired RC23 Windows 11 copy.

python -B rc23_boot.py --series-sha256 HEX --attempt 1 --timeout 300

The only writable disk is a new private overlay. QMP captures the screen
without sending any input. A STOP file in Prove/boot-N ends observation
early. Keep all captures private and review them manually. A clean process
exit, changing screens or a successful controller run do not establish that
Windows reached sign-in or that any service works.
"""
import argparse
from contextlib import contextmanager
from hashlib import file_digest, sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

import rc20_bench as bench

LAB = bench.RC23
PROOFS = LAB / "Prove"
SERIES = PROOFS / "series.json"
PARENT = LAB / "Work.vhdx"
SIZE = 100 << 30


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def pin(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) and value != "0" * 64


def series_digest(expected, storage):
    """Bind the final Windows image to the audited R2 series, not a path in a receipt."""
    import rc22_evidence as evidence
    storage.regular(SERIES)
    with SERIES.open("rb") as stream:
        raw = stream.read((2 << 20) + 1)
    require(0 < len(raw) <= 2 << 20 and sha256(raw).hexdigest() == expected, "wrong series digest")
    report = json.loads(raw, object_pairs_hook=evidence.check.unique)
    media = bench.RC23_BUILDS["R2"]
    require(pin(media) and report["media_trial"]["usb_sha256"] == media
            and evidence.same(report["media_trial"], evidence.qualify_media(report, media)),
            "expected fully qualified RC23 R2 series")
    final = report["passes"][-1]
    require(report["pending"] is report["pending_side"] is report["pending_sectors"] is None
            and final["pending"] is final["pending_action"] is None and final["power_cut"] is False
            and final["restored"] is report["verified_rollback"] is False
            and pin(report["final_sha256"]) and report["final_sha256"] == final["after"],
            "series does not end at a completed repair")
    return report["final_sha256"]


@contextmanager
def parent_reader(storage):
    """Keep FILE_SHARE_READ only across overlay creation, observation and both hashes."""
    import ctypes as c
    import msvcrt
    require(storage.LAB == LAB and storage.ALLOWED == (PARENT.name,), "wrong VHDX allowlist")
    storage.regular(PARENT)
    word, ptr = storage.U32, storage.P
    create = storage.win(storage.kernel, "CreateFileW", ptr, storage.TEXT, word, word, ptr, word, word, ptr)
    # GENERIC_READ, FILE_SHARE_READ (no write/delete), OPEN_EXISTING, OPEN_REPARSE_POINT.
    handle = create(str(PARENT), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == ptr(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        storage.win(storage.kernel, "CloseHandle", c.c_int, ptr)(handle)
        raise
    with os.fdopen(fd, "rb") as stream:
        storage.regular(PARENT)
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and os.path.samestat(st, PARENT.stat())
                and 8 << 30 < st.st_size < SIZE, "unexpected VHDX file identity")
        yield stream
        end = PARENT.stat()
        require(os.path.samestat(st, end) and (st.st_size, st.st_mtime_ns) == (end.st_size, end.st_mtime_ns),
                "VHDX file changed")


def digest(stream):
    stream.seek(0)
    return file_digest(stream, "sha256").hexdigest()


def image_info(lab, work, overlay=False):
    path, kind = (work / "boot.qcow2", "qcow2") if overlay else (PARENT, "vhdx")
    lab.storage.regular(path)
    info = json.loads(lab.tool([lab.IMG, "info", "--output=json", "-f", kind, path], work))
    require(info["format"] == kind and info["virtual-size"] == SIZE and not info.get("encrypted")
            and not info.get("dirty-flag") and not info.get("snapshots"), "wrong disk type or size")
    if overlay:
        require(info["backing-filename-format"] == "vhdx" and Path(info["full-backing-filename"]) == PARENT
                and Path(info["backing-filename"]) == PARENT, "wrong overlay parent")
    else:
        require(not info.get("backing-filename") and not info.get("full-backing-filename")
                and info.get("cluster-size", 32 << 20) == 32 << 20, "unexpected VHDX backing or cluster size")


def boot_args(firmware):
    # Explicit graph avoids probing or auto-opening the parent as writable.
    args = ["-m", "4096", "-machine", "q35,smm=on,i8042=off", "-nodefaults",
            "-nic", "none", "-serial", "none", "-parallel", "none", "-device", "VGA", *firmware]
    for node in (
        {"node-name": "parent-file", "driver": "file", "filename": str(PARENT), "read-only": True},
        {"node-name": "parent", "driver": "vhdx", "file": "parent-file", "read-only": True},
        {"node-name": "overlay-file", "driver": "file", "filename": "boot.qcow2", "read-only": False},
        {"node-name": "boot", "driver": "qcow2", "file": "overlay-file",
         "backing": "parent", "read-only": False},
    ):
        args.extend(["-blockdev", json.dumps(node, separators=(",", ":"))])
    return [*args, "-device", "ide-hd,drive=boot,bus=ide.0,bootindex=1"]


def validate_graph(monitor):
    nodes = {n["node-name"]: n for n in monitor.command("query-named-block-nodes")}
    for name, kind, readonly in (("parent-file", "file", True), ("parent", "vhdx", True),
                                 ("overlay-file", "file", False), ("boot", "qcow2", False)):
        require(nodes[name]["drv"] == kind and nodes[name]["ro"] is readonly, "wrong block access")
    require(all(nodes[name]["image"]["virtual-size"] == SIZE for name in ("boot", "parent")),
            "unexpected virtual disk geometry")
    disks = [row["inserted"] for row in monitor.command("query-block") if row.get("inserted", {}).get(
        "node-name") in ("parent", "boot")]
    require(len(disks) == 1 and disks[0]["node-name"] == "boot", "unexpected Windows drive")


def capture(monitor, seconds, frames, final=False):
    from PIL import Image
    raw = monitor.screenshot(None, "frame")
    checksum = sha256(raw).hexdigest()
    if not final and frames and frames[-1]["ppm_sha256"] == checksum:
        return
    name = f"screen-{seconds:04d}" + ("-last.png" if final else ".png")
    path = monitor.work / name
    with Image.open(BytesIO(raw)) as screen:
        require(screen.format == "PPM" and 0 < screen.width <= 4096 and 0 < screen.height <= 3072,
                "unexpected framebuffer")
        with path.open("xb") as output:
            screen.save(output, format="PNG")
    frames.append(dict(file=name, seconds=seconds, ppm_sha256=checksum, png_sha256=sha256(path.read_bytes()).hexdigest()))
    print("Captured", name, flush=True)


def observe(lab, work, args, timeout, record):
    # guest() owns the Popen object. It uses TCG, CPU max, two CPUs,
    # headless QMP stdio, no reboot and a bounded quit/kill of that object.
    with lab.guest(work, args, timeout + 40) as monitor:
        start = time.monotonic()
        validate_graph(monitor)
        due = 2
        while monitor.process.poll() is None:
            elapsed = time.monotonic() - start
            stop = (work / "STOP").exists() or (PROOFS / "PAUSE").exists()
            if stop or elapsed >= timeout:
                capture(monitor, int(elapsed), record["frames"], final=True)
                record["end"] = "operator-stop" if stop else "timeout"
                break
            if elapsed >= due:
                capture(monitor, int(elapsed), record["frames"])
                due = 10 * (int(elapsed) // 10 + 1)
            time.sleep(min(1, max(0, timeout - elapsed)))
        else:
            record["end"] = "guest-exit"
        record["elapsed_seconds"] = int(time.monotonic() - start)
        if monitor.process.poll() is None:
            validate_graph(monitor)
    record["qemu_exit_code"] = monitor.process.poll()
    require(record["qemu_exit_code"] == 0 and record["frames"], "missing frames or failed QEMU exit")


def run(series_sha256, attempt, timeout):
    require(pin(series_sha256) and type(attempt) is int and 1 <= attempt <= 99
            and type(timeout) is int and 10 <= timeout <= 1800, "invalid series digest, attempt or timeout")
    import rc20_trial as lab
    lab.select_rc23()
    lab.storage.regular(PROOFS, True)
    require(not (PROOFS / "PAUSE").exists(), "lab paused")
    expected = series_digest(series_sha256, lab.storage)
    for tool in (lab.QEMU, lab.IMG, lab.CODE, lab.VARS):
        lab.storage.regular(tool)
        require(lab.digest(tool) == lab.PINS[tool], "unapproved QEMU or firmware")
    work = PROOFS / f"boot-{attempt}"
    work.mkdir()
    lab.storage.regular(work, True)
    os.environ["TEMP"] = os.environ["TMP"] = str(work)
    require(lab.DISK == PARENT, "unexpected bench")
    layout = lab.geometry()
    record = dict(series_sha256=series_sha256, usb_sha256=bench.RC23_BUILDS["R2"], attempt=attempt,
                  geometry=layout, timeout_seconds=timeout, parent_read_only=True, frames=[],
                  network=False, guest_input=False, visual_review_required=True, windows_boot_verified=False)
    with parent_reader(lab.storage) as stream:
        record["before"] = digest(stream)
        require(record["before"] == expected, "disk does not match final series digest")
        with lab.storage.vhdx(lab.storage.reader(), stream) as read:
            lab.storage.windows_partition(read)
        try:
            image_info(lab, work)
            lab.tool([lab.IMG, "create", "-q", "-f", "qcow2", "-F", "vhdx", "-b", PARENT,
                      "boot.qcow2"], work)
            image_info(lab, work, overlay=True)
            fw = lab.firmware(work)
            require(lab.digest(work / "code.fd") == lab.PINS[lab.CODE]
                    and lab.digest(work / "vars.fd") == lab.PINS[lab.VARS], "firmware copy mismatch")
            observe(lab, work, boot_args(fw), timeout, record)
            image_info(lab, work, overlay=True)
        finally:
            record["after"] = digest(stream)
            with (work / "parent.json").open("x", encoding="ascii") as output:
                json.dump(dict(before=record["before"], after=record["after"]), output, indent=2)
            require(record["before"] == record["after"], "parent VHDX changed")
    require(series_digest(series_sha256, lab.storage) == expected, "series changed")
    with (work / "result.json").open("x", encoding="ascii") as output:
        json.dump(record, output, indent=2)
    print("Manual review required", work.name, len(record["frames"]), "frames", flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--series-sha256", required=True, type=str.lower)
    cli.add_argument("--attempt", required=True, type=int)
    cli.add_argument("--timeout", required=True, type=int, help="observation in seconds (10..1800)")
    args = cli.parse_args()
    try:
        run(args.series_sha256, args.attempt, args.timeout)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit("RC23 boot observation failed: " +
                         (str(error) if type(error) is ValueError else type(error).__name__))
