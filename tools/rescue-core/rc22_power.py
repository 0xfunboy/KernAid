"""Interrupt only a controller-owned QEMU guest at a measured transaction boundary.

This never uses a host process id, shell, Windows power function or Hyper-V
Stop-VM. A forced exit is not an orderly test. Its evidence is provisional
until the independent VHDX reader and a fresh Rescue boot verify the result.
"""
import os
from hashlib import sha256
from pathlib import Path
import re
import json

from rc9_trial import QEMU, check_regular, require
from rc10_trial import verify
from rc12_trial import READ, WRITE, DIRECT, health, event
from rc20_bench import RC22, RC23

WRITTEN = b"KERNAID_REGISTRY_WRITE_DURABLE"
ORDER = ("service", "search", "ethernet", "proxy")


def _events(log):
    """Consider only complete controller signals, never fragments of another line."""
    markers = (b"KERNAID_BATCH_", b"KERNAID_NTFS_MOUNT", b"KERNAID_NTFS_PROBE",
               b"KA_RC6_WRITER", WRITTEN, DIRECT, b"KERNAID_OFFLINE_CONFIRM")
    rows = []
    for line in log.splitlines(keepends=True):
        if any(tag in line for tag in markers):
            require(line.endswith(b"\n"), "incomplete controller signal")
            rows.append(line[:-1].removesuffix(b"\r"))
    return rows


def _mounts(rows, pending):
    expected = [READ, b"KA_RC6_WRITER"]
    if b"KERNAID_NTFS_PROBE code=0" in rows:
        expected.append(b"KERNAID_NTFS_PROBE code=0")
    # O4 has no durable event. Only the new image can qualify a pending cut.
    durable = rows.count(WRITTEN)
    expected += [WRITE] + [WRITTEN] * durable
    # sector_edits accepts at most eight sectors even for the two proxy views.
    require(int(pending) <= durable <= 8 and rows == expected + ([] if pending else [READ]),
            "missing or ambiguous mount sequence")


def validate_step(report, before, after, *, pending=False, sector=1):
    rows = _events(report)
    if pending:
        require(1 <= sector <= 8 and rows.count(WRITTEN) == sector, "ambiguous pending step")
    elif rows and rows[-1].startswith(b"KERNAID_BATCH_VERIFIED"):
        require(re.fullmatch(rb"KERNAID_BATCH_VERIFIED action=(service|search|ethernet|proxy)-(apply|undo)",
                             rows.pop()), "invalid receipt")
    _mounts(rows, pending)
    require(all(type(before.get(k)) is int and type(after.get(k)) is int
                and 0 <= before[k] < after[k] for k in ("rd_bytes", "wr_bytes", "flush_operations")),
            "missing per-step block evidence")


def validate_cut(log, actions, *, undo, pending, sector=1):
    rows = _events(log)
    confirm = next((i for i, row in enumerate(rows) if row.startswith(b"KERNAID_BATCH_CONFIRM")), None)
    require(confirm is not None, "missing confirmation")
    preflight = [row for row in rows[:confirm] if row != READ]
    rows = rows[confirm:]
    match = re.fullmatch(rb"KERNAID_BATCH_CONFIRM undo=([01]) count=([1-4])", rows[0])
    require(match and int(match[1]) == undo, "invalid confirmation")
    count = int(match[2])
    require(not preflight or preflight == [f"KERNAID_BATCH_PREFLIGHT undo={int(undo)} count=4".encode(),
                                           rows[0].replace(b"_CONFIRM ", b"_READY ")],
            "unexpected signal before confirmation")
    require((undo or count == 4) and 0 < len(actions) <= count and (pending or len(actions) < count),
            "invalid step count")
    order = [name + "-undo" for name in reversed(ORDER[:count])] if undo else [
        name + "-apply" for name in ORDER]
    require(list(actions) == order[:len(actions)], "unexpected action order")
    approval = [rows[0], rows[0].replace(b"_CONFIRM ", b"_AUTHORIZED ")] + ([] if undo else [DIRECT])
    require(rows[:len(approval)] == approval, "not a single interrupted transaction")
    rows = rows[len(approval):]
    for i, name in enumerate(actions):
        action = name.encode("ascii")
        require(rows and rows[0] == b"KERNAID_BATCH_STEP action=" + action, "unexpected batch step")
        partial = pending and i + 1 == len(actions)
        receipt = b"KERNAID_BATCH_VERIFIED action=" + action
        require(partial or receipt in rows, "missing receipt")
        end = len(rows) if partial else rows.index(receipt)
        body = rows[1:end]
        _mounts(body, partial)
        if partial:
            require(1 <= sector <= 8 and body.count(WRITTEN) == sector, "missed sync boundary")
        # Proxy repair can touch two views in distinct sectors.
        require(name.startswith("proxy-") or body.count(WRITTEN) <= 1, "duplicate durable signal")
        rows = rows[end + 1:]
    # A subsequent read-only preflight can start in the same UART flush.
    if rows:
        require(not pending and rows[0] == b"KERNAID_BATCH_STEP action=" + order[len(actions)].encode()
                and rows[1:] in ([], [READ]), "unexpected following action")


def synced(m, cursor, sector):
    """Read the exact number of completed data flushes, not a time estimate."""
    require(type(sector) is int and 1 <= sector <= 8, "invalid sector")
    data = []
    for _ in range(sector):
        part, cursor = event(m, WRITTEN.decode(), cursor, 350, poll_interval=0.005)
        require(part.splitlines()[-1] == WRITTEN, "unexpected durable marker")
        data.append(part)
    return b"".join(data)


def cut_guest(m, lab, actions, undo, pending, cut_sector, before, guard, shutdown,
              transcript, checked):
    """Common last barrier for a batch or a recovery of one pending operation."""
    require(lab in (RC22, RC23) and m.work.parent == lab / "Prove"
            and Path(m.process.args[0]) == QEMU and m.process.poll() is None
            and guard.approvals == 1 and not guard.late_inputs and not shutdown.get("power_cut")
            and (cut_sector == 0 if lab == RC22 or not pending else 1 <= cut_sector <= 8),
            "unowned VM or invalid power-cut request")
    verify(m, lab / "Work.vhdx")
    log = transcript(m)
    checked(log)
    intent = dict(schema=1, mode="pending" if pending else "verified", actions=actions,
                  undo=undo, single_approval=True, pre_cut_serial_sha256=sha256(log).hexdigest(),
                  pre_cut_serial_size=len(log), block_stats=before)
    if lab == RC23:
        intent["cut_sector"] = cut_sector
    with (m.work / "cut-intent.json").open("xb") as f:
        f.write(json.dumps(intent, sort_keys=True).encode("ascii"))
        f.flush()
        os.fsync(f.fileno())
    # Terminate only the Popen handle created in this context. No QMP quit,
    # guest shutdown, snapshot restoration or write to the target by the host.
    checked(transcript(m))
    require(m.process.poll() is None, "guest stopped before cut")
    m.process.kill()
    code = m.process.wait(timeout=20)
    require(code != 0, "unexpected normal exit")
    shutdown.update(power_cut=True, exit_code=code)
    log = transcript(m)
    checked(log)
    require(sha256(log[:intent["pre_cut_serial_size"]]).hexdigest()
            == intent["pre_cut_serial_sha256"], "serial changed")
    return log


def interrupt(m, actions, cursor, suffix, radio, samples, guard, shutdown, *,
              pending, isolated, milestone, transcript, lab=RC22, cut_sector=0):
    undo = radio is None
    sector = cut_sector or 1
    target = lab / "Work.vhdx"
    require(lab in (RC22, RC23) and m.work.parent == lab / "Prove" and Path(m.process.args[0]) == QEMU
            and Path(m.process.args[0]).is_file() and m.process.poll() is None,
            "not the owned test process")
    check_regular(target)
    before = samples[-1]["fixture"]
    _, cursor = milestone(m, "AUTHORIZED" + suffix, cursor, 30)
    for i, action in enumerate(actions):
        _, cursor = milestone(m, "STEP action=" + action, cursor, 360)
        final_write = pending and i + 1 == len(actions)
        if final_write:
            # Measure the actual sync boundary without slowing the guest.
            report = synced(m, cursor, sector)
        else:
            report, cursor = milestone(m, "VERIFIED action=" + action, cursor, 350)
        health(m, action + ("-pending" if final_write else "-after"), samples)
        after = samples[-1]["fixture"]
        validate_step(report, before, after, pending=final_write, sector=sector)
        before = after
    wireless = isolated(m, radio)

    def checked(raw):
        validate_cut(raw, actions, undo=undo, pending=pending, sector=sector)

    log = cut_guest(m, lab, actions, undo, pending, cut_sector, before, guard, shutdown,
                    transcript, checked)
    return dict(local_approvals=guard.approvals, keys_after_approval=guard.late_inputs,
                gemrouter=not undo, radio=wireless, direct_confirmed=DIRECT in log,
                no_virtual_nic=undo, written_bytes=before["wr_bytes"],
                rechecked=actions[:-1] if pending else actions,
                pending_action=actions[-1] if pending else None,
                serial_sha256=sha256(log).hexdigest())
