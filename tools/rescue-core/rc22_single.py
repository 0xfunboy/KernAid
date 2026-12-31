"""Reopen one interrupted service or network setting on an isolated RC22/RC23 copy.

The caller owns the guest and the independent A/U readback. A serviced
endpoint is not evidence that the interruption happened at a given phase.
"""
from hashlib import sha256
from pathlib import Path

from rc9_trial import QEMU, check_regular, command_for, require
from rc10_trial import verify
from rc12_trial import DIRECT, READ, WRITE, health
from rc19_trial import ServiceMonitor, exercise
from rc20_bench import RC22, RC23
from rc22_power import WRITTEN, cut_guest, synced


def scenario(m, step, radio, samples, *, prefix, cut, pending_write, shutdown,
             lab=RC22, outstanding=None, cut_sector=0):
    # Import the controller's input guard only when its module has loaded.
    from rc20_trial import Approval, isolated, transcript

    net = lab == RC23
    require(step == "undo" and radio is None and type(prefix) is int and lab in (RC22, RC23)
            and not shutdown.get("power_cut") and not samples and
            ((not net and prefix in (1, 2) and outstanding is None)
             or (net and prefix in (3, 4) and type(outstanding) is int and 0 <= outstanding <= 8))
            and ((cut == 0 and not pending_write and cut_sector == 0)
                 or (net and prefix == 4 and cut == 1 and pending_write
                     and 1 <= cut_sector < outstanding)), "unexpected offline recovery")
    args = m.process.args
    require(m.work.parent == lab / "Prove" and Path(args[0]) == QEMU
            and m.process.poll() is None and args.count("-nic") == 1
            and args[args.index("-nic") + 1] == "none" and "-netdev" not in args,
            "unexpected service recovery guest")
    target = lab / "Work.vhdx"
    check_regular(target)
    verify(m, target)
    service, kind = (("Spooler", "service"), ("WSearch", "search"),
                     ("ethernet", "ethernet"), ("proxy", "proxy"))[prefix - 1]
    action, plan = kind + "-undo", kind + "-recovery"
    request = command_for(service, True)
    control = ServiceMonitor(m, service, True, samples)
    send = control.key
    approval = None
    expected = [
        b"KERNAID_AI_PREVIEW",
        b"KERNAID_OFFLINE_TARGETS count=3",
        b"KERNAID_OFFLINE_SELECTED index=1",
        f"KERNAID_OFFLINE_START action={plan}".encode(),
        READ,
        f"KERNAID_OFFLINE_REPORT action={plan} apply=0 undo=1".encode(),
        f"KERNAID_OFFLINE_CONFIRM action={action}".encode(),
    ]
    signals = (b"KERNAID_AI_PREVIEW", b"KERNAID_OFFLINE_TARGETS", b"KERNAID_OFFLINE_SELECTED",
               b"KERNAID_OFFLINE_START", b"KERNAID_OFFLINE_REPORT", b"KERNAID_OFFLINE_CONFIRM",
               b"KERNAID_NTFS_MOUNT", b"KERNAID_NTFS_PROBE", b"KA_RC6_WRITER", WRITTEN,
               b"KERNAID_SERVICE_UNDO_OK", b"KERNAID_SEARCH_UNDO_OK", b"KERNAID_PROXY_UNDO_OK",
               b"KERNAID_ETHERNET_UNDO_OK", DIRECT, b"KERNAID_BATCH_",
               b"KERNAID_OFFLINE_FAILED", b"KERNAID_WORKLIST_", b"KERNAID_SERVICE_RECOVERY_REQUIRED")

    def check_receipts(log):
        isolated(m, None)
        rows = [line for line in log.splitlines(keepends=True) if any(s in line for s in signals)]
        require(all(line.endswith(b"\n") for line in rows)
                and [line[:-1].removesuffix(b"\r") for line in rows] == expected,
                "unexpected single-service recovery sequence")

    class Interrupted(Exception):
        """The isolated QEMU process is gone; the GUI must receive no more input."""

    def key(name):
        nonlocal approval
        # ServiceMonitor delegates type_line to the underlying keyboard.
        # Arm the one-key QMP guard only after the actual local plan.
        if name == "s":
            require(control.planning and approval is None, "unexpected confirmation")
            check_receipts(transcript(m))
            approval = Approval(m)
        send(name)
        if name == "s" and cut:
            require(control.authorized is not None, "missing local authorization")
            synced(m, control.authorized, cut_sector)
            health(m, action + "-pending", samples)
            before, after = samples[-2]["fixture"], samples[-1]["fixture"]
            require(len(samples) == 3 and all(after[k] > before[k] for k in
                    ("rd_bytes", "wr_bytes", "flush_operations")), "missing recovery I/O")
            expected.extend([f"KERNAID_OFFLINE_START action={action}".encode(),
                             b"KA_RC6_WRITER", READ, b"KERNAID_NTFS_PROBE code=0", WRITE,
                             *([WRITTEN] * cut_sector)])
            log = cut_guest(m, lab, [action], True, True, cut_sector, after, approval, shutdown,
                            transcript, check_receipts)
            raise Interrupted(log)

    control.key = key
    try:
        proof = exercise(control, True, service, installed=True)
    except Interrupted as stop:
        require(shutdown.get("power_cut") and m.process.poll() not in (0, None), "cut missed")
        return dict(local_chat=request, full_auto=False, gemrouter=False, no_virtual_nic=True,
                    saw_link_down=False, written_bytes=samples[-1]["fixture"]["wr_bytes"],
                    serial_sha256=sha256(stop.args[0]).hexdigest(), observations=[],
                    reviewed=False, verified_action=None, pending_action=action,
                    local_approvals=approval.approvals, keys_after_approval=approval.late_inputs,
                    radio=None, rechecked=[], registry_writes=cut_sector,
                    direct_confirmed=False, specialists=False)
    require(not cut, "recovery did not reach the planned boundary")
    control.finish(proof)
    require(approval is not None and approval.approvals == 1 and approval.late_inputs == 0
            and proof["verified_action"] == action and proof["local_chat"] == request
            and proof["no_virtual_nic"] and not any(proof[k] for k in
                ("gemrouter", "observations", "saw_link_down", "reviewed")),
            "unexpected service authorization or consultation")
    # After an interrupted U the original byte may already be on disk.
    # Closing its journal must still persist, flush and survive a RO remount.
    writes = transcript(m).count(WRITTEN)
    require(writes == outstanding if net else writes in (0, 1), "unexpected sector write count")
    expected.extend([
        f"KERNAID_OFFLINE_START action={action}".encode(),
        b"KA_RC6_WRITER", READ, b"KERNAID_NTFS_PROBE code=0", WRITE,
        *([WRITTEN] * writes), READ, f"KERNAID_{kind.upper()}_UNDO_OK".encode(),
        f"KERNAID_OFFLINE_REPORT action={action} apply=0 undo=0".encode(),
    ])
    check_receipts(transcript(m))
    require([x["phase"] for x in samples] == ["before-plan", "before-confirmation", "after-verification"]
            and all(samples[2]["fixture"][k] > samples[1]["fixture"][k]
                    for k in ("rd_bytes", "wr_bytes", "flush_operations")),
            "missing persisted recovery or independent readback")
    proof.update(full_auto=False, local_approvals=approval.approvals,
                 keys_after_approval=approval.late_inputs, radio=None, rechecked=[action],
                 registry_writes=writes, direct_confirmed=False, specialists=False)
    return proof
