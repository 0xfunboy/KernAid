"""Verify QEMU repairs, recovery and independent disk evidence for RC22 through RC24.

python -B rc22_evidence.py --initial fault22 --pass O4-apply-1:cut2:2 --pass R1-undo-1:undo2:0
python -B rc22_evidence.py --rc23-lab --initial fault23 --pass R1-apply-1:proxycut:3A1
python -B rc22_evidence.py --rc24-lab --initial fault24 --pass R2-apply-1:fixed24:4

The last digit in 3A1 or 3U2 counts the changed sectors still present on
disk. In an undo this is the total minus the durable writes before the cut.

The approved list of media comes from rc20_bench. Keep each readback's
JSON output in Prove/NAME.json and the original disk pin in Work-pre.sha256.
Only private receipts and retained objects are read. The digest below should
be recorded independently. It is not a signature, a physical power-loss
test or a Windows functional test.
"""
import argparse
from hashlib import sha256
import json
import re
import struct
from typing import NamedTuple

import rc22_readback as rb

common, check = rb.evidence, rb.check
require, same = check.require, check.same
ROOT = common.PROOFS = rb.LAB / "Prove"
DOMAIN = b"KernAid.RC22.power-evidence.v1\0"
TRIAL = re.compile(r"(O4|R[1-9][0-9]?)-(apply|undo)-([1-9][0-9]?)")
DURABLE = b"KERNAID_REGISTRY_WRITE_DURABLE"
EVENT = re.compile(rb"KERNAID_BATCH_([A-Z_]+)\b([^\r\n]*)")
SIGNALS = (b"KERNAID_BATCH_", b"KERNAID_NTFS_MOUNT", b"KERNAID_NTFS_PROBE",
           b"KA_RC6_WRITER", DURABLE, common.DIRECT)
RC23 = False  # sector-aware media, including published R2 on the RC24 bench
RC24 = False
RC24_SCHEMA = "KernAid.RC24.repair.v1"


def select_rc23():
    """CLI startup only. Use separate roots, readback policy and evidence domain."""
    global RC23, RC24, ROOT, DOMAIN, TRIAL
    rb.select_rc23()
    require(rb.LAB == common.LAB == check.LAB == common.bench.RC23, "inconsistent RC23 lab")
    ROOT = common.PROOFS = rb.LAB / "Prove"
    DOMAIN = b"KernAid.RC23.power-evidence.v1\0"
    TRIAL = re.compile(r"(R[12])-(apply|undo)-([1-9][0-9]?)")
    RC23 = True
    RC24 = False


def select_rc24():
    """Keep the Windows reinstall separate from the RC23 interruption matrix."""
    global RC23, RC24, ROOT, DOMAIN, TRIAL
    rb.select_rc24()
    require(rb.LAB == common.LAB == check.LAB == common.bench.RC24, "inconsistent RC24 lab")
    ROOT = common.PROOFS = rb.LAB / "Prove"
    DOMAIN = b"KernAid.RC24.repair-evidence.v1\0"
    TRIAL = re.compile(r"(R2)-(apply|undo)-([1-9][0-9]?)")
    RC23 = RC24 = True


class Plan(NamedTuple):
    undo: bool
    prefix: int
    cut: int
    pending: bool
    actions: list
    cut_sector: int = 0
    proxy_sectors: int | None = None

    @property
    def done(self):
        return self.actions[:-1] if self.pending else self.actions


def parse(initial, passes):
    trials, labels = [], [initial + ":0"]
    for spec in passes:
        trial, _, label = spec.partition(":")
        require(TRIAL.fullmatch(trial) and trial not in trials, "invalid or repeated trial")
        trials.append(trial)
        labels.append(label)
    require(trials, "no trials")
    return trials, rb.parse(labels)


def plan_for(proof, before, state, proxy_sectors=None):
    prefix, cut, pending = proof["prefix"], proof["cut"], proof["pending_write"]
    undo = proof["step"] == "undo"
    require(check.integer(prefix, 1, 4) and check.integer(cut, 0, prefix) and type(pending) is bool
            and (cut < prefix or pending)
            and (not pending or cut and proof["build"] != "O4"), "invalid interruption parameters")
    attempted = cut or prefix
    if undo:
        require(not before.phase and prefix == before.count, "undo plan differs from observed layers")
        order = common.ACTIONS[:prefix][::-1]
        expected = rb.State(prefix - attempted, "U" if pending else "")
    else:
        require(prefix == 4 and before == rb.State(0), "apply requires the initial fault")
        order = common.ACTIONS
        expected = rb.State(attempted - int(pending), "A" if pending else "")
    actions = [key + "-" + proof["step"] for key in order[:attempted]]
    sector = 0
    if RC23:
        if any(action.startswith("proxy-") for action in actions):
            require(check.integer(proxy_sectors, 1, 8), "missing proxy sector count from readback")
        else:
            proxy_sectors = None
        sector = proof.get("cut_sector")
        limit = proxy_sectors if actions[-1].startswith("proxy-") else 1
        require(check.integer(sector, int(pending), limit if pending else 0), "invalid cut sector")
        if pending and expected.count >= 2:
            # The journal tracks a prefix of changes. Undo edits it from the
            # end, so the number already restored is not the number left.
            expected = rb.State(expected.count, expected.phase, limit - sector if undo else sector)
    require(state == expected, "observation does not match the execution boundary")
    return Plan(undo, prefix, cut, pending, actions, sector, proxy_sectors)


def backend(proof, receipt, plan):
    if not plan.cut:
        common.backend(proof, receipt, plan.actions, plan.undo)
        return
    require_forced_exit(receipt)
    phases = ([] if plan.undo else ["live"]) + ["before-confirmation"]
    phases.extend(action + "-after" for action in plan.done)
    if plan.pending:
        phases.append(plan.actions[-1] + "-pending")
    check_samples(proof, receipt, phases)


def require_forced_exit(receipt):
    shutdown = receipt["shutdown"]
    code = shutdown["exit_code"]
    require(type(code) is int and code != 0 and
            same(shutdown, dict(quit_acknowledged=False, orderly=False, power_cut=True, exit_code=code)),
            "expected forced QEMU exit without quit acknowledgement")


def check_samples(proof, receipt, phases):
    require(same(receipt, dict(samples=proof["io_samples"], geometry=proof["geometry"],
                               shutdown=proof["shutdown"]))
            and same(receipt["geometry"], dict(block_bytes=32 << 20, logical_sector_bytes=512)),
            "counter, shutdown or geometry mismatch")
    rows = receipt["samples"]
    require([row["phase"] for row in rows] == phases, "unexpected backend samples")
    previous = {}
    for row in rows:
        require(row["healthy"] is row["running"] is row["backend_ok"] is True, "unhealthy block device")
        for device in ("boot", "fixture"):
            stats = row[device]
            prior = previous.get(device, {})
            require(set(stats) == check.ERRORS | {"rd_bytes", "wr_bytes", "flush_operations"}
                    and all(check.integer(v) for v in stats.values()) and stats["rd_bytes"] > 0
                    and not any(stats[k] for k in check.ERRORS)
                    and all(stats[k] >= v for k, v in prior.items()), "invalid I/O counters")
            if device == "boot" or row["phase"] in ("live", "before-plan", "before-confirmation"):
                require(stats["wr_bytes"] == 0, "write before approval or to USB")
            else:
                require(all(stats[k] > prior[k] for k in ("rd_bytes", "wr_bytes", "flush_operations")),
                        "missing guest reads, writes or flush")
            previous[device] = stats
    require(same(proof["exercise"]["written_bytes"], previous["fixture"]["wr_bytes"]),
            "wrong total write count")


def connectivity(raw, job, plan, start, ready, confirmation, attempt):
    # Early cut receipts omit three redundant fields present on orderly
    # passes. Derive those observations directly from the pinned transcript.
    measured = dict(job)
    if plan.cut:
        measured.setdefault("saw_link_down", b"LAB_ROUTE_GONE" in raw)
        measured.setdefault("observations", [v.decode("ascii") for v in
                                             re.findall(rb"KERNAID_TOOL_DONE id=([a-z0-9_-]+)", raw)])
        measured.setdefault("specialists", b"KERNAID_SPECIALISTS_OK" in raw)
    common.wireless(raw, measured, start, ready, confirmation, plan.undo)
    require(not re.search(rb"KERNAID_(?:WIFI_|GUI_WLAN_|AI_|TOOL_|REVIEW_|LEARN_|SPECIALISTS_)"
                          rb"|LAB_(?:WLAN_|CARRIER_OK|ROUTE_OK)", raw[confirmation:]),
            "network or AI activity during local execution")
    if not plan.undo:
        require(job["radio"]["security"] == ("WPA3-SAE" if attempt >= 2 else "WPA2-PSK"),
                "wireless protocol mismatch")
        common.ordered(raw[:confirmation], b"LAB_AP_DOWN", b"LAB_ROUTE_GONE")


def transcript(raw, job, plan, attempt):
    require(not re.search(rb"KERNAID_(?:AI_UNAVAILABLE|LOCAL_GUIDE|OFFLINE_FAILED|LAB_FAILED|"
                          rb"SERVICE_RECOVERY_REQUIRED|OFFLINE_CONFIRM)", raw), "failure in transcript")
    suffix = f" undo={int(plan.undo)} count={plan.prefix}".encode("ascii")
    sequence = [f"PREFLIGHT undo={int(plan.undo)} count=4".encode("ascii")]
    sequence.extend(tag + suffix for tag in (b"READY", b"CONFIRM", b"AUTHORIZED"))
    for action in plan.actions:
        sequence.append(b"STEP action=" + action.encode("ascii"))
        if action in plan.done:
            sequence.append(b"VERIFIED action=" + action.encode("ascii"))
    events = list(EVENT.finditer(raw))
    if not plan.cut:
        sequence.append(b"DONE" + suffix)
    elif not plan.pending and len(events) == len(sequence) + 1:
        # A following read-only preparation may have started while QMP
        # counters were sampled. No writer for that step may have run.
        following = (common.ACTIONS[plan.prefix - plan.cut - 1] + "-undo" if plan.undo
                     else common.ACTIONS[plan.cut] + "-apply")
        sequence.append(b"STEP action=" + following.encode("ascii"))
    require([m[1] + m[2].rstrip() for m in events] == sequence
            and raw.count(b"KERNAID_BATCH_") == len(events), "unexpected batch events or approval order")
    # Validate complete lines separately from position checks. A partial
    # final UART record must not qualify as evidence of a finished write.
    lines = []
    for line in raw.splitlines(keepends=True):
        if any(tag in line for tag in SIGNALS):
            require(line.endswith(b"\n"), "truncated control signal")
            lines.append(line[:-1].removesuffix(b"\r"))
    require([line for line in lines if b"KERNAID_BATCH_" in line] ==
            [b"KERNAID_BATCH_" + item for item in sequence], "malformed batch marker")
    start, ready, confirmation, approved = (event.start() for event in events[:4])
    common.ordered(raw[:start], b"KERNAID_AI_PREVIEW", b"KERNAID_OFFLINE_TARGETS count=3",
                   b"KERNAID_OFFLINE_SELECTED index=1", b"KERNAID_WORKLIST_READY index=1")
    require(common.READ in raw[start:ready] and job["direct_confirmed"] is (not plan.undo)
            and raw.count(common.DIRECT) == int(not plan.undo)
            and (plan.undo or approved < raw.index(common.DIRECT) < events[4].start()),
            "unexpected preflight or WinHTTP approval")
    require(raw.count(b"KERNAID_NTFS_MOUNT write=1") == raw.count(b"KA_RC6_WRITER") == len(plan.actions),
            "write outside approved steps")
    writes = []
    if not plan.undo:
        writes.append(common.DIRECT)
    for i, action in enumerate(plan.actions):
        begin = events[4 + 2*i].end()
        pending = action not in plan.done
        body = raw[begin:] if pending else raw[begin:events[5 + 2*i].start()]
        require(body.count(common.WRITE) == body.count(b"KA_RC6_WRITER") == 1, "wrong writer count")
        common.ordered(body, common.READ, b"KA_RC6_WRITER", common.WRITE,
                       DURABLE if pending else common.READ)
        require(not pending or body.rfind(common.READ) < body.index(common.WRITE),
                "write already rechecked at pending cut")
        n = body.count(DURABLE)
        require(n <= (8 if action.startswith("proxy-") else 1), "excess durable markers")
        if RC23:
            total = plan.proxy_sectors if action.startswith("proxy-") else 1
            require(check.integer(total, 1, 8) and n == (plan.cut_sector if pending else total)
                    and 1 <= n <= total, "durable write count differs from readback")
        expected = [common.READ, b"KA_RC6_WRITER"]
        if RC23 or b"KERNAID_NTFS_PROBE" in body:
            expected.append(b"KERNAID_NTFS_PROBE code=0")
        expected.extend([common.WRITE] + [DURABLE] * n + ([] if pending else [common.READ]))
        signals = [line for line in body.splitlines() if any(tag in line for tag in SIGNALS)]
        require(signals == expected, "ambiguous writer or mount sequence")
        writes.extend(line for line in expected if line != common.READ)
    require([line for line in lines if not line.startswith(b"KERNAID_BATCH_") and line != common.READ]
            == writes, "unexpected writer or mount outside step")
    connectivity(raw, job, plan, start, ready, confirmation, attempt)


def verify_intent(intent, proof, raw, plan):
    size = intent["pre_cut_serial_size"]
    require(check.integer(size, 1, len(raw)), "invalid length of pre-cut transcript")
    expected = dict(schema=1, mode="pending" if plan.pending else "verified", actions=plan.actions,
                    undo=plan.undo, single_approval=True,
                    pre_cut_serial_sha256=sha256(raw[:size]).hexdigest(), pre_cut_serial_size=size,
                    block_stats=proof["io_samples"][-1]["fixture"])
    if RC23:
        expected["cut_sector"] = plan.cut_sector
    require(same(intent, expected), "cut intent differs from the observed transcript or final counters")
    if proof.get("single_recovery"):
        single_transcript(raw[:size], "proxy", plan.cut_sector, True)
    else:
        transcript(raw[:size], proof["exercise"], plan, proof["attempt"])


def single_recovery(proof, before, state, counters, raw):
    """Reconcile only the interrupted component, preserving earlier layers."""
    require(before.phase in ("A", "U") and before.count in ((2, 3) if RC23 else (0, 1))
            and proof["step"] == "undo" and proof["build"] != "O4"
            and same(proof["prefix"], before.count + 1), "wrong target or state for single recovery")
    kind = common.ACTIONS[before.count]
    request = ("annulla riparazione servizio di stampa", "annulla riparazione servizio di ricerca",
               "annulla riparazione scheda ethernet", "annulla riparazione proxy winhttp")[before.count]
    action = kind + "-undo"
    job = proof["exercise"]
    changes = before.sectors if before.count >= 2 else int(before.phase == "A")
    require(check.integer(changes, 0, 8 if kind == "proxy" else 1), "invalid pending sector count")
    pending = proof["pending_write"]
    sector = proof.get("cut_sector") if RC23 else 0
    if pending is True:
        require(RC23 and kind == "proxy" and same(proof["cut"], 1)
                and check.integer(sector, 1, changes - 1)
                and state == rb.State(3, "U", changes - sector), "wrong interrupted recovery boundary")
        changes = sector
        require_forced_exit(counters)
    else:
        require(pending is False and same(proof["cut"], 0) and same(sector, 0)
                and state == rb.State(before.count), "wrong target or state for single recovery")
        require(same(counters["shutdown"], dict(quit_acknowledged=True, orderly=True, exit_code=0)),
                "unclean recovery shutdown")
    plan = Plan(True, proof["prefix"], proof["cut"], pending, [action], sector)
    require(job["local_chat"] == request
            and job["full_auto"] is job["reviewed"] is job["gemrouter"] is job["saw_link_down"] is False
            and job["direct_confirmed"] is job["specialists"] is False
            and job["no_virtual_nic"] is True and job["radio"] is None and job["observations"] == []
            and same(job["registry_writes"], changes) and job["verified_action"] == (None if pending else action)
            and job.get("pending_action") == (action if pending else None)
            and job["rechecked"] == plan.done and same(job["local_approvals"], 1)
            and same(job["keys_after_approval"], 0), "invalid local service recovery receipt")
    check_samples(proof, counters, ["before-plan", "before-confirmation",
                                   action + "-pending" if pending else "after-verification"])
    single_transcript(raw, kind, changes, pending)
    return plan


def single_transcript(raw, kind, changes, pending):
    require(set(common.STATE.findall(raw)) == {b"no-device"} and not common.REMOTE.search(raw)
            and not re.search(rb"KERNAID_(?:WIFI_|GUI_WLAN_|LAB_FAILED|OFFLINE_FAILED|BATCH_|AI_UNAVAILABLE|"
                              rb"WORKLIST_|SERVICE_RECOVERY_REQUIRED)"
                              rb"|LAB_(?:WLAN_|CARRIER_OK|ROUTE_OK)", raw),
            "unexpected network or batch during single recovery")
    common.ordered(raw, b"KERNAID_GUI_READY mode=uefi", b"KERNAID_NET state=no-device", b"KERNAID_AI_PREVIEW")
    selected = SIGNALS + (b"KERNAID_AI_PREVIEW", b"KERNAID_OFFLINE_TARGETS", b"KERNAID_OFFLINE_SELECTED",
                          b"KERNAID_OFFLINE_START", b"KERNAID_OFFLINE_CONFIRM", b"KERNAID_OFFLINE_REPORT",
                          b"_UNDO_OK", b"_APPLY_OK")
    rows = []
    for line in raw.splitlines(keepends=True):
        if any(tag in line for tag in selected):
            require(line.endswith(b"\n"), "truncated recovery marker")
            rows.append(line[:-1].removesuffix(b"\r"))
    key = kind.encode("ascii")
    expected = [b"KERNAID_AI_PREVIEW", b"KERNAID_OFFLINE_TARGETS count=3", b"KERNAID_OFFLINE_SELECTED index=1",
                b"KERNAID_OFFLINE_START action=" + key + b"-recovery", common.READ,
                b"KERNAID_OFFLINE_REPORT action=" + key + b"-recovery apply=0 undo=1",
                b"KERNAID_OFFLINE_CONFIRM action=" + key + b"-undo",
                b"KERNAID_OFFLINE_START action=" + key + b"-undo", b"KA_RC6_WRITER", common.READ,
                b"KERNAID_NTFS_PROBE code=0", common.WRITE]
    expected.extend([DURABLE] * changes)
    if not pending:
        expected.extend([common.READ, b"KERNAID_" + key.upper() + b"_UNDO_OK",
                         b"KERNAID_OFFLINE_REPORT action=" + key + b"-undo apply=0 undo=0"])
    require(rows == expected, "wrong single recovery order or registry writes")


def run_pass(name, previous, before, state, chain, *, proxy_sectors=None):
    build, step, attempt = TRIAL.fullmatch(name).groups()
    folder = ROOT / name
    proof = check.read_json(folder / "result.json", chain)
    common.bench.check_receipt(rb.LAB, build, proof)
    require(proof["step"] == step and same(proof["attempt"], int(attempt)), "wrong trial step or attempt")
    require(check.pin(previous) and proof["before"] == previous and check.pin(proof["after"])
            and proof["after"] != previous, "broken disk pin chain")
    if RC24:
        require(same(proof["prefix"], 4) and same(proof["cut"], 0) and same(proof["cut_sector"], 0)
                and proof["pending_write"] is False and "single_recovery" not in proof,
                "expected an orderly full batch on the fresh bench")
    job = proof["exercise"]
    counters = check.read_json(folder / "io.json", chain)
    raw = common.read_private(folder / "serial.log", 2 << 20, chain)
    require(sha256(raw).hexdigest() == job["serial_sha256"], "changed serial transcript")
    single = proof.get("single_recovery", False)
    require(type(single) is bool, "invalid recovery flag")
    if single:
        plan = single_recovery(proof, before, state, counters, raw)
    else:
        plan = plan_for(proof, before, state, proxy_sectors)
        require(job["local_chat"] == common.REQUEST and job["full_auto"] is True
                and same(job["local_approvals"], 1) and same(job["keys_after_approval"], 0)
                and same(job["rechecked"], plan.done)
                and job.get("pending_action") == (plan.actions[-1] if plan.pending else None),
                "wrong chat, approval or verification receipt")
        backend(proof, counters, plan)
        transcript(raw, job, plan, int(attempt))
    intent = folder / "cut-intent.json"
    if plan.cut:
        verify_intent(check.read_json(intent, chain), proof, raw, plan)
    else:
        require(not intent.exists(), "unexpected cut intent on orderly pass")
    result = dict(name=name, before=previous, after=proof["after"], usb_sha256=proof["usb_sha256"],
                  gemrouter=job["gemrouter"], local_approvals=1, radio=job["radio"], rechecked=plan.done,
                  single_recovery=single, full_auto=job["full_auto"],
                  recovery_registry_writes=job["registry_writes"] if single else None,
                  pending_action=job.get("pending_action"), power_cut=bool(plan.cut), offline_execution=True,
                  written_bytes=job["written_bytes"], serial_sha256=job["serial_sha256"])
    if RC23:
        result["cut_sector"] = plan.cut_sector
    return result


def readbacks(pairs, chain):
    # Re-hash every retained object once with the independent verifier.
    # Recompute prefix commitments separately so each pass is also bound
    # to the result saved at that time, even if a later file is replaced.
    result = rb.verify(pairs)
    prefix = sha256(rb.DOMAIN)
    seen = set()
    for i, (name, state) in enumerate(pairs):
        prefix.update((state.label + "\0").encode("ascii"))
        for filename in ("readback.json", "objects.json"):
            check.read_json(rb.reader.named(name) / filename, prefix)
        data = common.read_private(ROOT / (name + ".json"), 2 << 20, chain)
        saved = json.loads(data, object_pairs_hook=check.unique)
        current_step = result["steps"][i]
        seen.update(rb.ORDER[:state.count + int(current_step["pending_side"] == "after")])
        deltas = {key: result["checked_deltas"][key] for key in seen}
        require(saved["chain_sha256"] == prefix.hexdigest() and len(saved["steps"]) == i + 1
                and saved["pending"] == state.pending and same(saved["checked_deltas"], deltas)
                and same(saved["complete_rollbacks"], sum(s["restored"] for s in result["steps"][:i + 1]))
                and saved["verified_rollback"] is current_step["restored"]
                and saved["windows_function_tested"] is saved["interruption_proven"] is False,
                "wrong readback chain or pending status")
        for stored, current in zip(saved["steps"], result["steps"]):
            keys = ("name", "active", "pending", "pending_side", "phases", "registry", "restored")
            if RC23:
                keys += ("pending_sectors", "total_sectors")
            keys += tuple(k for k in ("live_compared", "pending_resolved") if RC23 or k in stored)
            require(all(same(stored[k], current[k]) for k in keys),
                    "readback summary differs from retained objects")
    require(result["chain_sha256"] == prefix.hexdigest(), "readback chain changed during verification")
    return result


def sector_evidence(state, reading, deltas, previous):
    """Return the size of the full proxy operation, never from a guest counter."""
    proxy = deltas.get("proxy", {}).get("changed_sectors")
    if state.count < 2 or not state.pending:
        require(reading["pending_sectors"] is reading["total_sectors"] is None,
                "unexpected sector evidence outside pending network step")
        return proxy
    total, changed = reading["total_sectors"], reading["pending_sectors"]
    require(check.integer(total, 1, 8 if state.count == 3 else 1)
            and check.integer(changed, 0, total) and same(changed, state.sectors)
            and reading["pending"] == state.pending
            and reading["pending_side"] == ("before" if not changed else "after" if changed == total else "partial"),
            "pending sectors differ from the observed hive")
    if previous["pending"] == state.pending:
        require(same(total, previous["total_sectors"]) and state.phase == "U"
                and changed < previous["pending_sectors"], "no progress during interrupted recovery")
    if state.pending in deltas:
        require(same(total, deltas[state.pending]["changed_sectors"]), "network sector count changed")
    else:
        require(state.phase == "A" or previous["pending"] == state.pending,
                "undo missing the fully verified network delta")
    return total if state.count == 3 else proxy


def verify(initial, passes, final_sha256=None):
    lab = common.bench.RC24 if RC24 else common.bench.RC23 if RC23 else common.bench.RC22
    require(rb.LAB == common.LAB == check.LAB == lab and ROOT == common.PROOFS == lab / "Prove",
            "inconsistent evidence profile")
    trials, pairs = parse(initial, passes)
    chain = sha256(DOMAIN)
    data = common.read_private(ROOT / "Work-pre.sha256", 256, chain)
    previous = data.decode("utf-8-sig").strip().lower()
    require(check.pin(previous), "invalid initial VHDX pin")
    result = readbacks(pairs, chain)
    executions = []
    for i, trial in enumerate(trials, 1):
        observation, state = pairs[i]
        reading = result["steps"][i]
        total = sector_evidence(state, reading, result["checked_deltas"], result["steps"][i - 1]) if RC23 else None
        step = run_pass(trial, previous, pairs[i - 1][1], state, chain, proxy_sectors=total)
        if RC23:
            step.update(pending_side=reading["pending_side"], pending_sectors=reading["pending_sectors"],
                        total_sectors=reading["total_sectors"])
        if state.pending and (not RC23 or state.count < 2):
            require(reading["pending_side"] == ("after" if state.phase == "A" else "before"),
                    "durable marker does not agree with the pending hive")
        step.update(observation=observation, restored=reading["restored"], pending=state.pending)
        executions.append(step)
        previous = step["after"]
    require(final_sha256 is None or final_sha256 == previous, "wrong final VHDX digest")
    summary = dict(chain_sha256=chain.hexdigest(), readback_sha256=result["chain_sha256"], passes=executions,
                   power_cuts=sum(p["power_cut"] for p in executions),
                   complete_rollbacks=result["complete_rollbacks"], final_sha256=previous,
                   pending=result["pending"], verified_rollback=result["verified_rollback"],
                   windows_function_tested=False)
    if RC23:
        last = executions[-1]
        summary.update(pending_side=last["pending_side"], pending_sectors=last["pending_sectors"],
                       total_sectors=last["total_sectors"])
    if RC24:
        summary.update(schema=RC24_SCHEMA, initial_sha256=executions[0]["before"], **common.bench.identity(lab))
    return summary


def qualify_repair(summary, pin):
    """Require one complete repair, exact restoration, then an independent second repair.

    Called after verify() replays every transcript and checks retained backups,
    sector counts, detached disk observations and disk pins in chronological order.
    No interruption or post-boot functional coverage is inferred from this series.
    """
    require(RC24 and summary.get("schema") == RC24_SCHEMA, "not a fresh Windows series")
    common.bench.check_identity(common.bench.RC24, summary)
    common.bench.check_build(common.bench.RC24, "R2", pin)
    steps = summary["passes"]
    require(len(steps) == 3 and same(summary["complete_rollbacks"], 1) and same(summary["power_cuts"], 0)
            and summary["pending"] is None and summary["verified_rollback"] is False
            and summary["windows_function_tested"] is False, "incomplete repair series")
    previous = summary["initial_sha256"]
    for step, security in zip(steps, ("WPA2-PSK", None, "WPA3-SAE")):
        undo = security is None
        order = common.ACTIONS[::-1] if undo else common.ACTIONS
        expected = [a + ("-undo" if undo else "-apply") for a in order]
        require(step["usb_sha256"] == pin and step["before"] == previous
                and step["full_auto"] is True and step["offline_execution"] is True
                and same(step["local_approvals"], 1) and same(step["rechecked"], expected)
                and step["power_cut"] is step["single_recovery"] is False
                and step["pending"] is step["pending_action"] is None and step["restored"] is undo
                and step["gemrouter"] is (not undo)
                and (step["radio"] is None if undo else step["radio"]["security"] == security),
                "expected two complete wireless chat repairs around one offline rollback")
        previous = step["after"]
    require(previous == summary["final_sha256"], "wrong final evidence pin")
    return dict(usb_sha256=pin, boots=len(steps), power_cuts=summary["power_cuts"],
                gemrouter_runs=sum(s["gemrouter"] for s in steps), complete_rollbacks=summary["complete_rollbacks"])


def qualify_media(summary, pin):
    """Only credit cuts and rollbacks from the final uninterrupted run of this USB build.

    Called after verify(), which already replays each action, checks the write counters,
    verifies consecutive disk pins and reconstructs every intermediate registry image.
    """
    require(check.pin(pin), "invalid image digest")
    steps = summary["passes"]
    start = len(steps)
    while start and steps[start - 1]["usb_sha256"] == pin:
        start -= 1
    require(start < len(steps) and (not start or steps[start - 1]["restored"]),
            "final build did not start from the original fault")
    steps = steps[start:]
    completed = []
    apply_cuts, recovery_cuts, rollback_cuts = set(), set(), set()
    nic_closures = 0
    cycles = 0
    gemrouter_runs = 0
    for i, step in enumerate(steps):
        if step["full_auto"] and step["gemrouter"]:
            gemrouter_runs += 1
        if not step["power_cut"]:
            if step["restored"]:
                cycles += 1
            continue
        require(i + 1 < len(steps), "missing recovery")
        following = steps[i + 1]
        if step["pending"] == "proxy" and step["pending_side"] == "partial":
            changed, total = step["pending_sectors"], step["total_sectors"]
            require(0 < changed < total and following["single_recovery"], "missing partial recovery")
            if step["pending_action"] == "proxy-apply":
                require(step["full_auto"] and step["gemrouter"], "missing online chat")
                apply_cuts.add(changed)
            elif step["single_recovery"]:
                require(i > 0 and steps[i - 1]["pending"] == "proxy"
                        and steps[i - 1]["pending_sectors"] > changed, "recovery did not advance")
                recovery_cuts.add(changed)
            else:
                rollback_cuts.add(changed)
            if following["rechecked"] == ["proxy-undo"]:
                require(following["recovery_registry_writes"] == changed, "wrong remaining write count")
                completed.append(changed)
        if (step["pending_action"] == "ethernet-undo" and step["pending_sectors"] == 0
                and following["rechecked"] == ["ethernet-undo"] and following["single_recovery"]
                and following["recovery_registry_writes"] == 0):
            nic_closures += 1
    final = steps[-1]
    require(not final["pending"] and final["gemrouter"] and final["full_auto"]
            and final["rechecked"] == [a + "-apply" for a in common.ACTIONS],
            "missing final repair by chat")
    require(len(apply_cuts) >= 2 and recovery_cuts and rollback_cuts and nic_closures
            and cycles >= 3 and len(set(completed)) >= 2, "insufficient sector-cut coverage on final media")
    return dict(usb_sha256=pin, boots=len(steps), power_cuts=sum(s["power_cut"] for s in steps),
                complete_rollbacks=cycles, gemrouter_runs=gemrouter_runs, apply_after=sorted(apply_cuts),
                remaining_after_recovery_cut=sorted(recovery_cuts), remaining_after_undo_cut=sorted(rollback_cuts),
                proxy_recovery_writes=completed, ethernet_closures_without_rewrite=nic_closures)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    labs = cli.add_mutually_exclusive_group()
    labs.add_argument("--rc23-lab", action="store_true", help="use the RC23 sector-aware readback and media")
    labs.add_argument("--rc24-lab", action="store_true", help="use the fresh Windows batch bench only")
    cli.add_argument("--initial", required=True, help="first detached fault observation")
    cli.add_argument("--pass", action="append", required=True, dest="trials", metavar="TRIAL:NAME:COUNT[AU][SECTORS]")
    cli.add_argument("--final-sha256", help="independently recorded final VHDX digest")
    cli.add_argument("--chain-sha256", help="independently recorded receipt chain digest")
    cli.add_argument("--qualify-media", help="require the selected bench's entire series on this USB SHA-256")
    args = cli.parse_args()
    try:
        if args.rc23_lab:
            select_rc23()
        if args.rc24_lab:
            select_rc24()
        summary = verify(args.initial, args.trials, args.final_sha256)
        require(args.chain_sha256 is None or args.chain_sha256 == summary["chain_sha256"],
                "unexpected chain digest")
        if args.qualify_media is not None:
            require((args.rc23_lab or args.rc24_lab) and args.final_sha256 is not None,
                    "qualification requires RC23 or RC24 and final VHDX pin")
            qualify = qualify_repair if args.rc24_lab else qualify_media
            summary["media_trial"] = qualify(summary, args.qualify_media)
        print(json.dumps(summary, indent=2, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, IndexError, struct.error) as error:
        raise SystemExit(("RC24" if args.rc24_lab else "RC23" if args.rc23_lab else "RC22") + " evidence failed: " +
                         (str(error) if type(error) is ValueError else type(error).__name__))
