"""Verify interrupted offline Windows repairs on the detached RC22 Work.vhdx.

python -B rc22_readback.py --test fault22 --expect fault22:0
python -B rc22_readback.py --test cut3a --expect fault22:0 cut3a:2A
python -B rc22_readback.py --test undo3a --expect fault22:0 cut3a:2A undo3a:0

The number counts verified repairs in order (Spooler, WSearch, Ethernet,
WinHTTP). A or U means the *next* repair is pending application or undo.
Without --test, only retained receipts and objects are read. Keep these
private. Record the chain digest separately. This establishes disk state,
not the cause of an interruption, chat origin or Windows functionality.
"""
import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import struct
from typing import NamedTuple


# The RC20 verifier loads its own private readers. Rebind this instance
# only, leaving the independent RC20 and RC21 controllers unchanged.
_spec = spec_from_file_location("_rc22_evidence", Path(__file__).with_name("rc20_evidence.py"))
evidence = module_from_spec(_spec)
_spec.loader.exec_module(evidence)
cap, legacy, reader, io = evidence.capture, evidence.legacy, evidence.reader, evidence.io
check = evidence.check
LAB = evidence.LAB = cap.LAB = reader.LAB = io.LAB = check.LAB = evidence.bench.RC22
reader.BLOBS = "rc22-objects"
HIVES, ORDER = cap.HIVES, legacy.ORDER
require, same = check.require, check.same
DOMAIN = b"KernAid.RC22.interruption-receipts.v1\0"


class State(NamedTuple):
    count: int
    phase: str = ""

    @property
    def pending(self):
        return ORDER[self.count] if self.phase else None


def parse(labels, test=None):
    require(1 <= len(labels) <= 128, "expected 1 to 128 observations")
    seen, pairs = set(), []
    for label in labels:
        name, _, state = label.partition(":")
        require(re.fullmatch(r"[a-z0-9]{1,63}", name) and name not in seen, "invalid or repeated name")
        reader.named(name)
        seen.add(name)
        require(re.fullmatch(r"[0-3][AU]?|4", state), "expected verified count 0..4 and optional A/U")
        pairs.append((name, State(int(state[0]), state[1:])))
    require(pairs[0][1] == State(0), "need initial fault without journals")
    require(test is None or test == pairs[-1][0], "--test must identify the last observation")
    return pairs


def validate_phase(history):
    require(1 <= len(history) <= 256 and re.fullmatch(r"(?:AVUR|AUR|AR)*(?:AVU?|AU?)?", history),
            "unknown or invalid transaction history")


def progress(old, new, previous, phases):
    """Reconstruct only the requested steps, rejecting hidden cycles and lost journals."""
    for history in phases.values():
        validate_phase(history)
    if old == new:
        require(previous == phases, "unexpected edits during recheck")
        return
    expected = previous.copy()

    def append(key, suffix):
        expected[key] = expected.get(key, "") + suffix

    if old.pending:
        require(new.count <= old.count and new.phase != "A", "recover pending operation first")
        if old.count == new.count and new.phase == "U":
            require(old.phase == "A", "invalid pending transition")
            append(old.pending, "U")
            require(expected == phases, "pending undo history mismatch")
            return
        # A may be closed directly when the target already equals its backup.
        direct = old.phase == "A" and phases.get(old.pending) == previous[old.pending] + "R"
        append(old.pending, "R" if old.phase == "U" or direct else "UR")
    require(new.phase != "A" or new.count >= old.count, "apply after undo in one observation")
    require(new.phase != "U" or new.count < old.count, "undo without active repair")
    for key in ORDER[old.count:new.count]:
        append(key, "AV")
    for key in reversed(ORDER[new.count + int(new.phase == "U"):old.count]):
        append(key, "UR")
    if new.pending:
        append(new.pending, new.phase)
    require(expected == phases, "journal sequence differs from requested repair or undo")


def journal(key, files, directory):
    root, hive = reader.STORES[key]
    entries = {leaf: files[root + "\\" + leaf] for leaf in (hive + ".before", "plan.v1", "phases.v1")}
    phases = entries["phases.v1"].decode("ascii")
    validate_phase(phases)
    backup = entries[hive + ".before"]
    derive = reader.service_projection if key in io.STORES else reader.link.projection
    prior, projected, delta = derive(key, backup, directory)
    before, after = io.digest(backup), io.digest(projected)
    logs = [io.evidence(files[io.CONFIG + hive + suffix]) for suffix in (".LOG1", ".LOG2")]
    identity = reader.binding(key, entries["plan.v1"], len(backup), before, after, delta, logs)
    current = files[io.CONFIG + hive]
    return dict(files={k: io.evidence(v) for k, v in entries.items()}, projection=delta, before_state=prior,
                before_sha256=before, after_sha256=after, phases=phases, **identity,
                active_matches_before=backup == current, active_matches_after=projected == current,
                plan_valid=True, log_binding_matches=True, verified=phases[-1] in "VR")


def capture(test):
    require(not reader.named(test).exists(), "observation already exists")
    dll = io.reader()
    with io.detached(LAB / reader.DISK) as file, io.vhdx(dll, file) as read:
        with io.Archive(dll, "d9", io.windows_partition(read)) as archive:
            files = reader.collect(archive)
    output = io.private_output(test)
    index = {name: io.evidence(data) for name, data in files.items()}
    matches = cap.compare_live(files, index)
    reader.preserve(files)
    io.save(output, "objects.json", json.dumps(index, sort_keys=True).encode("ascii"))
    # RC19's journal decoder only permits fully committed actions. Reuse its
    # independent OS observations, decoding all journals separately below.
    report = reader.observe({k: v for k, v in files.items()
                             if k in reader.INPUTS or k.removesuffix(io.WOF) in reader.BINS}, output)
    for key, (root, _) in reader.STORES.items():
        if root + "\\plan.v1" in files:
            report["journals"][key] = journal(key, files, output)
    report.update(evidence.bench.identity(LAB), live_equal_to_retained=matches)
    io.save(output, "readback.json", json.dumps(report, indent=2, sort_keys=True).encode("ascii"))


def validate_receipt(key, row, report, index, reference, fault):
    root, hive = reader.STORES[key]
    reg = report["registry"]
    files = {leaf: index[root + "\\" + leaf] for leaf in (hive + ".before", "plan.v1", "phases.v1")}
    require(same(row["files"], files) and row["verified"] is (row["phases"][-1] in "VR")
            and row["plan_valid"] is True and row["log_binding_matches"] is True
            and same(files["phases.v1"], io.evidence(row["phases"].encode("ascii"))), "bad transaction log")
    before, after = row["before_sha256"], row["after_sha256"]
    size = reg[hive]["bytes"]
    require(check.pin(before) and check.pin(after) and before != after
            and same(files[hive + ".before"], dict(bytes=size, sha256=before))
            and row["active_matches_before"] is (reg[hive]["sha256"] == before)
            and row["active_matches_after"] is (reg[hive]["sha256"] == after), "backup or active mismatch")
    if key in io.STORES:
        prior = dict(fault["service"], spooler=2 if key == "WSearch" else 4)
    elif key == "ethernet":
        prior = fault["network"][key]
    else:
        prior = {view: fault["network"][view] for view in reader.link.VIEWS}
    require(same(row["before_state"], prior), "wrong backup state")
    logs = [reg[hive + ext] for ext in (".LOG1", ".LOG2")]
    plan = legacy.retained(files["plan.v1"]).read_bytes()
    identity = reader.binding(key, plan, size, before, after, row["projection"], logs)
    require(all(row[k] == v for k, v in identity.items()), "plan target mismatch")
    receipt = dict(identity, before=before, after=after, projection=row["projection"], plan=files["plan.v1"])
    require(same(reference.setdefault(key, receipt), receipt), "different plan, backup or projection")


def layers(state, rows, reg, original):
    """Follow every retained backup, including layers hidden by later edits.

    No overwrite or speculative recovery is valid for an unknown third state.
    A pending operation never adds to the count of verified operations.
    """
    require(set(rows) == set(ORDER[:len(rows)]) and len(rows) >= state.count + bool(state.phase),
            "missing journal layer")
    require(len({row["parent"] for row in rows.values()}) <= 1, "inconsistent volume or config directory")
    target, side = {}, None
    tip = {h: original[h]["sha256"] for h in HIVES}
    expected = tip.copy()
    seen = set(tip.values())
    for i, key in enumerate(ORDER[:len(rows)]):
        row, hive = rows[key], reader.STORES[key][1]
        require(target.setdefault(hive, row["target"]) == row["target"], "inconsistent hive identity")
        before, after = row["before_sha256"], row["after_sha256"]
        require(before == tip[hive] and after not in seen, "incorrect predecessor or cyclic projection")
        seen.add(after)
        tip[hive] = after
        phase = state.phase if key == state.pending else "V" if i < state.count else "R"
        require(row["phases"].endswith(phase), "journal status differs from expected layer")
        if key == state.pending:
            current = reg[hive]["sha256"]
            require(current in (before, after), "pending hive outside exact endpoints")
            side = "before" if current == before else "after"
            expected[hive] = current
        elif i < state.count:
            expected[hive] = after
    require(len(set(target.values())) == len(target), "distinct hives share an identity")
    require(all(reg[h]["sha256"] == expected[h] and reg[h]["bytes"] == original[h]["bytes"]
                for h in HIVES), "unexpected registry contents")
    return side


def verify(pairs):
    chain = sha256(DOMAIN)
    verified, reference, transitions, phases = {}, {}, {}, {}
    seen, steps, previous = set(), [], State(0)
    observed_change = False
    for name, state in pairs:
        folder = reader.named(name)
        chain.update(f"{state.count}{state.phase}\0".encode("ascii"))
        report = check.read_json(folder / "readback.json", chain)
        index = check.read_json(folder / "objects.json", chain)
        rows, reg = report["journals"], report["registry"]
        observed = {key: row["phases"] for key, row in rows.items()}
        progress(previous, state, phases, observed)
        static = evidence.files_for(report, index, observed, verified)
        if not steps:
            fault, fixed = report, static
            direct = legacy.baseline(fault, index)
        require(same(static, fixed) and same(report["binaries"], fault["binaries"])
                and set(reg) == set(fault["registry"]), "changed hosts, binaries or registry logs")
        for key, row in rows.items():
            validate_receipt(key, row, report, index, reference, fault)
        side = layers(state, rows, reg, fault["registry"])
        if state.pending and state == previous:
            require(side == steps[-1]["pending_side"], "pending content changed during recheck")
        effective = ORDER[:state.count + int(side == "after")]
        for key in effective:
            # At first appearance, a later layer can shadow the after-image.
            # The next layer's exact backup then holds those bytes instead.
            if key not in transitions:
                row = rows[key]
                hive = reader.STORES[key][1]
                before = row["files"][hive + ".before"]
                after = dict(bytes=before["bytes"], sha256=row["after_sha256"])
                require(after["sha256"] in verified, "after-image absent from retained inputs")
                transitions[key] = legacy.transition(key, before, after, row, fault, False)
        service = dict(fault["service"], spooler=2 if "Spooler" in effective else 4,
                       wsearch=2 if "WSearch" in effective else 4)
        network = dict(fault["network"])
        if "ethernet" in effective:
            network["ethernet"] = direct["ethernet"]
        if "proxy" in effective:
            network.update({v: direct[v] for v in reader.link.VIEWS})
        require(same(report["service"], service) and same(report["network"], network),
                "wrong combined service or network state")
        hashes = {h: reg[h]["sha256"] for h in HIVES}
        matches = report["live_equal_to_retained"]
        require(set(matches) == set(HIVES) and all(type(matches[h]) is bool and
                (hashes[h] not in seen or matches[h]) for h in HIVES), "missing live byte comparison")
        seen.update(verified)
        # A pending apply can be interrupted before even one byte changes.
        # Closing such an intent proves recovery, not a byte-level rollback.
        # Conversely U may already show the old bytes before R is persisted.
        observed_change |= bool(effective)
        restored = state == State(0) and observed_change
        if state == State(0):
            require(same(reg, fault["registry"]), "original registry not restored byte for byte")
            observed_change = False
        recovered = previous.pending if previous.pending != state.pending else None
        steps.append(dict(name=name, active=ORDER[:state.count], pending=state.pending, pending_side=side,
                          phases=observed, registry=hashes, live_compared=matches, restored=restored,
                          pending_resolved=recovered))
        previous, phases = state, observed
    return dict(chain_sha256=chain.hexdigest(), steps=steps, checked_deltas=transitions,
                complete_rollbacks=sum(s["restored"] for s in steps), pending=previous.pending,
                verified_rollback=steps[-1]["restored"], windows_function_tested=False,
                interruption_proven=False)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--test", help="capture this new observation from detached Work.vhdx")
    cli.add_argument("--expect", nargs="+", required=True, metavar="NAME:COUNT[AU]")
    cli.add_argument("--chain-sha256", help="recheck against an independently recorded digest")
    args = cli.parse_args()
    try:
        pairs = parse(args.expect, args.test)
        if args.test:
            capture(args.test)
        summary = verify(pairs)
        if args.chain_sha256 is not None:
            require(args.chain_sha256 == summary["chain_sha256"], "unexpected chain digest")
        print(json.dumps(summary, indent=2, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, IndexError, struct.error) as error:
        raise SystemExit("RC22 readback failed: " +
                         (str(error) if type(error) is ValueError else type(error).__name__))
