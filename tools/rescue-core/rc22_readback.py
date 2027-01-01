"""Verify offline Windows repairs on the detached RC22/RC23/RC24 Work.vhdx.

python -B rc22_readback.py --test fault22 --expect fault22:0
python -B rc22_readback.py --test cut3a --expect fault22:0 cut3a:2A
python -B rc22_readback.py --test undo3a --expect fault22:0 cut3a:2A undo3a:0
python -B rc22_readback.py --rc23-lab --test cut23 --expect fault23:0 cut23:3A1
python -B rc22_readback.py --rc24-lab --test fixed24 --expect fault24:0 fixed24:4

The number counts verified repairs in order (Spooler, WSearch, Ethernet,
WinHTTP). A or U means the *next* repair is pending application or undo.
RC23 requires the exact number of modified sectors still present for any
pending Ethernet or WinHTTP operation, including zero on the last undo.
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


def select_rc23():
    """Explicit opt-in only. Do not mix the two object stores or digests."""
    global LAB, DOMAIN
    LAB = evidence.LAB = cap.LAB = reader.LAB = io.LAB = check.LAB = evidence.bench.RC23
    evidence.PROOFS = LAB / "Prove"
    reader.BLOBS = "rc23-objects"
    DOMAIN = b"KernAid.RC23.interruption-receipts.v1\0"


def select_rc24():
    """Fresh Windows installation. Never reuse the older retained objects."""
    global LAB, DOMAIN
    LAB = evidence.LAB = cap.LAB = reader.LAB = io.LAB = check.LAB = evidence.bench.RC24
    evidence.PROOFS = LAB / "Prove"
    reader.BLOBS = "rc24-objects"
    DOMAIN = b"KernAid.RC24.batch-receipts.v1\0"


def rc23():
    """Sector-aware RC23 media is also used on the fresh bench."""
    return LAB in (getattr(evidence.bench, "RC23", None), getattr(evidence.bench, "RC24", None))


class State(NamedTuple):
    count: int
    phase: str = ""
    sectors: int | None = None

    @property
    def pending(self):
        return ORDER[self.count] if self.phase else None

    @property
    def label(self):
        return f"{self.count}{self.phase}" + (str(self.sectors) if self.sectors is not None else "")

    def validate(self):
        require(check.integer(self.count, 0, 4) and self.phase in ("", "A", "U")
                and (self.count < 4 or not self.phase), "invalid observation state")
        if rc23() and self.pending in ("ethernet", "proxy"):
            require(check.integer(self.sectors, 0, 1 if self.count == 2 else 8),
                    "expected sector count for pending network operation")
        else:
            require(self.sectors is None, "sector count outside RC23 pending network operation")


def parse(labels, test=None):
    require(1 <= len(labels) <= 128, "expected 1 to 128 observations")
    seen, pairs = set(), []
    for label in labels:
        name, _, state = label.partition(":")
        require(re.fullmatch(r"[a-z0-9]{1,63}", name) and name not in seen, "invalid or repeated name")
        reader.named(name)
        seen.add(name)
        require(re.fullmatch(r"[0-3](?:[AU][0-8]?)?|4", state), "invalid state label")
        item = State(int(state[0]), state[1:2], int(state[2]) if len(state) == 3 else None)
        item.validate()
        pairs.append((name, item))
    require(pairs[0][1] == State(0), "need initial fault without journals")
    if LAB == getattr(evidence.bench, "RC24", None):
        require([state for _, state in pairs] == [State(0), State(4), State(0), State(4)][:len(pairs)],
                "expected full repair, rollback and reapplication on the fresh bench")
    require(test is None or test == pairs[-1][0], "--test must identify the last observation")
    return pairs


def validate_phase(history):
    require(1 <= len(history) <= 256 and re.fullmatch(r"(?:AVUR|AUR|AR)*(?:AVU?|AU?)?", history),
            "unknown or invalid transaction history")


def progress(old, new, previous, phases):
    """Reconstruct only the requested steps, rejecting hidden cycles and lost journals."""
    old.validate()
    new.validate()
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
            if old.sectors is not None:
                require(new.sectors < old.sectors, "undo did not reduce the pending sector prefix")
            if old.phase == "A":
                append(old.pending, "U")
            else:
                # The remaining changes of a second interrupted recovery
                # are undone under the existing durable U intent.
                require(old.sectors is not None and old.phase == "U", "invalid pending transition")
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


class ProxyValues:
    """Re-open only the two binary values using cells in the retained hive.

    The producer uses Microsoft Offreg. This second check works directly
    on memory and never loads a hive or creates a scratch file on replay.
    """
    def __init__(self, data):
        self.cells = reader.link.Cells(data)

    def value(self, path, field, kind):
        require(kind == 3 and field == "WinHttpSettings" and path in reader.link.VIEWS.values(),
                "unexpected WinHTTP field")
        _, vk = self.cells.value(path, field)
        record = self.cells.cell(vk)
        size = reader.link.number(record, 4)
        data = self.cells.cell(reader.link.number(record, 8))
        require(reader.link.number(record, 12) == kind and size in (20, 35) and size <= len(data),
                "invalid WinHTTP record")
        return bytes(data[:size])


def proxy_prefix(row, entry, count):
    """Recompute every eligible edit from the original, in disk-sector order.

    A rollback removes sectors from the end of the sequence. Therefore the
    same prefix identifies the exact permitted bytes during A and during U.
    Two registry fields in one sector always change together, regardless of
    how the value list was laid out by Windows.
    """
    backup = row["files"]["SOFTWARE.before"]
    data = bytearray(legacy.retained(backup).read_bytes())
    require(len(data) == entry["bytes"] and io.digest(data) == row["before_sha256"],
            "WinHTTP backup changed")
    values = ProxyValues(data)
    prior, changes = reader.link.proxy_changes(values.cells, values)
    require(same(prior, row["before_state"]), "WinHTTP backup does not match the observed views")
    edits, touched = {}, set()
    for pos, part in changes:
        for i, byte in enumerate(part, pos):
            require(0 <= i < len(data) and i not in touched, "overlapping WinHTTP edits")
            touched.add(i)
            if data[i] != byte:
                edits.setdefault(i // 512, []).append((i, byte))
    sectors = sorted(edits)
    changed = sum(len(v) for v in edits.values())
    require(1 <= len(sectors) <= 8 and check.integer(count, 0, len(sectors))
            and changed == 38 + int(prior["winhttp"]["version"] != 24)
            and same(row["projection"], dict(changed_bytes=changed, changed_sectors=len(sectors))),
            "wrong WinHTTP sector count or projection")
    for sector in sectors[:count]:
        for pos, byte in edits[sector]:
            data[pos] = byte
    require(io.digest(data) == entry["sha256"], "not the declared WinHTTP sector prefix")
    with legacy.retained(entry).open("rb") as stream:
        view = memoryview(data)
        for start in range(0, len(data), io.MIB):
            require(stream.read(io.MIB) == view[start:start + io.MIB], "WinHTTP prefix bytes differ")
        require(not stream.read(1), "long WinHTTP prefix")
    current, _ = reader.link.views(values)
    for sector in sectors[count:]:
        for pos, byte in edits[sector]:
            data[pos] = byte
    require(io.digest(data) == row["after_sha256"], "wrong final WinHTTP projection")
    return current


def layers(state, rows, reg, original):
    """Follow every retained backup, including layers hidden by later edits.

    No overwrite or speculative recovery is valid for an unknown third state.
    A pending operation never adds to the count of verified operations.
    """
    require(set(rows) == set(ORDER[:len(rows)]) and len(rows) >= state.count + bool(state.phase),
            "missing journal layer")
    require(len({row["parent"] for row in rows.values()}) <= 1, "inconsistent volume or config directory")
    target, side, pending_views = {}, None, {}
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
            if state.sectors is not None:
                if key == "proxy":
                    pending_views = proxy_prefix(row, reg[hive], state.sectors)
                else:
                    require(key == "ethernet" and same(row["projection"], dict(changed_bytes=1, changed_sectors=1))
                            and current == (after if state.sectors else before),
                            "not the declared Ethernet sector prefix")
                side = ("before" if state.sectors == 0 else
                        "after" if state.sectors == row["projection"]["changed_sectors"] else "partial")
            else:
                require(current in (before, after), "pending hive outside exact endpoints")
                side = "before" if current == before else "after"
            expected[hive] = current
        elif i < state.count:
            expected[hive] = after
    require(len(set(target.values())) == len(target), "distinct hives share an identity")
    require(all(reg[h]["sha256"] == expected[h] and reg[h]["bytes"] == original[h]["bytes"]
                for h in HIVES), "unexpected registry contents")
    return side, pending_views


def verify(pairs):
    chain = sha256(DOMAIN)
    verified, reference, transitions, phases = {}, {}, {}, {}
    seen, steps, previous = set(), [], State(0)
    observed_change = False
    for name, state in pairs:
        folder = reader.named(name)
        chain.update(state.label.encode("ascii") + b"\0")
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
        side, pending_views = layers(state, rows, reg, fault["registry"])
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
        network.update(pending_views)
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
        if rc23():
            total = rows[state.pending]["projection"]["changed_sectors"] if state.sectors is not None else None
            steps[-1].update(pending_sectors=state.sectors, total_sectors=total)
        previous, phases = state, observed
    return dict(chain_sha256=chain.hexdigest(), steps=steps, checked_deltas=transitions,
                complete_rollbacks=sum(s["restored"] for s in steps), pending=previous.pending,
                verified_rollback=steps[-1]["restored"], windows_function_tested=False,
                interruption_proven=False)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--test", help="capture this new observation from detached Work.vhdx")
    labs = cli.add_mutually_exclusive_group()
    labs.add_argument("--rc23-lab", action="store_true", help="use only the RC23 sector-interruption lab")
    labs.add_argument("--rc24-lab", action="store_true", help="use only the fresh RC24 batch lab")
    cli.add_argument("--expect", nargs="+", required=True, metavar="NAME:COUNT[AU[SECTORS]]")
    cli.add_argument("--chain-sha256", help="recheck against an independently recorded digest")
    args = cli.parse_args()
    try:
        if args.rc23_lab:
            select_rc23()
        if args.rc24_lab:
            select_rc24()
        pairs = parse(args.expect, args.test)
        if args.test:
            capture(args.test)
        summary = verify(pairs)
        if args.chain_sha256 is not None:
            require(args.chain_sha256 == summary["chain_sha256"], "unexpected chain digest")
        print(json.dumps(summary, indent=2, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, IndexError, struct.error) as error:
        raise SystemExit(("RC24" if args.rc24_lab else "RC23" if args.rc23_lab else "RC22") + " readback failed: " +
                         (str(error) if type(error) is ValueError else type(error).__name__))
