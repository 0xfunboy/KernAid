"""Verify RC19 observations of one combined lab fault, including any prefix.

python -B rc19_evidence.py f:fault a:print b:search c:repair d:undo e:undo-search f2:undo-print

Read the protected objects and JSON only. No disk, guest, provider or local
registry access. This commits to the selected observations in order. Record
the chain hash independently to detect replacement. A successful readback
is not a whole-disk digest or a functional test after booting Windows.
"""
import argparse
from hashlib import file_digest, sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path


def load(filename):
    spec = spec_from_file_location("_" + filename, Path(__file__).with_name(filename + ".py"))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


reader = load("rc19_readback")
check = load("rc12_chain")
check.LAB = reader.LAB
io, require, same = reader.io, check.require, check.same
ORDER = ("Spooler", "WSearch", "ethernet", "proxy")
OPS = {"print": ORDER[:1], "search": ORDER[1:2], "ethernet": ORDER[2:3],
       "proxy": ORDER[3:], "repair": ORDER[2:]}
DOMAIN = b"KernAid.RC19.offline-receipts.v1\0"


def retained(entry):
    path = reader.LAB / "Observed" / reader.BLOBS / entry["sha256"]
    io.regular(path)
    require(path.stat().st_size == entry["bytes"], "retained object size mismatch")
    return path


def objects(index, verified):
    for name, entry in index.items():
        check.evidence(entry, 0, reader.LIMITS[name])
        key = entry["sha256"]
        if key not in verified:
            with retained(entry).open("rb") as stream:
                require(file_digest(stream, "sha256").hexdigest() == key, "retained object hash mismatch")
            verified[key] = entry["bytes"]
        require(verified[key] == entry["bytes"], "inconsistent object length")


def baseline(report, index):
    service = dict(current=1, default=1, spooler=4, wsearch=4)
    require(same(report["service"], service), "expected two disabled services")
    registry = report["registry"]
    require(set(registry) == {h + ext for h in reader.base.HIVES for ext in ("", ".LOG1", ".LOG2")},
            "expected complete registry hives and logs")
    for key, entry in registry.items():
        hive = key in reader.base.HIVES
        check.evidence(entry, 4096 if hive else 0, reader.INPUTS[io.CONFIG + key], hive)
    check.evidence(report["hosts"], 1, io.MIB)
    version = report["network"]["winhttp"]["version"]
    require(check.integer(version) and version in (24, 40), "wrong native WinHTTP format")
    loop = dict(present=True, version=version, mode="lab-loopback", flags=3, bytes=35)
    eth = dict(config_flags=1, current=1, netvsc_matches=1)
    expected = dict(ethernet=eth, winhttp=loop, winhttp_x86=dict(loop, version=24),
                    hosts=dict(update_entries=0, loopback_or_zero=0))
    require(same(report["network"], expected), "initial network faults not established")
    binaries = report["binaries"]
    require(set(binaries) == set(io.BINS), "missing service binary")
    for name in io.BINS:
        path = io.SYSTEM32 + name
        streams = {p: retained(index[p]).read_bytes() for p in (path, path + io.WOF) if p in index}
        measured = io.binary_evidence(name, streams)
        require(measured["expected"] and same(binaries[name], measured), "service binary pin mismatch")
    direct = dict(present=True, version=24, flags=1, bytes=20, mode="direct")
    return dict(ethernet=dict(eth, config_flags=0), winhttp=direct, winhttp_x86=direct)


def delta_bytes(before, after):
    """Count all modified bytes and sectors, without a Python loop over whole hives."""
    require(before["bytes"] == after["bytes"], "registry length changed")
    changes = []
    with retained(before).open("rb") as left, retained(after).open("rb") as right:
        for pos in range(0, before["bytes"], io.MIB):
            old, new = left.read(io.MIB), right.read(io.MIB)
            require(len(old) == len(new) == min(io.MIB, before["bytes"] - pos), "short retained hive")
            if old == new:
                continue
            for i, (a, b) in enumerate(zip(old, new), pos):
                if a != b:
                    require(len(changes) < 40, "excess registry edits")
                    changes.append((i, a, b))
    return changes


def transition(key, before, after, journal, fault, undo):
    """The two sides are always in forward order, including for a restore."""
    changes = delta_bytes(before, after)
    sectors = len({i // 512 for i, _, _ in changes})
    expected = dict(changed_bytes=len(changes), changed_sectors=sectors)
    if key == "proxy":
        require(len(changes) == 38 + int(fault["network"]["winhttp"]["version"] != 24)
                and 1 <= sectors <= 8, "wrong WinHTTP registry delta")
    else:
        pair = (1, 0) if key == "ethernet" else (4, 2)
        require(len(changes) == 1 and changes[0][1:] == pair, "wrong enable/disable delta")
        if key in io.STORES:
            expected["start_offset"] = changes[0][0]
    require(same(journal["projection"], expected) and before["sha256"] == journal["before_sha256"]
            and after["sha256"] == journal["after_sha256"], "wrong before/after projection")
    if key != "proxy":
        position, disabled, enabled = changes[0]
        expected.update(byte_offset=position, from_byte=enabled if undo else disabled,
                        to_byte=disabled if undo else enabled)
    return expected


def advance(action, active, phases):
    undo = action.startswith("undo")
    name = "repair" if action == "undo" else action.removeprefix("undo-")
    require(name in OPS, "unrecognized operation")
    keys = OPS[name]
    if undo:
        require(tuple(active[-len(keys):]) == keys, "out-of-order restore")
        del active[-len(keys):]
    else:
        require(ORDER[len(active):len(active) + len(keys)] == keys, "out-of-order repair")
        active.extend(keys)
    for key in keys:
        phases[key] = phases.get(key, "") + ("UR" if undo else "AV")
    return keys, undo


def verify_journals(report, index, phases, reference, fault):
    records, reg = report["journals"], report["registry"]
    require(set(records) == set(phases), "missing or extra transaction")
    for key, phase in phases.items():
        row = records[key]
        root, hive = reader.STORES[key]
        files = {leaf: index[root + "\\" + leaf] for leaf in (hive + ".before", "plan.v1", "phases.v1")}
        require(same(row["files"], files) and row["verified"] is True and row["plan_valid"] is True
                and row["log_binding_matches"] is True and row["phases"] == phase
                and same(files["phases.v1"], io.evidence(phase.encode("ascii"))), "bad transaction log")
        before, after = row["before_sha256"], row["after_sha256"]
        size = reg[hive]["bytes"]
        require(check.pin(before) and check.pin(after) and before != after
                and same(files[hive + ".before"], dict(bytes=size, sha256=before))
                and row["active_matches_before"] is (reg[hive]["sha256"] == before)
                and row["active_matches_after"] is (reg[hive]["sha256"] == after),
                "backup or active registry mismatch")
        if key in io.STORES:
            prior = dict(fault["service"], spooler=2 if key == "WSearch" else 4)
        elif key == "ethernet":
            prior = fault["network"][key]
        else:
            prior = {view: fault["network"][view] for view in reader.link.VIEWS}
        require(same(row["before_state"], prior), "wrong backup state")
        logs = [reg[hive + ext] for ext in (".LOG1", ".LOG2")]
        plan = retained(files["plan.v1"]).read_bytes()
        identity = reader.binding(key, plan, size, before, after, row["projection"], logs)
        require(all(row[k] == v for k, v in identity.items()), "plan target mismatch")
        receipt = dict(identity, before=before, after=after, projection=row["projection"], plan=files["plan.v1"])
        require(same(reference.setdefault(key, receipt), receipt), "different plan, backup or projected result")
    reader.validate_layers(report)


def verify(pairs):
    """Check ordered (observation name, action) pairs starting at the four faults."""
    pairs = list(pairs)
    require(1 <= len(pairs) <= 128 and pairs[0][1] == "fault", "expected initial fault")
    chain = sha256(DOMAIN)
    seen, verified, phases, reference = set(), {}, {}, {}
    active, steps, previous = [], [], None
    full_repairs = full_rollbacks = 0
    complete = False
    for name, action in pairs:
        folder = reader.named(name)
        require(name.casefold() not in seen, "duplicate observation")
        seen.add(name.casefold())
        try:
            chain.update(action.encode("ascii") + b"\0")
            report = check.read_json(folder / "readback.json", chain)
            index = check.read_json(folder / "objects.json", chain)
            if previous is None:
                keys, undo = (), False
            else:
                keys, undo = advance(action, active, phases)
            allowed = set(reader.INPUTS) | reader.BINS
            allowed.update(p + io.WOF for p in reader.BINS if p + io.WOF in index)
            for key in phases:
                root, hive = reader.STORES[key]
                allowed.update(root + "\\" + leaf for leaf in (hive + ".before", "plan.v1", "phases.v1"))
            require(set(index) == allowed, "unexpected object index")
            objects(index, verified)
            reg = report["registry"]
            require(report["disk"] == reader.DISK and same(report["partition"], 3)
                    and report["raw_hive_no_replay"] is True, "wrong target or read mode")
            static = {p: v for p, v in index.items() if p in reader.INPUTS or p.removesuffix(io.WOF) in reader.BINS}
            for hive in reader.base.HIVES:
                static.pop(io.CONFIG + hive)
            if previous is None:
                fault, fixed = report, static
                direct = baseline(fault, index)
            require(same(static, fixed) and same(report["binaries"], fault["binaries"])
                    and same(report["hosts"], index[reader.base.ETC + "hosts"])
                    and set(reg) == set(fault["registry"]), "changed hosts, binaries or registry logs")
            for key, entry in reg.items():
                measured = index[io.CONFIG + key]
                if key in reader.base.HIVES:
                    measured = dict(measured, sequence_matches=True)
                require(same(entry, measured), "registry observation differs from index")
            expected = dict(fault["service"], spooler=2 if "Spooler" in active else 4,
                            wsearch=2 if "WSearch" in active else 4)
            network = dict(fault["network"])
            if "ethernet" in active:
                network.update(ethernet=direct["ethernet"])
            if "proxy" in active:
                network.update({v: direct[v] for v in reader.link.VIEWS})
            require(same(report["service"], expected) and same(report["network"], network),
                    "wrong combined service or network state")
            verify_journals(report, index, phases, reference, fault)
            deltas = {}
            if previous is not None:
                untouched = set(reader.base.HIVES)
                for key in keys:
                    hive = reader.STORES[key][1]
                    untouched.remove(hive)
                    old, new = previous[hive], reg[hive]
                    if undo:
                        old, new = new, old
                    deltas[key] = transition(key, old, new, report["journals"][key], fault, undo)
                require(all(same(previous[k], reg[k]) for k in untouched), "unrelated registry hive changed")
            if tuple(active) == ORDER:
                full_repairs += 1
                complete = True
            if not active:
                require(same(reg, fault["registry"]), "original registry not restored byte for byte")
                if complete:
                    full_rollbacks += 1
                    complete = False
            steps.append(dict(name=name, action=action, active=list(active), edits=deltas,
                              registry={k: reg[k]["sha256"] for k in reader.base.HIVES}))
            previous = reg
        except (ValueError, KeyError, TypeError, IndexError, OSError, RecursionError) as error:
            reason = str(error) if type(error) is ValueError else "missing or malformed evidence"
            raise ValueError(f"{name} - {reason}") from None
    return dict(steps=steps, journals=phases, verified_rollback=full_rollbacks > 0,
                full_repairs=full_repairs, full_rollbacks=full_rollbacks,
                chain_sha256=chain.hexdigest(), windows_function_tested=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("pairs", metavar="NAME:ACTION", nargs="+")
    cli.add_argument("--chain-sha256")
    args = cli.parse_args()
    try:
        pairs = [item.split(":") for item in args.pairs]
        require(all(len(p) == 2 for p in pairs), "expected NAME:ACTION")
        result = verify(pairs)
        require(args.chain_sha256 is None or result["chain_sha256"] == args.chain_sha256,
                "observation chain digest mismatch")
    except ValueError as error:
        cli.error(str(error))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
