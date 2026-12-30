"""Verify the RC12 network receipts without opening a disk, hive, guest or provider.

python -B rc12_chain.py --fault fault32 F4-repair-1 F4-undo-1
python -B rc12_chain.py --fault fault32 F4-repair-1 F4-undo-1 F5-repair-1 F5-undo-1 F5-repair-2

Supply --usb-sha256 F4=<pin> once per build to compare against release hashes.
The chain digest commits to the selected relative names and exact JSON bytes
in order. Record it independently before using --chain-sha256 to recheck.
The readback producer does not record a whole-disk digest. Those observations
are paired by trial name and checked by content. This is a consistency check,
not a signature, a second read of the media or a Windows functional test.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import stat

LAB = Path(r"D:\ailab\KernAid-RC12-Lab")
BUILD = r"F[1-9][0-9]?"
PASS = re.compile("(" + BUILD + r")-(repair|undo)-([1-9][0-9]?)")
DOMAIN = b"KernAid.RC12.network-receipts.v1\0"
HIVES = {"ethernet": "SYSTEM", "proxy": "SOFTWARE"}
VIEWS = ("winhttp", "winhttp_x86")
ERRORS = {f"{status}_{op}_operations" for status in ("failed", "invalid")
          for op in ("rd", "wr", "flush", "unmap")}
TOOLS = {"network", "drivers", "boot", "load", "pressure", "thermal", "tcp", "swap", "uptime"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def integer(value, low=0, high=2**63 - 1):
    return type(value) is int and low <= value <= high


def pin(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value) is not None and value != "0" * 64


def same(left, right):
    # JSON booleans must not stand in for 0/1 even in nested measurements.
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def unique(pairs):
    require(len(dict(pairs)) == len(pairs), "duplicate JSON field")
    return dict(pairs)


def read_json(path, chain):
    require(path.is_relative_to(LAB) and path.suffix == ".json", "wrong lab input")
    for folder in path.parents:
        info = folder.lstat()
        require(stat.S_ISDIR(info.st_mode) and not info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT,
                "linked lab directory")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and not info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            and 0 < info.st_size <= 65536, "unsafe receipt")
    with path.open("rb") as stream:
        raw = stream.read(65537)
    require(len(raw) == info.st_size, "receipt changed during read")
    chain.update(path.relative_to(LAB).as_posix().encode("ascii") + b"\0" + sha256(raw).digest())
    obj = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    require(isinstance(obj, dict), "expected a receipt")
    return obj


def evidence(item, low, high, hive=False):
    fields = {"bytes", "sha256"} | ({"sequence_matches"} if hive else set())
    require(set(item) == fields and integer(item["bytes"], low, high) and pin(item["sha256"])
            and (item["bytes"] == 0) == (item["sha256"] == sha256(b"").hexdigest())
            and (not hive or item["sequence_matches"] is True and item["bytes"] % 4096 == 0),
            "invalid size, hash or registry sequence")


def baseline(fault):
    require(same(fault["journals"], {}) and same(fault["service"], dict(current=1, default=1, spooler=2, wsearch=2)),
            "expected original RC12 service state and no prior journals")
    reg = fault["registry"]
    require(set(reg) == {h + suffix for h in HIVES.values() for suffix in ("", ".LOG1", ".LOG2")},
            "expected two complete registry hives and four logs")
    for key, entry in reg.items():
        hive = key in HIVES.values()
        evidence(entry, 4096 if hive else 0, (384 if hive else 128) << 20, hive)
    evidence(fault["hosts"], 1, 1 << 20)
    version = fault["network"]["winhttp"]["version"]
    require(integer(version) and version in (24, 40), "wrong native WinHTTP format")
    proxy = dict(present=True, version=version, mode="lab-loopback", flags=3, bytes=35)
    expected = dict(ethernet=dict(config_flags=1, current=1, netvsc_matches=1),
                    winhttp=proxy, winhttp_x86=dict(proxy, version=24),
                    hosts=dict(update_entries=0, loopback_or_zero=0))
    require(same(fault["network"], expected), "initial dual fault is not established")
    direct = dict(present=True, version=24, flags=1, bytes=20, mode="direct")
    return dict(expected, ethernet=dict(expected["ethernet"], config_flags=0),
                winhttp=direct, winhttp_x86=direct)


def journals(fault, observation, phases, reference):
    repaired = phases.endswith("V")
    records = observation["journals"]
    require(set(records) == set(HIVES), "missing or extra backup transaction")
    current = {}
    for kind, hive in HIVES.items():
        job = records[kind]
        original = fault["registry"][hive]
        prior = fault["network"]
        state = prior[kind] if kind == "ethernet" else {key: prior[key] for key in VIEWS}
        require(job["verified"] is True and job["complete"] is True and job["plan_valid"] is True
                and job["active_matches_before"] is (not repaired) and job["active_matches_after"] is repaired
                and same(job["before_state"], state) and job["phases"] == phases, "unverified operation or sequence")
        files = job["files"]
        require(set(files) == {hive + ".before", "plan.v1", "phases.v1"}
                and same(files[hive + ".before"], {key: original[key] for key in ("bytes", "sha256")})
                and same(files["phases.v1"], dict(bytes=len(phases), sha256=sha256(phases.encode()).hexdigest())),
                "changed backup or phase log")
        evidence(files["plan.v1"], 1, 1024)
        delta = job["projection"]
        sectors = delta["changed_sectors"]
        # Each 35-byte fixed loopback view has 15 nonzero endpoint bytes,
        # two size fields, one flag and one length. Only the native header
        # can additionally change from 40 to 24.
        changed = 1 if kind == "ethernet" else 38 + int(prior["winhttp"]["version"] != 24)
        require(integer(sectors, 1, 1 if kind == "ethernet" else 8)
                and same(delta, dict(changed_bytes=changed, changed_sectors=sectors, expected_changes=True))
                and same(job["edits"], sectors), "unexpected registry edit extent")
        after = job["after_sha256"]
        require(pin(after) and after != original["sha256"]
                and same(observation["registry"][hive], dict(original, sha256=after) if repaired else original),
                "active registry does not match the expected projection")
        current[kind] = dict(after=after, plan=files["plan.v1"], sectors=sectors, changed=changed)
    require(reference is None or same(reference, current), "different plan, projection or repaired registry")
    return current


def readback(fault, observation, phases, reference):
    expected = baseline(fault)
    require(observation["disk"] == "Work.vhdx" and same(observation["partition"], 3)
            and observation["raw_hive_no_replay"] is True, "wrong disk, partition or replay")
    require(same(fault["hosts"], observation["hosts"]) and same(fault["service"], observation["service"])
            and same(observation["network"], expected if phases.endswith("V") else fault["network"]),
            "unexpected network, hosts or service configuration")
    reg = observation["registry"]
    require(set(fault["registry"]) == set(reg) and all(same(reg[k], v) for k, v in fault["registry"].items()
                                                       if k not in HIVES.values()), "registry log mismatch")
    if phases:
        return journals(fault, observation, phases, reference)


def io_check(proof, io, actions):
    require(same(io, dict(samples=proof["io_samples"], geometry=proof["geometry"], shutdown=proof["shutdown"]))
            and same(io["shutdown"], dict(quit_acknowledged=True, orderly=True, exit_code=0))
            and same(io["geometry"], dict(block_bytes=32 << 20, logical_sector_bytes=512)),
            "inconsistent QMP, shutdown or geometry")
    order = [action + suffix for action in actions for suffix in ("-before", "-after")]
    rows = io["samples"]
    require([r["phase"] for r in rows] == order, "missing or out-of-order I/O sample")
    previous = {}
    written = 0
    for i, row in enumerate(rows):
        require(row["healthy"] is row["running"] is row["backend_ok"] is True, "backend not healthy")
        for key in ("boot", "fixture"):
            stats = row[key]
            require(set(stats) == ERRORS | {"rd_bytes", "wr_bytes", "flush_operations"}
                    and all(integer(v) for v in stats.values()) and stats["rd_bytes"] > 0
                    and not any(stats[k] for k in ERRORS)
                    and all(stats[k] >= v for k, v in previous.get(key, {}).items()), "invalid I/O counters")
            if key == "boot":
                require(stats["wr_bytes"] == 0, "USB modified")
            elif i % 2:
                require(stats["wr_bytes"] > written and stats["rd_bytes"] > previous[key]["rd_bytes"]
                        and stats["flush_operations"] > previous[key]["flush_operations"],
                        "missing reads, writes or flush during operation")
                written = stats["wr_bytes"]
            else:
                require(stats["wr_bytes"] == written, "write before local approval")
            previous[key] = stats
    require(same(proof["exercise"]["written_bytes"], written), "wrong total write count")


def execution(proof, io, trial, repair):
    build, action, attempt = trial.groups()
    require(proof["build"] == build and same(proof["attempt"], int(attempt)) and proof["step"] == action
            and (action == "repair") == repair, "wrong pass, step or attempt")
    actions = ["ethernet-apply", "proxy-apply"] if repair else ["proxy-undo", "ethernet-undo"]
    question = "ripara la rete e windows update" if repair else "annulla riparazione rete e windows update"
    job = proof["exercise"]
    tools = job["observations"]
    require(job["local_chat"] == question and job["rechecked"] == actions and pin(job["serial_sha256"])
            and job["gemrouter"] is job["specialists"] is job["saw_link_down"] is job["direct_confirmed"] is repair
            and job["no_virtual_nic"] is (not repair) and isinstance(tools, list) and bool(tools) == repair
            and len(tools) <= 18 and all(k in TOOLS for k in tools), "missing live advice, isolation or recheck")
    io_check(proof, io, actions)


def verify(fault, passes, pins=None, first=None, last=None, seal=None):
    require(re.fullmatch(r"fault[0-9]{1,3}", fault) and 1 <= len(passes) <= 128
            and len(set(passes)) == len(passes), "invalid case list")
    chain = sha256(DOMAIN)
    original = read_json(LAB / "Observed" / fault / "readback.json", chain)
    readback(original, original, "", None)
    reference, media, disks = None, {}, set()
    phases = ""
    previous = first
    for index, name in enumerate(passes):
        trial = PASS.fullmatch(name)
        require(trial, "invalid pass name")
        try:
            proof = read_json(LAB / "Prove" / name / "result.json", chain)
            io = read_json(LAB / "Prove" / name / "io.json", chain)
            observed = read_json(LAB / "Observed" / name / "readback.json", chain)
            repair = index % 2 == 0
            execution(proof, io, trial, repair)
            build = trial[1]
            usb, before, after = proof["usb_sha256"], proof["before"], proof["after"]
            require(pin(usb) and media.setdefault(build, usb) == usb and pin(before) and pin(after)
                    and before != after and (previous is None or before == previous)
                    and after not in disks, "broken disk or USB identity chain")
            disks.update((before, after))
            previous = after
            phases += "AV" if repair else "UR"
            reference = readback(original, observed, phases, reference)
        except (ValueError, KeyError, TypeError, OSError, RecursionError) as error:
            reason = str(error) if type(error) is ValueError else "missing or malformed receipt"
            raise ValueError(f"{name} - {reason}") from None
    require(not pins or media == pins, "release digest mismatch or missing build pin")
    require(last is None or previous == last, "final disk digest mismatch")
    require(seal is None or chain.hexdigest() == seal, "receipt digest mismatch")
    return dict(passes=passes, journal_phases=phases, verified_undos=len(passes)//2,
                state="projected" if repair else "original-fault", chain_sha256=chain.hexdigest(),
                release_pins_checked=bool(pins), endpoint_pins_checked=first is not None and last is not None,
                edits={k: dict(changed_bytes=v["changed"], sectors=v["sectors"]) for k, v in reference.items()},
                receipts_only=True, windows_function_tested=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--fault", default="fault32")
    cli.add_argument("--initial-sha256")
    cli.add_argument("--final-sha256")
    cli.add_argument("--chain-sha256")
    cli.add_argument("--usb-sha256", action="append", default=[], metavar="BUILD=SHA256")
    cli.add_argument("passes", nargs="+")
    args = cli.parse_args()
    anchors = [value.lower() if value is not None else None
               for value in (args.initial_sha256, args.final_sha256, args.chain_sha256)]
    require(all(v is None or pin(v) for v in anchors), "invalid digest")
    pins = {}
    for value in args.usb_sha256:
        build, _, digest = value.partition("=")
        require(re.fullmatch(BUILD, build) and build not in pins and pin(digest.lower()),
                "duplicate or invalid release pin")
        pins[build] = digest.lower()
    print(json.dumps(verify(args.fault, args.passes, pins, *anchors), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, KeyError, OSError, RecursionError) as error:
        raise SystemExit(str(error) if type(error) is ValueError else "missing or malformed receipt")
