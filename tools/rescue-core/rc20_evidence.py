"""Verify complete RC20 batch observations, including any prefix, without opening a disk.

python -B rc20_evidence.py fault20:fault O1-apply-1:all O1-undo-1:undo-all O1-apply-2:all
Add --trial-receipts --usb-sha256 HEX for independent serial, backend, media
and whole-disk receipt checks. Repeat --usb-sha256 O1=HEX for multiple builds.
Add --rc21-lab for the separate O3 and O4 observations on the fresh installation.

Backups prove the SYSTEM dependency chain. The relative time of the independent
SOFTWARE change and the number of boots require the optional trial evidence.
Record chain_sha256 outside the lab for a later --chain-sha256 recheck.
"""
import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re

import rc20_bench as bench

_spec = spec_from_file_location("_rc20_reader", Path(__file__).with_name("rc20_readback.py"))
capture = module_from_spec(_spec)
_spec.loader.exec_module(capture)
reader, io, LAB, HIVES = capture.reader, capture.io, capture.LAB, capture.HIVES
legacy = capture.load("rc19_evidence")
legacy.reader, legacy.io = reader, io
check = legacy.check
check.LAB = LAB
require, same = check.require, check.same
ORDER = legacy.ORDER
ACTIONS = ("service", "search", "ethernet", "proxy")
REQUEST = "ripara la stampa la ricerca di windows la rete e windows update"
DOMAIN = b"KernAid.RC20.batch-receipts.v1\0"
PROOFS = LAB / "Prove"


def select_rc21():
    """Separate evidence roots, object stores and commitment domains."""
    global LAB, PROOFS, DOMAIN
    capture.select_rc21()
    LAB = check.LAB = capture.LAB
    PROOFS = LAB / "Prove"
    DOMAIN = b"KernAid.RC20.batch-receipts.RC21-lab.v1\0"


def files_for(report, index, phases, verified):
    bench.check_identity(LAB, report)
    allowed = set(reader.INPUTS) | reader.BINS
    allowed.update(p + io.WOF for p in reader.BINS if p + io.WOF in index)
    for key in phases:
        root, hive = reader.STORES[key]
        allowed.update(root + "\\" + leaf for leaf in (hive + ".before", "plan.v1", "phases.v1"))
    require(set(index) == allowed, "unexpected object index")
    legacy.objects(index, verified)
    require(report["disk"] == reader.DISK and same(report["partition"], 3)
            and report["raw_hive_no_replay"] is True, "wrong target or read mode")
    require(same(report["hosts"], index[reader.base.ETC + "hosts"]), "hosts receipt mismatch")
    for key, entry in report["registry"].items():
        measured = index[io.CONFIG + key]
        if key in HIVES:
            measured = dict(measured, sequence_matches=True)
        require(same(entry, measured), "registry observation differs from index")
    return {p: v for p, v in index.items()
            if p.removesuffix(io.WOF) in reader.BINS or p in reader.INPUTS and Path(p).name not in HIVES}


def changes(report, previous, fault, undo):
    """Use the next real backup as the output of the previous SYSTEM change.

    Full restore walks the same dependencies backwards, never using a
    projected hive or an inferred phase as a substitute for retained input.
    """
    rows = report["journals"]
    live = report["registry"]
    forward = previous if undo else live
    before = {k: rows[k]["files"][reader.STORES[k][1] + ".before"] for k in ORDER}
    after = dict(Spooler=before["WSearch"], WSearch=before["ethernet"],
                 ethernet=forward["SYSTEM"], proxy=forward["SOFTWARE"])
    state = {h: previous[h]["sha256"] for h in HIVES}
    sequence = []
    for key in reversed(ORDER) if undo else ORDER:
        hive = reader.STORES[key][1]
        start, end = (after[key], before[key]) if undo else (before[key], after[key])
        require(state[hive] == start["sha256"], "incorrect registry predecessor")
        delta = legacy.transition(key, before[key], after[key], rows[key], fault, undo)
        state[hive] = end["sha256"]
        sequence.append(dict(operation=key, hive=hive, before=start["sha256"], after=end["sha256"],
                             edits=delta))
    require(state == {h: live[h]["sha256"] for h in HIVES}, "unexplained registry change")
    return sequence


def read_private(path, maximum, chain):
    require(path.is_relative_to(PROOFS), "invalid receipt location")
    io.regular(path)
    size = path.stat().st_size
    require(0 < size <= maximum, "unsafe receipt size")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) == size, "receipt changed while reading")
    chain.update(path.relative_to(LAB).as_posix().encode("ascii") + b"\0" + sha256(raw).digest())
    return raw


def backend(proof, receipt, actions, undo):
    require(same(receipt, dict(samples=proof["io_samples"], geometry=proof["geometry"],
                              shutdown=proof["shutdown"]))
            and same(receipt["shutdown"], dict(quit_acknowledged=True, orderly=True, exit_code=0))
            and same(receipt["geometry"], dict(block_bytes=32 << 20, logical_sector_bytes=512)),
            "inconsistent geometry, QMP transcript or shutdown")
    expected = ([] if undo else ["live"]) + ["before-confirmation"]
    expected.extend(action + "-after" for action in actions)
    expected.append("verified")
    rows = receipt["samples"]
    require([r["phase"] for r in rows] == expected, "missing or reordered backend sample")
    previous, written = {}, 0
    for row in rows:
        require(row["healthy"] is row["running"] is row["backend_ok"] is True, "unhealthy backend")
        for device in ("boot", "fixture"):
            stats = row[device]
            prior = previous.get(device, {})
            require(set(stats) == check.ERRORS | {"rd_bytes", "wr_bytes", "flush_operations"}
                    and all(check.integer(v) for v in stats.values()) and stats["rd_bytes"] > 0
                    and not any(stats[k] for k in check.ERRORS)
                    and all(stats[k] >= v for k, v in prior.items()), "invalid I/O counters")
            if device == "boot":
                require(stats["wr_bytes"] == 0, "write to USB")
            elif row["phase"].endswith("-after"):
                require(all(stats[k] > prior[k] for k in ("rd_bytes", "wr_bytes", "flush_operations")),
                        "missing reads, writes or flush during operation")
                written = stats["wr_bytes"]
            else:
                require(stats["wr_bytes"] == written, "write outside approved steps")
            previous[device] = stats
    require(same(proof["exercise"]["written_bytes"], written), "wrong total write count")


STATE = re.compile(rb"KERNAID_NET state=(\S+)")
REMOTE = re.compile(rb"KERNAID_(?:AI_CONFIRM|AI_ANSWER|TOOL_|REVIEW_|LEARN_|SPECIALISTS_)")
READ = b"KERNAID_NTFS_MOUNT write=0 code=0"
WRITE = b"KERNAID_NTFS_MOUNT write=1 code=0"
DIRECT = b"KERNAID_WINHTTP_DIRECT_CONFIRMED"


def ordered(raw, *tokens):
    cursor = 0
    for token in tokens:
        start = raw.find(token, cursor)
        require(start >= 0, "missing or out-of-order serial marker")
        cursor = start + len(token)


def wireless(raw, job, start, ready, confirmation, undo):
    require(job["gemrouter"] is job["saw_link_down"] is (not undo)
            and job["no_virtual_nic"] is undo, "wrong connectivity receipt")
    tools = re.findall(rb"KERNAID_TOOL_DONE id=([a-z0-9_-]+)", raw)
    require([k.decode("ascii") for k in tools] == job["observations"] and bool(tools) == (not undo)
            and job["specialists"] is (b"KERNAID_SPECIALISTS_OK" in raw), "tool receipt mismatch")
    if undo:
        require(job["radio"] is None and not REMOTE.search(raw)
                and set(STATE.findall(raw)) == {b"no-device"}
                and b"KERNAID_WIFI_ASSOCIATED" not in raw and b"LAB_WLAN_ONLY" not in raw
                and b"KERNAID_GUI_READY mode=uefi" in raw[:start], "undo required offline UEFI boot")
        return
    radio = job["radio"]
    security = radio["security"]
    require(security in ("WPA2-PSK", "WPA3-SAE")
            and same(radio, dict(wireless_only=True, security=security, carrier=True, dhcp=True,
                                 gemrouter=True, ap_down=True, route_and_dns_gone=True,
                                 station_stopped=True, offline=True)), "incomplete wireless receipt")
    for marker in (b"LAB_WLAN_ONLY", b"LAB_CARRIER_OK", b"LAB_ROUTE_OK", b"KERNAID_GUI_WLAN_START",
                   b"KERNAID_WIFI_ASSOCIATED", b"KERNAID_WIFI_DHCP_OK", b"LAB_AP_DOWN", b"LAB_ROUTE_GONE",
                   b"KERNAID_WIFI_STOPPED", b"KERNAID_AI_CONFIRM", b"KERNAID_AI_ANSWER_OK"):
        require(raw.count(marker) == 1, "wrong wireless or AI event count")
    require(b"KERNAID_NET state=ready" not in raw[:raw.index(b"KERNAID_WIFI_ASSOCIATED")],
            "network available before wireless association")
    ordered(raw[:start], b"LAB_WLAN_ONLY", b"KERNAID_GUI_READY mode=bios", b"KERNAID_GUI_WLAN_START",
            b"KERNAID_WIFI_PACK_OK", b"KERNAID_WIFI_ASSOCIATED", b"KERNAID_WIFI_DHCP_OK",
            b"KERNAID_GUI_WLAN_CONNECTED", b"KERNAID_NET state=ready")
    ordered(raw[:start], b"LAB_CARRIER_OK", b"LAB_ROUTE_OK")
    ap = raw.index(b"LAB_AP_DOWN")
    ordered(raw[ready:ap], b"KERNAID_OFFLINE_ADVICE", b"KERNAID_AI_CONFIRM",
            b"KERNAID_TOOL_PLAN source=gemrouter", b"KERNAID_TOOL_DONE id=",
            b"KERNAID_AI_ANSWER_OK", b"KERNAID_OFFLINE_CHAT_PLAN action=batch-plan")
    require(not REMOTE.search(raw[:ready]) and not REMOTE.search(raw[ap:])
            and raw.count(b"KERNAID_OFFLINE_ADVICE") == raw.count(b"KERNAID_OFFLINE_CHAT_PLAN action=") == 1
            and b"KERNAID_TOOL_PLAN source=local" not in raw
            and set(STATE.findall(raw[start:ap])) == {b"ready"}, "unexpected AI route or link state")
    teardown = raw[ap:confirmation]
    states = STATE.findall(teardown)
    require(b"LAB_ROUTE_GONE" in teardown and b"KERNAID_WIFI_STOPPED" in teardown
            and states and states[-1] == b"no-device"
            and set(states) <= {b"no-link", b"scanning", b"no-device"}
            and all(s == b"no-device" for s in STATE.findall(raw[confirmation:])),
            "wireless not isolated before confirmation")


def transcript(raw, job, actions, undo):
    require(sha256(raw).hexdigest() == job["serial_sha256"] and not re.search(
        rb"KERNAID_(?:AI_UNAVAILABLE|LOCAL_GUIDE|OFFLINE_FAILED|LAB_FAILED|SERVICE_RECOVERY_REQUIRED|"
        rb"BATCH_(?:FAILED|CANCEL|ERROR))", raw), "changed serial or trial failure")
    suffix = f" undo={int(undo)} count=4".encode("ascii")
    sequence = [tag + suffix for tag in (b"PREFLIGHT", b"READY", b"CONFIRM", b"AUTHORIZED")]
    for action in actions:
        sequence.extend(tag + action.encode("ascii") for tag in (b"STEP action=", b"VERIFIED action="))
    sequence.append(b"DONE" + suffix)
    events = list(re.finditer(rb"KERNAID_BATCH_(PREFLIGHT|READY|CONFIRM|AUTHORIZED|STEP|VERIFIED|DONE)\b"
                              rb"([^\r\n]*)", raw))
    require([m[1] + m[2].rstrip() for m in events] == sequence, "wrong batch order or approvals")
    start, ready, confirmation = (m.start() for m in events[:3])
    ordered(raw[:start], b"KERNAID_AI_PREVIEW", b"KERNAID_OFFLINE_TARGETS count=3",
            b"KERNAID_OFFLINE_SELECTED index=1", b"KERNAID_WORKLIST_READY index=1")
    require(raw.count(DIRECT) == int(not undo) and job["direct_confirmed"] is (not undo)
            and (undo or confirmation < raw.index(DIRECT) < events[4].start())
            and raw.count(b"KERNAID_NTFS_MOUNT write=1") == len(actions)
            and READ in raw[start:ready] and raw.count(b"KA_RC6_WRITER") == len(actions)
            and b"KERNAID_OFFLINE_CONFIRM" not in raw,
            "wrong mount or DIRECT approval")
    for i in range(len(actions)):
        begin, end = events[4 + 2*i:6 + 2*i]
        body = raw[begin.end():end.start()]
        require(body.count(WRITE) == 1, "wrong number of verified writes")
        ordered(body, READ, b"KA_RC6_WRITER", WRITE, READ)
    wireless(raw, job, start, ready, confirmation, undo)


def execution(name, undo, previous, pins, media, chain):
    case = re.fullmatch(r"(O[1-9][0-9]?)-(apply|undo)-([1-9][0-9]?)", name)
    require(case and (case[2] == "undo") == undo, "mismatched trial name")
    build, step, attempt = case.groups()
    path = PROOFS / name
    proof = check.read_json(path / "result.json", chain)
    bench.check_receipt(LAB, build, proof)
    counters = check.read_json(path / "io.json", chain)
    raw = read_private(path / "serial.log", 2 << 20, chain)
    require(proof["step"] == step and same(proof["attempt"], int(attempt)),
            "wrong pass, step or attempt")
    pin = pins.get(build) if isinstance(pins, dict) else pins
    require(check.pin(pin) and pin == proof["usb_sha256"] and media.setdefault(build, pin) == pin,
            "wrong USB pin")
    require(proof["before"] == previous and check.pin(proof["after"]), "broken VHDX chain")
    actions = [key + "-" + step for key in (ACTIONS[::-1] if undo else ACTIONS)]
    job = proof["exercise"]
    require(job["local_chat"] == REQUEST and job["rechecked"] == actions and job["full_auto"] is True
            and same(job["local_approvals"], 1) and same(job["keys_after_approval"], 0),
            "expected one local batch approval and no further input")
    backend(proof, counters, actions, undo)
    transcript(raw, job, actions, undo)
    if not undo:
        require(job["radio"]["security"] == ("WPA3-SAE" if int(attempt) >= 2 else "WPA2-PSK"),
                "wireless protocol differs from trial configuration")
    return dict(before=previous, after=proof["after"], actions=actions, written_bytes=job["written_bytes"],
                serial_sha256=job["serial_sha256"], local_approvals=1, keys_after_approval=0,
                radio=job["radio"], gemrouter=job["gemrouter"], offline_undo=undo, orderly_exit=True,
                review_fallback=b"KERNAID_REVIEW_FALLBACK" in raw, specialists=job["specialists"])


def verify(pairs, *, trial_receipts=False, usb_sha256=None, final_sha256=None, chain_sha256=None):
    """Check (observation name, action) pairs starting at the four faults.

    usb_sha256 can be one expected digest or a {build: digest} mapping.
    The verifier reads only retained evidence, never Work.vhdx or the USB.
    """
    pairs = list(pairs)
    require(1 <= len(pairs) <= 128 and all(isinstance(p, (list, tuple)) and len(p) == 2
            and all(isinstance(s, str) for s in p) for p in pairs), "invalid observation list")
    require(trial_receipts or usb_sha256 is None and final_sha256 is None, "pins require trial receipts")
    chain = sha256(DOMAIN)
    seen, verified, phases, reference = set(), {}, {}, {}
    media, disks, steps = {}, [], []
    previous_disk = None
    if trial_receipts:
        initial = read_private(PROOFS / "Work-pre.sha256", 256, chain).decode("ascii").strip().lower()
        require(check.pin(initial), "invalid original VHDX digest")
        previous_disk = initial
        disks.append(initial)
    previous = None
    for i, (name, action) in enumerate(pairs):
        undo = i > 0 and i % 2 == 0
        require(action == ("fault" if i == 0 else "undo-all" if undo else "all"), "unexpected batch order")
        folder = reader.named(name)
        require(name.casefold() not in seen, "duplicate observation")
        seen.add(name.casefold())
        try:
            chain.update(action.encode("ascii") + b"\0")
            report = check.read_json(folder / "readback.json", chain)
            index = check.read_json(folder / "objects.json", chain)
            if i:
                phases = {k: phases.get(k, "") + ("UR" if undo else "AV") for k in ORDER}
            static = files_for(report, index, phases, verified)
            reg = report["registry"]
            if not i:
                fault, fixed = report, static
                direct = legacy.baseline(fault, index)
            require(same(static, fixed) and same(report["binaries"], fault["binaries"])
                    and set(reg) == set(fault["registry"]), "changed hosts, binaries or registry logs")
            applied = action == "all"
            service = dict(fault["service"], spooler=2, wsearch=2) if applied else fault["service"]
            network = dict(fault["network"], **direct) if applied else fault["network"]
            require(same(report["service"], service) and same(report["network"], network),
                    "wrong combined service or network state")
            legacy.verify_journals(report, index, phases, reference, fault)
            compared = report["live_equal_to_retained"]
            require(set(compared) == set(HIVES) and all(type(v) is bool for v in compared.values()),
                    "missing direct comparison receipt")
            if i == 1:
                repaired = reg
            if i >= 2:
                target = fault["registry"] if undo else repaired
                require(all(compared.values()) and same(reg, target), "rollback or repeat differs byte for byte")
            sequence = changes(report, previous, fault, undo) if i else []
            step = dict(name=name, action=action, operations=sequence, byte_verified=i >= 2,
                        registry={h: reg[h]["sha256"] for h in HIVES})
            if trial_receipts and i:
                trial = execution(name, undo, previous_disk, usb_sha256, media, chain)
                previous_disk = trial["after"]
                require(previous_disk not in disks, "replayed VHDX receipt")
                disks.append(previous_disk)
                step["trial"] = trial
            steps.append(step)
            previous = reg
        except (ValueError, KeyError, TypeError, IndexError, OSError, RecursionError, AttributeError) as error:
            reason = str(error) if type(error) is ValueError else "missing or malformed evidence"
            raise ValueError(f"{name} - {reason}") from None
    require(final_sha256 is None or previous_disk == final_sha256, "final VHDX pin mismatch")
    require(chain_sha256 is None or chain.hexdigest() == chain_sha256, "receipt digest mismatch")
    return dict(steps=steps, journals=phases, verified_rollback=len(steps) >= 3, verified_repeat=len(steps) >= 4,
                full_repairs=len(steps)//2, full_rollbacks=(len(steps)-1)//2, chain_sha256=chain.hexdigest(),
                trial_receipts=trial_receipts, media=media, disk_chain=disks, windows_function_tested=False,
                **bench.identity(LAB))


def pins(items):
    if not items:
        return None
    if len(items) == 1 and check.pin(items[0].lower()):
        return items[0].lower()
    result = {}
    for value in items:
        name, _, digest = value.partition("=")
        require(re.fullmatch("O[1-9][0-9]?", name) and name not in result and check.pin(digest.lower()),
                "expected a single USB digest or one BUILD=HEX per build")
        result[name] = digest.lower()
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    bench.add_option(cli)
    cli.add_argument("pairs", metavar="NAME:ACTION", nargs="+")
    cli.add_argument("--trial-receipts", action="store_true")
    cli.add_argument("--usb-sha256", action="append", default=[])
    cli.add_argument("--final-sha256", type=str.lower)
    cli.add_argument("--chain-sha256", type=str.lower)
    args = cli.parse_args()
    if args.rc21_lab:
        select_rc21()
    try:
        result = verify([p.split(":") for p in args.pairs], trial_receipts=args.trial_receipts,
                        usb_sha256=pins(args.usb_sha256), final_sha256=args.final_sha256,
                        chain_sha256=args.chain_sha256)
    except ValueError as error:
        cli.error(str(error))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
