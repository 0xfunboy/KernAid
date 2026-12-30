"""Audit an ordered prefix of RC19 lab receipts without opening media or using a guest.

python -B rc19_audit.py --usb N1=SHA256 N1-print-1 N1-search-1 N1-repair-1 N1-undo-1 N1-undo-search-1 N1-undo-print-1

Repeat --usb for additional builds. Save the aggregate hash independently
and recheck with --chain-sha256. The VHDX hash is the last recorded digest.
Trial names associate offline observations with runs. This consistency check
cannot attest the running Windows system or authenticate the original logs.
"""
import argparse
from hashlib import sha256
import json
import re

import rc19_evidence as evidence

check, require, same = evidence.check, evidence.require, evidence.same
ROOT = evidence.reader.LAB / "Prove"
DOMAIN = b"KernAid.RC19.trials.v1\0"
TRIAL = re.compile(r"(N[1-9][0-9]?)-(print|search|repair|undo|undo-search|undo-print)-([1-9][0-9]?)")
OPS = {"print": ("service",), "search": ("search",), "repair": ("ethernet", "proxy")}
SCOPE = {"print": "1", "search": "2", "repair": "3"}
REQUEST = "ripara la stampa la ricerca di windows la rete e windows update"
UNDO = {"undo": "annulla riparazione rete e windows update",
        "undo-print": "annulla riparazione servizio di stampa",
        "undo-search": "annulla riparazione servizio di ricerca"}
READ = "NTFS_MOUNT write=0 code=0"
WRITE = "NTFS_MOUNT write=1 code=0"


class TrialFailure(ValueError):
    """Only a validated trial ID and a fixed stage are safe to print."""


def read(path, limit, chain):
    evidence.io.regular(path)
    size = path.stat().st_size
    require(0 < size <= limit, "unexpected file size")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) == size, "file changed during read")
    chain.update(path.relative_to(ROOT.parent).as_posix().encode("ascii") + b"\0" + sha256(raw).digest())
    return raw


def io_check(proof, io, actions, undo):
    # Live and list samples bracket the action counters. Service rollback
    # has its own phase names and a zero-write sample before planning.
    require(same(io, dict(samples=proof["io_samples"], geometry=proof["geometry"], shutdown=proof["shutdown"]))
            and same(io["shutdown"], dict(quit_acknowledged=True, orderly=True, exit_code=0))
            and same(io["geometry"], dict(block_bytes=32 << 20, logical_sector_bytes=512)),
            "inconsistent I/O receipt, geometry or shutdown")
    phases = [a + suffix for a in actions for suffix in ("-before", "-after")]
    if not undo:
        phases = ["live", *phases, "list"]
    elif len(actions) == 1:
        phases = ["before-plan", "before-confirmation", "after-verification"]
    rows = io["samples"]
    require([r["phase"] for r in rows] == phases, "unexpected I/O sequence")
    previous = {}
    written = 0
    for row in rows:
        require(row["healthy"] is row["running"] is row["backend_ok"] is True, "unhealthy block backend")
        for key in ("boot", "fixture"):
            counters = row[key]
            prior = previous.get(key, {})
            require(set(counters) == check.ERRORS | {"rd_bytes", "wr_bytes", "flush_operations"}
                    and all(check.integer(v) for v in counters.values()) and counters["rd_bytes"] > 0
                    and not any(counters[k] for k in check.ERRORS)
                    and all(counters[k] >= v for k, v in prior.items()), "invalid disk counters")
            if key == "boot":
                require(counters["wr_bytes"] == 0, "write to USB")
            elif row["phase"].endswith("-after") or row["phase"] == "after-verification":
                require(counters["wr_bytes"] > written and counters["rd_bytes"] > prior["rd_bytes"]
                        and counters["flush_operations"] > prior["flush_operations"], "unverified disk change")
                written = counters["wr_bytes"]
            else:
                require(counters["wr_bytes"] == written, "write outside confirmed action")
            previous[key] = counters
    require(same(proof["exercise"]["written_bytes"], written), "wrong write total")
    return written


def connection(lines, step, job):
    """Keep the independent GUI, AP and route observer streams ordered."""
    states = [(i, s.removeprefix("NET state=")) for i, s in enumerate(lines) if s.startswith("NET state=")]
    require(len(states) == sum(s.startswith("NET ") for s in lines), "malformed network observation")
    ready = [s.split(" ")[1] for s in lines if s.startswith("GUI_READY ")]
    radio = [s for s in lines if s.startswith(("LAB_", "WIFI_", "GUI_WLAN_"))]
    if step in UNDO:
        require(ready == ["mode=uefi"] and not radio and states and all(s == "no-device" for _, s in states)
                and "radio" not in job, "expected offline UEFI rollback")
        return
    expected = dict(wireless_only=True, security="WPA3-SAE" if step == "search" else "WPA2-PSK",
                    carrier=True, dhcp=True, gemrouter=True, ap_down=True, route_and_dns_gone=True,
                    station_stopped=True, offline=True)
    require(same(job["radio"], expected) and ready == ["mode=bios", "mode=bios"]
            and [s for s in radio if s.startswith("LAB_")] == [
                "LAB_PREP", "LAB_RADIOS", "LAB_MOVED", "LAB_AP", "LAB_WLAN_ONLY", "LAB_CARRIER_OK",
                "LAB_ROUTE_OK", "LAB_AP_DOWN", "LAB_ROUTE_GONE"]
            and [s for s in radio if not s.startswith("LAB_")] == [
                "GUI_WLAN_FORM", "GUI_WLAN_PASSWORD", "GUI_WLAN_START", "WIFI_PACK_OK", "WIFI_ASSOCIATED",
                "WIFI_DHCP_OK", "GUI_WLAN_CONNECTED", "WIFI_STOPPED"], "wireless evidence mismatch")
    pos = lines.index
    start, stop, plan = pos("AI_PREVIEW"), pos("LAB_AP_DOWN"), pos("OFFLINE_RETURN index=1")
    require(pos("LAB_WLAN_ONLY") < pos("GUI_WLAN_FORM") < pos("WIFI_ASSOCIATED") < pos("LAB_CARRIER_OK")
            and max(pos("GUI_WLAN_CONNECTED"), pos("LAB_ROUTE_OK")) < start
            and pos("AI_ANSWER_OK") < stop < pos("WIFI_STOPPED") < plan and pos("LAB_ROUTE_GONE") < plan
            and any(s.startswith("OFFLINE_CHAT_PLAN ") for s in lines[start:stop]), "wrong isolation order")
    first_ready = next(i for i, s in states if s == "ready")
    require(states[0][1] == "no-device" and states[0][0] < pos("GUI_WLAN_FORM")
            and pos("WIFI_ASSOCIATED") < first_ready < start
            and all(s == "ready" for i, s in states if first_ready <= i < stop)
            and any(s == "no-device" for i, s in states if stop < i < plan)
            and all(s in ("scanning", "no-link", "no-device") for i, s in states if i > stop)
            and all(s == "no-device" for i, s in states if i > plan), "wrong route state")


def consultation(lines, job, network):
    """Cross-check the tool list, both rounds and the optional specialist pair."""
    # The harness has one format correction shared by planning and analysis.
    rejects = [i for i, line in enumerate(lines) if line.startswith("AI_REJECT ")]
    if rejects:
        i = rejects[0]
        require(len(rejects) == 1
                and re.fullmatch(r"AI_REJECT stage=analysis field=(envelope|ipotesi|json|passi|schema|verifica)",
                                 lines[i])
                and lines[i+1:i+2] == ["AI_CORRECTION stage=analysis"],
                "unresolved provider rejection")
        # Strip only the cause of the one correction. Its stage and exact
        # position must still be verified, as must the successful response.
        lines = lines[:i] + lines[i+1:]
    corrections = [s for s in lines if s.startswith("AI_CORRECTION ")]
    if corrections:
        require(len(corrections) == 1, "too many model corrections")
        stage = corrections[0]
        index = 0 if stage == "AI_CORRECTION stage=plan" else len(lines) - 1 - int(network)
        require(stage in ("AI_CORRECTION stage=plan", "AI_CORRECTION stage=analysis")
                and lines[index] == stage, "correction in wrong phase")
        lines = lines[:index] + lines[index+1:]
    done = [s.removeprefix("TOOL_DONE id=") for s in lines if s.startswith("TOOL_DONE id=")]
    require(done and set(done) <= check.TOOLS and done == job["observations"], "wrong tool receipts")
    loop = next(i for i, s in enumerate(lines) if s.startswith("TOOL_LOOP "))
    first = sum(s.startswith("TOOL_DONE ") for s in lines[:loop])
    require(lines[loop] == f"TOOL_LOOP count={first}" and lines[0] == "TOOL_PLAN source=gemrouter"
            and all(re.fullmatch(r"TOOL_(DONE|MISSING) id=[a-z0-9_-]+", s) for s in lines[1:loop]),
            "bad GemRouter plan or tool count")
    review = next(i for i, s in enumerate(lines) if s.startswith("REVIEW_DONE "))
    require(loop < review and all(s.startswith("TOOL_DONE id=") for s in lines[loop+1:review])
            and lines[review] in [f"REVIEW_DONE added={n}" for n in range(len(done) - first, 3)]
            and lines[review+1:] == (["SPECIALISTS_START", "SPECIALISTS_OK"] if network else []),
            "missing review or specialists")


def execution(raw, step, job, ops, actions):
    undo, network = step in UNDO, len(ops) == 2
    require(sha256(raw).hexdigest() == job["serial_sha256"] and job["gemrouter"] is (not undo)
            and job["no_virtual_nic"] is undo and job["saw_link_down"] is (not undo)
            and job["local_chat"] == UNDO.get(step, REQUEST), "wrong serial or chat receipt")
    if not undo or network:
        require(job["rechecked"] == actions and job["specialists"] is (step == "repair")
                and job["direct_confirmed"] is (step == "repair"), "wrong recheck or direct confirmation")
    else:
        require(job["verified_action"] == actions[0] and job["reviewed"] is False, "wrong local restore")
    lines = [s.removeprefix("KERNAID_") for s in raw.decode("ascii", "replace").splitlines()
             if s.startswith(("KERNAID_", "KA_RC6_WRITER", "LAB_"))]
    connection(lines, step, job)
    # Compare every action-related event, including duplicates. Network
    # state repaints and graphics markers are checked separately above.
    trace = [s for s in lines if not s.startswith(("GUI_", "NET ", "WIFI_", "LAB_", "RC6_PACK_OK"))]
    expected = ["AI_PREVIEW", "OFFLINE_TARGETS count=3", "OFFLINE_SELECTED index=1"]
    if undo:
        require(job["observations"] == [], "remote activity during rollback")
    else:
        require(job["scope"] == SCOPE[step], "wrong worklist scope")
        expected += ["WORKLIST_READY index=1", "WORKLIST_SCOPE number=" + SCOPE[step], "OFFLINE_SELECTED index=1"]

    def inspect(remaining):
        expected.extend(["OFFLINE_START action=inspect", READ])
        if network:
            expected.extend(["ETHERNET_DISABLED", "PROXY_LOOPBACK"][2-remaining:])
            expected.append("NETWORK_ONLY")
        expected.extend(["OFFLINE_INSPECT_OK", "OFFLINE_REPORT action=inspect apply=0 undo=0"])

    if network or not undo:
        inspect(0 if undo else 2)
    if not undo:
        plan = ops[0] + "-plan"
        expected += ["OFFLINE_NEXT action=" + plan, "OFFLINE_ADVICE", "AI_PREVIEW", "AI_CONFIRM"]
        span = trace[trace.index("AI_CONFIRM")+1:trace.index("AI_ANSWER_OK")]
        consultation(span, job, network)
        expected += [*span, "AI_ANSWER_OK", "OFFLINE_CHAT_PLAN action=" + plan, "OFFLINE_RETURN index=1"]
    for i, (kind, action) in enumerate(zip(ops, actions)):
        plan = kind + ("-recovery" if undo else "-plan")
        controls = " apply=0 undo=1" if undo else " apply=1 undo=0"
        expected += ["OFFLINE_START action=" + plan, READ, "OFFLINE_REPORT action=" + plan + controls,
                     "OFFLINE_CONFIRM action=" + action]
        if action == "proxy-apply":
            expected.append("WINHTTP_DIRECT_CONFIRMED")
        expected += ["OFFLINE_START action=" + action, "KA_RC6_WRITER", READ, "NTFS_PROBE code=0",
                     WRITE, READ, action.upper().replace("-", "_") + "_OK",
                     "OFFLINE_REPORT action=" + action + " apply=0 undo=0"]
        if network:
            inspect(i + 1 if undo else 1 - i)
            expected.append("NETWORK_RECHECK action=" + action + " ok=1")
        if not undo:
            expected.append(f"WORKLIST_CHANGE action={action} remaining={i+1}")
            if network and i == 0:
                expected.append("OFFLINE_NEXT action=proxy-plan")
    if not undo:
        expected += ["OFFLINE_SELECTED index=1", "WORKLIST_READY index=1"]
    require(trace == expected, "wrong inspection, confirmation, write or verification sequence")


def audit(names, pins):
    chain = sha256(DOMAIN)
    previous = read(ROOT / "Work-pre.sha256", 128, chain).decode("ascii").strip().lower()
    require(check.pin(previous) and 1 <= len(names) <= 127 and len(set(names)) == len(names), "invalid chain")
    pairs, summary = [("fault19", "fault")], []
    for name in names:
        match = TRIAL.fullmatch(name)
        require(match, "invalid trial name")
        build, step, attempt = match.groups()
        stage = "receipt files"
        try:
            proof = check.read_json(ROOT / name / "result.json", chain)
            io = check.read_json(ROOT / name / "io.json", chain)
            raw = read(ROOT / name / "serial.log", 2 << 20, chain)
            stage = "USB or VHDX chain"
            require(proof["step"] == step and proof["build"] == build and same(proof["attempt"], int(attempt))
                    and check.pin(pins.get(build)) and proof["usb_sha256"] == pins[build]
                    and proof["before"] == previous and check.pin(proof["after"]) and proof["after"] != previous,
                    "wrong trial name, pin or disk dependency")
            undo = step in UNDO
            ops = OPS["repair" if step == "undo" else step.removeprefix("undo-")]
            if undo:
                ops = ops[::-1]
            actions = [kind + ("-undo" if undo else "-apply") for kind in ops]
            stage = "disk counters or shutdown"
            written = io_check(proof, io, actions, undo)
            job = proof["exercise"]
            stage = "serial transcript or exercise"
            execution(raw, step, job, ops, actions)
            summary.append(dict(name=name, actions=actions, gemrouter=not undo, tools=len(job["observations"]),
                                wifi=None if undo else job["radio"]["security"],
                                corrections=raw.count(b"KERNAID_AI_CORRECTION "), written_bytes=written))
            pairs.append((name, step))
            previous = proof["after"]
        except (ValueError, KeyError, TypeError, IndexError, OSError, StopIteration, RecursionError):
            raise TrialFailure(f"{name} - inconsistent or missing {stage}") from None
    observations = evidence.verify(pairs)
    chain.update(bytes.fromhex(observations["chain_sha256"]))
    return dict(chain_sha256=chain.hexdigest(), observation_chain_sha256=observations["chain_sha256"],
                vhdx=previous, steps=summary, full_repairs=observations["full_repairs"],
                full_rollbacks=observations["full_rollbacks"], verified_rollback=observations["verified_rollback"],
                journals=observations["journals"], active=observations["steps"][-1]["active"],
                gemrouter_sessions=sum(s["gemrouter"] for s in summary),
                confirmed_actions=sum(len(s["actions"]) for s in summary),
                written_bytes=sum(s["written_bytes"] for s in summary),
                usb_written_bytes=0, orderly_shutdowns=len(summary), windows_function_tested=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--usb", action="append", required=True, metavar="N1=SHA256")
    cli.add_argument("--chain-sha256")
    cli.add_argument("names", metavar="TRIAL", nargs="+")
    args = cli.parse_args()
    pins = {}
    for pair in args.usb:
        build, _, digest = pair.partition("=")
        if not re.fullmatch(r"N[1-9][0-9]?", build) or build in pins or not check.pin(digest.lower()):
            cli.error("Expected one USB pin per build")
        pins[build] = digest.lower()
    try:
        result = audit(args.names, pins)
    except TrialFailure as error:
        cli.error(str(error))
    except (ValueError, KeyError, TypeError, IndexError, OSError, RecursionError):
        cli.error("RC19 audit failed. Check trial order, pins, receipts and observations.")
    if args.chain_sha256 is not None and result["chain_sha256"] != args.chain_sha256.lower():
        cli.error("RC19 aggregate digest mismatch")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
