"""Audit RC18 service and radio trials from immutable local observations.

Read only the private lab evidence. Never export hives, VM data or serial logs.
"""
import json
from hashlib import sha256

from rc18_media import LAB
from usb import require

PROOF = LAB / "Prove"
OBSERVED = LAB / "Observed"
USB = {"M1": "49262ab92a0770cf3500c029166bf120ce524e3c7b173be4e136d9d8173ee0fe",
       "M2": "26c1609a4242b90ed813ac7e7783dc594a942c7ad2bc61f97527d5fea0fce907",
       "M3": "189aa5c70f7b0de6690c1bd31991a70aba8b97905947947a356d786a5f4c1595"}
STEPS = [
    ("M1-print-2", "Spooler", 2, 4), ("M2-search-1", "WSearch", 2, 2),
    ("M2-undo-search-1", "WSearch", 2, 4), ("M2-undo-print-1", "Spooler", 4, 4),
    ("M2-print-1", "Spooler", 2, 4), ("M2-search-2", "WSearch", 2, 2),
]


def receipt(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def digest(data):
    return sha256(data).hexdigest()


def radio(version="M2"):
    rows = []
    for attempt in ((4, 5, 6) if version == "M2" else (1, 2)):
        sae = attempt in (1, 5)
        rejected = attempt in (2, 6)
        base = PROOF / f"{version}-air-{attempt}"
        result = receipt(base / "result.json")
        job = result["exercise"]
        log = (base / "serial.log").read_bytes()
        require(result["usb_sha256"] == USB[version] and job["wireless_only"] and job["disconnected"]
                and job["wpa2"] == (not sae) and job.get("wpa3", False) == sae
                and job.get("rejected_bad_key", False) == rejected
                and job["live"]["gemrouter"] and job["live"]["learn_results"], "bad radio trial")
        cursor = 0
        for marker in ([b"LAB_WLAN_ONLY", b"KERNAID_GUI_WLAN_START", b"KERNAID_WIFI_PACK_OK"]
                       + ([b"KERNAID_GUI_WLAN_ERROR", b"KERNAID_GUI_WLAN_START"] if rejected else [])
                       + [b"KERNAID_WIFI_ASSOCIATED", b"KERNAID_WIFI_DHCP_OK",
                          b"KERNAID_TOOL_PLAN source=gemrouter", b"KERNAID_TOOL_DONE id=",
                          b"KERNAID_LEARN_OBSERVED", b"KERNAID_AI_ANSWER_OK", b"KERNAID_WIFI_STOPPED",
                          b"KERNAID_GUI_WLAN_DISCONNECTED"]):
            cursor = log.index(marker, cursor) + len(marker)
        require(log.count(b"LAB_ROUTE_OK") == log.count(b"LAB_ROUTE_GONE") == 1
                and log.index(b"LAB_ROUTE_OK") < log.index(b"KERNAID_AI_CONFIRM")
                and log.count(b"KERNAID_WIFI_ASSOCIATED") == 1
                and b"KERNAID_OFFLINE_START" not in log and b"KERNAID_TOOL_PLAN source=local" not in log,
                "unexpected connectivity")
        rows.append(dict(attempt=attempt, serial=digest(log), **job))
    if version == "M3":
        base = PROOF / "M3-air-3"
        result = receipt(base / "result.json")
        log = (base / "serial.log").read_bytes()
        require(result["usb_sha256"] == USB[version] and result["exercise"] == dict(
            cancelled=True, reconnected=True, lost_ap=True, disconnected=True, ai_requests=0)
            and log.count(b"KERNAID_WIFI_STOPPED") == 2 and b"KERNAID_AI_" not in log
            and log.index(b"LAB_AP_DOWN") < log.index(b"LAB_ROUTE_GONE"), "bad loss trial")
        rows.append(dict(attempt=3, serial=digest(log), **result["exercise"]))
    return rows


def chain(count, *, repeat=False):
    steps = [("M3-print-1", "Spooler", 2, 4), ("M3-search-1", "WSearch", 2, 2)] if repeat else STEPS
    require(1 <= count <= len(steps), "unknown evidence length")
    original = OBSERVED / ("M3-fault" if repeat else "fault18")
    initial = (original / "SYSTEM").read_bytes()
    before = initial
    previous = (PROOF / ("M3-pre.sha256" if repeat else "Work-pre.sha256")).read_text(encoding="ascii").strip().lower()
    require(receipt(original / "readback.json")["service"] ==
            dict(current=1, default=1, spooler=4, wsearch=4), "wrong initial state")
    backups, phases, positions, rows = {}, {}, {}, []
    for i, (name, svc, a, b) in enumerate(steps[:count]):
        build, _, rest = name.partition("-")
        step, _, number = rest.rpartition("-")
        attempt = int(number)
        undo = step.startswith("undo")
        base = PROOF / name
        obs = OBSERVED / name
        result = receipt(base / "result.json")
        report = receipt(obs / "readback.json")
        job = result["exercise"]
        log = (base / "serial.log").read_bytes()
        require(result["build"] == build and result["attempt"] == attempt and result["step"] == step
                and result["usb_sha256"] == USB[build] and result["before"] == previous
                and result["shutdown"] == dict(quit_acknowledged=True, orderly=True, exit_code=0)
                and job["gemrouter"] == job["reviewed"] == job["saw_link_down"] == (not undo)
                and bool(job["observations"]) == (not undo) and job["no_virtual_nic"] == undo
                and job["serial_sha256"] == digest(log) and job["written_bytes"] > 0, name)
        previous = result["after"]
        samples = result["io_samples"]
        require(samples[-1]["phase"] == "after-verification"
                and all(s["healthy"] and not s["boot"]["wr_bytes"] for s in samples)
                and all(s["fixture"]["wr_bytes"] == 0 for s in samples[:-1])
                and samples[-1]["fixture"]["wr_bytes"] == job["written_bytes"], name)
        active = (obs / "SYSTEM").read_bytes()
        require(len(active) == len(before) and report["raw_hive_no_replay"] and report["sequence_matches"]
                and report["service"] == dict(current=1, default=1, spooler=a, wsearch=b)
                and all(v["expected"] for v in report["binaries"].values()), name)
        pos = next(p for p, pair in enumerate(zip(active, before)) if pair[0] != pair[1])
        positions.setdefault(svc, pos)
        require(positions[svc] == pos and active[pos] == (4 if undo else 2) and before[pos] == (2 if undo else 4)
                and active[pos+1:] == before[pos+1:], "unexpected byte changes")
        for suffix in ("LOG1", "LOG2"):
            f = "SYSTEM." + suffix
            require((original / f).read_bytes() == (obs / f).read_bytes(), "registry log changed")
        if not undo:
            backups.setdefault(svc, digest(before))
            require(backups[svc] == digest(before), "backup state changed")
        phases[svc] = phases.get(svc, "") + ("UR" if undo else "AV")
        require(set(report["journals"]) == set(phases), "journal set")
        for service, saved in report["journals"].items():
            require(saved["plan_valid"] and saved["log_binding_matches"]
                    and saved["phases"] == phases[service] and saved["SYSTEM.before"]["sha256"] == backups[service],
                    "invalid plan, journal or backup")
        if i == 3:
            require(active == initial, "incomplete rollback")
        if i >= 4 or repeat:
            early = OBSERVED / STEPS[i if repeat else i - 4][0]
            require(active == (early / "SYSTEM").read_bytes(), "different repair outcome")
        rows.append(dict(job=name, system=digest(active), changed_byte=pos, print_start=a, search_start=b,
                         request=job["local_chat"], gemrouter=job["gemrouter"], offline_write=True))
        before = active
    return dict(steps=rows, verified_rollback=count >= 4, journals=phases, vhdx=previous)


if __name__ == "__main__":
    print(json.dumps(dict(usb=USB, air=radio(), disk=chain(len(STEPS)), final_air=radio("M3"),
                          final_disk=chain(2, repeat=True)), indent=2))
