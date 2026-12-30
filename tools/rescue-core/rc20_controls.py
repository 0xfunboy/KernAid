"""Negative controls for a retained live batch and a cold offline rollback.

Run on the private lab tree after rc20_evidence.py, without opening a disk.
All altered inputs exist in memory only. Recompute the serial checksum or
mirror both counter streams so rejection must also check semantics.
"""
import argparse
import copy
import hashlib
import re

import rc20_evidence as e
import rc20_bench as bench


def exercise(key, undo):
    step = "undo" if undo else "apply"
    e.require(re.fullmatch(r"O[1-9][0-9]?-" + step + r"-[1-9][0-9]?", key), "unexpected receipt")
    folder = e.PROOFS / key
    proof = e.check.read_json(folder / "result.json", hashlib.sha256())
    bench.check_receipt(e.LAB, key.split("-")[0], proof)
    stats = e.check.read_json(folder / "io.json", hashlib.sha256())
    actions = [name + "-" + step for name in (e.ACTIONS[::-1] if undo else e.ACTIONS)]
    serial = e.read_private(folder / "serial.log", 2 << 20, hashlib.sha256())
    e.transcript(serial, proof["exercise"], actions, undo)
    e.backend(proof, stats, actions, undo)
    attempts = 0

    def rejects(check, *args):
        nonlocal attempts
        try:
            check(*args)
        except ValueError:
            attempts += 1
        else:
            raise RuntimeError("mutation accepted")

    def altered(data):
        e.require(data != serial, "missing original marker")
        job = dict(proof["exercise"], serial_sha256=hashlib.sha256(data).hexdigest())
        rejects(e.transcript, data, job, actions, undo)

    markers = [b"KERNAID_BATCH_AUTHORIZED", b"KERNAID_BATCH_CONFIRM", b"KERNAID_BATCH_DONE",
               b"KERNAID_BATCH_READY", e.WRITE, e.READ]
    if not undo:
        markers.extend([b"LAB_ROUTE_GONE", b"KERNAID_WIFI_DHCP_OK", b"KERNAID_AI_ANSWER_OK",
                        b"KERNAID_TOOL_PLAN source=gemrouter", e.DIRECT])
    for label in markers:
        altered(serial.replace(label, b"", 1))
    for item in actions:
        altered(serial.replace(b"KERNAID_BATCH_VERIFIED action=" + item.encode(), b"", 1))
    altered(serial + b"\nKERNAID_BATCH_FAILED\n")
    altered(serial + b"\nKERNAID_NET state=ready\n")

    for i, original in enumerate(stats["samples"]):
        counters = copy.deepcopy(stats)
        rows = counters["samples"]
        fixture = rows[i]["fixture"]
        if original["phase"].endswith("-after"):
            fixture["flush_operations"] = rows[i-1]["fixture"]["flush_operations"]
        else:
            fixture["wr_bytes"] += 1
        rejects(e.backend, dict(proof, io_samples=rows), counters, actions, undo)
    return attempts


def check_shutdown():
    from datetime import datetime, timedelta, timezone
    from rc20_bootcheck import summarize, stamp
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def dt(seconds):
        return base + timedelta(seconds=seconds)

    def row(second, record, kind):
        return dt(second), record, kind, 0, None, 4

    records = [row(-200, 101, "kernel_start"), row(3, 104, "event_log_start"),
               row(-100, 105, "kernel_shutdown"), row(0, 106, "kernel_start"),
               row(121, 110, "event_log_stop"), row(120, 111, "requested_shutdown")]

    def inspect(items, shutdown=125, since=-4):
        return summarize(items, dt(since), dt(130), stamp(dt(shutdown)) if shutdown is not None else None)

    ok = inspect(records)
    e.require(ok["fresh_boot"] and ok["corroborated_shutdown"] and ok["fresh_shutdown_marker"]
              and not ok["kernel_shutdown_in_window"]
              and ok["previous_kernel_session_utc"]["kernel_shutdown"] == stamp(dt(-100)),
              "cold shutdown was not corroborated")
    for item in (1, 3, 4, 5):
        e.require(not inspect(records[:item] + records[item+1:])["fresh_shutdown_marker"],
                  "missing shutdown evidence accepted")
    for field in (None, -120, 119, 240):
        e.require(not inspect(records, field)["fresh_shutdown_marker"], "wrong ShutdownTime accepted")
    e.require(not inspect(records, since=1)["fresh_shutdown_marker"], "historic boot accepted")
    for kind in ("prior_unexpected_shutdown", "prior_unexpected_restart", "event_log_start"):
        e.require(not inspect(records + [row(127, 114, kind)])["fresh_shutdown_marker"],
                  "contradictory timeline accepted")
    ending = inspect(records + [row(125, 115, "kernel_shutdown")], None)
    e.require(ending["kernel_shutdown_in_window"] and not ending["corroborated_shutdown"],
              "kernel shutdown marker ignored")


def check_boot_pair():
    """Correlate the first shutdown with the kernel record in the second boot."""
    from rc20_bootcheck import instant, require
    folder = e.LAB
    a, b = [e.check.read_json(folder / "Observed" / name / "bootcheck.json", hashlib.sha256())
            for name in ("boot1", "boot2-linked")]
    m, n = [e.check.read_json(folder / "Prove" / name, hashlib.sha256())
            for name in ("boot-heartbeat.json", "boot-heartbeat-2.json")]
    # Establish the second observation interval from the preceding
    # detached read. The guest clock may synchronize during startup.
    # Require a matching previous shutdown and a fresh event-log start
    # independently inside the host-observed interval.
    second = instant(e.read_private(folder / "Prove" / "bootUTC-2.txt", 128, hashlib.sha256())
                     .decode("ascii").strip())
    second_events = b["timeline"]["last_boot_events_utc"]
    require(b["timeline"]["since_utc"] == a["checked_utc"]
            and instant(a["checked_utc"]) < second <= instant(second_events["event_log_start"])
            and abs((instant(second_events["kernel_start"]) - second).total_seconds()) <= 10
            and abs((instant(n["At"]) - second).total_seconds() - n["Uptime"]) <= 10,
            "guest boot outside observed interval")
    for status, host in ((a, m), (b, n)):
        bench.check_identity(folder, status)
        reg, t = status["registry"], status["timeline"]
        r = t["last_boot_events_utc"]
        require(reg["configuration_verified"] and t["fresh_boot"] and host["State"] == "Running"
                and host["HeartBeat"].startswith("Ok") and host["Offline"] is True and host["TPM"] is True
                and host["SecureBoot"] == "On" and host["Uptime"] >= 165, "post-boot configuration")
        require(instant(t["since_utc"]) <= instant(r["kernel_start"]) < instant(host["At"]) <=
                instant(r["event_log_stop"]) <= instant(reg["shutdown_time_utc"]), "boot or shutdown times")
    prior = b["timeline"]["previous_kernel_session_utc"]
    x = a["timeline"]["last_boot_events_utc"]
    require(b["configuration_confirmed_after_boot"] and prior["kernel_start"] == x["kernel_start"] and
            abs((instant(prior["kernel_shutdown"]) - instant(x["event_log_stop"])).total_seconds()) <= 30
            and abs((instant(prior["kernel_shutdown"]) - instant(a["registry"]["shutdown_time_utc"])).total_seconds()) <= 2
            and instant(prior["kernel_shutdown"]) < instant(a["checked_utc"]), "prior shutdown mismatch")
    require(a["registry"]["service"] == b["registry"]["service"]
            and a["registry"]["network"] == b["registry"]["network"],"configuration divergence")
    print("Post-boot checks passed on two isolated Windows boots")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    bench.add_option(cli)
    cli.add_argument("apply")
    cli.add_argument("undo")
    cli.add_argument("--boots", action="store_true", help="also correlate the two Windows boots")
    args = cli.parse_args()
    if args.rc21_lab:
        e.select_rc21()
    if args.boots:
        check_boot_pair()
    check_shutdown()
    print("Rejected altered receipts", exercise(args.apply, False) + exercise(args.undo, True))
