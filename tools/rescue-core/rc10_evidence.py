"""Read the isolated D3 qualification receipts, never a guest, VHDX or profile.

Write only aggregate facts and hashes to stdout. Exit on a missing or inconsistent
receipt. This verifies consistency of the local run; it is not an attestation.
"""
from hashlib import sha256
import json
from pathlib import Path
import re

LAB = Path(r"D:\ailab\KernAid-RC10-Lab")
PROOF = LAB / "Prove"
OBSERVED = LAB / "Observed"
USB = "6b2c1494c1e53bf36b7bbcebef1031179fa311f6b6c8ad93f7c942c448efacd6"
LOCAL = "a21d672fc5af6e3b557db0befdca4ae071e7c130741a9d92b1e87812ea801542"


def check(ok, label):
    if not ok:
        raise ValueError(label)


def receipt(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def digest(blob):
    return sha256(blob).hexdigest()


def guest(name):
    item = receipt(PROOF / (name + ".json"))
    check(item["Ok"] and item["Action"] == name.split("-")[0] and item["Stage"] == "Complete",
          "guest failed " + name)
    return item


def offline():
    rows = []
    original = OBSERVED / "fault"
    before = (original / "SYSTEM").read_bytes()
    check(len(before) == 11272192 and digest(before) ==
          "44aa987af80b078c670fcd10d7d951ead88db0645e8bdae41c777638e70b714d", "wrong fault")
    last = (PROOF / "Fault.sha256").read_text().strip()
    states = {"Spooler": (7075428, before)}
    for step, a, b, service, pos in [
            ("print", 2, 4, "Spooler", 7075428), ("search", 2, 2, "WSearch", 7332572),
            ("undo-search", 2, 4, "WSearch", 7332572), ("undo-print", 4, 4, "Spooler", 7075428)]:
        job = "D3-" + step + "-1"
        folder = PROOF / job
        observed = OBSERVED / job
        result = receipt(folder / "result.json")
        exercise = result["exercise"]
        report = receipt(observed / "readback.json")
        undo = step.startswith("undo")
        check(result["step"] == step and result["before"] == last and result["usb_sha256"] == USB
              and exercise["written_bytes"] > 0 and exercise["gemrouter"] != undo
              and exercise["saw_link_down"] != undo and exercise["no_virtual_nic"] == undo, job)
        last = result["after"]
        log = (folder / "serial.log").read_bytes()
        check(digest(log) == exercise["serial_sha256"], "serial changed")
        markers = re.findall(rb"KERNAID_[A-Z_]+(?: [^\r\n]*)?", log)
        net = b"KERNAID_NET state="
        write = markers.index(b"KERNAID_NTFS_MOUNT write=1 code=0")
        if not undo:
            plan = markers.index(b"KERNAID_TOOL_PLAN source=gemrouter")
            answer = markers.index(b"KERNAID_AI_ANSWER_OK")
            down = markers.index(net + b"no-link", answer)
            check(plan < answer < down < write and exercise["observations"] and
                  all(m == net + b"no-link" for m in markers[down:] if m.startswith(net)), job)
        else:
            check(not exercise["observations"] and net + b"ready" not in markers, job)
        hive = (observed / "SYSTEM").read_bytes()
        expected = 4 if undo else 2
        check(hive == before[:pos] + bytes([expected]) + before[pos + 1:] and
              before[pos] != expected and report["sequence_matches"] and report["raw_hive_no_replay"]
              and report["service"] == dict(current=1, default=1, spooler=a, wsearch=b), job)
        for i in [1, 2]:
            name = "SYSTEM.LOG" + str(i)
            check((original / name).read_bytes() == (observed / name).read_bytes(), "log changed")
        check(all(v["expected"] for v in report["binaries"].values()), "binary mismatch")
        if not undo:
            states[service] = (pos, before)
        check(states.keys() == report["journals"].keys(), "missing journal")
        for svc, entry in report["journals"].items():
            offset, saved = states[svc]
            phase = "AVUR" if hive[offset] == 4 else "AV"
            check(entry["plan_valid"] and entry["log_binding_matches"] and entry["phases"] == phase
                  and entry["SYSTEM.before"]["sha256"] == digest(saved), "backup or plan changed")
        rows.append(dict(step=step, chat=exercise["local_chat"], gemrouter=not undo,
                         offline_writes=True, changed_byte=pos, system=digest(hive),
                         spooler=a, search=b, serial=digest(log)))
        before = hive
    check(before == (original / "SYSTEM").read_bytes(), "rollback did not restore original")
    for reason in ["keyless", "binary", "ambiguous"]:
        result = receipt(PROOF / ("D3-1-refuse-" + reason) / "result.json")
        check(result["reason"] == reason and result["written_bytes"] == 0 and not result["confirmed"]
              and result["usb_sha256"] == (LOCAL if reason == "keyless" else USB), reason)
    return rows


def windows():
    pre, injected, fault, after, pdf, search = [guest(name) for name in (
        "Preflight-8", "Inject-8", "VerifyFault-8", "VerifyRepair-1", "PrintTrial-2", "Functional-2")]
    for item in (pre, injected, fault, after, pdf, search):
        check(item["CaseId"] == pre["CaseId"] and item["GuestId"] == pre["GuestId"]
              and item["Volume"] == pre["Volume"] and item["Volume"]["Percent"] == 0
              and item["Volume"]["Conversion"] == item["Volume"]["Locked"] == item["Volume"]["Protection"] == 0,
              "wrong test or volume")
        if item is not pre:
            check(item["BackupSHA256"] == injected["BackupSHA256"] and injected["BackupSHA256"], "guest backup")
        if item in (after, pdf, search):
            check(item["BootUtc"] == after["BootUtc"] != pre["BootUtc"], "no independent reboot")
        for actual, baseline in zip(item["Services"], pre["Services"], strict=True):
            for field in ("ConfigSHA256", "BinarySHA256", "DelayedAutoStart", "Name"):
                check(actual[field] == baseline[field], "service configuration")
            if item in (injected, fault):
                check((actual["Start"], actual["State"], actual["ProcessId"]) == (4, "Stopped", 0), "fault")
            else:
                check(actual["Start"] == 2 and actual["ProcessId"] > 0 and actual["DependenciesReady"]
                      and actual["State"] == "Running", "service availability")
    cold = guest("Functional-cold")
    check(cold["BootUtc"] not in (pre["BootUtc"], after["BootUtc"])
          and cold["CaseId"] == pre["CaseId"] and cold["GuestId"] == pre["GuestId"]
          and cold["BackupSHA256"] == injected["BackupSHA256"] and cold["Volume"] == pre["Volume"]
          and cold["Checks"]["IndexMatch"] and cold["Checks"]["PrintJobs"] == 0, "second boot")
    for svc, initial in zip(cold["Services"], pre["Services"], strict=True):
        check(svc["Start"] == 2 and svc["State"] == "Running" and svc["ProcessId"] > 0
              and svc["DependenciesReady"] and all(svc[k] == initial[k] for k in
              ("Name", "DelayedAutoStart", "BinarySHA256", "ConfigSHA256")), "second boot drift")
    first = receipt(PROOF / "PrintTrial-1.json")
    check(first["Checks"]["PrintSubmitted"] and first["CaseId"] == pdf["CaseId"]
          and first["BootUtc"] == pdf["BootUtc"] and first["BackupSHA256"] == pdf["BackupSHA256"]
          and first["Reason"] == "OutputTimeout" and pdf["Checks"]["ReusingPdf"]
          and pdf["Checks"]["Reconcile"] and pdf["Checks"]["GraphicCode"]
          and pdf["Checks"]["Pages"] == 1 and pdf["Checks"]["PdfVerified"] and pdf["Checks"]["PrintJobs"] == 0
          and search["Checks"]["IndexMatch"] and search["Checks"]["QueryExecuted"], "functional test")
    return dict(build=after["Checks"]["Build"], encryption_percent=0, verified_boots=2,
                services=[dict(name=s["Name"], state=s["State"], start=s["Start"],
                               delayed=s["DelayedAutoStart"]) for s in after["Services"]],
                pdf_pages=1, rendered_code=True, pdf_rechecked_after_timeout=True,
                pdf_sha256=pdf["Checks"]["PdfSHA256"], print_jobs_remaining=0,
                physical_printer=False, indexed_document=True)


if __name__ == "__main__":
    print(json.dumps(dict(private_sha256=USB, keyless_sha256=LOCAL, stages=offline(),
                          rollback_byte_exact=True, refusals=["ambiguous", "keyless", "binary"],
                          windows=windows()), ensure_ascii=True, indent=2))
