"""Cross-check a P97 Full Auto run after Test-P96Receipts.ps1 -Portable -FullAuto.

Read only the exported observations, never a VHDX, profile or recovery key.
This checks consistency, not authenticity. Use the independent signed launcher
pin, original guest observations and WinRE screens. Requires Python 3.11+.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import stat


def require(condition, what):
    if not condition:
        raise ValueError(what)


def timestamp(value):
    instant = datetime.fromisoformat(value)
    require(instant.utcoffset() is not None, "missing time zone")
    return instant.astimezone(timezone.utc)


def digest(value):
    require(re.fullmatch(r"[a-fA-F0-9]{64}", value), "invalid SHA-256")
    return value.lower()


def image(files):
    require(len(files) == 3 and len({f["Version"] for f in files}) == 1, "wrong image set")
    require(len({digest(f["Hash"]) for f in files}) == 3, "duplicate volume")
    require(all(type(f["Bytes"]) is int and f["Bytes"] > 0 for f in files), "invalid volume size")
    return [(f["Version"], f["Bytes"], digest(f["Hash"])) for f in files]


def validate(read, run, launcher_sha):
    require(re.fullmatch(r"[A-Z][1-9][0-9]?", run), "invalid trial")
    chat = read("chat-" + run)
    require(chat["Portable"] is True and chat["Mode"] == "Full Auto"
            and chat["ManualPlanApproval"] is False, "wrong mode")
    require(chat["BrokerExitCodes"] == [89505, 89506] and chat["NativeChecks"] == "DISM+SFC",
            "expected boot and combined verification")
    require(chat["BundleBinding"] == "MatchedExecutableHashesAndDiskIds" and
            digest(chat["LauncherSha256"]) == digest(launcher_sha), "launcher mismatch")
    digest(chat["Plan"])
    digest(chat["BundleSha256"])

    stages = ("ChatBefore", "Dism", "Sfc", "After", "Restarted", "Verified", "BeforeWinRE", "AfterWinRE")
    states = ((False, False), (True, False)) + ((True, True),) * 5 + ((False, False),)
    checks = [read(f"Check-{run}-{stage}") for stage in stages]
    references = (digest(checks[0]["DISMpeer"]), digest(checks[0]["SFCsource"]))
    require(references[0] != references[1], "identical reference files")
    boots = [timestamp(check["Boot"]) for check in checks]
    require(len(set(boots[:4])) == len(set(boots[4:6])) == 1
            and boots[0] < boots[4] < boots[6] < boots[7], "invalid boot order")
    for stage, flags, check in zip(stages, states, checks, strict=True):
        require(check["Pending"] is False and check["Version"] == checks[0]["Version"],
                "pending operation or different build")
        for i, (name, ref) in enumerate((("DISM", "DISMpeer"), ("SFC", "SFCsource"))):
            require(digest(check[ref]) == references[i], "reference changed")
            require((digest(check[name]) == references[i]) if flags[i] else check[name] == "ABSENT",
                    f"inconsistent {name} resource at {stage}")

    times = [timestamp(chat["Started"])]
    for name, action, before, after in (("DISM", "restorehealth", states[0], states[1]),
                                        ("SFC", "scannow", states[1], states[2])):
        events = read(f"{run}-{name}-timing")
        require(len(events) >= 2, "insufficient observations")
        ran = restored = False
        for event in events:
            times.append(timestamp(event["Utc"]))
            d, s = event["DISMPresent"], event["SFCPresent"]
            require(type(d) is bool and type(s) is bool, "invalid state")
            if event["Action"].lower() == action:
                ran = True
            if (d, s) == after:
                require(ran, "restored before tool execution")
                restored = True
            else:
                require((d, s) == before and not restored, "unexpected file transition")
        require(restored and events[0]["SFCPresent"] is False, "incomplete repair")
    times.append(timestamp(chat["AwaitingBoot"]))
    require(boots[0] < times[0] and all(a < b for a, b in zip(times, times[1:]))
            and times[-1] < boots[4] < timestamp(chat["Verified"]) < boots[6], "out-of-order receipts")
    function = read(run + "-charmap")
    require(function["Name"] == "charmap" and digest(function["Hash"]) == references[1]
            and timestamp(chat["Verified"]) < timestamp(function["Utc"]) < boots[6], "functional check missing")

    recovery = read(f"WinRE-{run}-boot")
    require(all(recovery[k] is True for k in ("RepairJournalAbsent", "SystemBooted", "WinRE", "SourceUnchanged"))
            and recovery["VolumesChecked"] == 3 and recovery["ReturnedFaults"] == 2
            and timestamp(recovery["Boot"]) == boots[-1] < timestamp(recovery["AfterRestore"]),
            "incomplete WinRE check")
    source = image(read(run + "-images"))
    require(source == image(read(run + "-images-recovered")) and source[0][0] == recovery["Backup"],
            "backup changed or wrong version")
    created = datetime.strptime(source[0][0], "Backup %Y-%m-%d %H%M%S").replace(tzinfo=timezone.utc)
    require(times[0] < created < times[1], "backup not observed before repair")
    return {"run": run, "trial": chat["Trial"], "plan": chat["Plan"], "states": len(stages),
            "unchanged_images": len(source), "recovered_boot": recovery["Boot"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--run", required=True)
    parser.add_argument("--launcher-sha256", required=True)
    args = parser.parse_args()
    base = args.folder.resolve(strict=True)

    def read(name):
        path = base / (name + ".json")
        meta = path.lstat()
        require(path.resolve(strict=True) == path and stat.S_ISREG(meta.st_mode)
                and meta.st_size <= 65536, "unexpected observation file")
        return json.loads(path.read_text(encoding="utf-8-sig"))

    try:
        result = validate(read, args.run, args.launcher_sha256)
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as error:
        raise SystemExit("Recovery evidence rejected (" + type(error).__name__ + ")") from None
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
