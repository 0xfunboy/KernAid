r"""Separate R3/R4b/R5/R6/R7 review trials. No RC24 R2 controller or observation is reconfigured.

On the detached copy D:\ailab\TestData\KernAid\Banco\Trials\Review\Work.vhdx:
  --review-lab --readback before --disk-sha256 PRE
  --review-lab --apply --sha256 R3 --disk-sha256 PRE
  --review-lab --readback after --disk-sha256 POST
  --review-lab --r4 --apply --sha256 R4 --disk-sha256 PRE
  --review-lab --r4 --readback after --disk-sha256 POST
  --review-lab --r5 --apply --sha256 R5 --disk-sha256 PRE
  --review-lab --r5 --readback after --disk-sha256 POST
  --review-lab --r6 --apply --sha256 R6 --disk-sha256 PRE
  --review-lab --r6 --readback after --disk-sha256 POST
  --review-lab --r7 --apply --sha256 R7 --disk-sha256 PRE
  --review-lab --r7 --readback after --disk-sha256 POST
All receipts are exclusive creates under Review. A caution is not a repair.
R4 reuses the unchanged before receipt after a diagnostic-only R3.
"""
import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import struct
import subprocess

from rc20_readback import load
from rescue_paths import RC24_LAB

LAB = RC24_LAB / "Trials/Review"
DISK = LAB / "Work.vhdx"
PROOFS = LAB / "Prove"
WORK = PROOFS / "R3-apply-1"
R4_WORK = PROOFS / "R4b-apply-1"
R7_WORK = PROOFS / "R7-apply-1"
R6_WORK = PROOFS / "R6-apply-1"
R5_WORK = PROOFS / "R5-apply-2"
TMP = LAB / "tmp"
MASTER = LAB / "R3/KernAid-USB-PRIVATE-RC23-P97-x64.img"
R4_MASTER = LAB / "R4b/KernAid-USB-PRIVATE-RC23-P97-x64.img"
R7_MASTER = LAB / "R7/KernAid-USB-PRIVATE-RC23-P97-x64.img"
R6_MASTER = LAB / "R6/KernAid-USB-PRIVATE-RC23-P97-x64.img"
R5_MASTER = LAB / "R5/KernAid-USB-PRIVATE-RC23-P97-x64.img"
R4_AFTER = "after-r4"
R7_AFTER = "after-r7"
R6_AFTER = "after-r6"
R5_AFTER = "after-r5"
PRE = "bbf0db4b57b74b175150ad6ce25f5a7dd0e8529fbea969dd7874a4aa2fed32b5"
BENCH = "KernAid-RC23-R3-Review"
DOMAIN = b"KernAid.RC23.R3.review-readback.v1\0"

# Private module instances only. In particular do not mutate rc20_bench or
# redirect the RC24 controller to another directory, even temporarily.
rb = load("rc22_readback")
common, io, check = rb.evidence, rb.io, rb.check
require, same = check.require, check.same


class ReviewIdentity:
    @staticmethod
    def identity(lab):
        require(lab == LAB, "wrong review bench")
        return {"bench": BENCH}

    @staticmethod
    def check_identity(lab, receipt):
        require(lab == LAB and receipt.get("bench") == BENCH, "wrong review receipt")


common.bench = ReviewIdentity
rb.LAB = common.LAB = rb.cap.LAB = rb.reader.LAB = io.LAB = check.LAB = LAB
rb.reader.BLOBS = "review-objects"
common.PROOFS = PROOFS


def geometry():
    require(DISK == Path("D:/ailab/TestData/KernAid/Banco/Trials/Review/Work.vhdx")
            and io.LAB == rb.reader.LAB == LAB == DISK.parent and io.ALLOWED == (DISK.name,),
            "wrong review disk")
    io.regular(DISK)
    script = r"""
$ErrorActionPreference='Stop'
$env:PSModulePath="$PSHOME\Modules"
$path='D:\ailab\TestData\KernAid\Banco\Trials\Review\Work.vhdx'
$d=Get-VHD -Path $path
if ($d.Path -ine $path -or $d.VhdFormat -ne 'VHDX' -or $d.VhdType -ne 'Dynamic' -or
    $d.ParentPath -or $d.Attached -or $d.Size -ne 100GB -or $d.BlockSize -ne 32MB -or
    $d.LogicalSectorSize -ne 512 -or !(Test-VHD -Path $path)) { exit 1 }
[Console]::WriteLine('detached')
"""
    shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
    require(result.returncode == 0 and result.stdout.strip() == b"detached", "unexpected VHDX geometry")
    return dict(block_bytes=32 << 20, logical_sector_bytes=512)


def detached(expected=None):
    require(8 << 30 < DISK.stat().st_size < 100 << 30, "expected full review copy")
    with io.detached(DISK) as file:
        pin = file_digest(file, "sha256").hexdigest()
        require(expected is None or pin == expected, "changed review disk")
        with io.vhdx(io.reader(), file) as read:
            io.windows_partition(read)
    return pin


def after_name(r4, r5, r6=False, r7=False):
    require(all(type(x) is bool for x in (r4, r5, r6, r7)) and sum((r4, r5, r6, r7)) <= 1, "ambiguous release")
    return R7_AFTER if r7 else R6_AFTER if r6 else R5_AFTER if r5 else R4_AFTER if r4 else "after"


def write(path, data, *, r4=False, r5=False, r6=False, r7=False):
    work = R7_WORK if r7 else R6_WORK if r6 else R5_WORK if r5 else R4_WORK if r4 else WORK
    after = after_name(r4, r5, r6, r7)
    require(path in (work / "io.json", work / "result.json", PROOFS / (after + ".json"))
            or (not (r4 or r5 or r6 or r7) and path == PROOFS / "before.json"), "wrong review output")
    io.regular(path.parent, True)
    with path.open("x", encoding="ascii") as output:
        json.dump(data, output, indent=2, sort_keys=True)


def observations(applied=None, *, r4=False, r5=False, r6=False, r7=False):
    """Reconstruct the initial four previously restored layers, then zero or four new AV pairs."""
    require(not (r4 or r5 or r6 or r7) or type(applied) is bool, "use the existing baseline")
    chain = sha256(b"KernAid.RC23.R7.review-readback.v1\0" if r7 else
                   b"KernAid.RC23.R6.review-readback.v1\0" if r6 else
                   b"KernAid.RC23.R5.review-readback.v1\0" if r5 else
                   b"KernAid.RC23.R4.review-readback.v1\0" if r4 else DOMAIN)
    verified, reference, steps, deltas = {}, {}, [], []
    after = after_name(r4, r5, r6, r7)
    for name in (("before",) if applied is None else ("before", after)):
        changed = name == after and applied
        folder = rb.reader.named(name)
        report = check.read_json(folder / "readback.json", chain)
        index = check.read_json(folder / "objects.json", chain)
        rows, registry = report["journals"], report["registry"]
        phases = {key: row["phases"] for key, row in rows.items()}
        require(phases == dict.fromkeys(rb.ORDER, "AVURAV" if changed else "AVUR"),
                "expected exactly four restored R2 transactions and only the stated review changes")
        static = common.files_for(report, index, phases, verified)
        if not steps:
            fault, fixed = report, static
            direct = rb.legacy.baseline(fault, index)
        require(same(static, fixed) and same(report["binaries"], fault["binaries"])
                and set(registry) == set(fault["registry"]), "changed system inputs")
        for key, row in rows.items():
            rb.validate_receipt(key, row, report, index, reference, fault)
        rb.layers(rb.State(4 if changed else 0), rows, registry, fault["registry"])
        matches = report["live_equal_to_retained"]
        require(set(matches) == set(rb.HIVES) and all(type(v) is bool for v in matches.values()),
                "missing live comparison")
        if changed:
            require(same(report["service"], dict(fault["service"], spooler=2, wsearch=2))
                    and same(report["network"], dict(fault["network"], **direct)), "incorrect repair state")
            deltas = common.changes(report, fault["registry"], fault, False)
        else:
            require(same(registry, fault["registry"]) and same(report["service"], fault["service"])
                    and same(report["network"], fault["network"]) and (not steps or all(matches.values())),
                    "fault state or bytes changed without approval")
        steps.append(dict(name=name, phases=phases, registry={h: registry[h]["sha256"] for h in rb.HIVES},
                          live_compared=matches))
    return dict(bench=BENCH, chain_sha256=chain.hexdigest(), initial_sha256=PRE, steps=steps,
                checked_deltas=deltas, windows_function_tested=False)


def baseline():
    before = observations()
    require(same(before, check.read_json(PROOFS / "before.json", sha256(DOMAIN))), "changed initial receipt")
    return before


def prepare():
    io.regular(LAB, True)
    for directory in (PROOFS, TMP, LAB / "Observed"):
        directory.mkdir(exist_ok=True)
        io.regular(directory, True)
    os.environ["TEMP"] = os.environ["TMP"] = str(TMP)


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--review-lab", required=True, action="store_true")
    build = cli.add_mutually_exclusive_group()
    build.add_argument("--r4", action="store_true", help="use the pinned R4b USB and separate receipts")
    build.add_argument("--r5", action="store_true", help="use R5 after both earlier diagnostic-only trials")
    build.add_argument("--r6", action="store_true", help="use R6 with verified Windows observations")
    build.add_argument("--r7", action="store_true", help="R7 with a separate lab technician review path")
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--readback", choices=("before", "after"))
    mode.add_argument("--apply", action="store_true")
    cli.add_argument("--sha256")
    cli.add_argument("--disk-sha256", required=True)
    args = cli.parse_args()
    pin = args.disk_sha256.lower()
    require(check.pin(pin) and (pin == PRE or args.readback == "after"), "wrong review copy")
    require(args.apply == (args.sha256 is not None), "provide image SHA-256 only for --apply")
    require(not (args.r4 or args.r5 or args.r6 or args.r7) or args.readback != "before", "cannot recreate the R3 baseline")
    prepare()
    if args.readback == "before":
        geometry()
        detached(PRE)
        rb.capture("before")
        detached(PRE)
        result = observations()
        write(PROOFS / "before.json", result)
    else:
        from rc23_review_run import run, finish
        source = baseline()
        result = (run(args.sha256.lower(), source, r4=args.r4, r5=args.r5, r6=args.r6, r7=args.r7) if args.apply
                  else finish(pin, source, r4=args.r4, r5=args.r5, r6=args.r6, r7=args.r7))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, IndexError, struct.error) as error:
        raise SystemExit("Review failed: " + (str(error) if type(error) is ValueError else type(error).__name__))
