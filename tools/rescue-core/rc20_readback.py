"""Read the fixed, detached RC20 Work.vhdx, GPT partition 3, once.

python -B rc20_readback.py --test NAME

Retain distinct inputs and backups only in the protected, private lab.
"""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import struct

import rc20_bench as bench


def load(filename):
    spec = spec_from_file_location("_rc20_" + filename, Path(__file__).with_name(filename + ".py"))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Each controller has private module instances. Never change the allowlist of
# a concurrent RC19 controller, including one running in the same process.
reader = load("rc19_readback")
io, require = reader.io, reader.require
LAB = reader.LAB = io.LAB = bench.RC20
DISK = reader.DISK
io.ALLOWED = (DISK,)
reader.BLOBS = "rc20-objects"
HIVES = reader.base.HIVES
named = reader.named


def select_rc21():
    """Keep the original reader isolated even in a shared interpreter."""
    global LAB
    LAB = reader.LAB = io.LAB = bench.RC21
    reader.BLOBS = "rc21-objects"


def compare_live(files, index):
    """Compare each new NTFS read with the old bytes before deduplication.

    Comparing vault paths afterwards would just read the same object twice.
    """
    matches = {}
    for hive in HIVES:
        path = io.CONFIG + hive
        vault = LAB / "Observed" / reader.BLOBS / index[path]["sha256"]
        if not vault.exists():
            matches[hive] = False
            continue
        io.regular(vault)
        live = memoryview(files[path])
        with vault.open("rb") as stream:
            for start in range(0, len(live), io.MIB):
                part = live[start:start + io.MIB]
                require(stream.read(len(part)) == part, "live and retained registry differ")
            require(not stream.read(1), "retained registry longer than live hive")
        matches[hive] = True
    return matches


def run(test):
    require(not named(test).exists(), "observation already exists")
    dll = io.reader()
    with io.detached(LAB / DISK) as file, io.vhdx(dll, file) as read:
        with io.Archive(dll, "d9", io.windows_partition(read)) as archive:
            files = reader.collect(archive)
    output = io.private_output(test)
    index = {name: io.evidence(data) for name, data in files.items()}
    matches = compare_live(files, index)
    reader.preserve(files)
    io.save(output, "objects.json", json.dumps(index, sort_keys=True).encode("ascii"))
    report = reader.observe(files, output)
    report.update(bench.identity(LAB))
    report["live_equal_to_retained"] = matches
    io.save(output, "readback.json", json.dumps(report, indent=2, sort_keys=True).encode("ascii"))
    return report


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    bench.add_option(cli)
    cli.add_argument("--test", required=True)
    args = cli.parse_args()
    if args.rc21_lab:
        select_rc21()
    try:
        print(json.dumps(run(args.test), indent=2, sort_keys=True))
    except (OSError, ValueError, KeyError, struct.error) as error:
        raise SystemExit("RC20 readback failed: " +
                         (str(error) if type(error) is ValueError else type(error).__name__))
