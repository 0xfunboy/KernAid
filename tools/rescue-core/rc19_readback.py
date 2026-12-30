"""RC19 offline readback of the fixed, detached disposable Work.vhdx.

python -B rc19_readback.py --test NAME

Open the GPT and NTFS volume once, read only the declared paths, never load
a guest hive into the host registry. The private Observed directory retains
every distinct input by SHA-256. Do not copy it to a release. Only emit
fixed labels, hashes, numeric observations and journal results.
"""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import struct

# An isolated import preserves the lab bindings of RC10, RC11 and RC12.
_spec = spec_from_file_location("_rc19_link_reader", Path(__file__).with_name("rc12_readback.py"))
link = module_from_spec(_spec)
_spec.loader.exec_module(link)
base, io, require = link.base, link.io, link.require
LAB = Path(r"D:\ailab\KernAid-RC19-Lab")
DISK = "Work.vhdx"
io.LAB, io.ALLOWED = LAB, (DISK,)
BLOBS = "rc19-objects"
STORES = {name: (io.CONFIG + dirname, "SYSTEM") for name, dirname in io.STORES.items()}
STORES.update({name: (base.STORES[name][0], hive) for name, hive in
               (("ethernet", "SYSTEM"), ("proxy", "SOFTWARE"))})
INPUTS = {**base.INPUTS, **{io.CONFIG + name: size for name, size in io.REGISTRY.items()}}
BINS = {io.SYSTEM32 + name for name in io.BINS}
LIMITS = {**INPUTS, **{name + suffix: 8 * io.MIB for name in BINS for suffix in ("", io.WOF)}}
for _dir, _hive in STORES.values():
    for _leaf, _limit in ((_hive + ".before", INPUTS[io.CONFIG + _hive]), ("plan.v1", 1024), ("phases.v1", 256)):
        LIMITS[_dir + "\\" + _leaf] = _limit


def named(test):
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}", test) and not os.path.isreserved(test)
            and test.casefold() != BLOBS, "invalid observation name")
    return LAB / "Observed" / test


def collect(archive):
    """Combine the RC10 Compact OS checks and RC11 registry allowlist."""
    dirs = {"Windows", io.SYSTEM32[:-1], io.CONFIG[:-1], io.SYSTEM32 + "drivers", base.ETC[:-1]}
    stores = {root for root, _ in STORES.values()}
    names = {name.casefold(): name for name in (*dirs, *stores, *LIMITS)}
    prefixes = tuple(root.casefold() + "\\" for root in (*stores, base.STORES["hosts"][0]))
    found, sparse = {}, set()
    for i in range(archive.count):
        path = (archive.prop(i, 3) or "").casefold()
        name = names.get(path)
        if name is None and not path.startswith(prefixes) and path != base.STORES["hosts"][0].casefold():
            continue
        if archive.prop(i, 65):
            continue
        require(name is not None, "unexpected journal content")
        attr = archive.prop(i, 9) or 0
        compact = attr == 0x620 and name.removesuffix(io.WOF) in BINS
        if compact and name in BINS:
            sparse.add(name)
        require(name not in found and bool(archive.prop(i, 6)) == (name in dirs or name in stores)
                and (compact or not attr & 0x4400) and bool(archive.prop(i, 63)) == name.endswith(io.WOF),
                "duplicate, linked or encrypted target")
        found[name] = i
    require(all(p in found for p in (*dirs, *BINS, *INPUTS)), "incomplete Windows target")
    require(sparse == {p.removesuffix(io.WOF) for p in found if p.endswith(io.WOF)}, "inconsistent WOF stream")
    for root, hive in STORES.values():
        members = [p in found for p in LIMITS if p.startswith(root + "\\")]
        require(members == [root in found] * 3, "missing or incomplete journal")
    files = {}
    for path, maximum in LIMITS.items():
        if path not in found:
            continue
        idx = found[path]
        length = archive.prop(idx, 7)
        require(type(length) is int and 0 <= length <= maximum, "unexpected file size")
        body = bytearray()
        if length:
            with archive.stream(idx) as stream:
                while len(body) < length:
                    body.extend(io.read_exact(stream, min(length - len(body), 8 * io.MIB)))
        files[path] = bytes(body)
    return files


def preserve(files):
    """Use one protected copy per distinct stream, including all before-images."""
    vault = LAB / "Observed" / BLOBS
    if not vault.exists():
        io.private_output(BLOBS)
    io.regular(vault, True)
    for data in files.values():
        key = io.digest(data)
        path = vault / key
        if not path.exists():
            io.save(vault, key, data)
        else:
            io.regular(path)
            require(path.stat().st_size == len(data) and path.read_bytes() == data, "retained object changed")


def service_projection(name, before, directory):
    """Independently locate the service's single inline Start DWORD."""
    old = io.native_service_state(before, directory)
    require(old["current"] == old["default"] == 1 and old[name.lower()] == 4, "ineligible service")
    tree = link.Cells(before)
    _, ref = tree.value("ControlSet001\\Services\\" + name, "Start")
    require(struct.unpack_from("<III", tree.cell(ref), 4) == (0x80000004, 4, 4), "not inline Start=4")
    offset = 4100 + ref + 8
    after = bytearray(before)
    after[offset] = 2
    new = io.native_service_state(after, directory)
    require(new == dict(old, **{name.lower(): 2}), "service projection differs from Offreg")
    return old, after, dict(start_offset=offset, changed_bytes=1, changed_sectors=1)


def binding(name, plan, size, before, after, delta, logs):
    service = name in io.STORES
    kind = "service" if service else "link"
    header = f"KernAid.windows.{kind}.v1\nfile=".encode("ascii")
    body = f"\nbytes={size}\nbefore={before}\nafter={after}\n"
    if service:
        body += f"service={name}\nstart_offset={delta['start_offset']}\n"
    else:
        body += f"operation={name}\nedits={delta['changed_sectors']}\n"
    if not service or any(log["bytes"] for log in logs):
        body += f"log1={logs[0]['sha256']}\nlog2={logs[1]['sha256']}\n"
    match = re.fullmatch(re.escape(header) + rb"([a-f0-9]{64}:[0-9]{1,20}):([0-9]{1,20})"
                         + re.escape(body.encode("ascii")), plan)
    require(match, "plan, file, backup or registry log mismatch")
    return dict(parent=io.digest(match[1]), target=io.digest(match[1] + b":" + match[2]))


def journal(name, files, directory):
    root, hive = STORES[name]
    entries = {leaf: files[root + "\\" + leaf] for leaf in (hive + ".before", "plan.v1", "phases.v1")}
    phases = entries["phases.v1"]
    require(phases and re.fullmatch(rb"(?:AVUR)*(?:AV)?", phases), "pending or invalid transaction")
    backup = entries[hive + ".before"]
    derive = service_projection if name in io.STORES else link.projection
    prior, projected, delta = derive(name, backup, directory)
    before, after = io.digest(backup), io.digest(projected)
    logs = [io.evidence(files[io.CONFIG + hive + suffix]) for suffix in (".LOG1", ".LOG2")]
    identity = binding(name, entries["plan.v1"], len(backup), before, after, delta, logs)
    current = files[io.CONFIG + hive]
    return dict(files={k: io.evidence(v) for k, v in entries.items()}, projection=delta, before_state=prior,
                before_sha256=before, after_sha256=after, phases=phases.decode("ascii"),
                **identity,
                active_matches_before=backup == current, active_matches_after=projected == current,
                plan_valid=True, log_binding_matches=True)


def validate_layers(report):
    """Later service and Ethernet edits shadow earlier active hashes.

    A previous journal remains valid only when each next backup is exactly
    its projected successor. Restores remove the layers in reverse order.
    """
    stores = report["journals"]
    require(len({v["parent"] for v in stores.values()}) <= 1, "inconsistent volume or config directory")
    require(len({v["target"] for v in stores.values()}) == len({STORES[k][1] for k in stores}),
            "registry targets do not correspond to distinct hives")
    for hive in base.HIVES:
        records = [v for k, v in stores.items() if STORES[k][1] == hive]
        if not records:
            continue
        require(len({r["target"] for r in records}) == 1, "inconsistent registry identity")
        edges = {r["before_sha256"]: r for r in records}
        starts = set(edges) - {r["after_sha256"] for r in records}
        require(len(edges) == len(records) == len({r["after_sha256"] for r in records})
                and len(starts) == 1, "branched registry transaction")
        current = tip = starts.pop()
        while tip in edges:
            layer = edges.pop(tip)
            if layer["phases"].endswith("V"):
                require(current == tip, "later applied operation after earlier undo")
                current = layer["after_sha256"]
            tip = layer["after_sha256"]
        require(not edges and report["registry"][hive]["sha256"] == current,
                "active hive outside exact journal sequence")
        for r in records:
            r["verified"] = True


def observe(files, directory):
    report = dict(disk=DISK, partition=3, raw_hive_no_replay=True, registry={}, journals={})
    for path in INPUTS:
        name, data = Path(path).name, files[path]
        if name == "hosts":
            report["hosts"] = io.evidence(data)
            continue
        info = report["registry"][name] = io.evidence(data)
        if name in base.HIVES:
            require(len(data) >= 4096 and data[:4] == b"regf" and data[4:8] == data[8:12],
                    "unclean registry header")
            info["sequence_matches"] = True
    report["binaries"] = {name: io.binary_evidence(name, files) for name in io.BINS}
    require(all(v["expected"] for v in report["binaries"].values()), "unexpected service binary")
    report["service"] = io.native_service_state(files[io.CONFIG + "SYSTEM"], directory)
    report["network"] = link.network(files, directory)
    for name, (root, _) in STORES.items():
        if root + "\\plan.v1" in files:
            report["journals"][name] = journal(name, files, directory)
    validate_layers(report)
    return report


def run(test):
    named(test)
    dll = io.reader()
    with io.detached(LAB / DISK) as file, io.vhdx(dll, file) as read:
        with io.Archive(dll, "d9", io.windows_partition(read)) as archive:
            files = collect(archive)
    output = io.private_output(test)
    preserve(files)
    # Retain hashes even when an incomplete or invalid plan blocks verification.
    index = {name: io.evidence(data) for name, data in files.items()}
    io.save(output, "objects.json", json.dumps(index, sort_keys=True).encode("ascii"))
    report = observe(files, output)
    data = json.dumps(report, indent=2, sort_keys=True)
    io.save(output, "readback.json", data.encode("ascii"))
    return report


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--test", required=True)
    try:
        print(json.dumps(run(cli.parse_args().test), indent=2, sort_keys=True))
    except (OSError, ValueError, KeyError, struct.error) as error:
        raise SystemExit("RC19 readback failed: " +
                         (str(error) if type(error) is ValueError else type(error).__name__))
