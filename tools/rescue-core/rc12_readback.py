"""Independent RC12 lab check. Work.vhdx must be detached.

Use --disk Work.vhdx --test NAME for a new private observation or --observed
NAME for a check of the captured files. Never mount, replay or edit a hive.
The host's Offreg library reads copies. All printed evidence is aggregate.
"""
import argparse
import os
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import struct

# Keep the disk allowlist private to this checker even if a controller also
# imports the RC11 reader. Reuse its detached handle and GPT/NTFS validation.
_spec = spec_from_file_location("_rc12_reader", Path(__file__).with_name("rc11_readback.py"))
base = module_from_spec(_spec)
_spec.loader.exec_module(base)
io, require = base.io, base.require
LAB = Path(r"D:\ailab\KernAid-RC12-Lab")
DISK = "Work.vhdx"
io.LAB, io.ALLOWED = LAB, (DISK,)
VIEWS = {"winhttp": base.PROXY_KEY, "winhttp_x86": base.PROXY32}
DIRECT = struct.pack("<5I", 24, 0, 1, 0, 0)


def views(reg):
    """Classify both native WinHTTP values, without publishing endpoint material."""
    raw, summary, ports = {}, {}, []
    for view, path in VIEWS.items():
        value = raw[view] = reg.value(path, "WinHttpSettings", 3)
        info = summary[view] = dict(present=value is not None)
        if value is None:
            continue
        info.update(mode="unrecognized", bytes=len(value))
        if value == DIRECT:
            info.update(mode="direct", version=24, flags=1)
        elif len(value) == 35:
            header, reserved, flags, count = struct.unpack_from("<4I", value)
            match = re.fullmatch(rb"127\.0\.0\.1:([1-9][0-9]{4})\x00{4}", value[16:])
            if (header in ((24, 40) if view == "winhttp" else (24,))
                    and (reserved, flags, count) == (0, 3, 15) and match
                    and 20000 <= int(match[1]) <= 49151):
                ports.append(match[1])
                info.update(mode="lab-loopback", version=header, flags=3)
    if ports and (len(ports) != 2 or ports[0] != ports[1]):
        for info in summary.values():
            if info.get("mode") == "lab-loopback":
                info["mode"] = "mismatch"
    return summary, raw


def network(files, directory):
    registry = base.Registry()
    with registry.scratch(files[io.CONFIG + "SYSTEM"], directory) as system:
        ethernet = base.adapter(system)
    with registry.scratch(files[io.CONFIG + "SOFTWARE"], directory) as software:
        summary, _ = views(software)
    return dict(ethernet=ethernet, **summary,
                hosts=base.hosts_state(bytes(files[base.ETC + "hosts"])))


def word(data, at):
    return struct.unpack_from("<H", data, at)[0]


def number(data, at):
    return struct.unpack_from("<I", data, at)[0]


class Cells:
    """Locate only the two fixed target types. No scanning for matching bytes.

    Build an index of actual allocated cell boundaries first. Follow registry
    keys from the root, and cross-check value bytes against Microsoft Offreg.
    """
    def __init__(self, data):
        require(8192 <= len(data) <= 128 * io.MIB and data[:4] == b"regf"
                and number(data, 4) == number(data, 8) != 0 and number(data, 28) == 0,
                "invalid primary hive")
        checksum = 0
        for offset in range(0, 508, 4):
            checksum ^= number(data, offset)
        require(number(data, 508) == max(1, min(checksum, 0xfffffffe)), "invalid base block")
        size = number(data, 40)
        require(4096 <= size <= len(data) - 4096 and size % 4096 == 0, "invalid bins")
        self.raw = memoryview(data)
        self.live = bytearray(size // 8)
        pos = 4096
        while pos < size + 4096:
            length = number(data, pos + 8)
            require(data[pos:pos+4] == b"hbin" and number(data, pos + 4) == pos - 4096
                    and length % 4096 == 0 and 4096 <= length <= size + 4096 - pos, "invalid bin")
            end = pos + length
            pos += 32
            while pos < end:
                signed = struct.unpack_from("<i", data, pos)[0]
                require(signed % 8 == 0 and 8 <= abs(signed) <= end - pos, "invalid cell")
                if signed < 0:
                    self.live[(pos - 4096) // 8] = 1
                pos += abs(signed)
        self.root = number(data, 36)

    def cell(self, ref):
        require(ref % 8 == 0 and ref // 8 < len(self.live) and self.live[ref // 8], "bad cell reference")
        pos = ref + 4096
        size = -struct.unpack_from("<i", self.raw, pos)[0]
        return self.raw[pos + 4:pos + size]

    def descend(self, parent, expected):
        nk = self.cell(parent)
        count = number(nk, 20)
        require(nk[:2] == b"nk" and 1 <= count <= 65535, "invalid parent key")
        index = self.cell(number(nk, 28))
        leaves = [index]
        if index[:2] == b"ri":
            n = word(index, 2)
            require(1 <= n <= count and 4 + 4*n <= len(index), "invalid index")
            leaves = [self.cell(number(index, 4+4*i)) for i in range(n)]
        found = []
        for leaf in leaves:
            n = word(leaf, 2)
            require(leaf[:2] == b"lh" and 1 <= n <= count and 4 + 8*n <= len(leaf), "bad leaf")
            count -= n
            for i in range(n):
                ref = number(leaf, 4+8*i)
                key = self.cell(ref)
                size = word(key, 72)
                require(key[:2] == b"nk" and number(key, 16) == parent and word(key, 2) & 32
                        and 0 < size <= len(key)-76, "invalid child")
                if bytes(key[76:76+size]).decode("ascii").casefold() == expected.casefold():
                    found.append(ref)
        require(count == 0 and len(found) == 1, "ambiguous registry key")
        return found[0]

    def value(self, path, field):
        key = self.root
        for name in path.split("\\"):
            key = self.descend(key, name)
        nk = self.cell(key)
        count = number(nk, 36)
        listing = self.cell(number(nk, 40))
        require(1 <= count <= 256 and count*4 <= len(listing), "invalid value list")
        matches = []
        for pos in range(count):
            ref = number(listing, 4*pos)
            vk = self.cell(ref)
            length = word(vk, 2)
            require(vk[:2] == b"vk" and word(vk, 16) == 1 and length <= len(vk)-20, "bad value")
            if bytes(vk[20:20+length]).decode("ascii").casefold() == field.casefold():
                matches.append(ref)
        require(len(matches) == 1, "ambiguous registry value")
        return key, matches[0]


def proxy_changes(cells, reg):
    summary, raw = views(reg)
    require(all(summary[key].get("mode") == "lab-loopback" for key in VIEWS), "unexpected proxy views")
    changes = []
    for key, path in VIEWS.items():
        nk, vk = cells.value(path, "WinHttpSettings")
        record = cells.cell(vk)
        value = raw[key]
        size = len(value)
        data = number(record, 8)
        require(number(cells.cell(nk), 36) == 1 and number(cells.cell(nk), 64) == size
                and number(record, 4) == size and number(record, 12) == 3
                and cells.cell(data)[:size] == value, "proxy metadata differs from Offreg")
        changes.extend(((4100+nk+64, struct.pack("<I", len(DIRECT))),
                        (4100+vk+4, struct.pack("<I", len(DIRECT))),
                        (4100+data, DIRECT.ljust(size, b"\0"))))
    return summary, changes


def ethernet_changes(cells, reg):
    before = base.adapter(reg)
    require(before["netvsc_matches"] == 1 and before["config_flags"] == 1, "ambiguous adapter")
    group = r"{f8615163-df3e-46c5-913f-f2d2f965ed0e}"
    bus = f"ControlSet{before['current']:03d}\\Enum\\VMBUS\\{group}"
    children = reg.children(bus)
    require(len(children) == 1, "unexpected device count")
    path = bus + "\\" + children[0]
    require(reg.value(path, "Service", 1) == "netvsc" and reg.value(path, "ClassGUID", 1) == base.NET_CLASS
            and reg.value(path, "ConfigFlags", 4) == 1, "unexpected adapter profile")
    _, vk = cells.value(path, "ConfigFlags")
    value = cells.cell(vk)
    require(struct.unpack_from("<III", value, 4) == (0x80000004, 1, 4), "not an inline disabled state")
    return before, [(4100+vk+8, b"\0")]


def projection(name, backup, directory):
    """Derive every edit and sector from the backup, including on an undo."""
    cells = Cells(backup)
    with base.Registry().scratch(backup, directory) as reg:
        before, changes = (proxy_changes if name == "proxy" else ethernet_changes)(cells, reg)
    expected = bytearray(backup)
    seen, changed = set(), set()
    for pos, part in changes:
        for i, byte in enumerate(part, pos):
            require(i < len(backup) and i not in seen, "overlapping registry values")
            seen.add(i)
            if backup[i] != byte:
                expected[i] = byte
                changed.add(i)
    sectors = len({i // 512 for i in changed})
    require(1 <= sectors <= 8 and 1 <= len(changed) <= 40, "unexpected change extent")
    return before, expected, dict(changed_bytes=len(changed), changed_sectors=sectors)


def link_receipt(name, files, directory, now):
    store, active = base.STORES[name]
    entries = {Path(p).name: files[p] for p in base.STORE_LIMITS if p.startswith(store + "\\") and p in files}
    for path, data in entries.items():
        io.save(directory, path, data)
    report = dict(verified=False, files={key: io.evidence(data) for key, data in entries.items()})
    phases = bytes(entries.get("phases.v1", b""))
    report["phases"] = phases.decode("ascii") if re.fullmatch(rb"[AVUR]{1,256}", phases) else "unknown"
    complete = bool(phases and re.fullmatch(rb"(?:A(?:V?U)?R)*(?:AV)?", phases))
    report["complete"] = complete
    if len(entries) != 3 or not complete:
        return report
    original = entries[Path(active).name + ".before"]
    current = files[active]
    before, expected, delta = projection(name, original, directory)
    prior, after = io.digest(original), io.digest(expected)
    count = delta["changed_sectors"]
    header = rb"KernAid\.windows\.link\.v1\nfile=[a-f0-9]{64}:[0-9]{1,20}:[0-9]{1,20}\n"
    body = (f"bytes={len(original)}\nbefore={prior}\nafter={after}\noperation={name}\nedits={count}\n")
    for idx in ("1", "2"):
        data = files.get(active + ".LOG" + idx, b"")
        body += f"log{idx}={io.digest(data)}\n"
    plan_ok = bool(re.fullmatch(header + re.escape(body.encode("ascii")), entries["plan.v1"]))
    repaired = phases.endswith(b"V")
    if name == "proxy":
        ok = (all(now[key].get("mode") == "direct" for key in VIEWS) if repaired
              else all(now[key] == before[key] for key in VIEWS))
    else:
        ok = now["ethernet"] == dict(before, config_flags=0 if repaired else 1)
    delta["expected_changes"] = current == (expected if repaired else original)
    report.update(before_state=before, projection=delta, edits=count, after_sha256=after,
                  active_matches_before=current == original, active_matches_after=current == expected,
                  plan_valid=plan_ok, verified=ok and plan_ok and delta["expected_changes"])
    return report


def observe(files, directory):
    report = dict(disk=DISK, partition=3, raw_hive_no_replay=True, registry={}, journals={})
    for path in base.INPUTS:
        name = Path(path).name
        if path not in files:
            report["registry"][name] = None
            continue
        data = files[path]
        io.save(directory, name, data)
        if name == "hosts":
            report["hosts"] = io.evidence(data)
        else:
            report["registry"][name] = io.evidence(data)
            if name in base.HIVES:
                require(len(data) >= 4096 and data[:4] == b"regf" and data[4:8] == data[8:12],
                        "unclean registry header")
                report["registry"][name]["sequence_matches"] = True
    report["service"] = io.native_service_state(files[io.CONFIG + "SYSTEM"], directory)
    report["network"] = network(files, directory)
    for name, (store, _) in base.STORES.items():
        if store not in files and not any(p.startswith(store + "\\") for p in files):
            continue
        folder = directory / Path(store).name
        folder.mkdir()
        checker = base.journal_report if name == "hosts" else link_receipt
        report["journals"][name] = checker(name, files, folder, report["network"])
    return report


def run(disk, test):
    require(disk == DISK, "wrong disk")
    dll = io.reader()
    with io.detached(LAB / DISK) as file, io.vhdx(dll, file) as read:
        with io.Archive(dll, "d9", io.windows_partition(read)) as archive:
            files = base.extract(archive)
    output = io.private_output(test)
    report = observe(files, output)
    result = json.dumps(report, indent=2, sort_keys=True)
    io.save(output, "readback.json", result.encode("ascii"))
    return result


def inspect(test):
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}", test) and not os.path.isreserved(test),
            "invalid observation name")
    directory = LAB / "Observed" / test
    io.regular(directory, True)
    source = directory / "readback.json"
    io.regular(source)
    require(source.stat().st_size <= 65536, "oversize observation report")
    previous = json.loads(source.read_bytes())
    files = {}
    for key in (io.CONFIG + "SYSTEM", io.CONFIG + "SOFTWARE", base.ETC + "hosts"):
        name = Path(key).name
        entry = directory / name
        io.regular(entry)
        require(entry.stat().st_size <= base.INPUTS[key], "unexpected observation size")
        body = entry.read_bytes()
        record = previous["hosts"] if name == "hosts" else previous["registry"][name]
        require(record["bytes"] == len(body) and record["sha256"] == io.digest(body),
                "observation digest mismatch")
        files[key] = body
    return json.dumps(network(files, directory), indent=2, sort_keys=True)


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = cli.add_mutually_exclusive_group(required=True)
    group.add_argument("--disk", choices=(DISK,))
    group.add_argument("--observed")
    cli.add_argument("--test")
    args = cli.parse_args()
    if bool(args.disk) != bool(args.test):
        cli.error("--test is required with --disk and only with --disk")
    try:
        result = run(args.disk, args.test) if args.disk else inspect(args.observed)
        print(result)
        if any(not entry["verified"] for entry in json.loads(result).get("journals", {}).values()):
            raise SystemExit("Unverified or pending journal, preserve the current state")
    except OSError as error:
        raise SystemExit(f"Offline readback failed (OS {getattr(error, 'winerror', None) or error.errno})")
    except (ValueError, KeyError, struct.error) as error:
        raise SystemExit(str(error) if type(error) is ValueError else "Input rejected")


if __name__ == "__main__":
    main()
