"""Read the fixed, detached RC11 lab disks with no mount or registry import.

RC10.vhdx is a read-only alias for the original Work.vhdx. All observations
go to a fresh protected RC11 Observed directory, including that baseline.
No configurable source or destination paths. Do not copy hives to releases.
"""
import argparse
from collections import Counter
from contextlib import contextmanager
import os
import re
import struct
import ctypes as c
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import tempfile

# Bind a separate reader instance. Do not alter the RC10 module's allowed
# inputs when this checker is imported by a controller in the same process.
spec = spec_from_file_location("_rc11_storage", Path(__file__).with_name("rc10_readback.py"))
io = module_from_spec(spec)
spec.loader.exec_module(io)
require = io.require
LAB = Path(r"D:\ailab\KernAid-RC11-Lab")
DISKS = {name: LAB / name for name in ("Fault.vhdx", "Work.vhdx", "Rollback.vhdx")}
DISKS["RC10.vhdx"] = LAB.with_name("KernAid-RC10-Lab") / "Work.vhdx"
ETC = io.SYSTEM32 + "drivers\\etc\\"
HIVES = ("SYSTEM", "SOFTWARE")
LIMIT = 384 * io.MIB
INPUTS = {io.CONFIG + base + suffix: LIMIT if not suffix else 128 * io.MIB
          for base in HIVES for suffix in ("", ".LOG1", ".LOG2")}
INPUTS[ETC + "hosts"] = io.MIB
STORES = {
    "ethernet": (io.CONFIG + "KernAid-ETH-v1", io.CONFIG + "SYSTEM"),
    "proxy": (io.CONFIG + "KernAid-PROXY-v1", io.CONFIG + "SOFTWARE"),
    "hosts": (ETC + "KernAid-WU-v1", ETC + "hosts"),
}
STORE_LIMITS = {store + "\\" + leaf: limit for store, active in STORES.values()
                for leaf, limit in ((Path(active).name + ".before", INPUTS[active]),
                                    ("plan.v1", 8192), ("phases.v1", 256))}


def extract(archive):
    dirs = {"Windows", io.SYSTEM32[:-1], io.CONFIG[:-1], io.SYSTEM32 + "drivers", ETC[:-1]}
    roots = {store for store, _ in STORES.values()}
    wanted = {**INPUTS, **STORE_LIMITS}
    paths = {name.casefold(): name for name in (*dirs, *roots, *wanted)}
    prefixes = tuple(store.casefold() + "\\" for store in roots)
    found = {}
    for idx in range(archive.count):
        path = (archive.prop(idx, 3) or "").casefold()
        name = paths.get(path)
        if name is None and not path.startswith(prefixes):
            continue
        if archive.prop(idx, 65):
            continue
        require(name is not None, "unexpected journal content")
        require(name not in found and bool(archive.prop(idx, 6)) == (name in dirs or name in roots)
                and not (archive.prop(idx, 9) or 0) & 0x4400 and not archive.prop(idx, 63),
                "duplicate, linked or encrypted target")
        found[name] = idx
    require(all(p in found for p in (*dirs, ETC + "hosts", *(io.CONFIG + h for h in HIVES))),
            "missing network or registry target")
    files = {path: None for path in roots if path in found}
    for path, maximum in wanted.items():
        if path not in found:
            continue
        idx = found[path]
        length = archive.prop(idx, 7)
        require(length is not None and 0 <= length <= maximum, "unexpected file size")
        body = bytearray()
        if length:
            with archive.stream(idx) as stream:
                while len(body) < length:
                    body.extend(io.read_exact(stream, min(length - len(body), 8 * io.MIB)))
        files[path] = body
    return files



PROXY_KEY = r"Microsoft\Windows\CurrentVersion\Internet Settings\Connections"
PROXY32 = "Wow6432Node\\" + PROXY_KEY
NET_CLASS = "{4d36e972-e325-11ce-bfc1-08002be10318}"
UPDATE = {s.encode("ascii") for s in (
    "windowsupdate.microsoft.com", "update.microsoft.com", "windowsupdate.com",
    "download.windowsupdate.com", "au.download.windowsupdate.com", "fe2.update.microsoft.com",
    "sls.update.microsoft.com")}


class Registry:
    """The host never loads an observed hive into its own registry."""
    def __init__(self):
        dll = c.WinDLL("offreg.dll", winmode=0x800)
        win, word, ptr, text = io.win, io.U32, io.P, io.TEXT
        self.open = win(dll, "OROpenHive", word, text, ptr)
        self.close = win(dll, "ORCloseHive", word, ptr)
        self.get = win(dll, "ORGetValue", word, ptr, text, text, ptr, ptr, ptr)
        self.open_key = win(dll, "OROpenKey", word, ptr, text, ptr)
        self.enum_key = win(dll, "OREnumKey", word, ptr, word, text, ptr, ptr, ptr, ptr)
        self.close_key = win(dll, "ORCloseKey", word, ptr)

    @contextmanager
    def scratch(self, data, directory):
        require(4096 <= len(data) <= LIMIT and data[:4] == b"regf", "unexpected hive")
        with tempfile.TemporaryDirectory(dir=directory, prefix="offreg-") as temp:
            io.save(Path(temp), "app.dat", data)
            self.handle = io.P()
            code = self.open(str(Path(temp) / "app.dat"), c.byref(self.handle))
            require(code == 0 and self.handle.value, "offline hive unavailable")
            try:
                yield self
            finally:
                self.close(self.handle)

    def children(self, key):
        node = io.P()
        code = self.open_key(self.handle, key, c.byref(node))
        if code in (2, 3):
            return []
        require(code == 0 and node.value, "offline key unavailable")
        try:
            entries = []
            for index in range(513):
                name = c.create_unicode_buffer(256)
                n = io.U32(len(name))
                code = self.enum_key(node, index, name, c.byref(n), None, None, None)
                if code == 259:  # ERROR_NO_MORE_ITEMS
                    return entries
                require(code == 0 and 0 < n.value < len(name) and "\\" not in name.value,
                        "unexpected child key")
                entries.append(name.value)
            raise ValueError("too many hardware entries")
        finally:
            self.close_key(node)

    def value(self, key, name, expected):
        blob, kind, n = c.create_string_buffer(65536), io.U32(), io.U32(65536)
        code = self.get(self.handle, key, name, c.byref(kind), blob, c.byref(n))
        if code in (2, 3):
            return None
        require(code == 0 and kind.value == expected and n.value <= len(blob), "unexpected registry type")
        raw = blob.raw[:n.value]
        if expected == 1:
            return raw.decode("utf-16le").rstrip("\x00").casefold()
        if expected == 4:
            require(len(raw) == 4, "unexpected DWORD")
            return int.from_bytes(raw, "little")
        return raw


def adapter(system):
    current = system.value("Select", "Current", 4)
    require(current is not None and 1 <= current <= 999, "invalid active control set")
    root = f"ControlSet{current:03d}\\Enum\\VMBUS"
    flags = []
    for group in system.children(root):
        bus = root + "\\" + group
        for child in system.children(bus):
            key = bus + "\\" + child
            if system.value(key, "Service", 1) == "netvsc" and system.value(key, "ClassGUID", 1) == NET_CLASS:
                flags.append(system.value(key, "ConfigFlags", 4))
    return dict(current=current, netvsc_matches=len(flags), config_flags=flags[0] if len(flags) == 1 else None)


DIRECT = struct.pack("<5I", 24, 0, 1, 0, 0)
LAB_PROXY = {view: struct.pack("<4I", version, 0, 3, 15) + b"127.0.0.1:49149" + bytes(4)
             for view, version in (("winhttp", 40), ("winhttp_x86", 24))}


def winhttp(raw, view):
    if raw is None:
        return dict(present=False)
    report = dict(present=True, **io.evidence(raw), mode="unrecognized")
    if len(raw) >= 16:
        version, _, flags, _ = struct.unpack_from("<4I", raw)
        report.update(version=version, flags=flags)
        if raw == DIRECT:
            report["mode"] = "direct"
        elif raw == LAB_PROXY[view]:
            report["mode"] = "lab-loopback"
    return report


def proxy_views(software):
    return {view: winhttp(software.value(key, "WinHttpSettings", 3), view)
            for view, key in (("winhttp", PROXY_KEY), ("winhttp_x86", PROXY32))}


def hosts_state(body):
    matches = blocked = 0
    for line in body.removeprefix(b"\xef\xbb\xbf").splitlines():
        terms = line.partition(b"#")[0].lower().split()
        if len(terms) >= 2 and UPDATE.intersection(terms[1:]):
            matches += 1
            if terms[0] in (b"127.0.0.1", b"0.0.0.0", b"::1"):
                blocked += 1
    return dict(update_entries=matches, loopback_or_zero=blocked)


def network(files, directory):
    registry = Registry()
    with registry.scratch(files[io.CONFIG+"SYSTEM"], directory) as system:
        ethernet = adapter(system)
    with registry.scratch(files[io.CONFIG+"SOFTWARE"], directory) as software:
        views = proxy_views(software)
    return dict(ethernet=ethernet, **views, hosts=hosts_state(bytes(files[ETC+"hosts"])))



def journal_states(name, original, network_now, output, repaired, count):
    """Check PnP and WinHTTP via a separate native reader, never via plan text."""
    reg = Registry()
    if name == "ethernet":
        with reg.scratch(original, output) as system:
            before = adapter(system)
        now = network_now["ethernet"]
        ok = (before["netvsc_matches"] == now["netvsc_matches"] == 1
              and before["current"] == now["current"] and before["config_flags"] == 1
              and now["config_flags"] == (0 if repaired else 1))
    elif name == "proxy":
        with reg.scratch(original, output) as software:
            before = proxy_views(software)
        expected = "direct" if repaired else "lab-loopback"
        ok = all(before[key].get("mode") == "lab-loopback" and network_now[key].get("mode") == expected
                 for key in LAB_PROXY)
    else:
        before = hosts_state(bytes(original))
        ok = (before["loopback_or_zero"] == count and
              network_now["hosts"]["loopback_or_zero"] == (0 if repaired else count))
    return before, ok


def proxy_delta(original, current):
    """Check the observed private lab projection, never write either hive."""
    expected = Counter({(35, 20): 4})  # two max data sizes and two value lengths
    for data in LAB_PROXY.values():
        expected.update((a, b) for a, b in zip(data, DIRECT.ljust(35, b"\0")) if a != b)
    sectors, differences = 0, Counter()
    for pos in range(0, len(original), 512):
        before, after = original[pos:pos+512], current[pos:pos+512]
        if before == after:
            continue
        sectors += 1
        differences.update((a, b) for a, b in zip(before, after) if a != b)
    return dict(changed_sectors=sectors, changed_bytes=sum(differences.values()),
                expected_changes=(len(original) == len(current) and sectors == 5 and differences == expected))


def journal_report(name, files, folder, network_now):
    store, active = STORES[name]
    entries = {Path(p).name: files[p] for p in STORE_LIMITS
               if p.startswith(store + "\\") and p in files}
    report = dict(verified=False, files={k: io.evidence(v) for k,v in entries.items()})
    for key, body in entries.items():
        io.save(folder, key, body)
    phases = bytes(entries.get("phases.v1", b""))
    complete = bool(phases and re.fullmatch(rb"(?:A(?:V?U)?R)*(?:AV)?", phases))
    report["phases"] = phases.decode("ascii") if re.fullmatch(rb"[AVUR]{1,256}", phases) else "unknown"
    if len(entries) != 3:
        return report
    original = entries[Path(active).name + ".before"]
    current = files[active]
    prior, observed = io.digest(original), io.digest(current)
    prefix = b"KernAid.windows.hosts.wu.v1" if name == "hosts" else b"KernAid.windows.link.v1"
    plan = bytes(entries["plan.v1"])
    pattern = (re.escape(prefix) + rb"\nfile=[a-f0-9]{64}:[0-9]+:[0-9]+\n"
               + f"bytes={len(original)}\nbefore={prior}\nafter=".encode()
               + rb"([a-f0-9]{64})\n")
    if name == "hosts":
        pattern += rb"lines=([1-9]|1[0-6])\n"
    else:
        pattern += f"operation={name}\nedits=".encode() + (rb"(1)\n" if name == "ethernet" else rb"(5)\n")
        for idx in ("1", "2"):
            expected = io.digest(files.get(active + ".LOG" + idx, b""))
            pattern += f"log{idx}={expected}\n".encode()
    match = re.fullmatch(pattern, plan)
    if not match:
        return report
    after = match[1].decode("ascii")
    count = int(match[2])
    repaired = phases.endswith(b"V")
    report.update(complete=complete, edits=count, after_sha256=after,
                  active_matches_before=prior == observed, active_matches_after=after == observed)
    if complete and len(current) == len(original) and after != prior and observed == (after if repaired else prior):
        before, valid = journal_states(name, original, network_now, folder, repaired, count)
        if name == "proxy" and repaired:
            report["projection"] = proxy_delta(original, current)
            valid = valid and report["projection"]["expected_changes"]
        report.update(before_state=before, verified=valid)
    return report


def journals(files, output, now):
    result = {}
    for name, (store, _) in STORES.items():
        if store not in files and not any(p.startswith(store + "\\") for p in files):
            continue
        folder = output / Path(store).name
        folder.mkdir()
        result[name] = journal_report(name, files, folder, now)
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
    for key in (io.CONFIG+"SYSTEM", io.CONFIG+"SOFTWARE", ETC+"hosts"):
        name = Path(key).name
        entry = directory / name
        io.regular(entry)
        require(entry.stat().st_size <= INPUTS[key], "unexpected observation size")
        body = entry.read_bytes()
        record = previous["hosts"] if name == "hosts" else previous["registry"][name]
        require(record["bytes"] == len(body) and record["sha256"] == io.digest(body),
                "observation digest mismatch")
        files[key] = body
    return json.dumps(network(files, directory), indent=2, sort_keys=True)


def observe(files, output, disk):
    report = dict(disk=disk, partition=3, raw_hive_no_replay=True, registry={})
    for path in INPUTS:
        name = Path(path).name
        if path not in files:
            report["registry"][name] = None
            continue
        data = files[path]
        io.save(output, name, data)
        if name == "hosts":
            report["hosts"] = io.evidence(data)
        else:
            report["registry"][name] = io.evidence(data)
            if name in HIVES:
                require(len(data) >= 4096 and data[:4] == b"regf", "invalid registry header")
                report["registry"][name]["sequence_matches"] = data[4:8] == data[8:12]
    report["service"] = io.native_service_state(files[io.CONFIG + "SYSTEM"], output)
    report["network"] = network(files, output)
    report["journals"] = journals(files, output, report["network"])
    return report


def run(disk, test):
    require(disk in DISKS, "unrecognized disk alias")
    path = DISKS[disk]
    io.LAB, io.ALLOWED = path.parent, (path.name,)
    dll = io.reader()
    with io.detached(path) as file, io.vhdx(dll, file) as read:
        with io.Archive(dll, "d9", io.windows_partition(read)) as archive:
            files = extract(archive)
    io.LAB, io.ALLOWED = LAB, ()
    output = io.private_output(test)
    report = observe(files, output, disk)
    result = json.dumps(report, indent=2, sort_keys=True)
    io.save(output, "readback.json", result.encode("ascii"))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--disk", choices=tuple(DISKS))
    group.add_argument("--observed", help="Check copies under Observed without accessing any disk image")
    parser.add_argument("--test")
    args = parser.parse_args()
    if bool(args.disk) != bool(args.test):
        parser.error("--test is required with --disk and only with --disk")
    try:
        result = run(args.disk, args.test) if args.disk else inspect(args.observed)
        print(result)
        if any(not entry["verified"] for entry in json.loads(result).get("journals", {}).values()):
            raise SystemExit("Unverified or pending journal, preserve the current state")
    except OSError as error:
        raise SystemExit(f"Offline readback failed (OS {getattr(error, 'winerror', None) or error.errno})")
    except ValueError as error:
        raise SystemExit(str(error) if type(error) is ValueError else "Input rejected")
