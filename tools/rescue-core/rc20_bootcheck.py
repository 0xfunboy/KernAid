"""Read the detached RC20 guest after a regular Windows shutdown. No login.

python -B rc20_bootcheck.py --test boot1 --since-utc 2026-12-30T21:00:00Z

Supply the UTC instant just before starting the guest. Without it an old
boot cannot be distinguished from the test. The guest disk is opened once,
exclusively for reading. Offreg and wevtapi see private scratch copies only.
Do not infer a running service, a working printer, Internet access or a
successful search from a registry setting or an unrelated provider event.
"""
import argparse
from collections import Counter
import ctypes as c
from datetime import datetime, timezone, timedelta
from importlib.util import module_from_spec, spec_from_file_location
import ipaddress
import json
from pathlib import Path
import re
import struct
import tempfile
import xml.etree.ElementTree as ET

import rc20_bench as bench

_spec = spec_from_file_location("_rc20_boot_reader", Path(__file__).with_name("rc20_readback.py"))
lab = module_from_spec(_spec)
_spec.loader.exec_module(lab)
reader, io, require = lab.reader, lab.io, lab.require
base = reader.base
UTC = timezone.utc
LOGS = io.SYSTEM32 + "winevt\\Logs\\"
CHANNELS = {
    "system": "System",
    "application": "Application",
    "print_admin": "Microsoft-Windows-PrintService/Admin",
    "print_operational": "Microsoft-Windows-PrintService/Operational",
    "search": "Microsoft-Windows-Search/Operational",
    "network": "Microsoft-Windows-NetworkProfile/Operational",
}
HIVES = {h: io.CONFIG + h for h in lab.HIVES}
EVENTS = {k: LOGS + v.replace("/", "%4") + ".evtx" for k, v in CHANNELS.items()}
LIMIT = 4096
GUID = r"\{[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\}"
NIC = r"{f8615163-df3e-46c5-913f-f2d2f965ed0e}"
PREFETCH = re.compile(r"windows\\prefetch\\(spoolsv|searchindexer)\.exe-[a-f0-9]{8}\.pf")


def instant(value):
    dt = datetime.fromisoformat(value)
    require(dt.tzinfo is not None and dt.utcoffset() == timedelta(0), "expected UTC timestamp")
    return dt


def stamp(dt):
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z") if dt else None


def filetime(ticks):
    if ticks and 0 < ticks < 2650467744000000000:
        return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=ticks // 10)
    return None


def modified(archive, i):
    # kpidMTime as VT_FILETIME on the pinned 64-bit NTFS handler. Read
    # metadata only. File timestamps alone do not prove a running service.
    prop = io.Variant()
    try:
        if archive.get(archive.obj, i, 12, c.byref(prop)) == 0 and prop.vt == 64:
            return filetime(prop.data)
    finally:
        archive.clear(c.byref(prop))


def collect(archive):
    dirs = {"Windows", io.SYSTEM32[:-1], io.CONFIG[:-1], io.SYSTEM32 + "winevt", LOGS[:-1],
            r"Windows\Prefetch"}
    names = {p.casefold(): p for p in (*dirs, *HIVES.values(), *EVENTS.values())}
    found, prefetch = {}, {}
    for i in range(archive.count):
        key = (archive.prop(i, 3) or "").casefold()
        if key.startswith("windows\\prefetch\\") and (match := PREFETCH.fullmatch(key)):
            if not (archive.prop(i, 65) or archive.prop(i, 6) or archive.prop(i, 63)
                    or (archive.prop(i, 9) or 0) & 0x4400):
                dt = modified(archive, i)
                name = "spooler" if match[1] == "spoolsv" else "wsearch"
                if dt:
                    prefetch[name] = max(prefetch.get(name, dt), dt)
            continue
        path = names.get(key)
        if path is None or archive.prop(i, 65):
            continue
        require(path not in found and (path in dirs) == bool(archive.prop(i, 6))
                and not (archive.prop(i, 9) or 0) & 0x4400 and not archive.prop(i, 63),
                "duplicate, linked or encrypted target")
        found[path] = i
    require(all(p in found for p in ("Windows", io.SYSTEM32[:-1], io.CONFIG[:-1], *HIVES.values())),
            "missing Windows installation")
    if any(p in found for p in EVENTS.values()):
        require(LOGS[:-1] in found and io.SYSTEM32 + "winevt" in found, "incomplete event directory")
    files, unavailable = {}, {}
    log_budget = 256 * io.MIB
    for key, path in {**HIVES, **EVENTS}.items():
        if path not in found:
            unavailable[key] = "absent"
            continue
        i = found[path]
        size = archive.prop(i, 7)
        if key in EVENTS:
            if type(size) is not int or not 4096 <= size <= min(log_budget, 96 * io.MIB):
                unavailable[key] = "empty_or_out_of_bounds"
                continue
            log_budget -= size
        else:
            require(type(size) is int and 4096 <= size <= reader.INPUTS[path], "invalid registry size")
        buf = bytearray()
        with archive.stream(i) as stream:
            while len(buf) < size:
                buf.extend(io.read_exact(stream, min(size - len(buf), 8 * io.MIB)))
        files[key] = buf
    return files, unavailable, prefetch if r"Windows\Prefetch" in found else {}


def ethernet(reg, control):
    """Match the actual netvsc PnP node to its own TCP/IP interface key."""
    result = base.adapter(reg)
    result["unique_enabled"] = result["netvsc_matches"] == 1 and result["config_flags"] == 0
    result.update(interface_matched=False, dhcp_enabled=None, ipv4_assigned=None, lease_obtained_utc=None)
    if result["netvsc_matches"] != 1:
        return result
    bus = control + "\\Enum\\VMBUS\\" + NIC
    for child in reg.children(bus):
        device = bus + "\\" + child
        if reg.value(device, "Service", 1) != "netvsc" or reg.value(device, "ClassGUID", 1) != base.NET_CLASS:
            continue
        driver = reg.value(device, "Driver", 1) or ""
        if not re.fullmatch(re.escape(base.NET_CLASS) + r"\\[0-9]{4}", driver):
            break
        instance = reg.value(control + "\\Control\\Class\\" + driver, "NetCfgInstanceId", 1) or ""
        if not re.fullmatch(GUID, instance):
            break
        tcp = control + "\\Services\\Tcpip\\Parameters\\Interfaces\\" + instance
        dhcp = reg.value(tcp, "EnableDHCP", 4)
        result["interface_matched"] = dhcp in (0, 1)
        if dhcp in (0, 1):
            result["dhcp_enabled"] = bool(dhcp)
        if dhcp == 1:
            address = reg.value(tcp, "DhcpIPAddress", 1)
            if address:
                try:
                    ip = ipaddress.IPv4Address(address)
                    result["ipv4_assigned"] = not (ip.is_link_local or ip.is_multicast or ip.is_unspecified
                                                    or ip.is_loopback or ip.is_reserved)
                except ipaddress.AddressValueError:
                    result["ipv4_assigned"] = False
            lease = reg.value(tcp, "LeaseObtainedTime", 4)
            if lease and lease != 0xffffffff:
                result["lease_obtained_utc"] = stamp(datetime.fromtimestamp(lease, UTC))
        break
    return result


def registry(files, output):
    clean = {}
    for hive in HIVES:
        body = files[hive]
        clean[hive] = body[:4] == b"regf" and body[4:8] == body[8:12] and any(body[4:8])
    result = dict(clean_sequence=clean, replayed=False, configuration_verified=False)
    if not all(clean.values()):
        return result
    registry = base.Registry()
    with registry.scratch(files["SYSTEM"], output) as system:
        current = system.value("Select", "Current", 4)
        require(current and current <= 999, "invalid active control set")
        control = f"ControlSet{current:03d}"
        service = dict(current=current, default=system.value("Select", "Default", 4))
        for name in ("Spooler", "WSearch"):
            key = control + "\\Services\\" + name
            service[name.lower()] = system.value(key, "Start", 4)
            service[name.lower() + "_delayed"] = system.value(key, "DelayedAutoStart", 4)
        shut = system.value(control + "\\Control\\Windows", "ShutdownTime", 3)
        if shut and len(shut) == 8:
            result["shutdown_time_utc"] = stamp(filetime(int.from_bytes(shut, "little")))
        nic = ethernet(system, control)
    with registry.scratch(files["SOFTWARE"], output) as software:
        views, _ = reader.link.views(software)
    result.update(service=service, network=dict(ethernet=nic, **views))
    result["configuration_verified"] = (service["default"] == current and service["spooler"] == 2
                                        and service["wsearch"] == 2 and nic["unique_enabled"]
                                        and all(v.get("mode") == "direct" for v in views.values()))
    return result


NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
BOOT = {
    ("user32", 1074): "requested_shutdown",
    ("microsoft-windows-kernel-general", 12): "kernel_start",
    ("microsoft-windows-kernel-general", 13): "kernel_shutdown",
    ("eventlog", 6005): "event_log_start",
    ("eventlog", 6006): "event_log_stop",
    ("eventlog", 6008): "prior_unexpected_shutdown",
    ("microsoft-windows-kernel-power", 41): "prior_unexpected_restart",
}
PROVIDERS = {
    "microsoft-windows-printservice": "print_provider",
    "microsoft-windows-search": "search_provider",
    "microsoft-windows-search-core": "search_provider",
    "windows search service": "search_provider",
    "microsoft-windows-hyper-v-netvsc": "netvsc",
    "netvsc": "netvsc",
    "microsoft-windows-networkprofile": "network_profile",
}
SERVICES = {"spooler": "spooler", "print spooler": "spooler", "spooler di stampa": "spooler",
            "wsearch": "wsearch", "windows search": "wsearch", "ricerca di windows": "wsearch"}


def service_event(xml, code):
    fields = {n.get("Name"): (n.text or "").strip().casefold()
              for n in xml.findall(NS + "EventData/" + NS + "Data")}
    name = SERVICES.get(fields.get("param1"))
    state = None
    if code == 7036:
        # The SCM binary payload can include internal service name/state.
        # Avoid resolving guest messages, binaries or localized resources.
        binary = xml.findtext(NS + "EventData/" + NS + "Binary") or ""
        if re.fullmatch(r"[a-fA-F0-9]{4,128}", binary) and len(binary) % 4 == 0:
            raw = bytes.fromhex(binary).decode("utf-16le", errors="replace").rstrip("\x00").casefold()
            match = re.fullmatch(r"(spooler|wsearch)/([14])", raw)
            if match:
                if name and match[1] != name:
                    return None, None
                name = match[1]
                state = "running" if match[2] == "4" else "stopped"
        if not state:
            state = {"running": "running", "in esecuzione": "running", "esecuzione": "running",
                     "stopped": "stopped", "arrestato": "stopped"}.get(fields.get("param2"))
    return name, state


def parse_event(raw, channel):
    require(len(raw) <= 262144 and "<!" not in raw, "invalid event XML")
    xml = ET.fromstring(raw)
    system = xml.find(NS + "System")
    if xml.tag != NS + "Event" or system is None:
        return None
    if (system.findtext(NS + "Channel") or "").casefold() != CHANNELS[channel].casefold():
        return None
    provider = system.find(NS + "Provider").get("Name", "").casefold()
    code = int(system.findtext(NS + "EventID"))
    level = int(system.findtext(NS + "Level") or "0")
    record = int(system.findtext(NS + "EventRecordID"))
    require(0 <= code <= 65535 and 0 <= level <= 255 and 0 <= record < 2**64, "invalid event")
    kind, state = PROVIDERS.get(provider), None
    if channel == "system":
        kind = BOOT.get((provider, code), kind)
        if provider == "service control manager":
            kind, state = service_event(xml, code)
    if kind:
        when = instant(system.find(NS + "TimeCreated").get("SystemTime"))
        return when, record, kind, code, state, level
    return None


def inspect_events(path, channel):
    """Native reverse file query. Never use a host channel or render messages."""
    api = c.WinDLL("wevtapi.dll", winmode=0x800, use_last_error=True)
    ptr, num, text, win = io.P, io.U32, io.TEXT, io.win
    query = win(api, "EvtQuery", ptr, ptr, text, text, num)
    fetch = win(api, "EvtNext", c.c_int, ptr, num, ptr, num, num, ptr)
    render = win(api, "EvtRender", c.c_int, ptr, ptr, num, num, ptr, ptr, ptr)
    close = win(api, "EvtClose", c.c_int, ptr)
    handle = query(None, str(path), "*", 0x202)  # EvtQueryFilePath | EvtQueryReverseDirection
    require(handle, "event query unavailable")
    kept, seen, errors = [], 0, 0
    try:
        while seen < LIMIT:
            array, count = (ptr * 32)(), num()
            if not fetch(handle, len(array), array, 2000, 0, c.byref(count)):
                require(c.get_last_error() == 259, "event query incomplete")
                break
            require(0 < count.value <= len(array), "invalid event count")
            try:
                for event in array[:count.value]:
                    seen += 1
                    size, props = num(), num()
                    ok = render(None, event, 1, 0, None, c.byref(size), c.byref(props))
                    if ok or c.get_last_error() != 122 or not 2 <= size.value <= 524288:
                        errors += 1
                        continue
                    buf = c.create_unicode_buffer(size.value // 2 + 1)
                    if not render(None, event, 1, c.sizeof(buf), buf, c.byref(size), c.byref(props)):
                        errors += 1
                        continue
                    try:
                        record = parse_event(buf.value, channel)
                    except (ValueError, ET.ParseError, TypeError, AttributeError, OverflowError):
                        errors += 1
                        continue
                    if record:
                        kept.append(record)
            finally:
                for event in array[:count.value]:
                    close(event)
    finally:
        close(handle)
    return kept, dict(read=seen, invalid=errors, capped=seen >= LIMIT)


def logs(files, unavailable, output):
    rows, channels = [], dict(unavailable)
    for channel in CHANNELS:
        if channel not in files:
            continue
        data = files[channel]
        if data[:8] != b"ElfFile\0":
            channels[channel] = "bad_header"
            continue
        with tempfile.TemporaryDirectory(dir=output, prefix="events-") as temp:
            path = Path(temp) / "channel.evtx"
            io.save(path.parent, path.name, data)
            try:
                events, channels[channel] = inspect_events(path, channel)
                rows.extend(events)
            except (OSError, ValueError):
                channels[channel] = "unavailable"
    return rows, channels


def summarize(rows, since, now, shutdown_time=None):
    # System record order survives a clock correction. Other channels have
    # their own record numbers, so limit their attribution by timestamp.
    starts = [r for r in rows if r[2] == "kernel_start"]
    boot = max(starts, key=lambda r: r[1], default=None)
    boot_at = boot[0] if boot else None
    markers = {}
    if boot:
        for kind in set(BOOT.values()):
            # The event log service can open before buffered kernel records
            # reach the log. Only attribute its start inside this boot window.
            found = [r for r in rows if r[2] == kind
                     and (r[1] >= boot[1] or kind == "event_log_start" and boot_at <= r[0] <= now)]
            if found:
                markers[kind] = max(found, key=lambda r: r[1])
    end = markers.get("kernel_shutdown")
    newer = markers.get("event_log_start")
    fresh = bool(boot and since and since <= boot_at <= now + timedelta(minutes=2))
    # On a cold disk event 13 can still be pending until the next boot.
    # Require independent matching evidence, never a lone 6006 or a bare
    # ShutdownTime. The next boot can also attest the previous kernel exit.
    failures = {"prior_unexpected_shutdown", "prior_unexpected_restart"}
    clean = not any(markers.get(k) for k in failures)
    kernel_stop = bool(fresh and clean and end and boot_at <= end[0] <= now + timedelta(minutes=2)
                       and (not newer or newer[0] <= end[0] and newer[1] < end[1]))
    closed = markers.get("event_log_stop")
    requested = markers.get("requested_shutdown")
    exited = instant(shutdown_time) if shutdown_time else None
    corroborated = bool(fresh and clean and newer and closed and requested and exited
                        and not end and boot_at <= newer[0] <= requested[0] <= exited <= now + timedelta(minutes=2)
                        and newer[0] <= closed[0] <= exited
                        and newer[1] < min(requested[1], closed[1])
                        and exited - min(requested[0], closed[0]) <= timedelta(seconds=90))
    stop = kernel_stop or corroborated
    prior = sorted((r for r in starts if r[1] < boot[1]), key=lambda r: r[1]) if boot else []
    previous = {}
    if prior and fresh:
        start = prior[-1]
        ends = [r for r in rows if r[2] == "kernel_shutdown" and start[1] < r[1] < boot[1]
                and start[0] < r[0] < boot_at]
        if len(ends) == 1:
            previous = dict(kernel_start=stamp(start[0]), kernel_shutdown=stamp(ends[0][0]))
    scope = max((dt for dt in (boot_at, since) if dt), default=None)
    observations = {}
    for kind in ("spooler", "wsearch", "print_provider", "search_provider", "netvsc", "network_profile"):
        events = [r for r in rows if r[2] == kind and scope and scope <= r[0] <= now + timedelta(minutes=2)
                  and (not boot or kind not in ("spooler", "wsearch") or r[1] >= boot[1])]
        counts = Counter(r[3] for r in events)
        seen = max((r[0] for r in events), default=None)
        item = observations[kind] = dict(events=len(events), ids=dict(counts.most_common(24)),
                                         errors=sum(r[5] in (1, 2) for r in events), latest_utc=stamp(seen))
        if kind in ("spooler", "wsearch"):
            for state in ("running", "stopped"):
                latest = max((r[0] for r in events if r[4] == state), default=None)
                item["last_" + state + "_utc"] = stamp(latest)
    return dict(last_boot_events_utc={k: stamp(r[0]) for k, r in markers.items()},
                since_utc=stamp(since), fresh_boot=fresh, fresh_shutdown_marker=stop,
                kernel_shutdown_in_window=kernel_stop, corroborated_shutdown=corroborated,
                previous_kernel_session_utc=previous,
                activity_since_utc=stamp(scope), activity=observations)


def run(test, since=None):
    require(not lab.named(test).exists(), "observation already exists")
    dll = io.reader()
    with io.detached(lab.LAB / lab.DISK) as file, io.vhdx(dll, file) as read:
        with io.Archive(dll, "d9", io.windows_partition(read)) as archive:
            files, unavailable, prefetch = collect(archive)
    output = io.private_output(test)
    status = registry(files, output)
    events, channels = logs(files, unavailable, output)
    now = datetime.now(UTC)
    timeline = summarize(events, since, now, status.get("shutdown_time_utc"))
    for service in ("spooler", "wsearch"):
        timeline["activity"][service]["prefetch_modified_utc"] = stamp(prefetch.get(service))
    if "network" in status:
        nic = status["network"]["ethernet"]
        obtained = nic["lease_obtained_utc"]
        start = timeline["last_boot_events_utc"].get("kernel_start")
        cutoff = timeline["last_boot_events_utc"].get("kernel_shutdown")
        nic["lease_in_boot_window"] = bool(timeline["fresh_boot"] and obtained and start
                                           and instant(start) <= instant(obtained) <=
                                           (instant(cutoff) if cutoff else now))
    result = dict(checked_utc=stamp(now), registry=status, timeline=timeline, channels=channels,
                  configuration_confirmed_after_boot=bool(status["configuration_verified"]
                                                          and timeline["fresh_boot"]
                                                          and timeline["fresh_shutdown_marker"]),
                  interactive_function_tested=False, **bench.identity(lab.LAB))
    io.save(output, "bootcheck.json", json.dumps(result, indent=2, sort_keys=True).encode("ascii"))
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    bench.add_option(cli)
    cli.add_argument("--test", required=True)
    cli.add_argument("--since-utc", type=instant)
    args = cli.parse_args()
    if args.rc21_lab:
        lab.select_rc21()
    try:
        print(json.dumps(run(args.test, args.since_utc), indent=2, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, struct.error) as error:
        raise SystemExit("RC20 offline boot check failed: " +
                         (str(error) if type(error) is ValueError else type(error).__name__))
