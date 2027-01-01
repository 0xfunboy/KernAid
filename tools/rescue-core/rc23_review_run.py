"""Exclusive R3/R4b/R5/R6/R7 protocol. Never reuse this controller for a different disk."""
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import time

from rc23_review_trial import (BENCH, DISK, DOMAIN, LAB, MASTER, PRE, PROOFS, R4_MASTER, R4_WORK,
                               R5_MASTER, R5_WORK, R6_MASTER, R6_WORK, R7_MASTER, R7_WORK, TMP, WORK, after_name, check, common,
                               detached, geometry, io, load, observations, rb, require, same, write)

trial = load("rc20_trial")
air = load("rc19_air")
event, health, shot = trial.event, trial.health, trial.screenshot
USB = "1ad48e56d9736b443311efe5b8f65036b9acc989a27a9f2676e1c09d154f83d4"
R4_USB = "d54168bd4a61cf2e5f4f2615221f4f1daccafbbabaa37ec0b2cb65623e19e10a"
R5_USB = "2250e052de40eb72fe90389f30400e1eb533db0d0f55b4064a091b0137bd9641"
R6_USB = "90720334e3e0bbfc97d5875e9e447dcf59df10b24a29d4db977f379bf4918553"
R7_USB = "959d83e9580ba6b1d7470b8d4fe72042571496c973773781a6558b16a436b394"
R6_STOP = "80bc746e803954ab022862752132cd36f9fa6c0ead8f4dd531478b18b61c9f65"
TECH_RECEIPTS = (
    ("PreflightB.json", "95fbb27d4bf8ac861ff5efc5c69cf83c2f3b1f1237d1a048fb7387e073725b72"),
    ("InjectB.json", "3c0f8facd3a6c49dbb8a4f1f2d14007d22c8247142d9b8df3bc814aec0d2144d"),
    ("VerifyFaultB.json", "f0a2c2a796cf5c060992fc70ccd4d388a84c1dbcdfc1720e17c21cb885ac1405"),
    ("InjectLinkA.json", "ed39b7df72e3d9c1405e77a0a3199901ec6632b7b92ade00118eb15f4bfab74e"),
)
R5_STOP = "c0b5b80acf2fd18d5aa7511ad5d2b42fdaeab9e490876e56970a3622b2d6b10a"
LINK_RECEIPTS = (
    ("PreflightLinkA.json", "89fee2bd5927497fc14399b9faac0191c51e2f08d633fdbe61f6d4eafebfa71e"),
    ("VerifyFaultLinkA.json", "a4c673cc7296177fda0b0fd6d9730a5d791fe751272921666a947d8597b02d10"),
)
R4_STOP = "84003eb228d6eb2f95e3da2698344d48ca79b8f4d39caa2eef771a7271295ec6"
SUFFIX = " undo=0 count=4"
ACTIONS = [a + "-apply" for a in common.ACTIONS]
LOCAL = "local-checks"
STOP = "recheck"
DECISION = b"KERNAID_REVIEW_WINDOWS count=4 result="
REVALIDATED = b"KERNAID_REVIEW_REVALIDATED"
TECH_AVAILABLE = b"KERNAID_TECH_REVIEW_AVAILABLE count=4"
TECH_STARTED = b"KERNAID_TECH_REVIEW_STARTED count=4"
TECH_CHECKED = b"KERNAID_TECH_REVALIDATED"
PLAN = b"KERNAID_OFFLINE_CHAT_PLAN action=batch-plan"
ANSWER = b"KERNAID_AI_ANSWER_OK"
SEND = b"KERNAID_AI_CONFIRM"
ADVICE = b"KERNAID_OFFLINE_ADVICE"
OPEN = b"KERNAID_CONTEXT_OPEN count=4"
FACTS = tuple(b"KERNAID_CONTEXT_SET bit=" + bit for bit in (b"1", b"2", b"4", b"8"))
EVIDENCE = (b"KERNAID_EVIDENCE_SET bit=4", b"KERNAID_EVIDENCE_SET bit=8")
CONTEXT = b"KERNAID_REVIEW_CONTEXT count=4"
CORRECTION = b"KERNAID_AI_CORRECTION stage=windows"
DURABLE = b"KERNAID_REGISTRY_WRITE_DURABLE"
FAIL = re.compile(rb"KERNAID_(?:AI_UNAVAILABLE|LOCAL_GUIDE|TOOL_|SPECIALISTS_|LEARN_|OFFLINE_FAILED|"
                  rb"OFFLINE_CONFIRM|LAB_FAILED|SERVICE_RECOVERY_REQUIRED|BATCH_FAILED)")


def release(r4, r5=False, r6=False, r7=False):
    after_name(r4, r5, r6, r7)
    build, usb, master, work = (("R7", R7_USB, R7_MASTER, R7_WORK) if r7 else
                                ("R6", R6_USB, R6_MASTER, R6_WORK) if r6 else
                                ("R5", R5_USB, R5_MASTER, R5_WORK) if r5 else
                                ("R4b", R4_USB, R4_MASTER, R4_WORK) if r4 else ("R3", USB, MASTER, WORK))
    require(check.pin(usb) and (not r4 or usb != USB) and (not r5 or usb not in (USB, R4_USB))
            and (not r6 or usb not in (USB, R4_USB, R5_USB))
            and (not r7 or usb not in (USB, R4_USB, R5_USB, R6_USB))
            and master == LAB / build / "KernAid-USB-PRIVATE-RC23-P97-x64.img"
            and work == LAB / f"Prove/{build}-apply-{2 if r5 else 1}" and TMP == LAB / "tmp", "unapproved review build")
    return build, usb, master, work


def media(pin, *, r4=False, r5=False, r6=False, r7=False):
    build, usb, master, work = release(r4, r5, r6, r7)
    require(pin == usb, "unapproved review build")
    io.regular(master)
    require(master.stat().st_size == 1 << 30 and trial.digest(master) == pin, "review image changed")


def review_rows(raw):
    require(not FAIL.search(raw), "invalid response or unexpected tools")
    return [line for line in raw.splitlines() if line != REVALIDATED and any(token in line for token in
            (ADVICE, SEND, b"KERNAID_REVIEW_", b"KERNAID_AI_ANSWER", b"KERNAID_CONTEXT_", b"KERNAID_EVIDENCE_",
             b"KERNAID_OFFLINE_CHAT_PLAN", b"KERNAID_AI_CORRECTION", b"KERNAID_TECH_REVIEW_AVAILABLE"))]


def opinion(rows):
    # One schema correction is possible within each separate consultation.
    if rows[:1] == [CORRECTION]:
        rows.pop(0)
    require(len(rows) >= 2 and rows[1] == ANSWER and
            rows[0] in (DECISION + LOCAL.encode(), DECISION + STOP.encode()), "missing four-component opinion")
    verdict = rows[0][len(DECISION):].decode("ascii")
    del rows[:2]
    return verdict


def decision(raw, *, r4=False, r6=False, r7=False):
    rows = review_rows(raw)
    require(rows[:2] == [ADVICE, SEND], "invalid initial consultation")
    del rows[:2]
    verdict = opinion(rows)
    if (r4 or r6 or r7) and verdict == STOP:
        expected = [OPEN, *FACTS, *(EVIDENCE if r6 or r7 else ()), SEND, CONTEXT]
        require(rows[:len(expected)] == expected, "missing or reordered four-context clarification")
        del rows[:len(expected)]
        verdict = opinion(rows)
    require(rows == ([PLAN] if verdict == LOCAL else [TECH_AVAILABLE] if r7 else []),
            "unexpected plan, opinion or context")
    return verdict


def technical_markers(raw, expected):
    require([line for line in raw.splitlines() if b"KERNAID_TECH_" in line] == expected,
            "unexpected technician path")


def manual_gate(raw, *, confirm):
    """A complete second caution may invite inspection, never grant consent."""
    live, delimiter, offline = raw.partition(b"LAB_AP_DOWN")
    require(delimiter and decision(live, r7=True) == decision(raw, r7=True) == STOP
            and not air.REMOTE.search(offline) and REVALIDATED not in raw and PLAN not in raw
            and all(s == b"no-device" for s in air.STATE.findall(offline.partition(air.DOWN)[2])),
            "missing isolated technical review")
    expected = [TECH_AVAILABLE] + ([TECH_STARTED, TECH_CHECKED] if confirm else [])
    technical_markers(raw, expected)
    require(raw.count(b"KERNAID_BATCH_CONFIRM") == int(confirm), "unexpected manual confirmation")
    for marker in (air.DOWN, b"KERNAID_WIFI_STOPPED", b"LAB_ROUTE_GONE"):
        common.ordered(offline, marker, *([TECH_STARTED, trial.READ, TECH_CHECKED,
                                          b"KERNAID_BATCH_CONFIRM" + SUFFIX.encode()] if confirm else []))
    verify_technical_receipts()


def verify_serial(raw, verdict, sectors=None, *, r4=False, r6=False, r7=False):
    """Replay the actual guest transcript, including the fresh read after disconnection."""
    require(decision(raw, r4=r4, r6=r6, r7=r7) == verdict, "review decision changed")
    manual = r7 and verdict == STOP
    apply = verdict == LOCAL or manual
    technical_markers(raw, [TECH_AVAILABLE, TECH_STARTED, TECH_CHECKED] if manual else [])
    expected = [b"KERNAID_BATCH_PREFLIGHT" + SUFFIX.encode(), b"KERNAID_BATCH_READY" + SUFFIX.encode()]
    common.ordered(raw, b"LAB_WLAN_ONLY", b"KERNAID_GUI_READY mode=bios", b"KERNAID_GUI_WLAN_START",
                   b"KERNAID_WIFI_PACK_OK", b"KERNAID_WIFI_ASSOCIATED", b"KERNAID_WIFI_DHCP_OK",
                   b"KERNAID_GUI_WLAN_CONNECTED", b"KERNAID_NET state=ready", b"KERNAID_AI_PREVIEW",
                   b"KERNAID_OFFLINE_TARGETS count=3", b"KERNAID_OFFLINE_SELECTED index=1",
                   b"KERNAID_WORKLIST_READY index=1", expected[0], trial.READ, expected[1],
                   b"KERNAID_OFFLINE_ADVICE", ANSWER, b"LAB_AP_DOWN", b"LAB_ROUTE_GONE")
    common.ordered(raw, b"LAB_CARRIER_OK", b"LAB_ROUTE_OK", expected[0])
    for token in (b"LAB_WLAN_ONLY", b"LAB_CARRIER_OK", b"LAB_ROUTE_OK", b"LAB_AP_DOWN", b"LAB_ROUTE_GONE",
                  b"KERNAID_WIFI_ASSOCIATED", b"KERNAID_WIFI_DHCP_OK", b"KERNAID_WIFI_STOPPED",
                  b"KERNAID_GUI_WLAN_START", b"KERNAID_OFFLINE_ADVICE"):
        require(raw.count(token) == 1, "unexpected wireless or review event")
    before, _, down = raw.partition(b"LAB_AP_DOWN")
    require(decision(before, r4=r4, r6=r6, r7=r7) == verdict and before.count(PLAN) == int(verdict == LOCAL)
            and not air.REMOTE.search(down.replace(REVALIDATED + b"\r\n", b"")
                                                                     .replace(REVALIDATED + b"\n", b""))
            and air.DOWN in down and b"KERNAID_WIFI_STOPPED" in down
            and all(s in (b"no-link", b"scanning", b"no-device") for s in air.STATE.findall(down)),
            "review or connectivity outside live window")
    require(raw.count(REVALIDATED) == int(verdict == LOCAL)
            and raw.count(trial.DIRECT) == int(apply), "unexpected local recheck or direct access")
    if apply:
        expected += [b"KERNAID_BATCH_CONFIRM" + SUFFIX.encode(), b"KERNAID_BATCH_AUTHORIZED" + SUFFIX.encode()]
        for marker in (air.DOWN, b"KERNAID_WIFI_STOPPED", b"LAB_ROUTE_GONE"):
            preflight = [TECH_STARTED, trial.READ, TECH_CHECKED] if manual else [trial.READ, REVALIDATED]
            common.ordered(down, marker, *preflight, expected[2], expected[3], trial.DIRECT)
        writes = [trial.DIRECT]
        for action in ACTIONS:
            step = b"KERNAID_BATCH_STEP action=" + action.encode()
            done = b"KERNAID_BATCH_VERIFIED action=" + action.encode()
            expected += [step, done]
            body = raw.partition(step)[2].partition(done)[0]
            n = body.count(DURABLE)
            require(check.integer(n, 1, 8 if action == "proxy-apply" else 1)
                    and (action != "proxy-apply" or sectors is None or n == sectors), "wrong durable sectors")
            signals = [trial.READ, b"KA_RC6_WRITER", b"KERNAID_NTFS_PROBE code=0", trial.WRITE] + [DURABLE] * n
            writes.extend(signals[1:])
            require([line for line in body.splitlines() if any(k in line for k in
                     (b"KERNAID_NTFS_", b"KA_RC6_WRITER", DURABLE))] == signals + [trial.READ],
                    "invalid writer or readback sequence")
        expected.append(b"KERNAID_BATCH_DONE" + SUFFIX.encode())
        common.ordered(raw, trial.DIRECT, expected[4])
    else:
        writes = []
    require([line for line in raw.splitlines() if b"KERNAID_BATCH_" in line] == expected
            and [line for line in raw.splitlines() if any(k in line for k in (
                trial.DIRECT, b"KA_RC6_WRITER", b"KERNAID_NTFS_MOUNT write=1", b"KERNAID_NTFS_PROBE", DURABLE))]
            == writes, "unexpected authorization, write or batch sequence")


class Station(air.Station):
    r4 = False
    r5 = False
    r6 = False
    r7 = False

    def cut(self, m):
        require(m.work == release(self.r4, self.r5, self.r6, self.r7)[3] == self.work and self.online is not None and self.down is None,
                "wrong or already used review station")
        log = self.transcript()
        online = log[self.online:]
        verdict = decision(online, r4=self.r4 or self.r5, r6=self.r6, r7=self.r7)
        require(b"KERNAID_NTFS_MOUNT write=1" not in log and b"KERNAID_WIFI_STOPPED" not in log
                and all(s == b"ready" for s in air.STATE.findall(online)), "unexpected early disconnect")
        self.down = len(log)
        m.command("set_link", name="lan", up=False)
        end = time.monotonic() + 100
        for marker in ("LAB_AP_DOWN", "LAB_ROUTE_GONE", "KERNAID_WIFI_STOPPED", air.DOWN.decode()):
            event(m, marker, self.down, max(1, end - time.monotonic()))
        self.offline = trial.position(m)
        self.proof(m)
        return verdict


# The private Station instance inherits the RC19 teardown checks. The sole
# new offline marker records a local volume read, never a remote review.
air.REMOTE = re.compile(rb"KERNAID_(?:AI_CONFIRM|AI_ANSWER|TOOL_|CONTEXT_|EVIDENCE_|REVIEW_(?!REVALIDATED\r?\n)|LEARN_|SPECIALISTS_)")


@contextmanager
def radio(args, *, r4=False, r5=False, r6=False, r7=False):
    _, _, master, work = release(r4, r5, r6, r7)
    require(not set(args).intersection(("-bios", "-kernel", "-initrd", "-append", "-nic",
                                        "-net", "-netdev", "-pflash"))
            and not any("if=pflash" in arg or "netdev=" in arg for arg in args),
            "unexpected preconfigured network or firmware")
    secret = "".join(secrets.choice("abcdefghijkmnpqrstuvw23456789") for _ in range(16))
    station = Station(work, secret, False)
    station.r4 = r4
    station.r5 = r5
    station.r6 = r6
    station.r7 = r7
    with air.radio_boot(master, TMP, secret, False) as boot:
        try:
            yield station, [*args, "-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan", *boot]
        finally:
            try:
                station.transcript()
            finally:
                station._password = ""


def expect(m, marker, start, timeout=12):
    data, end = event(m, marker.decode("ascii"), start, timeout)
    require(data.splitlines()[-1] == marker, "ambiguous clarification event")
    return end


def windows_receipt(name, pin):
    root = LAB.parent.parent / "Prove"
    require(root == Path("D:/ailab/TestData/KernAid/Banco/Prove")
            and (name, pin) in LINK_RECEIPTS + TECH_RECEIPTS, "unexpected Windows receipt")
    path = root / name
    io.regular(path)
    with path.open("rb") as stream:
        data = stream.read(65537)
    require(0 < len(data) <= 65536 and sha256(data).hexdigest() == pin, "changed Windows receipt")
    return json.loads(data, object_pairs_hook=check.unique)


def verify_link_receipts():
    """Only these two pinned, local, pre-Rescue readings can attest the Windows history."""
    binding = None
    records = []
    for (name, pin), expected in zip(LINK_RECEIPTS, (
            ("Preflight", 0, 0, 0, "DIRECT", 1), ("VerifyFault", 22, 22, 1, "LOOPBACK", 3)), strict=True):
        row = windows_receipt(name, pin)
        net, proxy, checks = row["Network"], row["WinHTTP"], row["Checks"]
        require(row["Schema"] == "KernAid.RC11.Link.v1" and row["Ok"] is True
                and row["Stage"] == "Complete" and row["Reason"] == "" and row["Restored"] is False
                and row["GuestId"] == "06946421-77db-4b33-9942-639e7ffd9aeb"
                and checks["Build"] == 26300 and checks["ListenerAbsent"] is True and checks["Unmanaged"] is True
                and same((row["Action"], net["PnpCode"], net["NativeProblem"], net["ConfigFlags"],
                          proxy["Mode"], proxy["NativeMode"]), expected), "unconfirmed Windows link history")
        current = (row["CaseId"], row["BootUtc"], row["Volume"]["IdHash"], net["IdentitySHA256"])
        require(all(current) and (binding is None or binding == current), "mixed Windows network observations")
        binding = current
        records.append(row)
    return records


def verify_technical_receipts():
    """Bind the deliberate service and link changes to the same boot, disk and sealed backups."""
    pre, fault = verify_link_receipts()
    *services, inject = [windows_receipt(*item) for item in TECH_RECEIPTS]
    require(pre["CaseId"] != services[0]["CaseId"] and inject["Checks"]["ListenerAbsent"] is True
            and inject["Checks"]["Unmanaged"] is True and same(inject["Network"], fault["Network"])
            and same(inject["WinHTTP"], fault["WinHTTP"]), "ambiguous link intervention")
    for family, schema in ((services, "KernAid.RC10.Services.v1"), ([pre, inject, fault], "KernAid.RC11.Link.v1")):
        backup = family[1]["BackupSHA256"]
        require(check.pin(backup.lower()) and family[2]["BackupSHA256"] == backup, "inconsistent sealed backup")
        for action, row in zip(("Preflight", "Inject", "VerifyFault"), family, strict=True):
            require(row["Schema"] == schema and row["Action"] == action and row["Ok"] is True
                    and row["Stage"] == "Complete" and row["Reason"] == "" and row["Restored"] is False
                    and row["GuestId"] == pre["GuestId"] and row["BootUtc"] == pre["BootUtc"]
                    and same(row["Volume"], pre["Volume"]) and row["Checks"]["Build"] == 26300
                    and row["CaseId"] == family[0]["CaseId"], "crossed Windows trials")
    for index, row in enumerate(services):
        require(len(row["Services"]) == 2, "wrong service count")
        state = ("Stopped", 4) if index else ("Running", 2)
        for i, name in enumerate(("Spooler", "WSearch")):
            service = row["Services"][i]
            old = services[0]["Services"][i]
            require(service["Name"] == name and same((service["State"], service["Start"]), state)
                    and same(row["Checks"]["Signature" + name], 0)
                    and all(same(service[k], old[k]) for k in ("ConfigSHA256", "BinarySHA256", "DelayedAutoStart")),
                    "unverified service change")


def clarify(m, station, start):
    """Only these four facts are known on the fixed, deliberately faulted bench."""
    require((station.r4 or station.r5 or station.r6 or station.r7) and station.work == m.work == release(station.r4, station.r5, station.r6, station.r7)[3]
            and station.down is None
            and station.online is not None and decision(trial.pending(m)) == STOP
            and health(m, "before-context", []) == 0, "unexpected clarification request")
    first = review_rows(station.transcript())
    shot(m, "initial-recheck")
    m.key("c")
    end = expect(m, OPEN, start)
    shot(m, "context")
    # Spooler and Search should start, Ethernet should be enabled, and
    # this isolated test installation requires neither a proxy nor a VPN.
    for key, marker in zip(("1", "2", "3", "4"), FACTS, strict=True):
        m.key(key)
        end = expect(m, marker, end)
    if station.r6 or station.r7:
        for key, marker in zip(("5", "6"), EVIDENCE, strict=True):
            verify_link_receipts()
            m.key(key)
            end = expect(m, marker, end)
    # PreviewContext also requires the last line to have been displayed.
    for _ in range(16):
        m.key("down")
    shot(m, "context-complete")
    m.key("ret")
    end = expect(m, SEND, end)
    shot(m, "context-preview")
    if station.r5:
        # All rows are visible at the fixed guest resolution. Each key
        # repaints the confirmation page and emits another preview marker.
        # Compare with the inspected full-page capture from the first run.
        require(trial.digest(m.work / "context-preview.png") ==
                "9a2f8afd607b41d0561a3fb25b113234b0e05e0f6642edb1356c33b2827ff84c",
                "unverified R5 disclosure")
    pending = trial.pending(m)
    require(review_rows(pending) == [*first, OPEN, *FACTS, *(EVIDENCE if station.r6 or station.r7 else ()), SEND]
            and all(s == b"ready" for s in air.STATE.findall(pending[station.online:]))
            and b"LAB_AP_DOWN" not in pending and b"KERNAID_WIFI_STOPPED" not in pending
            and health(m, "before-context-send", []) == 0, "unverified clarification preview")
    m.key("s")  # Separate consent for the four lab facts, never for a disk change.
    end = expect(m, CONTEXT, end, 45)
    return await_opinion(m, end)


def await_opinion(m, start):
    data, end = event(m, DECISION.decode(), start, 240)
    row = data.splitlines()[-1]
    require(row in (DECISION + LOCAL.encode(), DECISION + STOP.encode()), "unexpected review")
    end = expect(m, ANSWER, end, 20)
    if row == DECISION + LOCAL.encode():
        end = expect(m, PLAN, end)
    return row[len(DECISION):].decode("ascii"), end


def consult(m, station, samples, *, r4=False, r6=False, r7=False):
    station.connect(m)
    shot(m, "dashboard")
    start = trial.position(m)
    m.key("f3")
    event(m, "KERNAID_AI_PREVIEW", start, 12)
    for key in trial.REQUEST:
        m.key(key)
    shot(m, "request")
    m.key("ret")
    menu, end = event(m, "KERNAID_OFFLINE_TARGETS count=", start, 12)
    require(re.search(rb"KERNAID_OFFLINE_TARGETS count=3\r?\n", menu)
            and b"KERNAID_AI_CONFIRM" not in menu, "unexpected volumes or intent")
    shot(m, "volumes")
    m.key("2")
    _, end = event(m, "KERNAID_OFFLINE_SELECTED index=1", end, 12)
    _, end = event(m, "KERNAID_WORKLIST_READY index=1", end, 12)
    shot(m, "worklist")
    m.key("a")
    _, end = trial.milestone(m, "PREFLIGHT" + SUFFIX, end, 20)
    plan, end = trial.milestone(m, "READY" + SUFFIX, end, 600)
    require(trial.READ in plan, "missing read-only preflight")
    trial.pending(m)
    shot(m, "preflight")
    m.key("g")
    _, end = event(m, "KERNAID_OFFLINE_ADVICE", end, 12)
    shot(m, "question")
    m.key("ret")
    _, end = event(m, "KERNAID_AI_CONFIRM", end, 12)
    shot(m, "preview")
    m.key("s")  # Consent to send only the four observed states.
    opinion_result, end = await_opinion(m, end)
    if (r4 or r6 or r7) and opinion_result == STOP:
        opinion_result, end = clarify(m, station, end)
        if r7 and opinion_result == STOP:
            end = expect(m, TECH_AVAILABLE, end)
    require(health(m, "live", samples) == 0, "write before local approval")
    require(decision(trial.pending(m), r4=r4, r6=r6, r7=r7) == opinion_result, "inconsistent review before disconnection")
    shot(m, "advice")
    verdict = station.cut(m)
    shot(m, "offline")
    require(verdict == opinion_result, "review changed during disconnection")
    return verdict


def scenario(m, station, samples, *, r4=False, r6=False, r7=False):
    m.rc12_watch = True
    verdict = consult(m, station, samples, r4=r4, r6=r6, r7=r7)
    manual = r7 and verdict == STOP
    if verdict == STOP and not manual:
        # Older versions end the trial at a final caution.
        shot(m, "recheck")
        trial.pending(m)
        require(health(m, "recheck", samples) == 0, "unexpected diagnostic write")
        count, late, amount, verified = 0, 0, 0, []
    else:
        require(verdict == LOCAL or manual, "unsupported review")
        if manual:
            require(station.r7 is True and station.work == m.work == release(False, r7=True)[3],
                    "wrong technician review target")
            station.proof(m)
            manual_gate(trial.pending(m), confirm=False)
            require(health(m, "before-technical-review", []) == 0, "write before technical review")
            start = trial.position(m)
            m.key("m")
            start = expect(m, TECH_STARTED, start)
        else:
            start = trial.position(m)
            m.key("p")
        checked = TECH_CHECKED if manual else REVALIDATED
        reread, end = event(m, checked.decode(), start, 620)
        require(trial.READ in reread and b"KERNAID_BATCH_" not in reread, "missing fresh read")
        trial.milestone(m, "CONFIRM" + SUFFIX, end, 20)
        shot(m, "confirmation")
        for _ in range(32):
            m.key("down")
        shot(m, "confirmation-end")
        station.proof(m)
        before = trial.pending(m)
        if manual:
            manual_gate(before, confirm=True)
        else:
            technical_markers(before, [])
        require(decision(before, r4=r4, r6=r6, r7=r7) == verdict
                and before.count(b"KERNAID_BATCH_CONFIRM") == before.count(checked) == 1
                and health(m, "before-confirmation", samples) == 0, "write before local approval")
        guard = trial.Approval(m)
        m.key("s")
        amount = trial.observe(m, ACTIONS, len(before), SUFFIX, station, samples)
        require(guard.approvals == 1 and guard.late_inputs == 0, "invalid local approval")
        count, late, verified = guard.approvals, guard.late_inputs, ACTIONS
    wireless = station.proof(m)
    raw = station.transcript()
    verify_serial(raw, verdict, r4=r4, r6=r6, r7=r7)
    return dict(local_chat=trial.REQUEST, gemrouter=True, review=verdict, components=4,
                diagnostic_only=not verified, revalidated=bool(verified), local_approvals=count,
                keys_after_approval=late, written_bytes=amount, rechecked=verified, radio=wireless,
                serial_sha256=sha256(raw).hexdigest(), **context_receipt(raw, r4, r6, r7))


def context_receipt(raw, r4, r6=False, r7=False):
    if not (r4 or r6 or r7):
        return {}
    receipt = dict(opinions=raw.count(ANSWER), context_bits=[1, 2, 4, 8] if CONTEXT in raw else [])
    if r6 or r7:
        receipt["evidence_bits"] = [4, 8] if CONTEXT in raw else []
    if r7:
        receipt["manual_review"] = TECH_STARTED in raw
    return receipt


def verify_proof(result, io_record, raw, source, pin, sectors=None, *, r4=False, r5=False, r6=False, r7=False):
    build, usb, _, _ = release(r4, r5, r6, r7)
    job = result["exercise"]
    apply = job["review"] == LOCAL or (r7 and job["review"] == STOP)
    require(result["schema"] == f"KernAid.{build}.review.v1" and result["bench"] == BENCH
            and result["build"] == build and result["usb_sha256"] == usb
            and result["initial_chain"] == source["chain_sha256"] and result["before"] == PRE
            and result["after"] == pin and check.pin(pin) and (pin != PRE) == apply,
            "wrong build, before or after image")
    require(job["gemrouter"] is True and job["local_chat"] == trial.REQUEST and same(job["components"], 4)
            and job["serial_sha256"] == sha256(raw).hexdigest() and job["diagnostic_only"] is (not apply)
            and job["revalidated"] is apply and same(job["local_approvals"], int(apply))
            and same(job["keys_after_approval"], 0) and job["rechecked"] == (ACTIONS if apply else [])
            and same(job["radio"], dict(security="WPA2-PSK", wireless_only=True, carrier=True, dhcp=True,
                                         gemrouter=True, ap_down=True, route_and_dns_gone=True,
                                         station_stopped=True, offline=True)), "wrong review proof")
    verify_serial(raw, job["review"], sectors, r4=r4 or r5, r6=r6, r7=r7)
    require(all(same(job[k], v) for k, v in context_receipt(raw, r4 or r5, r6, r7).items()), "context evidence mismatch")
    if apply:
        common.backend(result, io_record, ACTIONS, False)
    else:
        require(same(io_record, dict(samples=result["io_samples"], geometry=result["geometry"],
                                     shutdown=result["shutdown"]))
                and same(result["shutdown"], dict(quit_acknowledged=True, orderly=True, exit_code=0))
                and same(result["geometry"], dict(block_bytes=32 << 20, logical_sector_bytes=512))
                and same(job["written_bytes"], 0)
                and [row["phase"] for row in io_record["samples"]] == ["live", "recheck"],
                "incomplete diagnostic proof")
        for sample in io_record["samples"]:
            require(sample["healthy"] is sample["backend_ok"] is sample["running"] is True,
                    "unhealthy diagnostic run")
            for drive in ("fixture", "boot"):
                stats = sample[drive]
                require(set(stats) == check.ERRORS | {"rd_bytes", "wr_bytes", "flush_operations"}
                        and all(check.integer(v) for v in stats.values()) and stats["rd_bytes"] > 0
                        and not stats["wr_bytes"] and not any(stats[k] for k in check.ERRORS),
                        "unexpected diagnostic I/O")
    return apply


def run(pin, source, *, r4=False, r5=False, r6=False, r7=False):
    media(pin, r4=r4, r5=r5, r6=r6, r7=r7)
    build, _, master, work = release(r4, r5, r6, r7)
    require(not os.path.lexists(PROOFS / "PAUSE") and not os.path.lexists(work), "review paused or already used")
    if r4 or r5 or r6 or r7:
        after = after_name(r4, r5, r6, r7)
        require(not os.path.lexists(PROOFS / (after + ".json")) and not os.path.lexists(rb.reader.named(after)),
                "review evidence already exists")
        verify_r3_stop(source)
    if r5 or r6 or r7:
        verify_r4_stop(source)
    if r6 or r7:
        verify_r5_stop(source)
    if r7:
        verify_r6_stop(source)
    require(all(trial.digest(x) == trial.PINS[x] for x in (trial.QEMU, trial.IMG, trial.CODE, trial.VARS)),
            "unverified lab tools")
    layout = geometry()
    detached(PRE)
    work.mkdir()
    io.regular(work, True)
    info = json.loads(trial.tool([trial.IMG, "info", "-f", "vhdx", "--output=json", DISK], work))
    require(info["format"] == "vhdx" and info["virtual-size"] == 100 << 30
            and not info.get("backing-filename") and not info.get("full-backing-filename")
            and not info.get("encrypted") and not info.get("dirty-flag")
            and info.get("cluster-size", 32 << 20) == 32 << 20, "unexpected backing disk")
    overlay = work / "removable.qcow2"
    trial.tool([trial.IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
                overlay.name, "128000000000"], work)
    io.regular(overlay)
    overlay_pin = trial.digest(overlay)
    image = json.loads(trial.tool([trial.IMG, "info", "-f", "qcow2", "--output=json", overlay], work))
    require(image["format"] == "qcow2" and image["virtual-size"] == 128000000000
            and image["backing-filename-format"] == "raw"
            and Path(image["full-backing-filename"]).samefile(master), "wrong read-only USB parent")
    args = ["-m", "3000", "-machine", "q35,i8042=off", "-vga", "std", "-serial", "file:serial.log",
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,removable=on", "-device", "usb-kbd",
            "-drive", f"if=none,id=fixture,format=vhdx,rerror=stop,werror=stop,file={DISK}",
            "-device", "virtio-blk-pci,drive=fixture"]
    (work / "serial.log").touch(exist_ok=False)
    samples, shutdown = [], dict(quit_acknowledged=False, orderly=False, exit_code=None)
    monitor = None
    try:
        with radio(args, r4=r4, r5=r5, r6=r6, r7=r7) as (station, boot), trial.guest(work, boot, 2850 if r4 or r5 or r6 or r7 else 2600) as m:
            monitor = m
            try:
                trial.verify(m, DISK)
                job = scenario(m, station, samples, r4=r4 or r5, r6=r6, r7=r7)
            except Exception:
                if m.process.poll() is None:
                    m.deadline = time.monotonic() + 10
                    try:
                        health(m, "failure", samples)
                    except Exception:
                        pass
                    if m.process.poll() is None:
                        m.deadline = time.monotonic() + 6
                        shot(m, "failure")
                raise
            finally:
                trial.orderly_quit(m, shutdown)
    finally:
        if monitor is not None:
            shutdown["exit_code"] = monitor.process.poll()
        counters = dict(geometry=layout, samples=samples, shutdown=shutdown)
        write(work / "io.json", counters, r4=r4, r5=r5, r6=r6, r7=r7)
    media(pin, r4=r4, r5=r5, r6=r6, r7=r7)
    require(trial.digest(overlay) == overlay_pin and geometry() == layout, "media or layout changed")
    raw = common.read_private(work / "serial.log", 2 << 20, sha256(DOMAIN))
    result = dict(schema=f"KernAid.{build}.review.v1", bench=BENCH, build=build, usb_sha256=pin,
                  initial_chain=source["chain_sha256"], before=PRE, after=detached(), exercise=job,
                  io_samples=samples, geometry=layout, shutdown=shutdown)
    verify_proof(result, counters, raw, source, result["after"], r4=r4, r5=r5, r6=r6, r7=r7)
    write(work / "result.json", result, r4=r4, r5=r5, r6=r6, r7=r7)
    return dict(review=job["review"], diagnostic_only=job["diagnostic_only"], after=result["after"],
                rechecked=job["rechecked"], readback_required=True,
                **({"manual_review": job["manual_review"]} if r7 else {}))


def verify_r3_stop(source):
    """Reconstruct R3 from retained receipts, never recapture or rewrite them."""
    earlier = replay(PRE, source, r4=False, capture=False)
    require(earlier["diagnostic_only"] and earlier["review"] == STOP
            and same(earlier, check.read_json(PROOFS / "after.json", sha256(DOMAIN))),
            "expected prior R3 recheck with unchanged disk")


def verify_r4_stop(source):
    raw = common.read_private(PROOFS / "after-r4.json", 2 << 20, sha256(DOMAIN))
    require(sha256(raw).hexdigest() == R4_STOP, "changed R4b receipt")
    prior = replay(PRE, source, r4=True, capture=False)
    require(prior["diagnostic_only"] and prior["review"] == STOP and prior["opinions"] == 2
            and prior["context_bits"] == [1, 2, 4, 8] and same(prior, json.loads(raw)),
            "expected prior R4b double recheck with unchanged disk")


def verify_r5_stop(source):
    raw = common.read_private(PROOFS / "after-r5.json", 2 << 20, sha256(DOMAIN))
    require(sha256(raw).hexdigest() == R5_STOP, "changed R5 receipt")
    prior = replay(PRE, source, r4=False, r5=True, capture=False)
    require(prior["diagnostic_only"] and prior["review"] == STOP and prior["opinions"] == 2
            and prior["context_bits"] == [1, 2, 4, 8] and same(prior, json.loads(raw)),
            "expected prior R5 double recheck with unchanged disk")


def verify_r6_stop(source):
    raw = common.read_private(PROOFS / "after-r6.json", 2 << 20, sha256(DOMAIN))
    require(sha256(raw).hexdigest() == R6_STOP, "changed R6 receipt")
    prior = replay(PRE, source, r4=False, r6=True, capture=False)
    require(prior["diagnostic_only"] and prior["review"] == STOP and prior["opinions"] == 2
            and prior["context_bits"] == [1, 2, 4, 8] and prior["evidence_bits"] == [4, 8]
            and same(prior, json.loads(raw)), "expected prior R6 double recheck with unchanged disk")


def replay(pin, source, *, r4, capture, r5=False, r6=False, r7=False):
    build, usb, _, work = release(r4, r5, r6, r7)
    chain = sha256(f"KernAid.RC23.{build}.review-evidence.v1\0".encode("ascii"))
    result = check.read_json(work / "result.json", chain)
    counters = check.read_json(work / "io.json", chain)
    raw = common.read_private(work / "serial.log", 2 << 20, chain)
    applied = verify_proof(result, counters, raw, source, pin, r4=r4, r5=r5, r6=r6, r7=r7)
    if (r6 or r7) and CONTEXT in raw:
        verify_link_receipts()
        for _, digest in LINK_RECEIPTS:
            chain.update(bytes.fromhex(digest))
    if r7 and result["exercise"]["manual_review"]:
        verify_technical_receipts()
        for _, digest in TECH_RECEIPTS:
            chain.update(bytes.fromhex(digest))
    if capture:
        geometry()
        detached(pin)
        rb.capture(after_name(r4, r5, r6, r7))
        detached(pin)
    report = observations(applied, r4=r4, r5=r5, r6=r6, r7=r7)
    if applied:
        proxy = report["checked_deltas"][-1]
        require(proxy["operation"] == "proxy" and check.integer(proxy["edits"]["changed_sectors"], 1, 8),
                "missing independent proxy sector check")
        verify_serial(raw, result["exercise"]["review"], proxy["edits"]["changed_sectors"],
                      r4=r4 or r5, r6=r6, r7=r7)
    job = result["exercise"]
    captures = ["question", "preview", "advice", "offline"]
    if (r4 or r5 or r6 or r7) and job["context_bits"]:
        captures.extend(["initial-recheck", "context", "context-complete", "context-preview"])
    captures.extend(["confirmation", "confirmation-end", "verified"] if applied else ["recheck"])
    for label in captures:
        common.read_private(work / (label + ".png"), 8 << 20, chain)
    chain.update(bytes.fromhex(report["chain_sha256"]))
    report.update(schema=f"KernAid.{build}.verified-review.v1", evidence_sha256=chain.hexdigest(), final_sha256=pin,
                  usb_sha256=usb, diagnostic_only=not applied, review=job["review"],
                  revalidated=job["revalidated"], local_approvals=job["local_approvals"],
                  offline_execution=applied, gemrouter=True, written_bytes=job["written_bytes"],
                  **context_receipt(raw, r4 or r5, r6, r7))
    return report


def finish(pin, source, *, r4=False, r5=False, r6=False, r7=False):
    after = after_name(r4, r5, r6, r7)
    if r4 or r5 or r6 or r7:
        verify_r3_stop(source)
    if r5 or r6 or r7:
        verify_r4_stop(source)
    if r6 or r7:
        verify_r5_stop(source)
    if r7:
        verify_r6_stop(source)
    report = replay(pin, source, r4=r4, r5=r5, r6=r6, r7=r7, capture=True)
    write(PROOFS / (after + ".json"), report, r4=r4, r5=r5, r6=r6, r7=r7)
    return report
