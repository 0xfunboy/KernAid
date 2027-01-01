"""Wi-Fi for the detached Windows repair trials. No guest launch here.

The caller owns the verified USB overlay, Windows copy, I/O accounting,
keyboard approval and guest lifetime. The AP alone sees QEMU's uplink.
Network control never types into or leaves the active repair screen.
"""
from contextlib import contextmanager
from pathlib import Path
import re
import secrets
import time

from rc12_review import position
from rc12_trial import check_regular, digest, event, require, screenshot
from rc17_review import press
from rc18_air import radio_boot, submit
import rc20_bench as bench

LAB = Path("D:/ailab/KernAid-RC19-Lab")
REMOTE = re.compile(rb"KERNAID_(?:AI_CONFIRM|AI_ANSWER|TOOL_|REVIEW_|LEARN_|SPECIALISTS_)")
STATE = re.compile(rb"KERNAID_NET state=(\S+)")
DOWN = b"KERNAID_NET state=no-device"


class Station:
    def __init__(self, work, password, sae):
        self.work = work
        self._password = password
        self.sae = sae
        self.online = self.down = self.offline = None

    def transcript(self):
        require(self._password, "wireless trial closed")
        path = self.work / "serial.log"
        check_regular(path)
        with path.open("rb") as stream:
            log = stream.read((2 << 20) + 1)
        require(len(log) <= 2 << 20 and self._password.encode("ascii") not in log,
                "invalid wireless trial transcript")
        return log

    def connect(self, m):
        require(m.work == self.work and self.online is None, "wrong or already used station")
        event(m, "LAB_WLAN_ONLY", budget=65)
        event(m, "KERNAID_GUI_READY mode=bios", budget=80)
        event(m, DOWN.decode(), budget=20)
        initial = self.transcript()
        require(b"KERNAID_NET state=ready" not in initial and not REMOTE.search(initial),
                "unexpected connectivity before radio selection")
        press(m, "f4", "KERNAID_GUI_DRIVERS")
        press(m, "w", "KERNAID_GUI_WLAN_FORM")
        start = submit(m, self._password, "wifi-masked")
        info, _ = event(m, "KERNAID_GUI_WLAN_CONNECTED", start, 115)
        require(0 <= info.find(b"KERNAID_WIFI_PACK_OK") < info.find(b"KERNAID_WIFI_ASSOCIATED")
                < info.find(b"KERNAID_WIFI_DHCP_OK"), "missing authentication or lease")
        route, _ = event(m, "LAB_ROUTE_OK", start, 12)
        require(b"LAB_CARRIER_OK" in route, "wireless route without carrier")
        screenshot(m, "wifi-connected")
        home, _ = press(m, "f1", "KERNAID_GUI_READY mode=bios")
        require(b"KERNAID_NET state=ready" in home, "radio inactive on return to home")
        self.online = position(m)

    def cut(self, m):
        """Stop the AP after live review. No disk plan before verified teardown."""
        require(m.work == self.work and self.online is not None and self.down is None,
                "invalid wireless disconnect")
        log = self.transcript()
        online = log[self.online:]
        require(0 <= online.find(b"KERNAID_TOOL_PLAN source=gemrouter")
                < online.find(b"KERNAID_TOOL_DONE id=") < online.find(b"KERNAID_AI_ANSWER_OK")
                < online.find(b"KERNAID_OFFLINE_CHAT_PLAN action=")
                and b"KERNAID_TOOL_PLAN source=local" not in log
                and b"KERNAID_NTFS_MOUNT write=1" not in log
                and b"KERNAID_WIFI_STOPPED" not in log
                and all(s == b"ready" for s in STATE.findall(online)), "invalid live consultation")
        self.down = len(log)
        m.command("set_link", name="lan", up=False)
        # GUI ticks every 500 ms. The supplicant allows up to 30 s to
        # recover a lost AP. Teardown markers can arrive in either order.
        end = time.monotonic() + 100
        for marker in ("LAB_AP_DOWN", "LAB_ROUTE_GONE", "KERNAID_WIFI_STOPPED", DOWN.decode()):
            event(m, marker, self.down, max(1, end - time.monotonic()))
        self.offline = position(m)
        self.proof(m)
        return self.down

    def proof(self, m):
        """Recheck before preparation, before confirmation and after verification."""
        require(m.work == self.work and self.offline is not None, "missing cut receipt")
        log = self.transcript()
        down = log[self.down:]
        transition = log[self.down:self.offline]
        require(len(log) >= self.offline and not REMOTE.search(down)
                and b"KERNAID_NTFS_MOUNT write=1" not in transition
                and b"KERNAID_OFFLINE_START" not in transition
                and 0 <= transition.find(b"LAB_AP_DOWN") < transition.find(b"LAB_ROUTE_GONE")
                and b"KERNAID_WIFI_STOPPED" in transition and DOWN in transition,
                "network or disk activity during radio teardown")
        # A final redraw of the plan may finish between the QMP request
        # and the AP watcher actually dropping wlan1.
        before, _, after = down.partition(b"LAB_AP_DOWN")
        states = STATE.findall(after)
        require(states and states[-1] == b"no-device"
                and all(s == b"ready" for s in STATE.findall(before))
                and all(s in (b"no-link", b"scanning", b"no-device") for s in states)
                and all(s == b"no-device" for s in STATE.findall(log[self.offline:])),
                "connection returned after AP shutdown")
        for marker in (b"LAB_WLAN_ONLY", b"LAB_CARRIER_OK", b"LAB_ROUTE_OK", b"LAB_AP_DOWN",
                       b"LAB_ROUTE_GONE", b"KERNAID_WIFI_ASSOCIATED", b"KERNAID_WIFI_DHCP_OK",
                       b"KERNAID_WIFI_STOPPED", b"KERNAID_GUI_WLAN_START"):
            require(log.count(marker) == 1, "unexpected radio transition")
        return dict(wireless_only=True, security="WPA3-SAE" if self.sae else "WPA2-PSK",
                    carrier=True, dhcp=True, gemrouter=True, ap_down=True,
                    route_and_dns_gone=True, station_stopped=True, offline=True)


@contextmanager
def station(master, usb_pin, work, args, *, sae=False, lab=LAB):
    """Append direct-boot arguments for exactly one private lab trial."""
    tmp = lab / "tmp"
    if lab in (bench.RC23, bench.RC24) and master == bench.RC23_PRIVATE:
        require(work.parent == lab / "Prove" and master.name == bench.check_build(lab, "R2", usb_pin),
                "wrong published RC23 media")
    elif lab in (bench.RC20, bench.RC21, bench.RC22, bench.RC23):
        expected = bench.check_build(lab, master.parent.name, usb_pin)
        media_lab = bench.RC21 if lab == bench.RC22 and master.parent.name == "O4" else lab
        require(work.parent == lab / "Prove" and master.parent.parent == media_lab
                and re.fullmatch(r"[OR][1-9][0-9]?", master.parent.name)
                and master.name == expected, "wrong batch radio media")
    else:
        require(lab == LAB and work.parent in (LAB / "Prove", LAB / "Trials")
                and master.is_relative_to(LAB.parent)
                and re.fullmatch(r"KernAid-USB-PRIVATE-RC1[89]-P97-x64\.img", master.name), "wrong RC19 radio media")
    require(".." not in work.parts and ".." not in master.parts
            and re.fullmatch(r"[a-f0-9]{64}", usb_pin), "unexpected private Wi-Fi trial")
    check_regular(work, folder=True)
    check_regular(tmp, folder=True)
    check_regular(master)
    require(master.stat().st_size == 1 << 30 and digest(master) == usb_pin, "USB changed")
    require(not set(args).intersection(("-bios", "-kernel", "-initrd", "-append", "-nic",
                                        "-net", "-netdev", "-pflash"))
            and not any("if=pflash" in str(arg) or "netdev=" in str(arg) for arg in args),
            "unexpected preconfigured network or firmware")
    password = "".join(secrets.choice("abcdefghijkmnpqrstuvw23456789") for _ in range(16))
    radio = Station(work, password, sae)
    with radio_boot(master, tmp, password, sae) as boot:
        original = len(args)
        args.extend(["-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan", *boot])
        try:
            yield radio
        finally:
            del args[original:]
            try:
                if (work / "serial.log").exists():
                    radio.transcript()
            finally:
                radio._password = ""
