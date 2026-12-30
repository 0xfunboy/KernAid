"""RC18 / RC19 GUI trial, diskless except for the exact read-only private USB.

A temporary second initramfs adds two simulated radios, an AP and its
uplink. Only the station is moved into Rescue's separate network namespace.
The shipped kernel modules, GUI, boot script and DHCP manager run unchanged.
"""
import argparse
from contextlib import contextmanager
import json
import lzma
import os
from pathlib import Path
import re
import secrets
import tempfile
import time

import build as builder
import rc16_wifi
import rc17_gpu_build
import rc18_media
import rc19_media
import rc18_wifi
import usb
from rc12_trial import (QEMU, IMG, PINS, check_regular, digest, event,
                        guest, require, screenshot, tool)
from rc12_review import chat, SEARCH, position
from rc16_review import check_drives, consult
from rc17_review import press
from rc9_trial import compact_captures

SSID = "kernaidlab"
INIT = b"""#!/usr/bin/busybox sh
set -e
bb=/usr/bin/busybox
export PATH=/usr/bin:/usr/sbin:/bin LC_ALL=C
$bb mount -t devtmpfs devtmpfs /dev
exec </dev/null >/dev/ttyS0 2>&1
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
echo LAB_PREP
for mod in failover net_failover virtio_net rfkill cfg80211 libarc4 mac80211 ccm cmac; do
    $bb insmod /modules/$mod.ko
done
for mod in llc stp bridge; do
    $bb insmod /lab/$mod.ko
done
$bb insmod /lab/mac80211_hwsim.ko radios=2
echo LAB_RADIOS
$bb brctl addbr br0
echo 0 >/sys/class/net/br0/bridge/forward_delay
$bb brctl addif br0 eth0
$bb ip link set eth0 up
$bb ip link set br0 up
$bb unshare -m -n $bb sh /lab/station &
pid=$!
while [ ! -e /run/lab-started ]; do $bb sleep 0.1; done
/usr/sbin/iw phy phy0 set netns "$pid"
echo LAB_MOVED
/lab/ap/lib/ld-linux-x86-64.so.2 --library-path /lab/ap/lib /lab/ap/bin/hostapd -B /lab/ap.key
echo LAB_AP
(
    while $bb grep -qx 1 /sys/class/net/eth0/carrier; do $bb sleep 0.3; done
    $bb ip link set wlan1 down
    echo LAB_AP_DOWN
) &
: >/run/lab-go
wait "$pid"
"""
STATION = b"""#!/usr/bin/busybox sh
set -e
bb=/usr/bin/busybox
: >/run/lab-started
while [ ! -e /run/lab-go ]; do $bb sleep 0.1; done
$bb mount -t sysfs sysfs /sys
[ "$($bb ls -1 /sys/class/net)" = "$(printf 'lo\\nwlan0')" ]
echo LAB_WLAN_ONLY
(
    while [ ! -f /run/net-ready ]; do $bb sleep 0.2; done
    [ "$($bb cat /run/net-ready)" = wlan0 ]
    $bb grep -qx 1 /sys/class/net/wlan0/carrier
    echo LAB_CARRIER_OK
    $bb ip route | $bb grep -q '^default .* dev wlan0'
    echo LAB_ROUTE_OK
    while [ -e /run/wifi-selected ] || [ -e /run/net-ready ]; do $bb sleep 0.2; done
    if ! $bb ip route | $bb grep -q '^default ' && [ ! -e /etc/resolv.conf ]; then
        echo LAB_ROUTE_GONE
    fi
) &
exec /init
"""


def overlay(password, sae):
    objects = {}
    rc18_wifi.add(objects, rc17_gpu_build.CACHE)
    rc18_wifi.lab_ap(objects, rc17_gpu_build.CACHE)
    files = {"lab/ap/" + k.removeprefix(rc18_wifi.PREFIX): v for k, v in objects.items()
             if "/lib/" in k or k.endswith("/hostapd")}
    needed = {"llc.ko", "stp.ko", "bridge.ko", "mac80211_hwsim.ko"}
    with builder.payload(rc16_wifi.cached(rc16_wifi.KERNEL)) as kernel:
        for item in kernel:
            name = Path(item.name).name
            if item.isfile() and name.endswith(".xz") and name[:-3] in needed:
                files["lab/" + name[:-3]] = lzma.decompress(kernel.extractfile(item).read())
                needed.remove(name[:-3])
                if not needed:
                    break
    require(not needed, "simulator modules missing")
    files["lab/start"] = INIT
    files["lab/station"] = STATION
    auth = "SAE\nieee80211w=2\nsae_pwe=2" if sae else "WPA-PSK"
    files["lab/ap.key"] = (
        "interface=wlan1\ndriver=nl80211\nbridge=br0\nssid=" + SSID +
        "\nhw_mode=g\nchannel=1\nwpa=2\nwpa_key_mgmt=" + auth + "\nrsn_pairwise=CCMP\n"
        "wpa_passphrase=" + password + "\n").encode("ascii")
    return builder.ramdisk(files)


@contextmanager
def radio_boot(master, scratch, password, sae):
    """Keep the lab AP and the copy of the private initrd in temporary storage."""
    check_regular(scratch, folder=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="air-") as temp:
        kernel = Path(temp, "linux")
        initrd = Path(temp, "guest.gz")
        iso = builder.pycdlib.PyCdlib()
        iso.open(str(rc16_wifi.cached("mini.iso")))
        try:
            iso.get_file_from_iso(local_path=str(kernel), rr_path="/linux")
        finally:
            iso.close()
        with master.open("rb") as stream:
            stream.seek(usb.INITRD[0])
            data = stream.read(usb.INITRD[1])
        require(len(data) == usb.INITRD[1], "incomplete Rescue archive")
        initrd.write_bytes(data + b"\0\0" + overlay(password, sae))
        yield ["-kernel", str(kernel), "-initrd", str(initrd), "-append",
               "rdinit=/lab/start quiet loglevel=3 console=tty0 vga=0x318 kernaid.gui"]


def submit(m, password, capture):
    for letter in SSID:
        m.key(letter)
    press(m, "ret", "KERNAID_GUI_WLAN_PASSWORD")
    for letter in password:
        m.key(letter)
    screenshot(m, capture)
    _, cursor = press(m, "ret", "KERNAID_GUI_WLAN_START")
    return cursor


def exercise(m, password, sae, retry, loss):
    event(m, "LAB_WLAN_ONLY", budget=28)
    event(m, "KERNAID_GUI_READY", budget=42)
    event(m, "KERNAID_NET state=no-device", budget=20)
    press(m, "f4", "KERNAID_GUI_DRIVERS")
    press(m, "w", "KERNAID_GUI_WLAN_FORM")
    if loss:
        start = submit(m, password + "x", "cancel-input")
        event(m, "KERNAID_WIFI_PACK_OK", start, 32)
        time.sleep(1)
        stopped, _ = press(m, "esc", "KERNAID_GUI_WLAN_ERROR", 18)
        require(b"KERNAID_WIFI_STOPPED" in stopped and b"KERNAID_WIFI_DHCP_OK" not in stopped,
                "cancellation did not stop the station")
        screenshot(m, "cancelled")
        press(m, "esc", "KERNAID_GUI_DRIVERS")
        press(m, "w", "KERNAID_GUI_WLAN_FORM")
    if retry:
        start = submit(m, password + "x", "negative")
        fail, _ = event(m, "KERNAID_GUI_WLAN_ERROR", start, 90)
        require(b"KERNAID_WIFI_STOPPED" in fail and all(marker not in fail for marker in
                (b"ASSOCIATED", b"DHCP_OK", b"LAB_ROUTE_OK", b"state=ready", b"KERNAID_AI_")),
                "incorrect password path was not isolated")
        screenshot(m, "rejected")
        press(m, "esc", "KERNAID_GUI_DRIVERS")
        press(m, "w", "KERNAID_GUI_WLAN_FORM")
    cursor = submit(m, password, "masked")
    proof, _ = event(m, "KERNAID_GUI_WLAN_CONNECTED", cursor, 90)
    event(m, "KERNAID_WIFI_PACK_OK", budget=1)
    for token in (b"KERNAID_WIFI_ASSOCIATED", b"KERNAID_WIFI_DHCP_OK"):
        require(token in proof, "missing Wi-Fi proof")
    event(m, "LAB_ROUTE_OK", cursor, 8)
    screenshot(m, "connected")
    if loss:
        start = position(m)
        m.command("set_link", name="lan", up=False)
        event(m, "LAB_AP_DOWN", start, 10)
        event(m, "LAB_ROUTE_GONE", start, 65)
        event(m, "KERNAID_WIFI_STOPPED", start, 65)
        event(m, "KERNAID_GUI_WLAN_ERROR", start, 12)
        screenshot(m, "lost")
        log = (m.work / "serial.log").read_bytes()
        require(log.count(b"KERNAID_WIFI_DHCP_OK") == 1 and b"KERNAID_AI_" not in log
                and b"KERNAID_NET state=ready" not in log.split(b"LAB_ROUTE_GONE")[-1], "stale session")
        check_drives(m)
        return dict(cancelled=True, reconnected=True, lost_ap=True, disconnected=True, ai_requests=0)
    result = consult(m, "web", chat(m, "web", SEARCH), True)
    press(m, "f4", "KERNAID_GUI_DRIVERS")
    press(m, "w", "KERNAID_GUI_WLAN_CONNECTED")
    start = position(m)
    press(m, "d", "KERNAID_GUI_WLAN_DISCONNECTED", 24)
    event(m, "LAB_ROUTE_GONE", start, 8)
    event(m, "KERNAID_WIFI_STOPPED", start, 8)
    screenshot(m, "offline")
    check_drives(m)
    return dict(wpa3=sae, wpa2=not sae, rejected_bad_key=retry, wireless_only=True,
                live=result, disconnected=True)


def run(build, usb_pin, attempt, sae, retry, loss):
    require(re.fullmatch(r"[MN][1-9][0-9]?", build) and 1 <= attempt <= 99, "invalid wireless review")
    require(not (loss and retry), "choose one fault at a time")
    require(re.fullmatch("[a-f0-9]{64}", usb_pin), "bad pins")
    media, release = ((rc19_media, "KernAid-RC19") if build.startswith("N") else
                      (rc18_media, "KernAid-RC18"))
    lab = media.LAB
    require(lab == Path("D:/ailab") / (release + "-Lab"), "unexpected lab directory")
    check_regular(lab, folder=True)
    for folder in (lab / "tmp", lab / "Prove"):
        folder.mkdir(exist_ok=True)
        check_regular(folder, folder=True)
    os.environ["TEMP"] = os.environ["TMP"] = str(lab / "tmp")
    master = lab / build / media.PRIVATE
    if not master.exists() and build in ("M3", "N2"):
        master = lab.parent / release / "Laboratorio-PRIVATO" / master.name
    check_regular(master)
    require(all(digest(x) == PINS[x] for x in (QEMU, IMG)), "bad lab tools")
    require(digest(master) == usb_pin, "invalid USB pin")
    work = lab / "Prove" / f"{build}-air-{attempt}"
    work.mkdir()
    check_regular(work, folder=True)
    tool([IMG, "create", "-q", "-f", "qcow2", "-F", "raw", "-b", master,
          "removable.qcow2", "128000000000"], work)
    medium = work / "removable.qcow2"
    check_regular(medium)
    overlay_pin = digest(medium)
    info = json.loads(tool([IMG, "info", "-f", "qcow2", "--output=json", medium], work))
    require(info["virtual-size"] == 128000000000 and info["backing-filename-format"] == "raw"
            and Path(info["full-backing-filename"]).samefile(master), "wrong USB parent")
    args = ["-m", "2048", "-machine", "q35,i8042=off", "-vga", "std",
            "-serial", "file:serial.log", "-netdev", "user,id=lan", "-device", "virtio-net-pci,netdev=lan",
            "-drive", "if=none,id=boot,format=qcow2,readonly=on,file=removable.qcow2",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=boot,removable=on",
            "-device", "usb-kbd"]
    (work / "serial.log").touch(exist_ok=False)
    password = "".join(secrets.choice("abcdefghijkmnpqrstuvw23456789") for _ in range(16))
    try:
        with radio_boot(master, lab / "tmp", password, sae) as boot:
            args.extend(boot)
            with guest(work, args, 510) as monitor:
                check_drives(monitor)
                try:
                    proof = exercise(monitor, password, sae, retry, loss)
                except Exception:
                    if monitor.process.poll() is None:
                        monitor.deadline = time.monotonic() + 6
                        screenshot(monitor, "failure")
                    raise
    finally:
        require(digest(master) == usb_pin and digest(medium) == overlay_pin, "USB or read-only overlay changed")
        require(password.encode() not in (work / "serial.log").read_bytes(), "unexpected secret")
        compact_captures(work)
    result = dict(build=build, attempt=attempt, usb_sha256=usb_pin, overlay_sha256=overlay_pin,
                  step="air", exercise=proof)
    with (work / "result.json").open("x", encoding="ascii") as f:
        json.dump(result, f, indent=2)
    print("RESCUE REVIEW PASS", json.dumps(result))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--build", required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--attempt", type=int, default=1)
    cli.add_argument("--sae", action="store_true")
    cli.add_argument("--retry", action="store_true")
    cli.add_argument("--loss", action="store_true")
    cfg = cli.parse_args()
    run(cfg.build, cfg.sha256.lower(), cfg.attempt, cfg.sae, cfg.retry, cfg.loss)
