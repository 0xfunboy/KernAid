"""Exercise the actual BusyBox manager in an isolated guest with synthetic faults.

Run after a normal build with qemu-system-x86_64 on PATH. The guest has
neither a network adapter nor storage. All of its files live in the ramdisk.
"""

import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


CORE = Path(__file__).resolve().parents[1]
CACHE = CORE.parents[1] / "target/core-cache"
QEMU = shutil.which("qemu-system-x86_64")

# Only the hardware-facing commands are stubbed. In particular, keep the
# actual shell, setsid, signal handling, DHCP validator and resolver writes.
STUB = br"""#!/usr/bin/busybox sh
bb=/usr/bin/busybox
stall() {
    echo $$ >"/run/stuck-$1"
    exec "$bb" sleep 120
}
case "$1" in
    ip)
        case "$*" in
            'ip link set eth0 up') stall ip ;;
            'ip -4 addr flush dev eth2') stall cleanup ;;
            'ip route replace default via 192.0.2.9 dev eth3') stall renewal ;;
        esac
        exit 0 ;;
    udhcpc)
        while [ "$1" != -i ]; do shift; done
        export interface="$2" ip=192.0.2.8 mask=24 router=192.0.2.1 dns=192.0.2.2
        case "$interface" in
            eth9) dns='192.0.2.3 invalid' /dhcp bound ;;
            eth2) exit 1 ;;
            eth3)
                /dhcp bound
                "$bb" sleep 2
                router=192.0.2.9 /dhcp renew ;;
            eth4|eth5) /dhcp bound ;;
            wlan0) dns=192.0.2.19 /dhcp bound ;;
            *) echo UNEXPECTED_CLIENT; exit 1 ;;
        esac
        exec "$bb" sleep 120 ;;
esac
exec "$bb" "$@"
"""

INIT = br"""#!/usr/bin/busybox sh
set -e
bb=/usr/bin/busybox
$bb mount -t devtmpfs devtmpfs /dev
exec </dev/ttyS0 >/dev/ttyS0 2>&1
$bb mount -t proc proc /proc
trap '$bb poweroff -f' EXIT
expect() {
    echo "Waiting for $1 = $2"
    until $bb grep -qx "$2" "$1" 2>/dev/null; do $bb sleep 0.1; done
}
: >/run/net-disabled
/net-up
[ ! -e /run/net-manager ]
$bb rm /run/net-disabled
/net-up &
manager=$!
expect /run/net-state no-device
$bb mkdir -p /run/nics/eth9
echo 0 >/run/nics/eth9/carrier
expect /run/net-state no-link
echo 1 >/run/nics/eth9/carrier
expect /run/net-state no-lease
[ ! -e /run/net-ready ] && [ ! -e /etc/resolv.conf ] || exit 1
echo 0 >/run/nics/eth9/carrier
for port in eth0 eth1 eth2 eth3 eth4 eth5; do
    $bb mkdir "/run/nics/$port"
    if [ "$port" = eth1 ]; then
        $bb mkfifo /run/nics/eth1/carrier
    else
        echo 1 >"/run/nics/$port/carrier"
    fi
done
expect /run/net-ready eth3
expect /run/net-ready eth4
expect /run/net-state ready
for fault in ip cleanup renewal; do
    read -r pid <"/run/stuck-$fault"
    if kill -0 "$pid" 2>/dev/null; then exit 1; fi
done
/net-up
expect /run/net-ready eth5
expect /etc/resolv.conf 'nameserver 192[.]0[.]2[.]2'
# A station with carrier is ineligible until the authenticated worker
# selects it. Stale renewals must not bring its resolver back after logout.
$bb mkdir -p /run/nics/wlan0/phy80211
echo 1 >/run/nics/wlan0/carrier
if interface=wlan0 ip=192.0.2.8 mask=24 router=192.0.2.1 dns=192.0.2.19 /dhcp bound; then exit 1; fi
expect /run/net-ready eth5
for port in eth0 eth1 eth2 eth3 eth4; do
    $bb mv "/run/nics/$port" "/run/$port"
done
echo wlan0 >/run/wifi-selected
expect /run/net-ready wlan0
expect /etc/resolv.conf 'nameserver 192[.]0[.]2[.]19'
$bb rm /run/wifi-selected
expect /run/net-ready eth5
if interface=wlan0 ip=192.0.2.8 mask=24 router=192.0.2.1 dns=192.0.2.19 /dhcp renew; then exit 1; fi
expect /etc/resolv.conf 'nameserver 192[.]0[.]2[.]2'
kill "$manager"
wait "$manager"
[ ! -e /run/net-ready ] && [ ! -e /etc/resolv.conf ] || exit 1
echo NETWORK_TEST_OK
"""


@unittest.skipUnless(QEMU and (CACHE / "mini.iso").is_file(), "needs QEMU and Rescue Core cache")
class NetworkTest(unittest.TestCase):
    def test_manager_failover(self):
        spec = importlib.util.spec_from_file_location("core_builder", CORE / "build.py")
        build = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(build)
        if not (CACHE / Path(build.LOCK["busybox-static"]["Filename"]).name).is_file():
            self.skipTest("missing BusyBox cache")
        files = {"init": INIT, "stub": STUB}
        with build.payload(build.fetch(CACHE, "busybox-static")) as deb:
            for entry in deb:
                if entry.name.removeprefix("./") == "usr/bin/busybox":
                    files["usr/bin/busybox"] = deb.extractfile(entry).read()
                    break
        for name in ("net-up", "dhcp"):
            script = (CORE / name).read_text().replace("bb=/usr/bin/busybox", "bb=/stub")
            files[name] = script.replace("/sys/class/net/", "/run/nics/").encode()
        with tempfile.TemporaryDirectory() as work:
            iso = build.pycdlib.PyCdlib()
            iso.open(str(build.fetch(CACHE, "mini.iso")))
            try:
                iso.get_file_from_iso(local_path=str(Path(work, "linux")), rr_path="/linux")
            finally:
                iso.close()
            Path(work, "initrd.gz").write_bytes(build.ramdisk(files))
            result = subprocess.run([
                QEMU, "-accel", "tcg", "-m", "256", "-nic", "none", "-display", "none",
                "-serial", "stdio", "-monitor", "none", "-no-reboot", "-kernel", "linux",
                "-initrd", "initrd.gz", "-append", "console=ttyS0 quiet panic=1",
            ], cwd=work, capture_output=True, timeout=75, check=True)
            self.assertNotIn(b"UNEXPECTED_CLIENT", result.stdout)
            self.assertIn(b"NETWORK_TEST_OK", result.stdout)
