"""Verify the bundled iw and link transitions with a single virtual radio.

Use only pinned keyless bits and a diskless QEMU with no external NIC. This
checks the executable prerequisites separately from GUI and parser tests.
The simulator does not ship, and it is not an allowed production driver.
"""
import gzip
import lzma
import stat

import build
import rc16_wifi
import rc17_gpu_build
import rc17_media
import usb
from usb import require, sha

PIN = "0e5cc65fe8acece4f52fd8d627bf1cfe2a1b92de5f796b5ff6858c901510a6b0"


def keyless_tools():
    image = rc17_media.LAB / "L3key" / rc17_media.KEYLESS
    if not image.exists():
        image = rc17_media.LAB.parent / "KernAid-RC17" / "Senza-chiave" / rc17_media.KEYLESS
    buf = usb.read_file(image, 1 << 30)
    require(sha(buf) == PIN, "expected keyless L3")
    offset, length = usb.INITRD
    data = gzip.decompress(buf[offset:offset+length])
    cursor, files = 0, {}
    while True:
        header = data[cursor:cursor+110]
        require(header[:6] == b"070701", "bad archive")
        mode, size, namesize = (int(header[i:i+8], 16) for i in (14, 54, 94))
        name = data[cursor+110:cursor+109+namesize].decode("ascii")
        start = (cursor+110+namesize+3) & ~3
        cursor = (start+size+3) & ~3
        if name == "TRAILER!!!":
            break
        if stat.S_ISREG(mode) and (name.startswith(("lib/", "lib64/", "modules/"))
                                  or name == "usr/sbin/iw"):
            files[name] = data[start:start+size]
    with build.payload(rc16_wifi.cached(rc16_wifi.KERNEL)) as kernel:
        for item in kernel:
            if item.isfile() and item.name.endswith("/mac80211_hwsim.ko.xz"):
                files["virtual.ko"] = lzma.decompress(kernel.extractfile(item).read())
                break
    require("virtual.ko" in files, "missing simulator")
    return files


if __name__ == "__main__":
    result = rc17_gpu_build.exercise(keyless_tools(), b"""
while read -r mod; do
    $bb insmod "$mod" || echo LOAD_ERROR
done </modules/wifi
$bb insmod /virtual.ko radios=1 || echo RADIO_ERROR
dev=/sys/class/net/wlan0
$bb sleep 1
if [ -d "$dev" ]; then
    $bb cat "$dev/operstate"
    /usr/sbin/iw dev wlan0 info | $bb grep 'type managed' >/dev/null && echo MANAGED
    $bb timeout -s KILL 2 /usr/bin/busybox ip link set wlan0 up && echo RADIO_UP
    $bb cat "$dev/operstate" "$dev/carrier"
    $bb timeout -s KILL 20 /usr/sbin/iw dev wlan0 scan flush passive >/dev/null && echo PASSIVE_OK
    $bb timeout -s KILL 2 /usr/bin/busybox ip link set wlan0 down && echo RADIO_DOWN
    $bb cat "$dev/operstate"
fi
""")
    print(result.decode("ascii", "replace")[:1300])
    require(b"LOAD_ERROR" not in result and b"RADIO_ERROR" not in result
            and b"down\nMANAGED\nRADIO_UP\ndown\n0\nPASSIVE_OK\nRADIO_DOWN\ndown\n" in result,
            "virtual Wi-Fi check incomplete")
