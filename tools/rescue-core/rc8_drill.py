"""Fixed single-VM offline boot drill. This builds a separate lab DVD, never a rescue tool."""
from pathlib import Path
import argparse,hashlib
import rc6,rc6_fixture,rc7_fat,build
from usb import require
from rescue_paths import WINPE
ROOT=WINPE / "Guest"
INIT=rb"""#!/usr/bin/busybox sh
export PATH=/usr/bin:/usr/sbin:/bin LC_ALL=C
bb=/usr/bin/busybox
$bb mount -t devtmpfs devtmpfs /dev
exec </dev/null >/dev/tty1 2>&1
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
echo "KernAid RC8 - verifica isolata, solo VM di prova"
$bb cat /sys/class/dmi/id/product_uuid
$bb mkdir /mnt
$bb ln -s /proc/self/mounts /etc/mtab
while read -r mod; do $bb insmod "$mod" >/dev/null 2>&1 || :; done </modules/storage
$bb sleep 2
lsblk --properties-by blkid -bo NAME,TYPE,SIZE,FSTYPE,PARTTYPE,PARTUUID
original=/mnt/EFI/Microsoft/Boot/bootmgfw.efi
spare=/mnt/EFI/Microsoft/Boot/KA-TEST.SAV
other=/mnt/EFI/Boot/bootx64.efi
known=25d8869e3c79083ae62c698a9db9030748e3267bd53593357447f3f72761d1f2
matches() { [ "$($bb sha256sum "$1" | $bb cut -c1-64)" = "$known" ]; }
identify() {
    [ "$($bb cat /sys/class/dmi/id/product_uuid | $bb tr A-Z a-z)" = 7a5fa0cf-723b-4ff6-b898-b516ac88daba ] &&
    [ "$($bb cat /sys/block/sda/size)" = 209715200 ] &&
    [ "$($bb cat /sys/block/sda/sda1/start)" = 2048 ] &&
    [ "$($bb cat /sys/block/sda/sda1/size)" = 655360 ] &&
    [ "$(lsblk --properties-by blkid -dnro PARTUUID /dev/sda1)" = 1a203fd8-2d6a-49bd-a486-88f03218c3d3 ]
}
trial() {
    set -eu
    identify
    $bb mount -t vfat -o ro,nosuid,nodev,noexec,codepage=437,iocharset=iso8859-1 /dev/sda1 /mnt
    $bb sha256sum "$other"
    matches "$other"
    matches "$original"
    b=/mnt/EFI/Microsoft/Boot
    store=$b/KA-BCD8
    archive=$b/BCD
    saved=/mnt/RC8-ORIG.SAV
    $bb sha256sum "$original"
    if [ -f "$archive" ]; then $bb sha256sum "$archive"; fi
    if [ -f "$saved" ]; then $bb sha256sum "$saved"; fi
    #PHASE
    $bb umount /mnt
    echo "RC8 DRILL PASS - _ACTION_"
}
(trial)
if [ "$?" != 0 ]; then echo "RC8 FAIL"; $bb dmesg | $bb tail -n 4; fi
$bb sleep 15
$bb poweroff -f
"""
PRE=rb"""
    [ "$($bb head -c 4 "$archive")" = regf ]
    [ ! -e "$saved" ]
    [ ! -e "$store" ]
    $bb ls -l "$b" | $bb grep -i BCD
    $bb cat /sys/block/sda/sda3/size
"""
FAULT=PRE+rb"""
    [ "$($bb sha256sum "$archive" | $bb cut -c1-64)" = _BCD_ ]
    $bb umount /mnt
    identify
    $bb mount -t vfat -o rw,nosuid,nodev,noexec,codepage=437,iocharset=iso8859-1,sync /dev/sda1 /mnt
    matches "$other"
    matches "$original"
    [ ! -e "$saved" ]
    [ ! -e "$store" ]
    [ "$($bb sha256sum "$archive" | $bb cut -c1-64)" = _BCD_ ]
    $bb mv -n "$archive" "$saved"
    $bb sync
    $bb umount /mnt
    $bb mount -t vfat -o ro,nosuid,nodev,noexec,codepage=437,iocharset=iso8859-1 /dev/sda1 /mnt
    [ "$($bb sha256sum "$saved" | $bb cut -c1-64)" = _BCD_ ]
    [ ! -e "$archive" ]
    echo "Windows BCD absent. Verified original retained on lab copy."
"""
CHECK=rb"""
    [ "$($bb sha256sum "$saved" | $bb cut -c1-64)" = _BCD_ ]
    [ "$($bb head -c 4 "$archive")" = regf ]
    [ -s "$store/PLAN.TXT" ]
    [ "$($bb cat "$store/LOG.TXT")" = AV ]
    [ -f "$store/BEFORE.BIN" ]
    [ ! -s "$store/BEFORE.BIN" ]
    $bb cmp "$store/AFTER.BIN" "$archive"
    $bb sha256sum "$store/AFTER.BIN"
    echo "BCD matches reconstructed data. Journal AV."
"""
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("phase",choices=["preflight","fault","check","undo","reapply"])
    parser.add_argument("--bcd")
    args=parser.parse_args()
    iso=ROOT/("ka-"+args.phase+"-3.iso")
    require(not iso.exists() and ROOT.resolve()==ROOT,"new drill DVD required")
    files=rc6.baseline(rc6_fixture.ISO)
    rc7_fat.add(files)
    script={"preflight":PRE,"fault":FAULT,"check":CHECK,
            "reapply":CHECK.replace(b"= AV ]", b"= AVURAV ]").replace(b"Journal AV.", b"Journal AVURAV."),"undo":rb"""
    [ "$($bb sha256sum "$saved" | $bb cut -c1-64)" = _BCD_ ]
    [ ! -e "$archive" ]
    [ "$($bb cat "$store/LOG.TXT")" = AVUR ]
    $bb cmp "$store/AFTER.BIN" "$store/READY.BIN"
    echo "Missing BCD restored. Journal AVUR. Prepared BCD intact."
"""} [args.phase]
    if args.phase!="preflight":
        import re
        require(args.bcd and re.fullmatch("[0-9a-f]{64}",args.bcd),"require original preflight SHA256")
        script=script.replace(b"_BCD_",args.bcd.encode())
    files["init"]=INIT.replace(b"#PHASE",script).replace(b"_ACTION_",args.phase.encode())
    require(b"(trial)\nif" in files["init"] and b"_BCD_" not in files["init"], "bad lab script")
    files={p:x for p,x in files.items() if not p.startswith("usr/bin/kernaid") and not p.endswith(".key")}
    raw=build.remaster(build.fetch(build.REPO/"target/core-cache","mini.iso"),build.ramdisk(files))
    with iso.open("xb") as f: f.write(raw)
    print(iso.name,hashlib.sha256(raw).hexdigest())
if __name__=="__main__": main()
