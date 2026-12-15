import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
LIVE = ROOT / "rescue/live-build"
CONFIG = LIVE / "config"
PROBE = CONFIG / "includes.chroot/usr/lib/live/boot/9999-kernaid-media.sh"
MENU = runpy.run_path(str(LIVE / "boot_menu.py"))
BUILD = (ROOT / "tools/build-rescue/build.sh").read_text(encoding="utf-8")


class BootFallbackTests(unittest.TestCase):
    def test_bios_and_uefi_clone_the_right_kernel_without_provisioning(self):
        default = re.search(r'^bootappend_live="([^"]+)"$', BUILD, re.M)[1]
        for repair in ("", " kernaid.repair=fstab-v1"):
            args = default.replace("${repair_bootappend_suffix}", repair)
            args += " nomodeset kernaid.graphics=compat"
            for bios, original in (
                (True, f"label live-amd64-failsafe\n\tmenu label {MENU['COMPAT']}\n"
                       f"\tlinux /live/vmlinuz\n\tinitrd /live/initrd.img\n\tappend {args}\n"),
                (False, f"menuentry \"{MENU['COMPAT']}\" {{\n"
                        f"\tlinux\t/live/vmlinuz-6.12-amd64 {args}\n"
                        "\tinitrd\t/live/initrd.img-6.12-amd64\n}\n"),
            ):
                with self.subTest(bios=bios, candidate=bool(repair)):
                    render = MENU["retry_entry"]
                    result = render(original + "# next entry\n", bios=bios)
                    self.assertTrue(result.startswith(original))
                    self.assertTrue(result.endswith("# next entry\n"))
                    self.assertEqual(result.count(MENU["RETRY"]), 1)
                    self.assertEqual(result.count("/live/vmlinuz"), 2)
                    self.assertEqual(result.count("/live/initrd.img"), 2)
                    retry = result.split(MENU["RETRY"])[1].split()
                    for token in ("systemd.mask=kernaid-rescue-firstboot.service",
                                  "rootdelay=8", "nomodeset", "noresume", "nopersistence",
                                  "systemd.swap=0", "systemd.gpt_auto=0", "raid=noautodetect"):
                        self.assertEqual(retry.count(token), 1)
                    self.assertNotIn("quiet", retry)
                    self.assertNotIn("kernaid.repair=fstab-v1", retry)
                    self.assertLess(retry.index("console=ttyS0,115200n8"), retry.index("console=tty0"))
                    for invalid in ("", original * 2, original.replace("noroot", ""), result):
                        with self.assertRaises(ValueError):
                            render(invalid, bios=bios)

    def test_media_probe_in_initramfs_and_no_automatic_volume_assembly(self):
        hook = (CONFIG / "hooks/live/0100-kernaid-safety.hook.chroot").read_text(encoding="utf-8")
        packages = (CONFIG / "package-lists/kernaid.list.chroot").read_text(encoding="utf-8")
        self.assertIn(PROBE.name, hook)
        self.assertIn("lsinitramfs", hook)
        self.assertTrue({"lvm2", "mdadm"}.isdisjoint(packages.splitlines()))
        self.assertIn('--iso-volume "KERNAID_RESCUE"', BUILD)

    @unittest.skipUnless(os.name == "posix", "requires POSIX sh")
    def test_media_search_rejects_non_iso_and_cleans_up_mismatches(self):
        # All probe and mount operations are shell functions, with no device
        # access or dependency on host udev state.
        script = PROBE.read_text(encoding="utf-8").replace(
            "/dev/disk/by-label/KERNAID_RESCUE", "./missing-label-link"
        )
        script += """
mountpoint=fixture
blkid() {
    case "$*" in
        "-c /dev/null -l -t LABEL=KERNAID_RESCUE -o device") echo image ;;
        "-p -s TYPE -o value image") echo "$fs" ;;
        "-p -s LABEL -o value image") echo "$label" ;;
        *) return 1 ;;
    esac
}
mount() { echo "mount $*" >>events; }
umount() { echo "umount $*" >>events; }
matches_uuid() { [ "$valid" = yes ]; }
fs=ext4 label=KERNAID_RESCUE valid=yes
if find_livefs 4; then exit 10; fi
fs=iso9660 label=WRONG
if find_livefs 4; then exit 11; fi
label=KERNAID_RESCUE
if find_livefs 0; then exit 12; fi
[ ! -e events ]
if find_livefs 4; then exit 13; fi
: >fixture/live/filesystem.squashfs
valid=no
if find_livefs 4; then exit 14; fi
valid=yes
find_livefs 4
"""
        with tempfile.TemporaryDirectory() as work:
            (Path(work) / "fixture/live").mkdir(parents=True)
            result = subprocess.run(
                ["/bin/sh", "-eu"], cwd=work, input=script, text=True,
                capture_output=True, check=True, timeout=5,
            )
            self.assertEqual(result.stdout.strip(), "fixture")
            mount = "mount -t iso9660 -o ro,noatime,nodev,nosuid image fixture"
            self.assertEqual((Path(work) / "events").read_text().splitlines(),
                             [mount, "umount fixture", mount, "umount fixture", mount])
