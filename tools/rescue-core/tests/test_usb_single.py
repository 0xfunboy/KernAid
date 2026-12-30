"""Single-launcher USB checks. --base takes the keyless original RC5-P25 .img.
--image takes the new keyless 1 GiB image for copy-on-write trial checks.

The optional fixture uses in-memory synthetic Windows bytes and the real
allowlisted EFI tree. No signing material, private media or devices are used.
"""
import argparse
import mmap
from pathlib import Path
import struct
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import usb
import usb_single as single
import trial_disk

BASE = None
IMAGE = None


class BoundaryTests(unittest.TestCase):
    def test_capacity_and_old_defaults(self):
        layout = single.LAYOUT
        self.assertEqual((usb.START + layout.sectors) * 512, 1 << 30)
        self.assertEqual((layout.spc, layout.cluster, layout.root, layout.data), (32, 16384, 481, 513))
        self.assertEqual((usb.LEGACY.cluster, usb.LEGACY.sectors), (2048, 131072))
        self.assertEqual(usb.LEGACY.efi_entry()[11], 0x10)
        self.assertEqual(layout.efi_entry()[11], 0x16)
        for sectors, spc, fat in [(1966080, 4, 240), (1966080, 32, 128), (1024, 32, 240)]:
            with self.subTest(parameters=(sectors, spc, fat)), self.assertRaises(ValueError):
                usb.Fat16Layout(sectors, spc, fat)

    def test_matching_name_or_signature_is_insufficient(self):
        launcher = Path("KernAid.exe")
        # A re-signed executable cannot silently cross the public/private boundary.
        with mock.patch.object(usb, "read_file", return_value=b"synthetic executable"), \
                mock.patch.object(usb, "verify_publisher") as verify, \
                mock.patch.object(single.os, "name", "nt"):
            for private in (False, True):
                with self.assertRaisesRegex(ValueError, "receipt"):
                    single.signed_launcher(launcher, private)
            verify.assert_not_called()

    def test_source_can_never_be_an_exe_or_tiny_image(self):
        with self.assertRaisesRegex(ValueError, "RC5-P25"):
            single.boot_area(b"MZ", False)


class VolumeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if BASE is None:
            raise unittest.SkipTest("pass the verified keyless RC5-P25 image via --base")
        source = usb.read_file(BASE, usb.SIZE)
        cls.prefix = single.boot_area(source, False)
        cls.files = {"KernAid.exe": b"MZ" + bytes((72 << 20) + 71)}
        cls.disk = usb.fat16(cls.files, usb.extract_efi(cls.prefix), single.LAYOUT)

    @classmethod
    def tearDownClass(cls):
        del cls.disk, cls.files, cls.prefix

    def test_edition_and_base_integrity(self):
        source = bytearray(usb.read_file(BASE, usb.SIZE))
        with self.assertRaisesRegex(ValueError, "RC5-P25"):
            single.boot_area(source, True)
        source[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "RC5-P25"):
            single.boot_area(source, False)

    def test_only_partition_extent_and_end_chs_change(self):
        prefix = usb.rescue_prefix(self.prefix, single.LAYOUT.sectors)
        self.assertEqual(prefix[:451], self.prefix[:451])
        self.assertEqual(prefix[462:], self.prefix[462:])
        self.assertEqual(struct.unpack_from("<B3xB3xII", prefix, 446), (128, 14, 131072, 1966080))

    def test_directory_has_one_visible_vfat_file(self):
        usb.verify_fat16(memoryview(self.disk), self.files, single.LAYOUT)
        # Derive locations from the serialized BPB, independent of the builder.
        sector, spc, reserved, fats, entries = struct.unpack_from("<HBHBH", self.disk, 11)
        fat_size = struct.unpack_from("<H", self.disk, 22)[0]
        start = (reserved + fats * fat_size) * sector
        root = self.disk[start:start + entries * 32]
        self.assertEqual([root[p] for p in (11, 43, 75, 107)], [8, 15, 32, 22])
        name = (root[33:43] + root[46:58] + root[60:64]).decode("utf-16le").split("\0")[0]
        self.assertEqual(name, "KernAid.exe")
        self.assertEqual(root[64:75], b"KERNAID EXE")
        self.assertEqual(root[96:107], b"EFI        ")
        self.assertFalse(any(root[128:]))
        data = start + len(root)
        cluster_size = sector * spc
        cluster = struct.unpack_from("<H", root, 90)[0]
        size = struct.unpack_from("<I", root, 92)[0]
        self.assertEqual(size, len(self.files[name]))
        pos = data + (cluster - 2) * cluster_size
        self.assertEqual(memoryview(self.disk)[pos:pos + size], self.files[name])

    def test_corruption_or_extra_entry_rejected(self):
        root, data = 481 * 512, 513 * 512
        for at in (512 + 4, root + 45, root + 107, root + 128, data + (70 << 20),
                   data + (30000 - 2) * 16384, data + (30002 - 2) * 16384):
            with self.subTest(offset=at):
                self.disk[at] ^= 1
                try:
                    with self.assertRaises(ValueError):
                        usb.verify_fat16(memoryview(self.disk), self.files, single.LAYOUT)
                finally:
                    self.disk[at] ^= 1


class TrialTests(unittest.TestCase):
    def test_guest_may_extend_but_may_not_change_the_original_files(self):
        if IMAGE is None:
            self.skipTest("pass the new keyless .img via --image")
        image = usb.ordinary(IMAGE)
        self.assertNotIn("PRIVATE", image.name.upper())
        self.assertEqual(image.stat().st_size, 1 << 30)
        # ACCESS_COPY keeps every change in memory. Open the master read-only.
        with image.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as source, \
                mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_COPY) as result:
            base = 64 << 20
            root = base + 481 * 512
            data = root + 512 * 32
            length = struct.unpack_from("<I", source, root + 92)[0]
            # RC18 reserves two more hidden extents and moved the EFI root
            # entry. The old scratch cluster 50000 now belongs to the GPU.
            rc18 = source[root+256:root+268] == b"WIFI18  BIN\x07"
            pin = single.LAUNCHER_SHA256[False]
            free = 50000
            if rc18:
                self.assertEqual(usb.sha(memoryview(source)), "e8c569404e55f2e5801b9e9a8f17d83b6f984033e84440b0855bcca5bc788314")
                pin = "a53dff1239bdc68125376fd12a439741078fc9125ada90b0e26985ae3e37697f"
                free = 60000
            self.assertEqual(usb.sha(memoryview(source)[data:data + length]), pin)
            count = trial_disk.check_fat(source, source)
            self.assertGreater(count, 10000)
            # RC5 ends at the EFI directory. RC6 also embeds a read-only,
            # hidden system file for Linux. It must not be a free slot.
            protected = []
            if source[root + 107] == 15:
                self.assertEqual(source[root+128:root+140], b"RESCUE6 BIN\x07")
                cluster, size = struct.unpack_from("<HI", source, root + 154)
                self.assertEqual(cluster, 2 + (length + 16383) // 16384)
                start = data + (cluster - 2) * 16384
                self.assertEqual(source[start:start + 12], b"KA-RC6-TOOLS")
                self.assertGreater(size, 128 << 20)
                self.assertLessEqual(start + size, data + (30000 - 2) * 16384)
                protected = [root + 139, start, start + size - 1]
                efi = root + 160
                if rc18:
                    for label, first in ((b"GPU17   BIN\x07", 32768), (b"WIFI18  BIN\x07", 57600)):
                        row = efi + 32
                        self.assertEqual(source[row:row+12], label)
                        cluster, size = struct.unpack_from("<HI", source, row + 26)
                        self.assertEqual(cluster, first)
                        start = data + (first - 2) * 16384
                        protected.extend((row + 11, start, start + size - 1))
                        efi += 64
                self.assertEqual(source[efi:efi + 12], b"EFI        \x16")
                protected.append(efi + 11)
                slot = efi + 32
            else:
                self.assertEqual(source[root + 96:root + 108], b"EFI        \x16")
                slot = root + 4 * 32
            self.assertFalse(any(source[slot:data]))
            # A guest can add a small file in an unallocated cluster.
            self.assertEqual(source[slot], 0)
            result[slot:slot + 32] = usb.short_entry(b"NEW     TXT", 32, free, 1)
            result[data + (free - 2) * 16384] = 65
            for fat in (base + 512, base + 241 * 512):
                self.assertEqual(struct.unpack_from("<H", source, fat + 2 * free)[0], 0)
                struct.pack_into("<H", result, fat + 2 * free, 65535)
            self.assertEqual(trial_disk.check_fat(source, result), count)
            for at in (0, base + 11, base + 516, root + 64, root + 107, data + length - 1,
                       data + (30000 - 2) * 16384, data + 30000 * 16384, *protected):
                with self.subTest(offset=at):
                    result[at] ^= 1
                    try:
                        with self.assertRaises(ValueError):
                            trial_disk.check_fat(source, result)
                    finally:
                        result[at] ^= 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--image", type=Path)
    args, rest = parser.parse_known_args()
    BASE = args.base
    IMAGE = args.image
    unittest.main(argv=[sys.argv[0], *rest])
