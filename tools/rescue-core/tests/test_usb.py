"""Read-only input checks and disposable disk-image fixtures for usb.py.

Run with a verified Windows package and a local scratch directory:
    python -B tools/rescue-core/tests/test_usb.py --iso <RC4.iso> --windows <P19> --work <scratch>
For newer builds supply --iso-sha256 and --windows-sha256 from the release receipts.
No physical device, private edition or provider profile is used.
"""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import struct
import tempfile
import unittest


CORE = Path(__file__).resolve().parents[1]
ISO = CORE.parents[1] / "target/core/KernAid-Rescue-AI-0.1.0-rc.4-amd64.iso"
SPEC = importlib.util.spec_from_file_location("kernaid_usb", CORE / "usb.py")
usb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(usb)
WINDOWS = WORK = None
ISO_DIGEST = usb.KNOWN_ISOS[False]
WINDOWS_DIGEST = usb.P19_MANIFEST


def build_checked_image(destination):
    return usb.build(ISO, WINDOWS, destination, iso_sha256=ISO_DIGEST, windows_sha256=WINDOWS_DIGEST)


class SourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ISO.is_file():
            raise unittest.SkipTest("needs the keyless Rescue AI ISO")

    def test_pinned_public_edition(self):
        image = ISO.read_bytes()
        usb.verify_iso(image, ISO_DIGEST, None)
        with self.assertRaises(ValueError):
            usb.verify_iso(image, "0" * 64, None)

    def test_unknown_layout_rejected_even_with_matching_hash(self):
        image = bytearray(ISO.read_bytes())
        for at in (0, 446, 512, 264 * 512, 118783 * 512):
            image[at] ^= 1
            with self.subTest(offset=at), self.assertRaisesRegex(ValueError, "layout"):
                usb.verify_iso(image, hashlib.sha256(image).hexdigest(), None)
            image[at] ^= 1

    def test_initrd_must_be_one_bounded_member(self):
        image = bytearray(ISO.read_bytes())
        off, size = usb.INITRD
        image[off + size - 1] = 1
        with self.assertRaisesRegex(ValueError, "trailing payload"):
            usb.verify_iso(image, hashlib.sha256(image).hexdigest(), None)

    def test_only_the_locked_efi_payload_can_be_used(self):
        image = bytearray(ISO.read_bytes())
        payload = usb.extract_efi(image)
        self.assertEqual(set(payload), {"EFI/BOOT/BOOTX64.EFI", "EFI/BOOT/GRUBX64.EFI", "EFI/DEBIAN/GRUB.CFG"})
        for at in (0, 512, 13 * 512, 45 * 512 + 64, 45 * 512 + 4096):
            image[264 * 512 + at] ^= 1
            with self.subTest(offset=at), self.assertRaisesRegex(ValueError, "EFI"):
                usb.extract_efi(image)
            image[264 * 512 + at] ^= 1

    def test_private_flags_checked_before_any_input_access(self):
        with self.assertRaises(ValueError):
            usb.build(None, None, None, private_testing=True)
        with self.assertRaises(ValueError):
            usb.build(None, None, None, profile_file=object())


class ImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (WORK and WINDOWS and ISO.is_file()):
            raise unittest.SkipTest("supply --windows and --work to the dedicated USB test script")
        usb.ordinary(WORK, directory=True)
        package = usb.package(WINDOWS, WINDOWS_DIGEST)
        manifest = "".join(f"{usb.sha(package[n])}  {n}\n" for n in sorted(package))
        if usb.sha(manifest.encode("ascii")) != WINDOWS_DIGEST:
            raise ValueError("signed package manifest mismatch")
        cls.tmp = tempfile.TemporaryDirectory(prefix="usb-test-", dir=WORK)
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.scratch = Path(cls.tmp.name)
        cls.output = cls.scratch / "public.img"
        cls.digest = build_checked_image(cls.output)

    def test_deterministic_and_exclusive_output(self):
        alternate = self.scratch / "second.img"
        self.assertEqual(self.digest, build_checked_image(alternate))
        self.assertEqual(self.digest, hashlib.sha256(alternate.read_bytes()).hexdigest())
        with self.assertRaises(ValueError):
            build_checked_image(self.output)
        self.assertEqual(self.digest, hashlib.sha256(self.output.read_bytes()).hexdigest())

    def test_original_loader_efi_and_iso_survive(self):
        image = self.output.read_bytes()
        source = ISO.read_bytes()
        self.assertEqual(len(image), 128 << 20)
        self.assertEqual(image[:446], source[:446])
        self.assertEqual(image[510:512], b"\x55\xaa")
        self.assertEqual(struct.unpack_from("<B3xB3xII", image, 446), (0x80, 14, 131072, 131072))
        self.assertEqual(image[462:510], bytes(48))
        for lba in (1, 118783, len(image) // 512 - 1):
            self.assertNotEqual(image[lba * 512:lba * 512 + 8], b"EFI PART")
        for start, end in ((34, 118751), (118784, 131072)):
            self.assertTrue(memoryview(image)[start * 512:end * 512] ==
                            memoryview(source)[start * 512:end * 512])

    def test_bpb_and_windows_long_names_from_disk(self):
        # Parse independently of the builder's aliases, sizes and allocation logic.
        with self.output.open("rb") as stream:
            stream.seek(64 << 20)
            volume = stream.read()
        bps, spc, reserved, fats, entries, small, media, spf = struct.unpack_from("<HBHBHHBH", volume, 11)
        hidden, total = struct.unpack_from("<II", volume, 28)
        self.assertEqual((bps, fats, small, media, hidden, total), (512, 2, 0, 248, 131072, 131072))
        first_root = reserved + fats * spf
        first_data = first_root + (entries * 32 + bps - 1) // bps
        self.assertTrue(4085 <= (total - first_data) // spc < 65525)
        self.assertEqual(volume[510:512], b"\x55\xaa")
        fat = volume[reserved * bps:(reserved + spf) * bps]
        self.assertEqual(fat, volume[(reserved + spf) * bps:first_root * bps])
        found = set()
        directories = []
        text = ""
        for at in range(first_root * bps, first_data * bps, 32):
            row = volume[at:at + 32]
            if not row[0]:
                break
            if row[11] == 8:
                self.assertEqual(row[:11], b"KERNAID    ")
                continue
            if row[11] == 16:
                self.assertEqual(text, "")
                directories.append(row[:11])
                self.assertGreaterEqual(struct.unpack_from("<H", row, 26)[0], 30000)
                continue
            if row[11] == 15:
                text = (row[1:11] + row[14:26] + row[28:32]).decode("utf-16le") + text
                continue
            name, text = text.partition("\0")[0], ""
            self.assertIn(name, usb.WINDOWS)
            self.assertNotIn(name, found)
            found.add(name)
            cluster, length = struct.unpack_from("<HI", row, 26)
            data = bytearray()
            while cluster < 0xfff8:
                self.assertTrue(2 <= cluster and len(data) < length)
                offset = (first_data + (cluster - 2) * spc) * bps
                data.extend(volume[offset:offset + bps * spc])
                cluster = struct.unpack_from("<H", fat, 2 * cluster)[0]
            self.assertEqual(data[:length], (WINDOWS / name).read_bytes())
        self.assertEqual(found, set(usb.WINDOWS))
        self.assertEqual(directories, [b"EFI        "])

    def test_efi_files_from_fat12_match_fat16_tree(self):
        # Walk the volume directories and FAT chains independently. Compare
        # against the explicitly pinned input files at their original offsets.
        with self.output.open("rb") as stream:
            stream.seek(64 << 20)
            volume = stream.read()
        original = ISO.read_bytes()
        root = volume[257 * 512:289 * 512]
        rows = [root[n:n + 32] for n in range(0, len(root), 32) if root[n + 11] == 16]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][:11], b"EFI        ")
        found, used = {}, set()

        def walk(path, row, parent):
            self.assertLessEqual(path.count("/"), 2)
            first, size = struct.unpack_from("<HI", row, 26)
            cluster = first
            data = bytearray()
            while cluster < 0xfff8:
                self.assertTrue(30000 <= cluster < 32697)
                self.assertNotIn(cluster, used)
                used.add(cluster)
                off = 289 * 512 + (cluster - 2) * 2048
                data.extend(volume[off:off + 2048])
                cluster = struct.unpack_from("<H", volume, 512 + cluster * 2)[0]
            if row[11] == 32:
                self.assertNotIn(path, found)
                self.assertTrue(0 < size <= len(data))
                found[path] = bytes(data[:size])
                return
            self.assertEqual(row[11], 16)
            self.assertEqual((size, len(data)), (0, 2048))
            self.assertEqual(data[:11], b".          ")
            self.assertEqual(data[32:43], b"..         ")
            self.assertEqual(struct.unpack_from("<H", data, 26)[0], first)
            self.assertEqual(struct.unpack_from("<H", data, 58)[0], parent)
            for offset in range(64, len(data), 32):
                entry = data[offset:offset + 32]
                if not entry[0]:
                    break
                name = entry[:8].decode("ascii").rstrip()
                ext = entry[8:11].decode("ascii").rstrip()
                walk(path + "/" + name + ("." + ext if ext else ""), entry, first)

        walk("EFI", rows[0], 0)
        source = {
            "EFI/BOOT/BOOTX64.EFI": (4, 1036152),
            "EFI/BOOT/GRUBX64.EFI": (510, 2684352),
            "EFI/DEBIAN/GRUB.CFG": (1822, 101),
        }
        self.assertEqual(set(found), set(source))
        for path, (number, length) in source.items():
            begin = (264 + 45) * 512 + (number - 2) * 2048
            self.assertTrue(found[path] == original[begin:begin + length], path)

    def test_fat_corruption_is_detected(self):
        files = usb.package(WINDOWS, WINDOWS_DIGEST)
        with self.output.open("rb") as stream:
            stream.seek(64 << 20)
            volume = bytearray(stream.read())
        efi = usb.DATA * 512 + (30000 - 2) * 2048
        for at in (510, 516, usb.ROOT * 512 + 32 + 13, usb.DATA * 512 + 1,
                   efi + 64, efi + 4096, efi + 508 * 2048, efi + 1820 * 2048):
            volume[at] ^= 1
            with self.subTest(offset=at), self.assertRaises(ValueError):
                usb.verify_fat16(memoryview(volume), files)
            volume[at] ^= 1

    def test_wrong_package_and_edition_refused(self):
        folder = self.scratch / "candidate"
        folder.mkdir()
        for name in usb.WINDOWS:
            (folder / name).write_bytes((WINDOWS / name).read_bytes())
        with (folder / "PROVA.txt").open("ab") as stream:
            stream.write(b"additional bytes")
        with self.assertRaisesRegex(ValueError, "approved release manifest"):
            usb.package(folder, WINDOWS_DIGEST)
        (folder / "KernAid.exe.sha256").write_text("0" * 64 + "  KernAid.exe\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "checksum"):
            usb.package(folder, WINDOWS_DIGEST)
        (folder / "extra.txt").write_text("extra", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "six-file"):
            usb.package(folder, WINDOWS_DIGEST)
        wrong = self.scratch / "PRIVATE.img"
        with self.assertRaises(ValueError):
            build_checked_image(wrong)
        self.assertFalse(os.path.lexists(wrong))

    @unittest.skipUnless(os.name == "nt", "Authenticode needs the Windows build host")
    def test_signatures_and_timestamp(self):
        usb.verify_publisher(WINDOWS, usb.package(WINDOWS, WINDOWS_DIGEST))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=ISO, help="verified keyless ISO")
    parser.add_argument("--iso-sha256", default=ISO_DIGEST)
    parser.add_argument("--windows-sha256", default=WINDOWS_DIGEST)
    parser.add_argument("--windows", type=Path)
    parser.add_argument("--work", type=Path)
    options = parser.parse_args()
    ISO, WINDOWS, WORK = options.iso, options.windows, options.work
    ISO_DIGEST, WINDOWS_DIGEST = options.iso_sha256.lower(), options.windows_sha256.lower()
    if not ISO.is_file() or not (WINDOWS and WORK):
        parser.error("supply the keyless ISO, --windows and --work to run the full USB suite")
    unittest.main(argv=[__file__], verbosity=2)
