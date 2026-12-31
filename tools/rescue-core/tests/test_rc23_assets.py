"""Verify pinned asset selection with in-memory payloads. Never open an image."""
from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rc8
import rc14_media as media
import usb


ARGS = [value for flag in ("source", "cache", "launcher", "definitions", "binary", "out")
        for value in ("--" + flag, flag)]
RC22 = ["--assets-from-rc22", "rc22.img"]
RC23 = ["--assets-from-rc23", "rc23.img"]
RC19 = ["--assets-from-rc19", "rc19.img"]
PINS = {
    (23, True): "51836d24b93070e0a7f3310588ba894663383eb97cefd8df1cd8760e0ea03740",
    (23, False): "e9de34341a7c88ff4a355862af98f0adeb3042acebc4874016c1c5b33aeca855",
    (22, True): "bc3c1711ce83eba18b3c96f266a8d20d4c7db4f7e46effbd507b5fe2799a2473",
    (22, False): "2d36d169847c8b7f9a93ed8885a167add96cb1a34aaa5b070253ec582fa7bdf1",
    (19, True): "d984a909356d7fa9d18a101725d24e7df1f350666a35d1a88b6510b0f267aa61",
    (19, False): "c90a7b20966dc3af6e0a4d6c0108f2eed9467f77cd32770be661acc37f38c17a",
}


class AssetChoice(unittest.TestCase):
    def test_release_scope_and_legacy_paths(self):
        self.assertEqual(rc8.arguments(23, ARGS + RC22).assets_from_rc22, Path("rc22.img"))
        rebuild = rc8.arguments(23, ARGS + RC23)
        self.assertEqual((rebuild.asset_source, rebuild.assets_from_rc23), (23, Path("rc23.img")))
        for release in range(8, 24):
            ordinary = rc8.arguments(release, ARGS)
            self.assertIsNone(ordinary.assets_from_rc19)
            self.assertIsNone(ordinary.assets_from_rc22)
            self.assertIsNone(ordinary.assets_from_rc23)
            self.assertIsNone(ordinary.asset_source)
            if release < 23:
                with self.assertRaises(ValueError):
                    rc8.arguments(release, ARGS + RC22)
                with self.assertRaises(ValueError):
                    rc8.arguments(release, ARGS + RC23)
            if release < 20:
                with self.assertRaises(ValueError):
                    rc8.arguments(release, ARGS + RC19)
            else:
                self.assertEqual(rc8.arguments(release, ARGS + RC19).assets_from_rc19, Path("rc19.img"))

    def test_rejects_mixed_inputs_before_reading_any_source(self):
        for pair in (RC19 + RC22, RC19 + RC23, RC22 + RC23):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                rc8.arguments(23, ARGS + pair)
        for source in (RC19, RC22, RC23):
            for other in (["--win10-iso", "boot.iso", "--win10-index", "1"],
                          ["--win10-index", "1"], ["--win10-esd", "install.esd"]):
                with self.subTest(source=source, other=other), self.assertRaises(ValueError):
                    rc8.arguments(23, ARGS + source + other)

    def test_real_scanner_rejects_untrusted_bytes_before_extraction(self):
        with patch.object(usb, "read_file", return_value=b"invalid"), patch.object(media, "initrd") as unpack:
            for private in (False, True):
                with self.assertRaisesRegex(ValueError, "SHA256 or length"):
                    rc8.pinned_rc22_assets(Path("source.img"), private, {}, {})
                with self.assertRaisesRegex(ValueError, "SHA256 or length"):
                    rc8.pinned_rc23_assets(Path("source.img"), private, {}, {})
            unpack.assert_not_called()


class AssetTransfer(unittest.TestCase):
    def prepare(self, version=22, private=False, boot_count=None):
        # Keep the actual byte slicing and every secondary SHA-256 check.
        # Replace only the full-image audit, the archive decoder and layout.
        self.version, self.private = version, private
        self.pin = PINS[version, private]
        self.modules = {
            "rc17_payload": SimpleNamespace(INDEX="etc/gpu.json", OFFSET=1024),
            "rc18_payload": SimpleNamespace(INDEX="etc/wifi.json", OFFSET=1536),
        }
        count = (11 if private else 0) if boot_count is None else boot_count
        self.boot = {f"run/rescue/boot/{i}": f"entry {i}".encode() for i in range(count)}
        pack = {"run/rescue/db/old": b"skip", **self.boot}
        payload = bytes(512) + b"".join(pack.values())
        index = [[k, len(v), usb.sha(v)] for k, v in pack.items()]
        self.image = bytearray(2560)
        self.image[512:512 + len(payload)] = payload
        self.report = dict(private=private, sha256=self.pin, linux=dict(sha256=usb.sha(payload)))
        self.files = {media.SO: b"so", media.TAG: b"archive"}
        self.files.update({media.DOC + k: k.encode() for k in
                           ("BUILD.txt", "README.md", "COPYING", "config.h", "sources.json")})
        for section, tool in zip(("gpu", "wifi"), self.modules.values()):
            at = 512 + tool.OFFSET
            data = section.encode()
            self.image[at:at + len(data)] = data
            self.report[section] = dict(bytes=len(data), sha256=usb.sha(data))
            self.files[tool.INDEX] = data + b"-index"
        self.staged = {**self.files, media.INDEX: json.dumps([0, index]).encode(),
                       media.CORE: b"old-program", "init": b"old-init", "etc/other": b"unrelated"}

    def transfer(self, files, windows):
        source = Path("asset.img")
        read = {19: rc8.pinned_rc19_assets, 22: rc8.pinned_rc22_assets, 23: rc8.pinned_rc23_assets}[self.version]
        with patch.dict(sys.modules, self.modules), patch.object(usb, "ISO_SIZE", 512), \
                patch.object(usb, "read_file", return_value=bytes(self.image)) as raw, \
                patch.object(media, "scan", return_value=self.report) as audit, \
                patch.object(media, "initrd", return_value=self.staged) as unpack:
            refs = read(source, self.private, files, windows)
            flags = {f"rc{self.version}": True}
            raw.assert_called_once_with(source, 1 << 30)
            audit.assert_called_once_with(memoryview(self.image), self.pin, self.private, **flags)
            unpack.assert_called_once_with(memoryview(self.image), self.private, **flags)
            return refs

    def test_transfers_only_the_allowlist_in_fat_order(self):
        for version, private in PINS:
            with self.subTest(version=version, private=private):
                self.prepare(version, private)
                files, windows = {media.CORE: b"new"}, {"KernAid.exe": b"current"}
                self.assertEqual(self.transfer(files, windows), self.boot)
                self.assertEqual(files, {media.CORE: b"new", **self.files})
                self.assertEqual(list(windows.items()), [("KernAid.exe", b"current"),
                                                         (usb.GPU_TOOLS, b"gpu"), (usb.WIFI_TOOLS, b"wifi")])

    def test_no_cross_edition_copy_or_partial_staging(self):
        for version, private in PINS:
            for fault in ("pin", "edition", "refs", "gpu", "wifi", "linux", "boot"):
                with self.subTest(version=version, private=private, fault=fault):
                    self.prepare(version, private, boot_count=(0 if private else 11) if fault == "refs" else None)
                    if fault == "pin":
                        self.report["sha256"] = PINS[version, not private]
                    elif fault == "edition":
                        self.report["private"] = not private
                    elif fault == "boot":
                        self.image[1024 + (4 if private else 0)] ^= 1
                    elif fault != "refs":
                        self.report[fault]["sha256"] = "0" * 64
                    files, windows = {}, {}
                    with self.assertRaises(ValueError):
                        self.transfer(files, windows)
                    self.assertEqual((files, windows), ({}, {}))

    def test_self_rebuild_rejects_a_prior_release_even_in_the_same_edition(self):
        for private in (False, True):
            self.prepare(23, private)
            self.report["sha256"] = PINS[22, private]
            with self.assertRaisesRegex(ValueError, "unexpected asset source"):
                self.transfer({}, {})

    def test_does_not_replace_preexisting_assets(self):
        self.prepare()
        for files, windows in (({media.SO: b"existing"}, {}), ({}, {usb.WIFI_TOOLS: b"existing"})):
            before = files.copy(), windows.copy()
            with self.assertRaisesRegex(ValueError, "duplicate"):
                self.transfer(files, windows)
            self.assertEqual((files, windows), before)


if __name__ == "__main__":
    unittest.main()
