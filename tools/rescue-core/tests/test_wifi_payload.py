"""Offline RC18 package verification. Supply --cache for the pinned Debian archive."""
import argparse
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rc18_payload as payload
import rc18_wifi as wifi
import usb

CACHE = None


class WirelessPayloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if CACHE is None:
            raise unittest.SkipTest("requires RC6 cache and RC18 extra Debian packages")
        wifi.verify_index(CACHE)
        files, windows = {}, {}
        payload.add(files, windows, CACHE)
        cls.index = files[payload.INDEX]
        cls.pack = windows[usb.WIFI_TOOLS]
        cls.offset, cls.entries = json.loads(cls.index)

    def test_exact_client(self):
        actual = payload.audit(self.index, memoryview(self.pack), self.offset)
        self.assertEqual(actual["files"], 39)
        self.assertEqual(actual["sha256"], "7352c52f302940b2fed9dd5b86f5f8c0f62ccf99fb80e5c4cfd25d115a18db32")
        self.assertEqual(self.offset, 943948288)
        self.assertFalse(any("hostapd" in element[0] for element in self.entries))

    def test_per_file_mutations(self):
        buf = bytearray(self.pack)
        pos = 512
        for n, (path, length, pin) in enumerate(self.entries):
            with self.subTest(member=path):
                buf[pos] ^= 1
                with self.assertRaises(ValueError):
                    payload.audit(self.index, memoryview(buf), self.offset)
                buf[pos] ^= 1
                pos += length
                for new in ([], [["../" + path, length, pin]], [[path, length + 1, pin]], [[path, length, "0"*64]]):
                    with self.assertRaises(ValueError):
                        wifi.audit(self.entries[:n] + new + self.entries[n+1:])
        self.assertEqual(pos, len(buf))

    def test_framing(self):
        for buf, at in ((b"x" + self.pack[1:], self.offset), (self.pack + b"x", self.offset),
                        (self.pack[:-1], self.offset), (self.pack, self.offset + 512)):
            with self.assertRaises(ValueError):
                payload.audit(self.index, memoryview(buf), at)
        for entries in (self.entries[::-1], self.entries + self.entries[:1]):
            with self.assertRaises(ValueError):
                wifi.audit(entries)

    def test_ap_and_duplicate_rejected(self):
        files = {}
        wifi.add(files, CACHE)
        with self.assertRaises(ValueError):
            wifi.add(files, CACHE)
        wifi.lab_ap(files, CACHE)
        with self.assertRaises(ValueError):
            wifi.audit(wifi._manifest(files))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--cache", type=Path, required=True)
    opts, rest = cli.parse_known_args()
    CACHE = opts.cache
    unittest.main(argv=[sys.argv[0], *rest])
