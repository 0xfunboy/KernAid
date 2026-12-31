"""Verify fixed lab selection and receipt isolation without opening lab files."""
import argparse
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rc20_bench as bench


class BenchSelection(unittest.TestCase):
    def test_cut_guest_only_accepts_exact_private_pairs(self):
        lab = bench.RC22
        pin = bench.RC22_BUILDS["R1"]
        self.assertEqual(bench.check_build(lab, "O4", bench.O4_SHA256), bench.RC21_IMAGE)
        self.assertEqual(bench.check_build(lab, "R1", pin), bench.RC22_IMAGE)
        for directory, label, sha in [(lab, "O4", pin), (lab, "R1", bench.O4_SHA256),
                                      (lab, "O3", bench.O3_SHA256), (lab, "R1key", pin),
                                      (bench.RC21, "R1", pin), (bench.RC20, "R1", pin)]:
            with self.subTest(directory=directory, label=label), self.assertRaises(ValueError):
                bench.check_build(directory, label, sha)
        for bad in (bench.O4_SHA256, bench.O3_SHA256, "0" * 64, "z" * 64):
            with patch.object(bench, "RC22_BUILDS", {"R1": bad}), self.assertRaises(ValueError):
                bench.check_build(lab, "R1", bad)
        for other in (bench.RC20, bench.RC21):
            with self.assertRaises(ValueError):
                bench.check_identity(lab, bench.identity(other))

    @unittest.skipUnless(os.name == "nt", "detached Windows readers")
    def test_controller_rejects_pending_cut_without_a_recovery_driver(self):
        import rc20_trial as trial
        for step, cut in (("apply", 3), ("apply", 4), ("undo", 1), ("undo", 2)):
            with self.subTest(step=step, cut=cut), patch.object(trial, "LAB", bench.RC22), \
                    self.assertRaisesRegex(ValueError, "pending recovery for network"):
                trial.run("R1", bench.RC22_BUILDS["R1"], "a" * 64, step, 1, cut=cut, pending_write=True)

    def test_explicit_opt_in(self):
        cli = argparse.ArgumentParser(allow_abbrev=False)
        bench.add_option(cli)
        self.assertFalse(cli.parse_args([]).rc21_lab)
        self.assertTrue(cli.parse_args(["--rc21-lab"]).rc21_lab)

    def test_fresh_guest_requires_published_image(self):
        self.assertEqual(bench.check_build(bench.RC21, "O3", bench.O3_SHA256),
                         "KernAid-USB-PRIVATE-RC20-P97-x64.img")
        for lab, build, pin in ((bench.RC21, "O2", bench.O3_SHA256),
                                (bench.RC21, "O3", "0" * 64),
                                (bench.RC21, "O4", "0" * 64),
                                (bench.RC21, "O4", bench.O3_SHA256),
                                (bench.RC20, "O4", bench.O4_SHA256),
                                (bench.RC21 / "elsewhere", "O3", bench.O3_SHA256)):
            with self.subTest(lab=lab, build=build, pin=pin), self.assertRaises(ValueError):
                bench.check_build(lab, build, pin)

    def test_o4_release_pin_and_receipt(self):
        lab = bench.RC21
        # Test validation before and after the independent release pin is set.
        for invalid in ("0" * 64, "z" * 64, "1" * 63, bench.O3_SHA256):
            with patch.object(bench, "O4_SHA256", invalid), self.assertRaises(ValueError):
                bench.check_build(lab, "O4", invalid)
        pin = "2" * 64
        with patch.object(bench, "O4_SHA256", pin):
            self.assertEqual(bench.check_build(lab, "O4", pin),
                             "KernAid-USB-PRIVATE-RC21-P97-x64.img")
            receipt = dict(bench.identity(lab), build="O4", usb_sha256=pin)
            bench.check_receipt(lab, "O4", receipt)
            for name, row in (("O3", receipt), ("O3", dict(receipt, build="O3")),
                              ("O4", dict(receipt, usb_sha256=bench.O3_SHA256))):
                with self.assertRaises(ValueError):
                    bench.check_receipt(lab, name, row)

    def test_receipt_domains(self):
        self.assertEqual(bench.identity(bench.RC20), {})
        for lab, other in ((bench.RC20, bench.RC21), (bench.RC21, bench.RC20)):
            bench.check_identity(lab, dict(bench.identity(lab), build="O3"))
            for receipt in (bench.identity(other), {"bench": None}, {"bench": "unknown"}, []):
                with self.subTest(lab=lab, receipt=receipt), self.assertRaises(ValueError):
                    bench.check_identity(lab, receipt)

    @unittest.skipUnless(os.name == "nt", "detached Windows readers")
    def test_readers_do_not_redirect_each_other(self):
        import rc20_readback as original
        fresh = original.load("rc20_evidence")
        domain = fresh.DOMAIN
        fresh.select_rc21()
        self.assertNotEqual(domain, fresh.DOMAIN)
        self.assertEqual(fresh.check.LAB, bench.RC21)
        self.assertEqual(fresh.PROOFS, bench.RC21 / "Prove")
        self.assertIs(fresh.reader, fresh.legacy.reader)
        self.assertIs(fresh.io, fresh.legacy.io)
        for reader, lab in ((original, bench.RC20), (fresh.capture, bench.RC21)):
            self.assertEqual(reader.LAB, lab)
            self.assertEqual(reader.io.LAB, lab)
            self.assertEqual(reader.reader.LAB, lab)
            self.assertEqual(reader.io.ALLOWED, ("Work.vhdx",))
        self.assertNotEqual(original.reader.BLOBS, fresh.reader.BLOBS)


if __name__ == "__main__":
    unittest.main()
