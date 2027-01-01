"""Verify fixed lab selection and receipt isolation without opening lab files."""
import argparse
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rc20_bench as bench
import rescue_paths as paths


class BenchSelection(unittest.TestCase):
    def test_relocated_bench_keeps_its_receipt_identity(self):
        self.assertEqual(paths.LINUX, Path("D:/ailab/TestData/KernAid/Linux"))
        self.assertEqual(paths.WINPE, Path("D:/ailab/TestData/KernAid/WinPE"))
        self.assertEqual(bench.RC23, Path("D:/ailab/TestData/KernAid/Laboratorio"))
        historical = {"bench": "KernAid-RC23-Lab", "build": "R2", "usb_sha256": bench.RC23_BUILDS["R2"]}
        bench.check_receipt(bench.RC23, "R2", historical)
        with self.assertRaises(ValueError):
            bench.check_receipt(bench.RC23, "R2", dict(historical, bench=bench.RC23.name))
        with self.assertRaises(ValueError):
            bench.check_receipt(Path("D:/ailab/KernAid-RC23-Lab"), "R2", historical)

    def test_current_media_audit_requires_only_the_published_root(self):
        import rc23_media as media
        root = Path("D:/ailab/KernAid/Chiavetta")
        self.assertEqual(bench.RC23_PRIVATE, root / "Laboratorio-PRIVATO" / media.PRIVATE)
        for folder in (root, bench.RC23, Path("D:/ailab/KernAid-RC23"), root / "other"):
            argv = ["rc23_media.py", "--final", str(folder), "--private-sha256", "a" * 64,
                    "--keyless-sha256", "b" * 64]
            with self.subTest(folder=folder), patch.object(sys, "argv", argv), \
                    patch.object(media.rc14_media.usb, "ordinary", return_value=folder), \
                    patch.object(media, "audit", return_value={"wof": {}}) as check, redirect_stdout(StringIO()):
                if folder != root:
                    with self.assertRaises(ValueError):
                        media.main()
                    check.assert_not_called()
                    continue
                media.main()
                self.assertEqual(check.call_count, 2)
                self.assertEqual(check.call_args_list[0].args,
                                 (bench.RC23_PRIVATE, "a" * 64, True, root / "Documentazione/Prove"))
                self.assertEqual(check.call_args_list[1].args, (root / "Senza-chiave" / media.KEYLESS, "b" * 64, False))

    @unittest.skipUnless(os.name == "nt", "detached Windows readers")
    def test_geometry_pins_the_nested_disk(self):
        import rc20_trial as trial
        disk = bench.RC23 / "Work.vhdx"
        with patch.object(trial, "LAB", bench.RC23), patch.object(trial, "DISK", disk), \
                patch.object(trial, "check_regular") as regular, patch.object(trial.subprocess, "run") as query:
            query.return_value.returncode = 0
            query.return_value.stdout = b"33554432,512"
            trial.geometry()
            regular.assert_called_once_with(disk)
            self.assertIn(r"$path='D:\ailab\TestData\KernAid\Laboratorio\Work.vhdx'", query.call_args.args[0][-1])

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

    def test_rc24_separate_installation_requires_published_rc23_r2(self):
        lab = bench.RC24
        self.assertEqual(lab, Path("D:/ailab/TestData/KernAid/Banco"))
        row = dict(bench="KernAid-RC24-Lab", build="R2", usb_sha256=bench.RC23_BUILDS["R2"])
        bench.check_receipt(lab, "R2", row)
        self.assertEqual(bench.check_build(lab, "R2", row["usb_sha256"]), bench.RC23_PRIVATE.name)
        for build, pin in (("R1", bench.RC23_BUILDS["R1"]), ("R2", bench.RC23_BUILDS["R1"]),
                           ("R2", "0" * 64), ("O4", bench.O4_SHA256)):
            with self.subTest(build=build), self.assertRaises(ValueError):
                bench.check_build(lab, build, pin)
        for other in (bench.RC23, bench.RC22, bench.RC21, lab / "other"):
            with self.assertRaises(ValueError):
                bench.check_receipt(other, "R2", row)
        with self.assertRaises(ValueError):
            bench.check_receipt(lab, "R2", dict(row, **bench.identity(bench.RC23)))

    @unittest.skipUnless(os.name == "nt", "detached Windows readers")
    def test_rc24_is_explicit_and_never_uses_sector_cuts(self):
        import rc20_trial as trial
        argv = ["rc20_trial.py", "--rc24-lab", "--build", "R2", "--sha256", bench.RC23_BUILDS["R2"],
                "--disk-sha256", "a" * 64, "--step", "apply"]
        with patch.object(trial, "LAB", trial.LAB), patch.object(trial, "DISK", trial.DISK), \
                patch.object(trial.storage, "LAB", trial.storage.LAB), patch.object(sys, "argv", argv), \
                patch.object(trial, "check_regular") as regular, patch.object(trial.subprocess, "run") as query:
            with patch.object(trial, "run") as exercise:
                trial.main()
                exercise.assert_called_once()
                with patch.object(sys, "argv", argv + ["--rc23-lab"]), self.assertRaises(ValueError):
                    trial.main()
            self.assertEqual(trial.LAB, bench.RC24)
            self.assertEqual(trial.storage.LAB, bench.RC24)
            self.assertEqual(trial.DISK, bench.RC24 / "Work.vhdx")
            for args in (dict(cut=1), dict(cut_sector=1), dict(prefix=3), dict(recover_from=["R2-apply-1"]),
                         dict(pending_write=True)):
                with self.subTest(args=args), self.assertRaises(ValueError):
                    trial.run("R2", bench.RC23_BUILDS["R2"], "a" * 64, "undo", 1, **args)
            regular.assert_not_called()
            query.return_value.returncode = 0
            query.return_value.stdout = b"33554432,512"
            trial.geometry()
            regular.assert_called_once_with(trial.DISK)
            self.assertIn(r"$path='D:\ailab\TestData\KernAid\Banco\Work.vhdx'", query.call_args.args[0][-1])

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
