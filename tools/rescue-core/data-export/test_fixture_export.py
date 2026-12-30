"""Synthetic archives only. The optional disk round trip is confined to the lab tmp."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest import TestCase, main, mock, skipUnless
from uuid import uuid4
import json
import os
import stat
import tarfile

import fixture_export as lab


ROOT = Path(r"D:\ailab\KernAid-RC12-Lab\tmp")
PDF = "Users/Fixture/Documents/guide.PDF"
PHOTO = "Users/Fixture/Pictures/ALBUM/scatto.jpg"
DATA = b"%PDF-1.6 synthetic\n" + bytes(range(256)) * 521
PIC = b"synthetic-photo"
RECORDS = [
    (PDF, DATA),
    (PHOTO, PIC),
    ("Users/Other/Desktop/empty.pdf", b""),
    ("Users/Fixture/Documents/memo.docx", b"other category"),
    ("Users/Fixture/AppData/outside.pdf", b"excluded"),
    ("Users/Fixture/OneDrive/cloud.pdf", b"excluded"),
    ("Users/Default/Documents/sample.pdf", b"excluded"),
    ("Users/Fixture/Documents/.hidden.pdf", b"excluded"),
    ("Windows/Temp/outside.pdf", b"excluded"),
]


def fixture(entries):
    with BytesIO() as raw:
        with tarfile.open(fileobj=raw, mode="w:", format=tarfile.USTAR_FORMAT) as pack:
            for name, value in entries:
                member = tarfile.TarInfo(name)
                if type(value) is bytes:
                    member.size = len(value)
                    pack.addfile(member, BytesIO(value))
                else:
                    member.type, member.linkname = value
                    pack.addfile(member)
        return lab.Image(uuid4(), raw.getvalue())


def corrupted(image, pattern):
    at = image.payload.index(pattern)
    blob = bytearray(image.payload)
    blob[at] ^= 1
    return replace(image, payload=bytes(blob))


class Exports(TestCase):
    def setUp(self):
        self.src = fixture(RECORDS)
        self.dst = lab.Image.blank()
        self.original = self.src.payload, self.dst.payload

    def tearDown(self):
        self.assertEqual(self.original, (self.src.payload, self.dst.payload))

    def trial(self):
        return lab.Trial(self.src, self.dst, ("foto", "pdf"))

    def check_archive(self, plan, candidate, receipt):
        self.assertEqual(receipt.files, 3)
        self.assertEqual(receipt.logical_bytes, len(DATA) + len(PIC))
        self.assertEqual(receipt.image_sha256, sha256(candidate.payload).hexdigest())
        self.assertEqual(plan.required, len(candidate.payload))
        self.assertEqual(lab.verify(plan, candidate), receipt)
        expected = dict(RECORDS[:3])
        # Independent reader and hashes. Do not extract anything to the filesystem.
        with tarfile.open(fileobj=BytesIO(candidate.payload), mode="r:") as archive:
            self.assertEqual(sorted(archive.getnames()), sorted([*expected, lab.MANIFEST]))
            manifest = json.loads(archive.extractfile(lab.MANIFEST).read())
            self.assertEqual(manifest["schema"], "kernaid.synthetic-export.v1")
            self.assertEqual(len(manifest["files"]), 3)
            for record in manifest["files"]:
                payload = archive.extractfile(record["name"]).read()
                self.assertEqual(payload, expected[record["name"]])
                self.assertEqual(record["bytes"], len(payload))
                self.assertEqual(record["sha256"], sha256(payload).hexdigest())

    def test_hashes_from_actual_copied_content_and_exact_rollback(self):
        tx = self.trial()
        plan = tx.review
        self.assertEqual(plan.excluded, 6)
        self.assertNotIn("Fixture", repr(plan))
        self.assertEqual(plan.source_sha256, sha256(self.src.payload).hexdigest())
        out, receipt = tx.apply(plan, self.src, self.dst)
        self.assertEqual(tx.state, "verified")
        self.check_archive(plan, out, receipt)
        with self.assertRaisesRegex(lab.Stop, "spent"):
            tx.apply(plan, self.src, self.dst)
        self.assertEqual(tx.rollback(out), self.dst)
        self.assertEqual(tx.state, "rolled-back")
        with self.assertRaisesRegex(lab.Stop, "not-owned"):
            tx.rollback(out)

    def test_all_supported_categories(self):
        categories = ("pdf", "foto", "video", "documenti", "audio", "archivi", "posta")
        ext = ("pdf", "heic", "mov", "xlsx", "mp3", "zip", "pst")
        src = fixture([(f"Users/X/Downloads/a.{e}", e.encode()) for e in ext])
        for kind, suffix in zip(categories, ext):
            with self.subTest(kind=kind):
                tx = lab.Trial(src, self.dst, (kind,))
                candidate, receipt = tx.apply(tx.review, src, self.dst)
                self.assertEqual(receipt.files, 1)
                self.assertEqual(tx.review.selected[0].digest, sha256(suffix.encode()).hexdigest())
                self.assertEqual(lab.verify(tx.review, candidate), receipt)

    def test_bad_or_empty_scope(self):
        for scope in [(), ("pdf", "pdf"), ("all",), ("*.pdf",), ["pdf"], ("posta",)]:
            with self.subTest(scope=scope), self.assertRaises(lab.Stop):
                lab.Trial(self.src, self.dst, scope)

    def test_collisions_including_existing_empty_file_and_parent_alias(self):
        for other in (PDF, PDF.upper(), "Users/fixture/Documents/different.PDF",
                      "Users/Fixture/Documents", PDF + "/file.pdf"):
            with self.subTest(other=other), self.assertRaisesRegex(lab.Stop, "collision"):
                lab.Trial(fixture([(PDF, b""), (other, b"")]), self.dst, ("pdf",))
        for name in (PDF, "keep.txt"):
            dst = fixture([(name, b"old")])
            with self.assertRaisesRegex(lab.Stop, "destination-occupied"):
                lab.Trial(self.src, dst, ("pdf",))

    def test_never_follows_links_or_special_members_even_outside_selection(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
            entry = ("Users/Fixture/Downloads/redirect", (kind, "other" if kind != tarfile.FIFOTYPE else ""))
            with self.subTest(kind=kind), self.assertRaisesRegex(lab.Stop, "link-or-special"):
                lab.Trial(fixture([*RECORDS, entry]), self.dst, ("pdf",))
        dst = fixture([("Users", (tarfile.SYMTYPE, "outside"))])
        with self.assertRaisesRegex(lab.Stop, "link-or-special"):
            lab.Trial(self.src, dst, ("pdf",))

    def test_no_traversal_alias_ads_or_devices(self):
        for name in ("../escape", "/absolute", "C:/file", "a//b", "a/../b", "a/./b", "file ",
                     "file.", "a\\b", "a\nb", "nul.pdf", "com1.txt", "a.txt:stream", "Ａ.pdf",
                     "e\u0301.txt", "hide\u202eexe.pdf"):
            with self.subTest(name=name), self.assertRaisesRegex(lab.Stop, "unsafe-name"):
                lab.Trial(fixture([*RECORDS, (name, b"")]), self.dst, ("pdf",))

    def test_capacity_includes_headers_padding_and_manifest(self):
        required = self.trial().review.required
        with self.assertRaisesRegex(lab.Stop, "no-space"):
            lab.Trial(self.src, lab.Image.blank(required - 1), ("pdf", "foto"))
        dst = lab.Image.blank(required)
        tx = lab.Trial(self.src, dst, ("pdf", "foto"))
        result, receipt = tx.apply(tx.review, self.src, dst)
        self.check_archive(tx.review, result, receipt)

    def test_enospc_during_copy_does_not_publish_a_partial_result(self):
        tx = self.trial()
        write = lab._write
        offsets = []

        def loss(stage, data, capacity):
            self.assertEqual(tx.state, "pending")
            offsets.append(stage.tell())
            write(stage, data, 70_000)

        with mock.patch.object(lab, "_write", side_effect=loss):
            with self.assertRaisesRegex(lab.Stop, "no-space"):
                tx.apply(tx.review, self.src, self.dst)
        self.assertGreater(max(offsets), 65_536)
        self.assertEqual(tx.state, "aborted")
        with self.assertRaisesRegex(lab.Stop, "spent"):
            tx.apply(tx.review, self.src, self.dst)

    def test_changed_media_or_unrelated_plan_consume_the_attempt(self):
        with self.assertRaisesRegex(lab.Stop, "wrong-parent"):
            lab.Trial(self.src, replace(self.dst, parent=self.src.parent), ("pdf",))
        for source, target in (
            (corrupted(self.src, DATA), self.dst),
            (replace(self.src, parent=uuid4()), self.dst),
            (self.src, lab.Image.blank()),
            (self.src, replace(self.dst, capacity=lab.MAX_IMAGE - 1)),
            (self.src, replace(self.dst, payload=fixture([("other", b"x")]).payload)),
        ):
            tx = self.trial()
            with self.assertRaisesRegex(lab.Stop, "changed"):
                tx.apply(tx.review, source, target)
            self.assertEqual(tx.state, "aborted")
        tx = self.trial()
        with self.assertRaisesRegex(lab.Stop, "changed"):
            tx.apply(self.trial().review, self.src, self.dst)
        with self.assertRaisesRegex(lab.Stop, "spent"):
            tx.apply(tx.review, self.src, self.dst)

    def test_damage_before_validation_never_becomes_a_receipt(self):
        original = lab._stage
        for pattern, reason in [(DATA, "digest-mismatch"), (b"kernaid.synthetic", "manifest-mismatch")]:
            tx = self.trial()

            def damage(plan, source):
                return corrupted(original(plan, source), pattern)

            with mock.patch.object(lab, "_stage", side_effect=damage):
                with self.assertRaisesRegex(lab.Stop, reason):
                    tx.apply(tx.review, self.src, self.dst)
            self.assertEqual(tx.state, "aborted")
            with self.assertRaisesRegex(lab.Stop, "not-owned"):
                tx.rollback(self.dst)

    def test_third_state_prevents_rollback(self):
        tx = self.trial()
        result, _ = tx.apply(tx.review, self.src, self.dst)
        for other in (corrupted(result, DATA), replace(result, parent=uuid4())):
            with self.assertRaises(lab.Stop):
                tx.rollback(other)
            self.assertEqual(tx.state, "verified")

    def test_interrupt_discards_staging_and_no_retry_uses_the_previous_approval(self):
        tx = self.trial()
        write = lab._write

        def interrupt(stage, data, capacity):
            if stage.tell() > lab.BLOCK:
                raise InterruptedError()
            write(stage, data, capacity)

        with mock.patch.object(lab, "_write", side_effect=interrupt):
            with self.assertRaisesRegex(lab.Stop, "write-failed"):
                tx.apply(tx.review, self.src, self.dst)
        self.assertEqual(tx.state, "aborted")
        with self.assertRaisesRegex(lab.Stop, "spent"):
            tx.apply(tx.review, self.src, self.dst)

    def test_only_one_attempt_can_consume_the_same_review(self):
        tx = self.trial()
        sync = Barrier(2, timeout=5)

        def attempt(_):
            sync.wait()
            try:
                tx.apply(tx.review, self.src, self.dst)
                return "verified"
            except lab.Stop as reason:
                return str(reason)

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(attempt, range(2)), ["spent", "verified"])

    def test_invalid_images_stop_before_copy(self):
        for payload in (self.src.payload[:lab.RECORD], self.src.payload + bytes(lab.RECORD),
                        self.src.payload[:-1] + b"X", b"?" + self.src.payload[1:]):
            with self.assertRaises(lab.Stop):
                lab.Trial(replace(self.src, payload=payload), self.dst, ("pdf",))

    @skipUnless(os.name == "nt", "Disposable Windows directory required")
    def test_disk_round_trip_in_fixed_disposable_directory(self):
        for parent in (*reversed(ROOT.parents), ROOT):
            meta = parent.lstat()
            self.assertTrue(stat.S_ISDIR(meta.st_mode))
            self.assertFalse(meta.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
        with TemporaryDirectory(prefix="export-synthetic-", dir=ROOT) as folder:
            temp = Path(folder)
            self.assertEqual(temp.resolve(strict=True).parent, ROOT)
            self.assertFalse(temp.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)

            def persist(image, filename):
                path = temp / filename
                with path.open("xb") as stream:
                    self.assertEqual(stream.write(image.payload), len(image.payload))
                    stream.flush()
                    os.fsync(stream.fileno())
                return replace(image, payload=path.read_bytes())

            source = persist(self.src, "source.tar")
            target = persist(self.dst, "empty.tar")
            tx = lab.Trial(source, target, ("pdf", "foto"))
            result, receipt = tx.apply(tx.review, source, target)
            reread = persist(result, "verified.tar")
            self.check_archive(tx.review, reread, receipt)
            self.assertEqual(tx.rollback(reread).payload, (temp / "empty.tar").read_bytes())
            self.assertEqual(self.src.payload, (temp / "source.tar").read_bytes())


if __name__ == "__main__":
    main(verbosity=2)
