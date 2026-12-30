"""Run from the private lab after rc7_sources.py has staged its pinned inputs.

The live checks reopen the Windows 11 WIM, read the approved Windows 10
ESD component cache and verify Authenticode again. No test executes a
file from the media or claims a working Windows boot.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rc7_sources as src


def metadata(index, edition, arch="9"):
    return f"""<IMAGE INDEX="{index}"><WINDOWS><ARCH>{arch}</ARCH>
<EDITIONID>{edition}</EDITIONID><INSTALLATIONTYPE>Client</INSTALLATIONTYPE>
<PRODUCTTYPE>WinNT</PRODUCTTYPE><LANGUAGES><DEFAULT>it-IT</DEFAULT></LANGUAGES>
<VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>19045</BUILD><SPBUILD>3803</SPBUILD>
</VERSION></WINDOWS><NAME>Windows 10 {edition}</NAME></IMAGE>"""


class SourceSelection(unittest.TestCase):
    def setUp(self):
        self.profile = src.windows10("Win10_22H2_Italian_x64v1.iso", src.WIN10_IT_SHA256, 2)

    def test_only_exact_profile_and_basename(self):
        for name in ("../../Windows10.iso", "A:Windows10.iso", "CON.iso",
                     "Windows10.iso:data", "Windows10.esd", "USB\\Windows10.iso"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                src.windows10(name, src.WIN10_IT_SHA256, 1)
        for digest in ("0" * 64, src.ms.ISO_HASH, src.WIN10_IT_SHA256[:-1] + "a"):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                src.windows10("Windows10.iso", digest, 1)
        for index in (-1, 0, 65, True):
            with self.subTest(index=index), self.assertRaises(ValueError):
                src.windows10("Windows10.iso", src.WIN10_IT_SHA256, index)

    def test_multi_image_selects_the_requested_client_index(self):
        xml = "<WIM>" + metadata(1, "Home") + metadata(2, "Professional") + "</WIM>"
        profile = src.parse_metadata(xml.encode("utf-16"), 2, self.profile)
        self.assertEqual(profile["edition"], "Professional")
        self.assertEqual(profile["language"], "it-IT")
        self.assertEqual(profile["wim_index"], 2)
        for old, new in (('INDEX="2"', 'INDEX="1"'), ("<ARCH>9", "<ARCH>12"),
                         ("Client", "Server"), ("19045", "26100"), ("it-IT", "en-US"),
                         ("Windows 10", "Windows 11"), ("<WIM>", "<!DOCTYPE WIM><WIM>")):
            with self.subTest(field=old), self.assertRaises(ValueError):
                src.parse_metadata(xml.replace(old, new).encode("utf-16"), 2, self.profile)

    def test_exact_esd_profile_and_catalog(self):
        blob = (f"<MCT><File><FileName>{src.ESD_NAME}</FileName><Edition>Professional</Edition>"
                f"<LanguageCode>it-it</LanguageCode><Architecture>x64</Architecture>"
                f"<Size>{src.ESD_SIZE}</Size><Sha1>{src.ESD_SHA1}</Sha1></File></MCT>")
        src.catalog_record(blob)
        for before, after in (("x64", "x86"), ("it-it", "de-de"), ("Professional", "ProfessionalN"),
                              (str(src.ESD_SIZE), "42"), (src.ESD_SHA1, "0" * 40)):
            with self.subTest(field=before), self.assertRaises(ValueError):
                src.catalog_record(blob.replace(before, after))
        with self.assertRaises(ValueError):
            src.catalog_record(blob.replace("</MCT>", blob + "</MCT>"))
        for bad in (src.ESD_NAME + ".part", "../" + src.ESD_NAME, src.SOURCES / src.ESD_NAME,
                    src.CATALOG / "other.esd"):
            with self.subTest(path=bad), self.assertRaises(ValueError):
                src.windows10_esd(bad)

    def test_esd_requires_pro_index_and_pinned_build(self):
        esd = src.windows10_esd(src.ESD_NAME)
        self.assertEqual(esd, src.windows10_esd(str(src.CATALOG / src.ESD_NAME)))
        self.assertEqual(esd.index, 8)
        self.assertEqual(esd.family, "w10")
        image = "".join(metadata(i, "Professional" if i == 8 else "Other") for i in range(1, 10))
        xml = ("<WIM>" + image + "</WIM>").replace("19045", "19041")
        profile = src.parse_metadata(xml.encode("utf-16"), 9, esd)
        self.assertEqual(profile["edition"], "Professional")
        self.assertEqual(profile["esd_sha256"], src.ESD_SHA256)
        self.assertNotIn("iso_sha256", profile)
        for old, new in (("Professional", "ProfessionalN"), ("3803", "3804"), ("19041", "19045")):
            with self.subTest(field=old), self.assertRaises(ValueError):
                src.parse_metadata(xml.replace(old, new).encode("utf-16"), 9, esd)

    def test_aliases_do_not_enable_fallbacks_or_delta_files(self):
        full = src.REQUIRED["winload.efi"]
        self.assertEqual(src.allowed("2\\" + full, 2, 2), full)
        self.assertEqual(src.allowed(full, 1, 1), full)
        alias = (r"Windows\WinSxS\amd64_microsoft-windows-b..vironment-os-loader_"
                 r"31bf3856ad364e35_10.0.26100.9444_none_f6ec4eab1caa5303\winload.efi")
        self.assertEqual(src.allowed(alias, 1, 1), alias)
        for path in (full, "1\\" + full, "02\\" + full, "2\\..\\" + full, "2\\" + full + ":stream",
                     "2\\" + alias.replace("winload.efi", "r\\winload.efi")):
            self.assertIsNone(src.allowed(path, 2, 2))

    @unittest.skipUnless(os.name == "nt" and src.SOURCES.is_dir(), "private Windows lab only")
    def test_reject_modified_cached_files_and_extra_entries(self):
        expected = {"fixture.bin": b"test"}
        with tempfile.TemporaryDirectory(dir=src.SOURCES, prefix="cache-test-") as temp:
            path = Path(temp)
            file = path / "fixture.bin"
            file.write_bytes(b"test")
            src.check_cache(path, expected)
            file.write_bytes(b"Test")
            with self.assertRaisesRegex(ValueError, "mismatch"):
                src.check_cache(path, expected)
            file.write_bytes(b"test")
            (path / "extra.bin").write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "unexpected"):
                src.check_cache(path, expected)

    @unittest.skipUnless(os.name == "nt" and src.EVALUATION.iso.is_file() and
                         (src.SOURCES / "w11").is_dir(), "requires the local Windows 11 Evaluation ISO")
    def test_live_microsoft_wim_authenticode_and_cached_payload(self):
        prefix = "run/rescue/boot/w11/"
        files = src.collect()
        self.assertEqual(set(files), {prefix + f for f in (*src.EFI, "manifest.json")})
        manifest = json.loads(files[prefix + "manifest.json"])
        self.assertEqual(manifest["source"]["iso_sha256"], src.ms.ISO_HASH)
        self.assertTrue(manifest["private_lab_only"])
        self.assertEqual(manifest["kernel"]["sha256"], src.ms.ITEMS[87107][2])
        for name in src.EFI:
            blob, record = files[prefix + name], manifest["files"][name]
            self.assertEqual(sha256(blob).hexdigest(), record["sha256"])
            self.assertEqual((record["version"], record["sha256"]), src.PINS[name])
            self.assertEqual(record["bytes"], len(blob))
            self.assertEqual(record["status"], "Valid")
            self.assertEqual(record["signature"], "Authenticode")
            self.assertEqual(record["signer"], "Microsoft Windows")
            self.assertTrue(any("WinSxS/" in path for path in record["matching_paths"]))
        self.assertIn("Windows/System32/Boot/winload.efi", manifest["files"]["winload.efi"]["matching_paths"])

    @unittest.skipUnless(os.name == "nt" and (src.SOURCES / "w10").is_dir()
                         and (src.SOURCES / "w11").is_dir(), "requires both private reference libraries")
    def test_live_esd_payload(self):
        files = src.collect(src.windows10_esd(src.ESD_NAME))
        self.assertEqual(len(files), 8)
        prefix = "run/rescue/boot/w10/"
        manifest = json.loads(files[prefix + "manifest.json"])
        self.assertEqual(sha256(files[prefix + "manifest.json"]).hexdigest(), src.ESD_MANIFEST_SHA256)
        self.assertEqual(manifest["source"]["esd_sha256"], src.ESD_SHA256)
        self.assertEqual(manifest["source"]["wim_index"], 8)
        self.assertEqual(manifest["source"]["edition"], "Professional")
        self.assertEqual(manifest["source"]["language"], "it-IT")
        self.assertNotIn(prefix + src.KERNEL, files)
        self.assertNotEqual(manifest["kernel"]["sha256"], src.PINS[src.KERNEL][1])
        self.assertEqual(manifest["source"]["catalog_cab_sha256"], src.CATALOG_CAB)
        for name in src.EFI:
            record = manifest["files"][name]
            self.assertEqual(sha256(files[prefix + name]).hexdigest(), record["sha256"])
            self.assertEqual(record["signature"], "Authenticode")
            self.assertEqual(record["status"], "Valid")
            self.assertEqual(record["signer"], "Microsoft Windows")

    @unittest.skipUnless(os.name == "nt" and (src.SOURCES / "w10").is_dir(), "needs the private ESD library")
    def test_pinned_esd_cache_rejects_replaced_manifest_and_payload(self):
        profile = src.windows10_esd(src.ESD_NAME)
        originals = src.SOURCES / "w10"
        with tempfile.TemporaryDirectory(dir=src.SOURCES, prefix="esd-test-") as temp:
            private = Path(temp)
            directory = private / "w10"
            directory.mkdir()
            manifest = (originals / "manifest.json").read_bytes()
            with patch.object(src, "SOURCES", private):
                (directory / "manifest.json").write_bytes(manifest + b" ")
                with self.assertRaises(ValueError):
                    src.esd_cache(profile)
                (directory / "manifest.json").write_bytes(manifest)
                (directory / "winload.efi").write_bytes(bytes(json.loads(manifest)["files"]["winload.efi"]["bytes"]))
                with self.assertRaisesRegex(ValueError, "winload.efi"):
                    src.esd_cache(profile)


if __name__ == "__main__":
    unittest.main(verbosity=2)
