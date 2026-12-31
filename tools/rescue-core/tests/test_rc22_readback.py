"""Exercise the interruption verifier without opening host, guest or lab files."""
import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

if os.name != "nt" or not hasattr(os.path, "isreserved"):
    raise unittest.SkipTest("The VHDX reader requires Windows Python 3.13 or later")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rc22_readback as rc


class States(unittest.TestCase):
    def test_only_named_fixed_bench(self):
        labels = ["fault22:0", "cut3a:2A", "undo3a:2", "restore3a:0"]
        items = rc.parse(labels, "restore3a")
        self.assertEqual(items[1][1].pending, "ethernet")
        self.assertEqual(rc.io.ALLOWED, ("Work.vhdx",))
        self.assertEqual(rc.io.LAB, rc.check.LAB)
        self.assertEqual(rc.io.LAB.name, "KernAid-RC22-Lab")
        for label in ["../cut:0", "nul:0", "cut:4A", "cut:3R", "cut:5", "fault22:1", "cut:0:1"]:
            with self.subTest(label=label), self.assertRaises(ValueError):
                rc.parse(labels + [label])
        with self.assertRaises(ValueError):
            rc.parse(labels, "undo3a")
        with self.assertRaises(ValueError):
            rc.parse(["cut:2A"])

    def test_invalid_or_invisible_edits(self):
        clean, one = rc.State(0), rc.State(1)
        for history in ["", "AA", "AVAV", "AVR", "VR", "AVA", "AURU", "ARAAV", "AVUR" * 65]:
            with self.subTest(history=history), self.assertRaises(ValueError):
                rc.validate_phase(history)
        for histories in [{}, {"WSearch": "AV"}, {"Spooler": "AVURAV"}, {"Spooler": "A"}]:
            with self.subTest(histories=histories), self.assertRaises(ValueError):
                rc.progress(clean, one, {}, histories)
        with self.assertRaises(ValueError):
            rc.progress(one, clean, {"Spooler": "AV"}, {})
        with self.assertRaises(ValueError):
            rc.progress(rc.State(0, "A"), one, {"Spooler": "A"}, {"Spooler": "AV"})


class Object:
    def __init__(self, value):
        self.value = value

    def open(self, mode):
        assert mode == "rb"
        return io.BytesIO(self.value)

    def read_bytes(self):
        return self.value


class Receipts(unittest.TestCase):
    """Keep the plan parser, byte-level deltas, hashes and chain checks real.

    Use an in-memory object store and model only the OS readers and projections.
    """
    def setUp(self):
        self.blobs, self.entries, self.labels = {}, {}, []
        self.addCleanup(patch.stopall)
        patch.object(rc.legacy, "retained", lambda entry: Object(self.blobs[entry["sha256"]])).start()
        patch.object(rc.check, "read_json", self.read_json).start()
        patch.object(rc.io, "binary_evidence", lambda name, files: dict(expected=True)).start()
        patch.object(rc.io, "native_service_state", self.service).start()
        patch.object(rc.reader.link, "network", self.network).start()
        patch.object(rc.reader, "service_projection", self.derive).start()
        patch.object(rc.reader.link, "projection", self.derive).start()
        self.add("fault", "0", 0, [])

    def read_json(self, path, chain):
        value = self.entries[path.parent.name][path.name]
        chain.update(json.dumps(value, sort_keys=True).encode("ascii"))
        return value

    @staticmethod
    def hive(name, depth):
        data = bytearray(4096)
        data[:4] = b"regf"
        if name == "SYSTEM":
            data[100:103] = bytes([2 if depth >= 1 else 4, 2 if depth >= 2 else 4, int(depth < 3)])
        else:
            data[300:338] = bytes([1 if depth == 4 else 2]) * 38
        return bytes(data)

    @staticmethod
    def service(data, directory):
        return dict(current=1, default=1, spooler=data[100], wsearch=data[101])

    @staticmethod
    def network(files, directory):
        eth = dict(current=1, netvsc_matches=1, config_flags=files[rc.io.CONFIG + "SYSTEM"][102])
        direct = files[rc.io.CONFIG + "SOFTWARE"][300] == 1
        mode = (dict(present=True, version=24, flags=1, bytes=20, mode="direct") if direct else
                dict(present=True, version=24, flags=3, bytes=35, mode="lab-loopback"))
        return dict(ethernet=eth, winhttp=mode, winhttp_x86=mode, hosts=dict(update_entries=0, loopback_or_zero=0))

    def derive(self, key, backup, directory):
        i = rc.ORDER.index(key)
        hive = rc.reader.STORES[key][1]
        self.assertEqual(backup, self.hive(hive, i))
        delta = dict(changed_bytes=38 if key == "proxy" else 1, changed_sectors=1)
        if key in rc.io.STORES:
            prior = self.service(backup, directory)
            delta["start_offset"] = 100 + i
        else:
            net = self.network({rc.io.CONFIG + h: self.hive(h, i) for h in rc.HIVES}, directory)
            prior = net[key] if key == "ethernet" else {k: net[k] for k in rc.reader.link.VIEWS}
        return prior, self.hive(hive, i + 1), delta

    def add(self, name, stage, depth, histories, corrupt=False):
        files = {path: path.encode("ascii") for path in set(rc.reader.INPUTS) | rc.reader.BINS}
        for h in rc.HIVES:
            files[rc.io.CONFIG + h] = self.hive(h, depth)
        if corrupt:
            files[rc.io.CONFIG + "SYSTEM"] = files[rc.io.CONFIG + "SYSTEM"][:-1] + b"!"
        result = rc.reader.observe(files, None)
        matches = {h: rc.io.digest(files[rc.io.CONFIG + h]) in self.blobs for h in rc.HIVES}
        result.update(bench=rc.LAB.name, live_equal_to_retained=matches)
        for i, phase in enumerate(histories):
            key = rc.ORDER[i]
            root, hive = rc.reader.STORES[key]
            old, new = self.hive(hive, i), self.hive(hive, i + 1)
            kind = "service" if i < 2 else "link"
            body = f"KernAid.windows.{kind}.v1\nfile={'a' * 64}:123:{1 + int(i == 3)}\nbytes={len(old)}\n"
            body += f"before={rc.io.digest(old)}\nafter={rc.io.digest(new)}\n"
            body += f"service={key}\nstart_offset={100 + i}\n" if i < 2 else f"operation={key}\nedits=1\n"
            for n in (1, 2):
                body += f"log{n}={rc.io.digest(files[rc.io.CONFIG + hive + '.LOG' + str(n)])}\n"
            files[root + "\\" + hive + ".before"] = old
            files[root + "\\plan.v1"] = body.encode("ascii")
            files[root + "\\phases.v1"] = phase.encode("ascii")
            result["journals"][key] = rc.journal(key, files, None)
        self.blobs.update({rc.io.digest(v): v for v in files.values()})
        self.entries[name] = {"readback.json": result, "objects.json": {k: rc.io.evidence(v) for k, v in files.items()}}
        self.labels.append(name + ":" + stage)
        return result

    def verify(self):
        return rc.verify(rc.parse(self.labels))

    def test_repeated_repairs_partial_and_full_restore(self):
        self.add("cut1", "1", 1, ["AV"])
        self.add("undo1", "0", 0, ["AVUR"])
        self.add("cut2", "2", 2, ["AVURAV", "AV"])
        self.add("undo2", "1", 1, ["AVURAV", "AVUR"])
        self.add("cut3a", "2A", 3, ["AVURAV", "AVURAV", "A"])
        pending = self.verify()
        self.assertEqual(pending["pending"], "ethernet")
        self.assertEqual(pending["steps"][-1]["pending_side"], "after")
        self.assertEqual(pending["steps"][-1]["active"], rc.ORDER[:2])
        self.assertFalse(pending["verified_rollback"])
        self.add("undo3a", "2U", 2, ["AVURAV", "AVURAV", "AU"])
        self.add("restore3a", "0", 0, ["AVURAVUR", "AVURAVUR", "AUR"])
        result = self.verify()
        self.assertEqual(result["complete_rollbacks"], 2)
        self.assertTrue(result["verified_rollback"])
        self.assertEqual(result["steps"][-2]["pending_side"], "before")
        self.assertEqual(result["steps"][0]["registry"], result["steps"][-1]["registry"])
        self.assertEqual(result["checked_deltas"]["ethernet"]["byte_offset"], 102)

    def test_untouched_pending_then_four_layers_and_interrupted_undo(self):
        self.add("start", "0A", 0, ["A"])
        self.assertEqual(self.verify()["checked_deltas"], {})
        self.add("reset", "0", 0, ["AR"])
        recovered = self.verify()
        self.assertFalse(recovered["verified_rollback"])
        self.assertEqual(recovered["steps"][-1]["pending_resolved"], "Spooler")
        self.add("all", "4", 4, ["ARAV", "AV", "AV", "AV"])
        self.add("pause", "1U", 2, ["ARAV", "AVU", "AVUR", "AVUR"])
        self.add("finish", "0", 0, ["ARAVUR", "AVUR", "AVUR", "AVUR"])
        result = self.verify()
        self.assertEqual(result["complete_rollbacks"], 1)
        self.assertEqual(result["checked_deltas"]["proxy"]["changed_bytes"], 38)
        self.assertEqual(result["steps"][-2]["pending_side"], "after")

    def test_interrupted_undo_after_bytes_but_before_receipt(self):
        self.add("first", "1", 1, ["AV"])
        self.add("paused", "0U", 0, ["AVU"])
        self.assertFalse(self.verify()["verified_rollback"])
        self.add("finish", "0", 0, ["AVUR"])
        result = self.verify()
        self.assertEqual(result["complete_rollbacks"], 1)
        self.assertTrue(result["verified_rollback"])

    def test_changed_log_with_matching_new_hash_does_not_pass(self):
        result = self.add("cut", "3", 3, ["AV"] * 3)
        changed = b"changed log"
        item = rc.io.evidence(changed)
        self.blobs[item["sha256"]] = changed
        self.entries["cut"]["objects.json"][rc.io.CONFIG + "SOFTWARE.LOG1"] = item
        result["registry"]["SOFTWARE.LOG1"] = item
        with self.assertRaisesRegex(ValueError, "changed hosts, binaries or registry logs"):
            self.verify()

    def test_after_repair_disallows_lost_or_replayed_phase_bytes(self):
        self.add("cut", "1", 1, ["AV"])
        self.add("undo", "0", 0, ["AVUR"])
        self.add("repeat", "1", 1, ["AV"])
        with self.assertRaisesRegex(ValueError, "journal sequence"):
            self.verify()

    def test_unknown_pending_bytes_and_restored_state(self):
        self.add("cut", "2A", 3, ["AV", "AV", "A"], corrupt=True)
        with self.assertRaisesRegex(ValueError, "outside exact endpoints"):
            self.verify()
        self.labels.pop()
        self.add("full", "3", 3, ["AV"] * 3)
        self.add("undo", "0", 0, ["AVUR"] * 3, corrupt=True)
        with self.assertRaisesRegex(ValueError, "unexpected registry contents"):
            self.verify()

    def test_missing_live_comparison_or_tampered_backup(self):
        self.add("cut", "2", 2, ["AV"] * 2)
        result = self.add("undo", "0", 0, ["AVUR"] * 2)
        result["live_equal_to_retained"]["SYSTEM"] = False
        with self.assertRaisesRegex(ValueError, "missing live byte comparison"):
            self.verify()
        result["live_equal_to_retained"]["SYSTEM"] = True
        key = result["journals"]["WSearch"]["before_sha256"]
        self.blobs[key] = self.blobs[key][::-1]
        with self.assertRaisesRegex(ValueError, "retained object hash mismatch"):
            self.verify()

    def test_pending_cannot_be_reported_as_verified(self):
        result = self.add("cut", "1A", 2, ["AV", "A"])
        result["journals"]["WSearch"]["verified"] = True
        with self.assertRaisesRegex(ValueError, "bad transaction log"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
