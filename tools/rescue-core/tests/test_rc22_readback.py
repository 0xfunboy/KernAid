"""Exercise the interruption verifier without opening host, guest or lab files."""
import io
import json
import os
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

if os.name != "nt" or not hasattr(os.path, "isreserved"):
    raise unittest.SkipTest("The VHDX reader requires Windows Python 3.13 or later")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rc22_readback as rc


def proxy_hive():
    """Two real registry value layouts, with reversed physical order.

    The value length and binary data share a sector, while the key metadata
    lies elsewhere. Build both endpoints independently from the validator.
    """
    raw = bytearray(12288)
    position = 32

    def cell(length, align=False):
        nonlocal position
        if align and position % 512:
            gap = 512 - position % 512
            struct.pack_into("<i", raw, 4096 + position, gap)
            position += gap
        ref = position
        size = (length + 11) // 8 * 8
        struct.pack_into("<i", raw, 4096 + ref, -size)
        position += size
        return ref

    raw[:4], raw[4096:4100] = b"regf", b"hbin"
    struct.pack_into("<II", raw, 4, 1, 1)
    struct.pack_into("<II", raw, 36, 32, 8192)
    struct.pack_into("<I", raw, 4104, 8192)
    check = 0
    for pos in range(0, 508, 4):
        check ^= struct.unpack_from("<I", raw, pos)[0]
    struct.pack_into("<I", raw, 508, check)
    nodes, children = {}, {}
    for path in rc.reader.link.VIEWS.values():
        parent = None
        for key in ["ROOT", *path.split("\\")]:
            keyname = key.encode()
            if (parent, key) not in nodes:
                ref = nodes[parent, key] = cell(76 + len(keyname))
                children.setdefault(parent, []).append(ref)
                struct.pack_into("<2sH", raw, 4100 + ref, b"nk", 32)
                struct.pack_into("<I", raw, 4100 + ref + 16, parent or 0)
                struct.pack_into("<H", raw, 4100 + ref + 72, len(keyname))
                raw[4100 + ref + 76:4100 + ref + 76 + len(keyname)] = keyname
            parent = nodes[parent, key]
        nodes[path] = parent
    for parent, refs in children.items():
        if parent is None:
            continue
        index = cell(4 + 8 * len(refs))
        struct.pack_into("<2sH", raw, 4100 + index, b"lh", len(refs))
        for i, ref in enumerate(refs):
            struct.pack_into("<I", raw, 4100 + index + 4 + 8*i, ref)
        struct.pack_into("<I", raw, 4100 + parent + 20, len(refs))
        struct.pack_into("<I", raw, 4100 + parent + 28, index)
    edits = {}
    for view, path in reversed(list(rc.reader.link.VIEWS.items())):
        nk = nodes[path]
        listing = cell(4, align=True)
        name = b"WinHttpSettings"
        vk = cell(20 + len(name))
        data = cell(35)
        struct.pack_into("<II", raw, 4100 + nk + 36, 1, listing)
        struct.pack_into("<I", raw, 4100 + nk + 64, 35)
        struct.pack_into("<I", raw, 4100 + listing, vk)
        struct.pack_into("<2sHIIIH", raw, 4100 + vk, b"vk", len(name), 35, data, 3, 1)
        raw[4100 + vk + 20:4100 + vk + 20 + len(name)] = name
        raw[4100 + data:4100 + data + 35] = rc.reader.base.LAB_PROXY[view]
        edits[4100 + nk + 64] = struct.pack("<I", 20)
        edits[4100 + vk + 4] = struct.pack("<I", 20)
        edits[4100 + data] = struct.pack("<5I", 24, 0, 1, 0, 0).ljust(35, b"\0")
    struct.pack_into("<i", raw, 4096 + position, 8192 - position)
    after = raw.copy()
    for at, part in edits.items():
        after[at:at + len(part)] = part
    return bytes(raw), bytes(after), sorted({at // 512 for at in edits})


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

    def enable_rc23(self, fresh=False):
        for module in (rc, rc.cap, rc.io, rc.reader, rc.evidence, rc.check):
            patch.object(module, "LAB", module.LAB).start()
        for module, name in ((rc, "DOMAIN"), (rc.reader, "BLOBS"), (rc.evidence, "PROOFS")):
            patch.object(module, name, getattr(module, name)).start()
        rc.select_rc24() if fresh else rc.select_rc23()
        self.blobs, self.entries, self.labels = {}, {}, []
        self.add("fault24" if fresh else "fault23", "0", 0, [])

    @staticmethod
    def prefix(indices):
        old, new, sectors = proxy_hive()
        mixed = bytearray(old)
        for i in indices:
            start = sectors[i] * 512
            mixed[start:start + 512] = new[start:start + 512]
        return bytes(mixed)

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
        elif rc.rc23():
            return proxy_hive()[int(depth == 4)]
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
        if rc.rc23():
            views, _ = rc.reader.link.views(rc.ProxyValues(files[rc.io.CONFIG + "SOFTWARE"]))
            return dict(ethernet=eth, **views, hosts=dict(update_entries=0, loopback_or_zero=0))
        return dict(ethernet=eth, winhttp=mode, winhttp_x86=mode, hosts=dict(update_entries=0, loopback_or_zero=0))

    def derive(self, key, backup, directory):
        i = rc.ORDER.index(key)
        hive = rc.reader.STORES[key][1]
        self.assertEqual(backup, self.hive(hive, i))
        delta = dict(changed_bytes=38 if key == "proxy" else 1, changed_sectors=1)
        if key == "proxy" and rc.rc23():
            delta = dict(changed_bytes=39, changed_sectors=len(proxy_hive()[2]))
        if key in rc.io.STORES:
            prior = self.service(backup, directory)
            delta["start_offset"] = 100 + i
        else:
            net = self.network({rc.io.CONFIG + h: self.hive(h, i) for h in rc.HIVES}, directory)
            prior = net[key] if key == "ethernet" else {k: net[k] for k in rc.reader.link.VIEWS}
        return prior, self.hive(hive, i + 1), delta

    def add(self, name, stage, depth, histories, corrupt=False, software=None):
        files = {path: path.encode("ascii") for path in set(rc.reader.INPUTS) | rc.reader.BINS}
        for h in rc.HIVES:
            files[rc.io.CONFIG + h] = self.hive(h, depth)
        if corrupt:
            files[rc.io.CONFIG + "SYSTEM"] = files[rc.io.CONFIG + "SYSTEM"][:-1] + b"!"
        if software is not None:
            files[rc.io.CONFIG + "SOFTWARE"] = software
        result = rc.reader.observe(files, None)
        matches = {h: rc.io.digest(files[rc.io.CONFIG + h]) in self.blobs for h in rc.HIVES}
        result.update(rc.evidence.bench.identity(rc.LAB), live_equal_to_retained=matches)
        for i, phase in enumerate(histories):
            key = rc.ORDER[i]
            root, hive = rc.reader.STORES[key]
            old, new = self.hive(hive, i), self.hive(hive, i + 1)
            kind = "service" if i < 2 else "link"
            body = f"KernAid.windows.{kind}.v1\nfile={'a' * 64}:123:{1 + int(i == 3)}\nbytes={len(old)}\n"
            body += f"before={rc.io.digest(old)}\nafter={rc.io.digest(new)}\n"
            n = len(proxy_hive()[2]) if key == "proxy" and rc.rc23() else 1
            body += f"service={key}\nstart_offset={100 + i}\n" if i < 2 else f"operation={key}\nedits={n}\n"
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

    def test_rc24_independent_observations_full_restore_and_reapply(self):
        self.enable_rc23(fresh=True)
        self.assertEqual(rc.LAB, rc.evidence.bench.RC24)
        self.assertEqual(rc.reader.BLOBS, "rc24-objects")
        for item in ("cut:3A1", "partial:2", "unchanged:0"):
            with self.assertRaises(ValueError):
                rc.parse([*self.labels, item])
        first = self.add("fixed24", "4", 4, ["AV"] * 4)
        self.add("restored24", "0", 0, ["AVUR"] * 4)
        self.assertTrue(self.verify()["verified_rollback"])
        self.add("final24", "4", 4, ["AVURAV"] * 4)
        result = self.verify()
        self.assertEqual(result["complete_rollbacks"], 1)
        self.assertEqual(set(result["checked_deltas"]), set(rc.ORDER))
        fault, fixed, restored, final = result["steps"]
        self.assertEqual(fault["registry"], restored["registry"])
        self.assertEqual(fixed["registry"], final["registry"])
        self.assertNotEqual(fault["registry"], final["registry"])
        first["bench"] = "KernAid-RC23-Lab"
        with self.assertRaisesRegex(ValueError, "different Windows installation"):
            self.verify()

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

    def test_sector_labels_are_scoped_to_rc23(self):
        with self.assertRaises(ValueError):
            rc.parse(["fault:0", "cut:3A1"])
        self.enable_rc23()
        self.assertEqual(rc.io.LAB, rc.evidence.bench.RC23)
        self.assertEqual(rc.reader.BLOBS, "rc23-objects")
        for state in ("3A", "2U", "1A1", "3U9", "2A2", "3U12", "3U-1"):
            with self.subTest(state=state), self.assertRaises(ValueError):
                rc.parse(["fault23:0", "cut:" + state])
        self.assertEqual(rc.parse(["fault23:0", "cut:3U0"])[1][1].label, "3U0")

    def test_interrupted_proxy_reverse_order_and_reentry(self):
        self.enable_rc23()
        self.assertEqual(len(proxy_hive()[2]), 4)
        self.add("cut", "3A3", 3, ["AV"] * 3 + ["A"], software=self.prefix(range(3)))
        for n in (2, 1, 0):
            self.add(f"undo{n}", f"3U{n}", 3, ["AV"] * 3 + ["AU"], software=self.prefix(range(n)))
        self.add("resolved", "3", 3, ["AV"] * 3 + ["AUR"])
        self.add("undoall", "0", 0, ["AVUR"] * 3 + ["AUR"])
        result = self.verify()
        self.assertEqual([s["pending_sectors"] for s in result["steps"]], [None, 3, 2, 1, 0, None, None])
        self.assertEqual([s["pending_side"] for s in result["steps"][1:5]], ["partial"] * 3 + ["before"])
        self.assertEqual(result["steps"][2]["total_sectors"], 4)
        self.assertTrue(result["verified_rollback"])
        self.assertNotIn("proxy", result["checked_deltas"])

    def test_whole_proxy_written_and_undo_interrupted(self):
        self.enable_rc23()
        self.add("all", "4", 4, ["AV"] * 4)
        self.add("cut", "3U2", 3, ["AV"] * 3 + ["AVU"], software=self.prefix(range(2)))
        self.add("restored", "0", 0, ["AVUR"] * 4)
        result = self.verify()
        self.assertEqual(result["checked_deltas"]["proxy"]["changed_sectors"], 4)
        self.assertTrue(result["verified_rollback"])

    def test_proxy_wrong_order_torn_sector_and_unrelated_mutation(self):
        self.enable_rc23()
        good = self.prefix([0, 1, 2])
        wrong = self.prefix([0, 1, 3])
        torn = bytearray(good)
        old = self.prefix([0, 1])
        first = next(i for i, (a, b) in enumerate(zip(old, good)) if a != b)
        torn[first] = old[first]
        for i, bad in enumerate([wrong, bytes(torn), good[:-1] + b"!"]):
            self.add(f"bad{i}", "3A3", 3, ["AV"] * 3 + ["A"], software=bad)
            with self.assertRaisesRegex(ValueError, "not the declared WinHTTP sector prefix"):
                self.verify()
            self.labels.pop()

    def test_ethernet_pending_both_sides(self):
        self.enable_rc23()
        self.add("cut", "2A1", 3, ["AV", "AV", "A"])
        self.add("pause", "2U0", 2, ["AV", "AV", "AU"])
        self.add("finished", "2", 2, ["AV", "AV", "AUR"])
        result = self.verify()
        self.assertEqual(result["steps"][1]["pending_sectors"], 1)
        self.assertEqual(result["steps"][2]["pending_sectors"], 0)
        self.assertEqual(result["steps"][2]["pending_resolved"], None)
        self.assertEqual(result["steps"][3]["pending_resolved"], "ethernet")
        self.labels = ["fault23:0", "cut:2A0"]
        with self.assertRaisesRegex(ValueError, "not the declared Ethernet"):
            self.verify()

    def test_undo_cannot_increase_remaining_sector_count(self):
        self.enable_rc23()
        for phase in ("A", "U"):
            old = "A" if phase == "A" else "AU"
            with self.assertRaisesRegex(ValueError, "did not reduce"):
                rc.progress(rc.State(3, phase, 1), rc.State(3, "U", 2), {"proxy": old}, {"proxy": "AU"})


if __name__ == "__main__":
    unittest.main()
