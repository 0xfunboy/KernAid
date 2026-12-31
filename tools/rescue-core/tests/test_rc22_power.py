"""Check synthetic serial receipts and counters. Never run or stop a guest."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rc22_power as rc


WRITER = b"KA_RC6_WRITER"
PROBE = b"KERNAID_NTFS_PROBE code=0"
MOUNTS = [rc.READ, WRITER, PROBE, rc.WRITE]
BEFORE = dict(rd_bytes=100, wr_bytes=200, flush_operations=3)
AFTER = dict(rd_bytes=150, wr_bytes=250, flush_operations=4)


def serial(rows):
    return b"\r\n".join(rows) + b"\r\n"


def trace(actions, *, undo=False, count=4, pending=False, legacy=False):
    suffix = f" undo={int(undo)} count={count}".encode()
    rows = [b"\xffboot", rc.READ, f"KERNAID_BATCH_PREFLIGHT undo={int(undo)} count=4".encode(), rc.READ,
            b"KERNAID_BATCH_READY" + suffix, b"KERNAID_BATCH_CONFIRM" + suffix,
            b"KERNAID_BATCH_AUTHORIZED" + suffix]
    if not undo:
        rows.append(rc.DIRECT)
    for i, action in enumerate(actions):
        rows += [b"KERNAID_BATCH_STEP action=" + action.encode(), *MOUNTS]
        if not legacy:
            rows.append(rc.WRITTEN)
        if not pending or i + 1 != len(actions):
            rows += [rc.READ, b"KERNAID_BATCH_VERIFIED action=" + action.encode()]
    return rows


class Step(unittest.TestCase):
    def test_persisted_change_and_o4_compatibility(self):
        for extra in [[], [rc.WRITTEN], [rc.WRITTEN, rc.WRITTEN]]:
            report = [*MOUNTS, *extra, rc.READ, b"KERNAID_BATCH_VERIFIED action=proxy-undo"]
            rc.validate_step(serial(report), BEFORE, AFTER)
        rc.validate_step(serial(MOUNTS + [rc.WRITTEN]), BEFORE, AFTER, pending=True)

    def test_reject_ambiguous_or_incomplete_events(self):
        for rows in [
                MOUNTS, MOUNTS[1:] + [rc.WRITTEN], [rc.WRITTEN, *MOUNTS],
                [rc.READ, rc.WRITTEN, WRITER, rc.WRITE], [*MOUNTS, rc.READ, rc.WRITTEN],
                [*MOUNTS, rc.WRITTEN, rc.READ], [*MOUNTS, rc.WRITTEN, WRITER],
                [*MOUNTS, rc.WRITTEN, b"KERNAID_BATCH_VERIFIED action=service-apply"],
                [*MOUNTS, rc.WRITTEN + b"0"], [*MOUNTS, b"other=" + rc.WRITTEN],
                [*MOUNTS, rc.WRITTEN, rc.WRITTEN],
                [rc.READ, WRITER, rc.WRITE + b"1", rc.WRITTEN],
                [rc.READ, WRITER, PROBE + b"1", rc.WRITE, rc.WRITTEN]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                rc.validate_step(serial(rows), BEFORE, AFTER, pending=True)
        for rows in [MOUNTS, MOUNTS + [rc.WRITTEN], MOUNTS + [rc.READ, rc.WRITTEN],
                     MOUNTS + [rc.READ, rc.WRITE], MOUNTS + [rc.READ, WRITER],
                     MOUNTS + [rc.WRITTEN] * 9 + [rc.READ],
                     MOUNTS + [rc.READ, b"KERNAID_BATCH_VERIFIED action=invalid"]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                rc.validate_step(serial(rows), BEFORE, AFTER)

    def test_counters_independently_advance(self):
        report = serial(MOUNTS + [rc.READ])
        for key in BEFORE:
            for value in [BEFORE[key], BEFORE[key] - 1, None, True, 1e5]:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    rc.validate_step(report, BEFORE, {**AFTER, key: value})
            with self.assertRaises(ValueError):
                rc.validate_step(report, {**BEFORE, key: -1}, AFTER)
            with self.assertRaises(ValueError):
                rc.validate_step(report, BEFORE, {k: v for k, v in AFTER.items() if k != key})


class Cut(unittest.TestCase):
    actions = ["service-apply", "search-apply"]

    def check_cut(self, rows, *, pending=False):
        rc.validate_cut(serial(rows), self.actions, undo=False, pending=pending)

    def test_valid_boundaries_and_partial_undo(self):
        for legacy in (False, True):
            rows = trace(self.actions, legacy=legacy)
            self.check_cut(rows)
            self.check_cut(rows + [b"KERNAID_BATCH_STEP action=ethernet-apply", rc.READ])
        for count in range(1, 5):
            actions = [name + "-undo" for name in reversed(rc.ORDER[:count])]
            for size in range(1, count + 1):
                for pending in (False, True):
                    if size == count and not pending:
                        continue
                    plan = actions[:size]
                    rows = trace(plan, undo=True, count=count, pending=pending)
                    if count == 4:
                        rows.insert(rows.index(rc.WRITTEN), rc.WRITTEN)
                    rc.validate_cut(serial(rows).replace(b"\r\n", b"\n"), plan,
                                    undo=True, pending=pending, sector=2 if count == 4 and size == 1 else 1)

    def test_exact_sector_boundary_for_network_writes(self):
        for undo in (False, True):
            actions = ["proxy-undo"] if undo else [kind + "-apply" for kind in rc.ORDER]
            for sectors in range(1, 9):
                rows = trace(actions, undo=undo, count=4, pending=True)
                raw = serial(rows + [rc.WRITTEN] * (sectors - 1))
                report = serial(MOUNTS + [rc.WRITTEN] * sectors)
                rc.validate_step(report, BEFORE, AFTER, pending=True, sector=sectors)
                rc.validate_cut(raw, actions, undo=undo, pending=True, sector=sectors)
                for other in (0, sectors - 1, sectors + 1):
                    with self.assertRaises(ValueError):
                        rc.validate_step(report, BEFORE, AFTER, pending=True, sector=other)
                    with self.assertRaises(ValueError):
                        rc.validate_cut(raw, actions, undo=undo, pending=True, sector=other)

    def test_invalid_order_or_direction_even_if_receipts_match(self):
        for actions in [[], self.actions[::-1], ["search-apply"], ["other-apply"],
                        ["service-apply"] * 2, ["service-undo"], ["service-apply", "proxy-apply"]]:
            with self.subTest(actions=actions), self.assertRaises(ValueError):
                rc.validate_cut(serial(trace(actions)), actions, undo=False, pending=False)

    def test_reject_misplaced_or_duplicate_evidence(self):
        original = trace(self.actions)
        for marker in (WRITER, rc.WRITE, rc.READ, rc.WRITTEN, rc.DIRECT,
                       b"KERNAID_BATCH_VERIFIED action=service-apply"):
            rows = original.copy()
            rows.remove(marker)
            rows.append(marker)
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                self.check_cut(rows)
        for extra in [b"KERNAID_BATCH_DONE", b"KERNAID_BATCH_FAILED", b"KERNAID_OFFLINE_CONFIRM",
                      b"KERNAID_BATCH_STEP action=ethernet-apply extra", b"KERNAID_BATCH_CONFIRM",
                      b"KERNAID_BATCH_VERIFIED action=search-apply", b"KERNAID_BATCH_AUTHORIZED",
                      b"KERNAID_BATCH_STEP action=proxy-apply", rc.DIRECT]:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.check_cut(original + [extra])
        # A writer in the following step cannot replace a missing earlier one.
        rows = original.copy()
        rows.remove(WRITER)
        with self.assertRaises(ValueError):
            self.check_cut(rows + [b"KERNAID_BATCH_STEP action=ethernet-apply", rc.READ, WRITER])
        for marker in (b"KERNAID_BATCH_PREFLIGHT", b"KERNAID_BATCH_READY",
                       b"KERNAID_BATCH_CONFIRM", b"KERNAID_BATCH_AUTHORIZED"):
            for suffix in (b" undo=1 count=4", b" undo=0 count=3"):
                altered = [marker + suffix if row.startswith(marker) else row for row in original]
                with self.assertRaises(ValueError):
                    self.check_cut(altered)

    def test_pending_boundary_is_local_to_last_step(self):
        rows = trace(self.actions, pending=True)
        self.check_cut(rows, pending=True)
        for altered in [rows[:-1], rows + [rc.WRITTEN], rows + [rc.READ],
                        rows[:-2] + [rc.WRITTEN, rc.WRITE],
                        rows + [b"KERNAID_BATCH_STEP action=ethernet-apply"],
                        rows + [b"KERNAID_BATCH_VERIFIED action=search-apply"],
                        trace(self.actions)]:
            with self.subTest(rows=altered), self.assertRaises(ValueError):
                self.check_cut(altered, pending=True)
        with self.assertRaises(ValueError):
            rc.validate_cut(serial(rows).rstrip(), self.actions, undo=False, pending=True)


if __name__ == "__main__":
    unittest.main()
