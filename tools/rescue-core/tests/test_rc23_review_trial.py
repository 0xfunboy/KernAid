"""Synthetic R3/R4 review trials, no lab I/O, network, guest or provider."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

if os.name != "nt" or not hasattr(os.path, "isreserved"):
    raise unittest.SkipTest("The detached reader requires Windows Python 3.13 or later")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rc19_air
import rc22_readback
import rc23_review_trial as review
import rc23_review_run as run
import test_rc22_readback as synthetic


def serial(verdict, *, context=False):
    rows = [b"LAB_WLAN_ONLY", b"KERNAID_GUI_READY mode=bios", b"KERNAID_NET state=no-device",
            b"KERNAID_GUI_WLAN_START", b"KERNAID_WIFI_PACK_OK", b"KERNAID_WIFI_ASSOCIATED",
            b"KERNAID_WIFI_DHCP_OK", b"KERNAID_GUI_WLAN_CONNECTED", b"LAB_CARRIER_OK", b"LAB_ROUTE_OK",
            b"KERNAID_NET state=ready", b"KERNAID_AI_PREVIEW", b"KERNAID_OFFLINE_TARGETS count=3",
            b"KERNAID_OFFLINE_SELECTED index=1", b"KERNAID_WORKLIST_READY index=1",
            b"KERNAID_BATCH_PREFLIGHT undo=0 count=4", run.trial.READ, b"KERNAID_BATCH_READY undo=0 count=4",
            b"KERNAID_OFFLINE_ADVICE", b"KERNAID_NET state=ready", b"KERNAID_AI_PREVIEW",
            b"KERNAID_AI_CONFIRM"]
    if context:
        rows += [run.DECISION + b"recheck", run.ANSWER, b"KERNAID_CONTEXT_OPEN count=4",
                 b"KERNAID_CONTEXT_SET bit=1", b"KERNAID_CONTEXT_SET bit=2", b"KERNAID_CONTEXT_SET bit=4",
                 b"KERNAID_CONTEXT_SET bit=8", b"KERNAID_AI_CONFIRM", b"KERNAID_REVIEW_CONTEXT count=4"]
    rows += [run.DECISION + verdict.encode(), run.ANSWER]
    if verdict == run.LOCAL:
        rows.append(run.PLAN)
    rows += [b"LAB_AP_DOWN", b"LAB_ROUTE_GONE", b"KERNAID_WIFI_STOPPED", run.air.DOWN]
    if verdict == run.LOCAL:
        rows += [run.trial.READ, run.REVALIDATED, b"KERNAID_BATCH_CONFIRM undo=0 count=4",
                 b"KERNAID_BATCH_AUTHORIZED undo=0 count=4", run.trial.DIRECT]
        for action in run.ACTIONS:
            rows += [b"KERNAID_BATCH_STEP action=" + action.encode(), run.trial.READ,
                     b"KA_RC6_WRITER", b"KERNAID_NTFS_PROBE code=0", run.trial.WRITE]
            rows += [run.DURABLE] * (3 if action == "proxy-apply" else 1)
            rows += [run.trial.READ, b"KERNAID_BATCH_VERIFIED action=" + action.encode()]
        rows.append(b"KERNAID_BATCH_DONE undo=0 count=4")
    return b"\r\n".join(rows) + b"\r\n"


def technical_serial():
    raw = serial(run.LOCAL, context=True)
    raw = raw.replace(run.FACTS[-1], b"\r\n".join([run.FACTS[-1], *run.EVIDENCE]))
    raw = raw.replace(run.DECISION + b"local-checks", run.DECISION + b"recheck")
    raw = raw.replace(run.PLAN, run.TECH_AVAILABLE)
    return raw.replace(run.trial.READ + b"\r\n" + run.REVALIDATED,
                       b"\r\n".join([run.TECH_STARTED, run.air.DOWN, run.trial.READ, run.TECH_CHECKED]))


class Review(unittest.TestCase):
    def test_detached_observations_require_the_exact_existing_receipts(self):
        # The previous R2 run deliberately left a complete rollback. Read
        # both hives and all four layers through the real receipt verifier.
        with patch.object(synthetic, "rc", review.rb):
            image = synthetic.Receipts()
            self.addCleanup(image.doCleanups)
            image.setUp()
            image.add("before", "0", 0, ["AVUR"] * 4)
            before = review.observations()
            self.assertEqual(before["steps"][0]["phases"], dict.fromkeys(review.rb.ORDER, "AVUR"))
            after = image.add("after", "0", 0, ["AVUR"] * 4)
            self.assertFalse(review.observations(False)["checked_deltas"])
            with self.assertRaises(ValueError):
                review.observations(True)
            after = image.add("after", "4", 4, ["AVURAV"] * 4)
            checks = review.observations(True)["checked_deltas"]
            self.assertEqual([x["operation"] for x in checks], list(review.rb.ORDER))
            self.assertEqual(checks[-1]["edits"]["changed_bytes"], 38)
            with self.assertRaises(ValueError):
                review.observations(False)
            image.add("after-r4", "4", 4, ["AVURAV"] * 4)
            self.assertEqual(["before", "after-r4"], [x["name"] for x in review.observations(True, r4=True)["steps"]])
            after["journals"]["proxy"]["phases"] = "AV"
            with self.assertRaises(ValueError):
                review.observations(True)

    def test_isolated_review_controller(self):
        self.assertIsNot(review.rb, rc22_readback)
        self.assertIsNot(review.rb.reader, rc22_readback.reader)
        self.assertIsNot(run.air, rc19_air)
        self.assertTrue(rc19_air.REMOTE.search(run.REVALIDATED + b"\n"))
        self.assertFalse(run.air.REMOTE.search(run.REVALIDATED + b"\n"))
        self.assertTrue(run.air.REMOTE.search(run.REVALIDATED + b"bad\n"))
        self.assertEqual(review.DISK, Path("D:/ailab/TestData/KernAid/Banco/Trials/Review/Work.vhdx"))
        self.assertEqual(review.rb.io.ALLOWED, ("Work.vhdx",))
        self.assertEqual(review.rb.reader.BLOBS, "review-objects")
        self.assertNotEqual(review.rb.reader.BLOBS, rc22_readback.reader.BLOBS)
        with self.assertRaises(ValueError):
            review.ReviewIdentity.check_identity(review.LAB, {"bench": "KernAid-RC24-Lab"})
        with self.assertRaises(ValueError):
            run.media(rc22_readback.evidence.bench.RC23_BUILDS["R2"])
        with patch.object(review.io, "regular"), patch.object(review.subprocess, "run") as query:
            query.return_value.returncode = 0
            query.return_value.stdout = b"detached"
            review.geometry()
            self.assertIn(f"$path='{review.DISK}'", query.call_args.args[0][-1])

    def test_proof_requires_structured_decision_new_readback_and_unbroken_writes(self):
        raw = serial(run.LOCAL)
        run.verify_serial(raw, run.LOCAL, 3)
        for old, new in [
                (run.DECISION, b""),
                (run.DECISION, b"KERNAID_REVIEW_WINDOWS count=2 result="),
                (run.DECISION, b"KERNAID_TOOL_PLAN source=gemrouter\n" + run.DECISION),
                (run.DECISION + run.LOCAL.encode(), run.DECISION + run.STOP.encode()),
                (run.REVALIDATED, b""),
                (run.REVALIDATED, run.REVALIDATED + b"\n" + run.REVALIDATED),
                (run.trial.READ + b"\r\n" + run.REVALIDATED, run.REVALIDATED),
                (run.ANSWER, b"KERNAID_AI_UNAVAILABLE"), (run.PLAN, b""), (run.trial.DIRECT, b""),
                (b"LAB_ROUTE_GONE", b"LAB_ROUTE_GONE\nKERNAID_NET state=ready"),
                (run.DURABLE, b""), (run.trial.WRITE, b"")]:
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                run.verify_serial(raw.replace(old, new, 1), run.LOCAL, 3)
        with self.assertRaises(ValueError):
            run.verify_serial(raw, run.LOCAL, 2)

    def test_caution_never_presses_p_or_s_or_claims_repair(self):
        raw = serial(run.STOP)
        run.verify_serial(raw, run.STOP)
        station, machine = Mock(), Mock()
        station.transcript.return_value = raw
        with patch.object(run, "consult", return_value=run.STOP), patch.object(run, "shot") as shot, \
                patch.object(run.trial, "pending"), patch.object(run, "health", return_value=0):
            proof = run.scenario(machine, station, [])
        machine.key.assert_not_called()
        shot.assert_called_once_with(machine, "recheck")
        self.assertTrue(proof["diagnostic_only"])
        self.assertFalse(proof["revalidated"])
        self.assertEqual(proof["rechecked"], [])
        self.assertEqual(proof["serial_sha256"], sha256(raw).hexdigest())
        self.assertEqual(proof["written_bytes"], 0)
        for extra in (run.PLAN, run.trial.WRITE, run.REVALIDATED, run.ANSWER,
                      b"KERNAID_BATCH_AUTHORIZED undo=0 count=4", b"KERNAID_AI_CONFIRM"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                run.verify_serial(raw + extra + b"\n", run.STOP)

    def test_missing_revalidation_never_confirms(self):
        machine = Mock()
        with patch.object(run, "consult", return_value=run.LOCAL), patch.object(run.trial, "position", return_value=1), \
                patch.object(run, "event", side_effect=TimeoutError), self.assertRaises(TimeoutError):
            run.scenario(machine, Mock(), [])
        machine.key.assert_called_once_with("p")

    def test_r4_is_a_separate_pinned_run_on_the_same_baseline(self):
        build, pin, image, work = run.release(True)
        self.assertEqual((build, pin), ("R4b", "d54168bd4a61cf2e5f4f2615221f4f1daccafbbabaa37ec0b2cb65623e19e10a"))
        self.assertEqual(work, review.PROOFS / "R4b-apply-1")
        self.assertEqual(image, review.LAB / "R4b/KernAid-USB-PRIVATE-RC23-P97-x64.img")
        for r4, wrong in ((True, run.USB), (False, pin)):
            with self.assertRaises(ValueError), patch.object(review.io, "regular", side_effect=AssertionError):
                run.media(wrong, r4=r4)
        for file in ("before.json", "after.json", "R3-apply-1/io.json", "R3-apply-1/result.json"):
            with self.assertRaises(ValueError), patch.object(review.io, "regular", side_effect=AssertionError):
                review.write(review.PROOFS / file, {}, r4=True)
        with patch.object(review, "prepare", side_effect=AssertionError), patch.object(sys, "argv",
                ["trial", "--review-lab", "--r4", "--readback", "before", "--disk-sha256", review.PRE]):
            with self.assertRaises(ValueError):
                review.main()
        with patch.object(run, "replay", return_value={"diagnostic_only": True, "review": run.STOP}) as replay, \
                patch.object(run.check, "read_json", return_value={"diagnostic_only": False}):
            with self.assertRaises(ValueError):
                run.verify_r3_stop({})
            replay.assert_called_once_with(review.PRE, {}, r4=False, capture=False)

    def test_r4_only_initial_recheck_allows_one_complete_context(self):
        run.verify_serial(serial(run.LOCAL), run.LOCAL, 3, r4=True)
        with self.assertRaises(ValueError):
            run.verify_serial(serial(run.STOP), run.STOP, r4=True)
        for verdict in (run.LOCAL, run.STOP):
            raw = serial(verdict, context=True)
            run.verify_serial(raw, verdict, 3, r4=True)
            with self.assertRaises(ValueError):
                run.verify_serial(raw, verdict, 3)
            for old, new in [
                    (run.OPEN, b""), (run.FACTS[0], run.FACTS[1]), (run.FACTS[1], b""),
                    (run.FACTS[3], b"KERNAID_CONTEXT_SET bit=16"),
                    (run.CONTEXT, run.CONTEXT + b"\n" + run.CONTEXT), (run.CONTEXT, b""),
                    (run.SEND, b""), (run.ANSWER, b""), (run.ANSWER, run.ANSWER + b"\n" + run.PLAN),
                    (run.DECISION + b"recheck", run.DECISION + b"local-checks"),
                    (run.OPEN, b"KERNAID_WIFI_STOPPED\n" + run.OPEN),
                    (run.OPEN, run.OPEN + b"\n" + run.trial.WRITE),
                    (run.OPEN, b"KERNAID_CONTEXT_CLEAR bit=1\n" + run.OPEN)]:
                with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                    run.verify_serial(raw.replace(old, new, 1), verdict, 3, r4=True)

    def test_r4_clarification_drives_the_gui_and_checks_each_fact_before_send(self):
        raw = serial(run.LOCAL, context=True)
        first = raw.partition(run.OPEN)[0]
        preview = raw.partition(run.CONTEXT)[0]
        machine = Mock(work=review.R4_WORK)
        station = Mock(r4=True, r5=False, r6=False, r7=False, work=review.R4_WORK, down=None, online=raw.index(b"KERNAID_AI_PREVIEW"))
        station.transcript.return_value = first

        def find(_, marker, cursor, _timeout):
            end = raw.index(b"\n", raw.index(marker.encode(), cursor)) + 1
            return raw[cursor:end], end

        for valid in (True, False):
            machine.reset_mock()
            transcript = preview if valid else preview.replace(run.FACTS[0], run.FACTS[2])
            with patch.object(run.trial, "pending", side_effect=[first, transcript]), \
                    patch.object(run, "event", side_effect=find), patch.object(run, "shot") as shot, \
                    patch.object(run, "health", return_value=0):
                if valid:
                    self.assertEqual(run.clarify(machine, station, len(first))[0], run.LOCAL)
                else:
                    with self.assertRaises(ValueError):
                        run.clarify(machine, station, len(first))
                self.assertEqual([x.args[0] for x in machine.key.call_args_list if x.args[0] != "down"],
                                 ["c", "1", "2", "3", "4", "ret"] + (["s"] if valid else []))
                self.assertEqual([x.args[1] for x in shot.call_args_list],
                                 ["initial-recheck", "context", "context-complete", "context-preview"])

    def test_second_disclosure_must_be_complete_and_unique_before_send(self):
        raw = serial(run.LOCAL, context=True)
        first = raw.partition(run.OPEN)[0]
        preview = raw.partition(run.CONTEXT)[0]
        expected = "9a2f8afd607b41d0561a3fb25b113234b0e05e0f6642edb1356c33b2827ff84c"
        station = Mock(r4=False, r5=True, r6=False, r7=False, work=review.R5_WORK, down=None, online=raw.index(b"KERNAID_AI_PREVIEW"))
        station.transcript.return_value = first

        def find(_, marker, cursor, _timeout):
            end = raw.index(b"\n", raw.index(marker.encode(), cursor)) + 1
            return raw[cursor:end], end

        for digest, transcript, valid in ((expected, preview, True), ("0"*64, preview, False),
                                          (expected, preview + run.SEND + b"\n", False)):
            machine = Mock(work=review.R5_WORK)
            with patch.object(run.trial, "pending", side_effect=[first, transcript]), \
                    patch.object(run, "event", side_effect=find), patch.object(run, "shot"), \
                    patch.object(run, "health", return_value=0), patch.object(run.trial, "digest", return_value=digest):
                if valid:
                    self.assertEqual(run.clarify(machine, station, len(first))[0], run.LOCAL)
                else:
                    with self.assertRaises(ValueError):
                        run.clarify(machine, station, len(first))
                keys = [x.args[0] for x in machine.key.call_args_list]
                self.assertEqual(keys[keys.index("ret")+1:], ["s"] if valid else [])

    def test_r5_isolated_receipts_and_prior_pin(self):
        self.assertEqual(run.release(False, True), ("R5", run.R5_USB, review.R5_MASTER, review.PROOFS / "R5-apply-2"))
        self.assertEqual(review.after_name(False, True), "after-r5")
        with self.assertRaises(ValueError):
            run.release(True, True)
        with self.assertRaises(ValueError):
            run.media(run.R4_USB, r5=True)
        with patch.object(run.common, "read_private", return_value=b"{}"), self.assertRaises(ValueError):
            run.verify_r4_stop({})
        for path in ["after-r4.json", "after.json", "before.json", "R4b-apply-1/io.json"]:
            with self.assertRaises(ValueError), patch.object(review.io, "regular", side_effect=AssertionError):
                review.write(review.PROOFS / path, {}, r5=True)

    def test_r6_requires_both_prior_windows_observations(self):
        baseline = dict(Schema="KernAid.RC11.Link.v1", CaseId="case", BootUtc="date", Stage="Complete",
                        GuestId="06946421-77db-4b33-9942-639e7ffd9aeb", Volume=dict(IdHash="id"),
                        Ok=True, Reason="", Restored=False, Checks=dict(Build=26300, Unmanaged=True, ListenerAbsent=True))
        pre = dict(baseline, Action="Preflight", Network=dict(PnpCode=0, NativeProblem=0, ConfigFlags=0,
                   IdentitySHA256="nic"), WinHTTP=dict(Mode="DIRECT", NativeMode=1))
        fault = dict(baseline, Action="VerifyFault", Network=dict(PnpCode=22, NativeProblem=22, ConfigFlags=1,
                     IdentitySHA256="nic"), WinHTTP=dict(Mode="LOOPBACK", NativeMode=3))

        def verify(after, bad_pin=False):
            records = [json.dumps(row).encode() for row in (pre, after)]
            pins = tuple((name, sha256(data).hexdigest()) for (name, _), data in zip(run.LINK_RECEIPTS, records))
            if bad_pin:
                records[-1] += b" "
            with patch.object(run, "LINK_RECEIPTS", pins), patch.object(review.io, "regular"), \
                    patch.object(Path, "open", side_effect=[BytesIO(x) for x in records]):
                run.verify_link_receipts()

        verify(fault)
        with self.assertRaises(ValueError):
            verify(fault, True)
        for change in (dict(CaseId="other"), dict(BootUtc="other"), dict(Volume=dict(IdHash="other")),
                       dict(Network=pre["Network"]), dict(WinHTTP=pre["WinHTTP"]),
                       dict(Checks=dict(fault["Checks"], ListenerAbsent=False))):
            with self.assertRaises(ValueError):
                verify(dict(fault, **change))

    def test_r6_context_requires_ordered_evidence_and_no_extra_consent(self):
        self.assertEqual(review.after_name(False, False, True), "after-r6")
        for verdict in [run.LOCAL, run.STOP]:
            old = serial(verdict, context=True)
            raw = old.replace(run.FACTS[-1], b"\n".join([run.FACTS[-1], *run.EVIDENCE]))
            run.verify_serial(raw, verdict, r6=True)
            self.assertEqual(run.context_receipt(raw, False, True)["evidence_bits"], [4, 8])
            with self.assertRaises(ValueError):
                run.verify_serial(raw, verdict, r4=True)
            for bad in (old, raw.replace(run.EVIDENCE[0], run.EVIDENCE[1]),
                        raw.replace(run.EVIDENCE[1], run.EVIDENCE[1] + b"\n" + run.SEND)):
                with self.assertRaises(ValueError):
                    run.verify_serial(bad, verdict, r6=True)
        direct = serial(run.LOCAL)
        run.verify_serial(direct, run.LOCAL, r6=True)
        self.assertEqual(run.context_receipt(direct, False, True)["evidence_bits"], [])

    def test_r6_rechecks_receipts_before_each_key_and_never_scrolls_after_preview(self):
        raw = serial(run.STOP, context=True).replace(run.FACTS[-1], b"\n".join([run.FACTS[-1], *run.EVIDENCE]))
        first = raw.partition(run.OPEN)[0]
        preview = raw.partition(run.CONTEXT)[0]
        station = Mock(r4=False, r5=False, r6=True, r7=False, work=review.R6_WORK, down=None, online=raw.index(b"KERNAID_AI_PREVIEW"))
        station.transcript.return_value = first

        def find(_, marker, cursor, _timeout):
            end = raw.index(b"\n", raw.index(marker.encode(), cursor)) + 1
            return raw[cursor:end], end

        for approved in (0, 1, 2):
            m = Mock(work=review.R6_WORK)
            valid = [None] * approved + [ValueError("drift")]
            with patch.object(run.trial, "pending", side_effect=[first, preview]), \
                    patch.object(run, "event", side_effect=find), patch.object(run, "shot"), \
                    patch.object(run, "health", return_value=0), \
                    patch.object(run, "verify_link_receipts", side_effect=valid):
                if approved == 2:
                    self.assertEqual(run.clarify(m, station, len(first))[0], run.STOP)
                else:
                    with self.assertRaises(ValueError):
                        run.clarify(m, station, len(first))
                keys = [x.args[0] for x in m.key.call_args_list]
                self.assertEqual(keys, ["c", "1", "2", "3", "4"] + ["5", "6"][:approved]
                                 + (["down"]*16 + ["ret", "s"] if approved == 2 else []))

    def test_r4_second_recheck_stops_without_a_disk_confirmation(self):
        station, machine = Mock(), Mock()
        station.transcript.return_value = serial(run.STOP, context=True)
        with patch.object(run, "consult", return_value=run.STOP), patch.object(run, "shot"), \
                patch.object(run.trial, "pending"), patch.object(run, "health", return_value=0):
            proof = run.scenario(machine, station, [], r4=True)
        machine.key.assert_not_called()
        self.assertEqual(proof["opinions"], 2)
        self.assertEqual(proof["context_bits"], [1, 2, 4, 8])
        self.assertEqual(proof["local_approvals"], 0)
        self.assertTrue(proof["diagnostic_only"])

    def test_r7_technical_review_never_credits_the_model_with_a_positive_opinion(self):
        manual = technical_serial()
        run.verify_serial(manual, run.STOP, 3, r7=True)
        self.assertTrue(run.context_receipt(manual, False, r7=True)["manual_review"])
        run.verify_serial(serial(run.LOCAL), run.LOCAL, 3, r7=True)
        self.assertFalse(run.context_receipt(serial(run.LOCAL), False, r7=True)["manual_review"])
        for marker in (run.TECH_AVAILABLE, run.TECH_STARTED, run.TECH_CHECKED,
                       b"KERNAID_WIFI_STOPPED", b"LAB_ROUTE_GONE", run.EVIDENCE[1]):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                run.verify_serial(manual.replace(marker, b""), run.STOP, r7=True)
        for bad in (manual.replace(run.TECH_CHECKED, run.REVALIDATED),
                    manual.replace(run.TECH_AVAILABLE, run.PLAN),
                    manual.replace(run.TECH_STARTED, run.TECH_STARTED+b"\n"+run.TECH_STARTED)):
            with self.assertRaises(ValueError):
                run.verify_serial(bad, run.STOP, r7=True)

    def test_r7_manual_path_requires_both_evidence_checks_and_fresh_local_read(self):
        raw = technical_serial()
        ready = raw.partition(run.TECH_STARTED)[0]
        before = raw.partition(b"KERNAID_BATCH_AUTHORIZED")[0]
        station = Mock(r7=True, work=review.R7_WORK)
        station.transcript.return_value = raw
        for checks in (0, 1, 2):
            machine = Mock(work=review.R7_WORK)
            with patch.object(run, "consult", return_value=run.STOP), patch.object(run, "shot"), \
                    patch.object(run.trial, "pending", side_effect=[ready, before]), \
                    patch.object(run, "health", return_value=0), patch.object(run.trial, "position", return_value=len(ready)), \
                    patch.object(run, "event", side_effect=[(run.TECH_STARTED+b"\n", 1), (run.trial.READ, 2)]), \
                    patch.object(run.trial, "milestone"), patch.object(run.trial, "observe", return_value=3072), \
                    patch.object(run.trial, "Approval", return_value=Mock(approvals=1, late_inputs=0)), \
                    patch.object(run, "verify_technical_receipts", side_effect=[None]*checks + [ValueError("drift")]):
                if checks == 2:
                    job = run.scenario(machine, station, [], r7=True)
                    self.assertTrue(job["manual_review"] and job["revalidated"] and not job["diagnostic_only"])
                    self.assertEqual(job["review"], "recheck")
                else:
                    with self.assertRaises(ValueError):
                        run.scenario(machine, station, [], r7=True)
                self.assertEqual([x.args[0] for x in machine.key.call_args_list if x.args[0] != "down"],
                                 ["m", "s"][:checks])


if __name__ == "__main__":
    unittest.main()
