"""Verify QEMU evidence in memory, without opening lab or VM files."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

if os.name != "nt" or not hasattr(os.path, "isreserved"):
    raise unittest.SkipTest("The VHDX reader requires Windows Python 3.13 or later")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rc22_evidence as ev


State = ev.rb.State
LABELS = ["O4-apply-1:cut2:2", "R1-undo-1:undo2:0"]
RADIO = dict(wireless_only=True, security="WPA2-PSK", carrier=True, dhcp=True, gemrouter=True,
             ap_down=True, route_and_dns_gone=True, station_stopped=True, offline=True)


def serial(plan, following=False):
    if plan.undo:
        rows = ["KERNAID_GUI_READY mode=uefi", "KERNAID_NET state=no-device"]
    else:
        rows = ["LAB_WLAN_ONLY", "KERNAID_GUI_READY mode=bios", "KERNAID_GUI_WLAN_START",
                "KERNAID_WIFI_PACK_OK", "KERNAID_WIFI_ASSOCIATED", "KERNAID_WIFI_DHCP_OK",
                "KERNAID_GUI_WLAN_CONNECTED", "LAB_CARRIER_OK", "LAB_ROUTE_OK", "KERNAID_NET state=ready"]
    suffix = f" undo={int(plan.undo)} count={plan.prefix}"
    rows += ["KERNAID_AI_PREVIEW", "KERNAID_OFFLINE_TARGETS count=3", "KERNAID_OFFLINE_SELECTED index=1",
             "KERNAID_WORKLIST_READY index=1", f"KERNAID_BATCH_PREFLIGHT undo={int(plan.undo)} count=4",
             ev.common.READ.decode(), "KERNAID_BATCH_READY" + suffix]
    if not plan.undo:
        rows += ["KERNAID_NET state=ready", "KERNAID_OFFLINE_ADVICE", "KERNAID_AI_CONFIRM",
                 "KERNAID_TOOL_PLAN source=gemrouter", "KERNAID_TOOL_DONE id=system", "KERNAID_AI_ANSWER_OK",
                 "KERNAID_OFFLINE_CHAT_PLAN action=batch-plan", "LAB_AP_DOWN", "LAB_ROUTE_GONE",
                 "KERNAID_WIFI_STOPPED", "KERNAID_NET state=no-device"]
    rows += ["KERNAID_BATCH_CONFIRM" + suffix, "KERNAID_BATCH_AUTHORIZED" + suffix]
    if not plan.undo:
        rows.append(ev.common.DIRECT.decode())
    for action in plan.actions:
        rows += ["KERNAID_BATCH_STEP action=" + action, ev.common.READ.decode(), "KA_RC6_WRITER",
                 ev.common.WRITE.decode()]
        if action in plan.done:
            rows += [ev.common.READ.decode(), "KERNAID_BATCH_VERIFIED action=" + action]
        else:
            rows.append(ev.DURABLE.decode())
    if not plan.cut:
        rows.append("KERNAID_BATCH_DONE" + suffix)
    if following:
        rows += ["KERNAID_BATCH_STEP action=ethernet-apply", ev.common.READ.decode()]
    return ("\r\n".join(rows) + "\r\n").encode("ascii")


def stats(step):
    return dict.fromkeys(ev.check.ERRORS, 0) | dict(rd_bytes=4096 * (step + 1), wr_bytes=512 * step,
                                                   flush_operations=step)


def fixture(plan, before, after):
    build = "R1" if plan.undo or plan.pending else "O4"
    raw = serial(plan)
    phases = ([] if plan.undo else ["live"]) + ["before-confirmation"]
    phases.extend(k + "-after" for k in plan.done)
    if plan.pending:
        phases.append(plan.actions[-1] + "-pending")
    if not plan.cut:
        phases.append("verified")
    n = 0
    samples = []
    for phase in phases:
        n += int(phase.endswith(("-after", "-pending")))
        samples.append(dict(phase=phase, healthy=True, running=True, backend_ok=True, boot=stats(0),
                            fixture=stats(n)))
    stop = dict(quit_acknowledged=True, orderly=True, exit_code=0)
    if plan.cut:
        stop = dict(quit_acknowledged=False, orderly=False, exit_code=1, power_cut=True)
    radio = None if plan.undo else RADIO.copy()
    job = dict(local_chat=ev.common.REQUEST, full_auto=True, local_approvals=1, keys_after_approval=0,
               serial_sha256=sha256(raw).hexdigest(), gemrouter=not plan.undo, no_virtual_nic=plan.undo,
               written_bytes=stats(n)["wr_bytes"], direct_confirmed=not plan.undo, rechecked=plan.done, radio=radio)
    if plan.cut:
        job.update(pending_action=plan.actions[-1] if plan.pending else None)
    else:
        job.update(saw_link_down=not plan.undo, specialists=False, observations=[] if plan.undo else ["system"])
    geometry = dict(block_bytes=32 << 20, logical_sector_bytes=512)
    proof = dict(bench=ev.rb.LAB.name, build=build, step="undo" if plan.undo else "apply", attempt=1,
                 prefix=plan.prefix, cut=plan.cut, pending_write=plan.pending, before=before, after=after,
                 usb_sha256=ev.common.bench.O4_SHA256 if build == "O4" else "e" * 64, io_samples=samples,
                 geometry=geometry, shutdown=stop, exercise=job)
    files = {"serial.log": raw, "result.json": proof,
             "io.json": dict(samples=samples, geometry=geometry, shutdown=stop)}
    if plan.cut:
        files["cut-intent.json"] = dict(schema=1, mode="pending" if plan.pending else "verified",
                                        actions=plan.actions, undo=plan.undo, single_approval=True,
                                        pre_cut_serial_size=len(raw), pre_cut_serial_sha256=sha256(raw).hexdigest(),
                                        block_stats=samples[-1]["fixture"])
    return files


def recovery(prefix, phase):
    kind, scope = (("service", "stampa"), ("search", "ricerca"))[prefix - 1]
    action = kind + "-undo"
    n = int(phase == "A")
    files = fixture(ev.Plan(True, prefix, 0, False, [action]), "b" * 64, "c" * 64)
    proof = files["result.json"]
    proof["single_recovery"] = True
    for row, name in zip(proof["io_samples"], ("before-plan", "before-confirmation", "after-verification")):
        row["phase"] = name
        row["fixture"] = stats(int(name == "after-verification"))
    lines = ["KERNAID_GUI_READY mode=uefi", "KERNAID_NET state=no-device", "KERNAID_AI_PREVIEW",
             "KERNAID_OFFLINE_TARGETS count=3", "KERNAID_OFFLINE_SELECTED index=1",
             f"KERNAID_OFFLINE_START action={kind}-recovery", ev.common.READ.decode(),
             f"KERNAID_OFFLINE_REPORT action={kind}-recovery apply=0 undo=1",
             f"KERNAID_OFFLINE_CONFIRM action={action}", f"KERNAID_OFFLINE_START action={action}",
             "KA_RC6_WRITER", ev.common.READ.decode(), "KERNAID_NTFS_PROBE code=0", ev.common.WRITE.decode()]
    lines += [ev.DURABLE.decode()] * n
    lines += [ev.common.READ.decode(), f"KERNAID_{kind.upper()}_UNDO_OK",
              f"KERNAID_OFFLINE_REPORT action={action} apply=0 undo=0"]
    raw = files["serial.log"] = ("\n".join(lines) + "\n").encode()
    proof["exercise"].update(local_chat="annulla riparazione servizio di " + scope, full_auto=False,
                             reviewed=False, verified_action=action, registry_writes=n,
                             serial_sha256=sha256(raw).hexdigest())
    return files


class Proofs(unittest.TestCase):
    def setUp(self):
        self.cut = ev.Plan(False, 4, 2, False, ["service-apply", "search-apply"])
        self.undo = ev.Plan(True, 2, 0, False, ["search-undo", "service-undo"])
        self.work = {"O4-apply-1": fixture(self.cut, "a" * 64, "b" * 64),
                     "R1-undo-1": fixture(self.undo, "b" * 64, "c" * 64)}
        self.private = {"Work-pre.sha256": b"a" * 64}
        self.addCleanup(patch.stopall)
        patch.object(ev.common.bench, "RC22_BUILDS", {"R1": "e" * 64}).start()
        patch.object(ev.common, "read_private", self.read).start()
        patch.object(ev.check, "read_json", self.read).start()
        patch.object(Path, "exists", lambda p: p.name in self.work[p.parent.name]).start()
        self.prepare_projections()

    def read(self, path, *args):
        value = self.private[path.name] if path.parent == ev.ROOT else self.work[path.parent.name][path.name]
        args[-1].update(value if isinstance(value, bytes) else json.dumps(value, sort_keys=True).encode())
        return value

    def prepare_projections(self):
        # Only the readback verifier is stubbed here. Its own tests exercise
        # real hash/delta and registry binding checks with synthetic hives.
        _, pairs = ev.parse("fault22", LABELS)
        chain = sha256(ev.rb.DOMAIN)
        steps = []
        for i, (name, state) in enumerate(pairs):
            chain.update(f"{state.count}{state.phase}\0".encode())
            self.work[name] = {"readback.json": {"name": name}, "objects.json": {"obs": i}}
            for value in self.work[name].values():
                chain.update(json.dumps(value, sort_keys=True).encode())
            steps.append(dict(name=name, active=ev.rb.ORDER[:state.count], pending=None,
                              pending_side=None, phases={}, registry={}, restored=i == 2))
            summary = dict(steps=steps, chain_sha256=chain.hexdigest(), pending=None,
                           checked_deltas={key: {} for key in ev.rb.ORDER[:2]} if i else {},
                           windows_function_tested=False, interruption_proven=False,
                           complete_rollbacks=int(i == 2), verified_rollback=i == 2)
            self.private[name + ".json"] = json.dumps(summary).encode()
        patch.object(ev.rb, "verify", lambda items: summary).start()

    def test_end_to_end_and_broken_disk_link(self):
        result = ev.verify("fault22", LABELS, "c" * 64)
        self.assertTrue(result["verified_rollback"])
        self.assertEqual(result["power_cuts"], 1)
        self.assertTrue(result["passes"][0]["gemrouter"])
        self.assertFalse(result["passes"][1]["gemrouter"])
        self.work["R1-undo-1"]["result.json"]["before"] = "d" * 64
        with self.assertRaisesRegex(ValueError, "disk pin chain"):
            ev.verify("fault22", LABELS)

    def test_no_forward_operation_after_pending_and_no_partial_clean_restore(self):
        proof = self.work["O4-apply-1"]["result.json"]
        with self.assertRaises(ValueError):
            ev.plan_for(proof, State(0, "A"), State(2))
        proof = self.work["R1-undo-1"]["result.json"]
        with self.assertRaises(ValueError):
            ev.plan_for(proof, State(2), State(1))
        with self.assertRaises(ValueError):
            ev.plan_for(proof, State(2, "A"), State(0))

    def test_batch_cannot_close_a_pending_step_even_with_matching_count(self):
        proof = self.work["R1-undo-1"]["result.json"]
        for phase in ("A", "U"):
            with self.assertRaisesRegex(ValueError, "undo plan differs"):
                ev.plan_for(proof, State(proof["prefix"] - 1, phase), State(0))

    def test_following_preparation_allowed_but_not_write(self):
        files = self.work["O4-apply-1"]
        raw = serial(self.cut, following=True)
        job = files["result.json"]["exercise"]
        ev.transcript(raw, job, self.cut, 1)
        with self.assertRaises(ValueError):
            ev.transcript(raw + b"KA_RC6_WRITER\n", job, self.cut, 1)
        with self.assertRaises(ValueError):
            ev.transcript(raw.replace(b"ethernet-apply", b"proxy-apply"), job, self.cut, 1)

    def test_pending_requires_durable_write_and_no_recheck(self):
        for undo in (False, True):
            plan = (ev.Plan(True, 3, 1, True, ["ethernet-undo"]) if undo else
                    ev.Plan(False, 4, 3, True, self.cut.actions + ["ethernet-apply"]))
            files = fixture(plan, "a" * 64, "b" * 64)
            raw, proof = files["serial.log"], files["result.json"]
            state = State(2, "U" if undo else "A")
            self.assertEqual(ev.plan_for(proof, State(3 if undo else 0), state), plan)
            ev.backend(proof, files["io.json"], plan)
            ev.verify_intent(files["cut-intent.json"], proof, raw, plan)
            for changed in [raw.replace(ev.DURABLE, b""), raw + ev.common.READ + b"\n",
                            raw.rstrip(), raw + ev.DURABLE + b"\n",
                            raw.replace(b"KA_RC6_WRITER", b"KA_RC6_WRITER\nKERNAID_NTFS_PROBE code=1")]:
                with self.assertRaises(ValueError):
                    ev.transcript(changed, proof["exercise"], plan, 1)

    def test_denies_forged_intent_and_orderly_exit_for_cut(self):
        files = self.work["O4-apply-1"]
        files["cut-intent.json"]["pre_cut_serial_size"] -= 1
        with self.assertRaisesRegex(ValueError, "cut intent"):
            ev.verify("fault22", LABELS)
        files["io.json"]["shutdown"]["exit_code"] = 0
        with self.assertRaisesRegex(ValueError, "forced QEMU"):
            ev.verify("fault22", LABELS)

    def test_requires_offline_execution_after_one_approval(self):
        raw = serial(self.cut)
        job = self.work["O4-apply-1"]["result.json"]["exercise"]
        for bad in (raw + b"KERNAID_NET state=ready\n", raw + b"KERNAID_AI_CONFIRM\n",
                    raw + b"KERNAID_WIFI_RESTARTED\n", raw.replace(b"LAB_ROUTE_GONE", b""),
                    raw + b"KERNAID_BATCH_AUTHORIZED undo=0 count=4\n",
                    raw.replace(b"source=gemrouter", b"source=local")):
            with self.assertRaises(ValueError):
                ev.transcript(bad, job, self.cut, 1)
        job["keys_after_approval"] = 1
        with self.assertRaisesRegex(ValueError, "approval"):
            ev.verify("fault22", LABELS)

    def test_requires_preceding_readback_pin_and_correct_media(self):
        original = self.private["cut2.json"]
        self.private["cut2.json"] = self.private["fault22.json"]
        with self.assertRaisesRegex(ValueError, "readback chain"):
            ev.verify("fault22", LABELS)
        self.private["cut2.json"] = original
        self.work["O4-apply-1"]["result.json"]["usb_sha256"] = "d" * 64
        with self.assertRaises(ValueError):
            ev.verify("fault22", LABELS)

    def test_refuses_stale_backend_and_early_writes(self):
        samples = self.work["O4-apply-1"]["io.json"]["samples"]
        samples[0]["fixture"]["wr_bytes"] = 1
        with self.assertRaisesRegex(ValueError, "before approval"):
            ev.verify("fault22", LABELS)
        samples[0]["fixture"]["wr_bytes"] = 0
        samples[-1]["fixture"]["flush_operations"] = samples[-2]["fixture"]["flush_operations"]
        with self.assertRaisesRegex(ValueError, "missing guest"):
            ev.verify("fault22", LABELS)

    def test_single_service_recovery_for_both_sides(self):
        for count in (0, 1):
            for phase in ("A", "U"):
                with self.subTest(count=count, phase=phase):
                    self.work["R1-undo-1"] = recovery(count + 1, phase)
                    step = ev.run_pass("R1-undo-1", "b" * 64, State(count, phase), State(count), sha256())
                    self.assertTrue(step["single_recovery"])
                    self.assertFalse(step["full_auto"])
                    self.assertEqual(step["rechecked"], [("service-undo", "search-undo")[count]])
                    with self.assertRaisesRegex(ValueError, "wrong target"):
                        ev.run_pass("R1-undo-1", "b" * 64, State(count), State(count), sha256())
                    with self.assertRaisesRegex(ValueError, "invalid local service"):
                        ev.run_pass("R1-undo-1", "b" * 64, State(count, "U" if phase == "A" else "A"),
                                    State(count), sha256())

    def test_rejects_late_write_or_second_approval_during_single_recovery(self):
        files = recovery(1, "U")
        for extra in (ev.DURABLE, b"KERNAID_OFFLINE_CONFIRM action=service-undo",
                      b"KERNAID_NET state=ready", b"KERNAID_BATCH_STEP action=service-apply"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                ev.single_recovery(files["result.json"], State(0, "U"), State(0), files["io.json"],
                                   files["serial.log"] + extra + b"\n")


if __name__ == "__main__":
    unittest.main()
