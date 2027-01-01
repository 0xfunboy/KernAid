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
        rows += ["KERNAID_BATCH_STEP action=" + action, ev.common.READ.decode(), "KA_RC6_WRITER"]
        if ev.RC23:
            rows.append("KERNAID_NTFS_PROBE code=0")
        rows.append(ev.common.WRITE.decode())
        if action in plan.done:
            if ev.RC23:
                n = plan.proxy_sectors if action.startswith("proxy-") else 1
                rows.extend([ev.DURABLE.decode()] * n)
            rows += [ev.common.READ.decode(), "KERNAID_BATCH_VERIFIED action=" + action]
        else:
            rows.extend([ev.DURABLE.decode()] * (plan.cut_sector if ev.RC23 else 1))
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
    if ev.RC23:
        build = "R2" if plan.undo else "R1"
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
    proof = dict(ev.common.bench.identity(ev.rb.LAB), build=build, step="undo" if plan.undo else "apply", attempt=1,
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
    if ev.RC23:
        proof["cut_sector"] = plan.cut_sector
        proof["usb_sha256"] = ("f" if build == "R2" else "e") * 64
        if plan.cut:
            files["cut-intent.json"]["cut_sector"] = plan.cut_sector
    return files


def recovery(prefix, phase, sectors=None, cut_sector=0):
    kind, scope = (("service", "servizio di stampa"), ("search", "servizio di ricerca"),
                   ("ethernet", "scheda ethernet"), ("proxy", "proxy winhttp"))[prefix - 1]
    action = kind + "-undo"
    n = cut_sector or (int(phase == "A") if sectors is None else sectors)
    plan = ev.Plan(True, prefix, int(bool(cut_sector)), bool(cut_sector), [action], cut_sector, 3)
    files = fixture(plan, "b" * 64, "c" * 64)
    proof = files["result.json"]
    proof["single_recovery"] = True
    last = action + "-pending" if cut_sector else "after-verification"
    proof["io_samples"][:] = [dict(proof["io_samples"][0])] + proof["io_samples"][-2:]
    for row, name in zip(proof["io_samples"], ("before-plan", "before-confirmation", last)):
        row["phase"] = name
        row["fixture"] = stats(int(name == last))
    lines = ["KERNAID_GUI_READY mode=uefi", "KERNAID_NET state=no-device", "KERNAID_AI_PREVIEW",
             "KERNAID_OFFLINE_TARGETS count=3", "KERNAID_OFFLINE_SELECTED index=1",
             f"KERNAID_OFFLINE_START action={kind}-recovery", ev.common.READ.decode(),
             f"KERNAID_OFFLINE_REPORT action={kind}-recovery apply=0 undo=1",
             f"KERNAID_OFFLINE_CONFIRM action={action}", f"KERNAID_OFFLINE_START action={action}",
             "KA_RC6_WRITER", ev.common.READ.decode(), "KERNAID_NTFS_PROBE code=0", ev.common.WRITE.decode()]
    lines += [ev.DURABLE.decode()] * n
    if not cut_sector:
        lines += [ev.common.READ.decode(), f"KERNAID_{kind.upper()}_UNDO_OK",
                  f"KERNAID_OFFLINE_REPORT action={action} apply=0 undo=0"]
    raw = files["serial.log"] = ("\n".join(lines) + "\n").encode()
    proof["exercise"].update(local_chat="annulla riparazione " + scope, full_auto=False,
                             reviewed=False, verified_action=None if cut_sector else action, registry_writes=n,
                             serial_sha256=sha256(raw).hexdigest())
    if cut_sector:
        proof["exercise"].update(saw_link_down=False, specialists=False, observations=[])
        files["cut-intent.json"].update(pre_cut_serial_sha256=sha256(raw).hexdigest(),
                                        pre_cut_serial_size=len(raw))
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


class SectorProofs(unittest.TestCase):
    """Keep the CLI's RC23 profile separate from RC22 and all other tests."""
    read = Proofs.read

    def setUp(self):
        self.addCleanup(patch.stopall)
        reader = ev.rb.cap.load("rc22_readback")
        with patch.dict(sys.modules, {"rc22_readback": reader}):
            profile = ev.rb.cap.load("rc22_evidence")
        patch.object(sys.modules[__name__], "ev", profile).start()
        ev.select_rc23()
        self.work = {}
        self.private = {"Work-pre.sha256": b"a" * 64}
        patch.object(ev.common.bench, "RC23_BUILDS", {"R1": "e" * 64, "R2": "f" * 64}).start()
        patch.object(ev.common, "read_private", self.read).start()
        patch.object(ev.check, "read_json", self.read).start()
        patch.object(Path, "exists", lambda p: p.name in self.work[p.parent.name]).start()

    def chain(self, states, total=3):
        """Only disk readback is stubbed. Build independent retained summary commitments."""
        passes, prior, steps, deltas = [], ev.rb.State(0), [], {}
        chain = sha256(ev.rb.DOMAIN)
        for i, state in enumerate([prior, *states]):
            name = "obs" + str(i)
            if i:
                before, after = chr(96 + i) * 64, chr(97 + i) * 64
                if prior.phase:
                    cut_sector = prior.sectors - state.sectors if state.phase else 0
                    files = recovery(prior.count + 1, prior.phase, prior.sectors, cut_sector)
                else:
                    undo = prior.count != 0
                    prefix = prior.count if undo else 4
                    count = prior.count - state.count if undo else state.count + bool(state.phase)
                    order = ev.common.ACTIONS[:prefix][::-1] if undo else ev.common.ACTIONS
                    actions = [key + ("-undo" if undo else "-apply") for key in order[:count]]
                    sectors = 1 if state.count == 2 else total
                    cut = (sectors - state.sectors if undo else state.sectors) if state.phase else 0
                    plan = ev.Plan(undo, prefix, count if state.phase else 0, bool(state.phase),
                                   actions, cut, total)
                    files = fixture(plan, before, after)
                proof = files["result.json"]
                proof.update(before=before, after=after, attempt=i)
                if ev.RC24:
                    proof.update(build="R2", usb_sha256="f" * 64, attempt=(1 if i < 3 else 2))
                    if i == 3:
                        proof["exercise"]["radio"]["security"] = "WPA3-SAE"
                trial = f"{proof['build']}-{proof['step']}-{proof['attempt']}"
                self.work[trial] = files
                passes.append(f"{trial}:{name}:{state.label}")
            chain.update((state.label + "\0").encode())
            self.work[name] = {"readback.json": {"name": name}, "objects.json": {"obs": i}}
            for value in self.work[name].values():
                chain.update(json.dumps(value, sort_keys=True).encode())
            size = None if not state.phase else (1 if state.count == 2 else total)
            side = None if not state.phase else (
                "before" if state.sectors == 0 else "after" if state.sectors == size else "partial")
            for key in ev.rb.ORDER[:state.count + (side == "after")]:
                deltas[key] = dict(changed_sectors=total if key == "proxy" else 1)
            steps.append(dict(name=name, active=ev.rb.ORDER[:state.count], pending=state.pending,
                              pending_side=side, pending_sectors=state.sectors, total_sectors=size,
                              phases={}, registry={}, live_compared={}, restored=i > 0 and state.count == 0,
                              pending_resolved=prior.pending if state.pending != prior.pending else None))
            summary = dict(steps=steps, chain_sha256=chain.hexdigest(), pending=state.pending,
                           checked_deltas=deltas, windows_function_tested=False, interruption_proven=False,
                           complete_rollbacks=sum(s["restored"] for s in steps), verified_rollback=steps[-1]["restored"])
            self.private[name + ".json"] = json.dumps(summary).encode()
            prior = state
        patch.object(ev.rb, "verify", lambda items: summary).start()
        return passes

    def test_rc24_complete_series_and_negative_receipts(self):
        domain, receipts = ev.DOMAIN, ev.rb.DOMAIN
        ev.select_rc24()
        self.assertNotEqual(ev.DOMAIN, domain)
        self.assertNotEqual(ev.rb.DOMAIN, receipts)
        self.assertEqual(ev.ROOT, ev.common.bench.RC24 / "Prove")
        labels = self.chain([State(4), State(0), State(4)])
        summary = ev.verify("obs0", labels, "d" * 64)
        self.assertEqual(summary["schema"], "KernAid.RC24.repair.v1")
        self.assertEqual(summary["bench"], "KernAid-RC24-Lab")
        self.assertEqual(summary["initial_sha256"], "a" * 64)
        self.assertEqual(summary["final_sha256"], "d" * 64)
        self.assertEqual(ev.qualify_repair(summary, "f" * 64),
                         dict(usb_sha256="f" * 64, boots=3, gemrouter_runs=2, power_cuts=0, complete_rollbacks=1))
        with self.assertRaises(ValueError):
            ev.qualify_repair(summary, "e" * 64)
        with self.assertRaises(ValueError):
            ev.verify("obs0", labels, "c" * 64)
        first = self.work["R2-apply-1"]["result.json"]
        last = self.work["R2-apply-2"]["result.json"]
        for row, changes in ((first, dict(bench="KernAid-RC23-Lab")), (first, dict(cut=1)),
                             (last, dict(before="b" * 64)), (last, dict(usb_sha256="e" * 64)),
                             (last["exercise"], dict(local_approvals=2)), (last["exercise"], dict(gemrouter=False)),
                             (last["exercise"]["radio"], dict(security="WPA2-PSK"))):
            with self.subTest(changes=changes), patch.dict(row, changes), self.assertRaises(ValueError):
                ev.verify("obs0", labels, "d" * 64)

    def test_rc24_partial_checks_do_not_qualify(self):
        ev.select_rc24()
        for states in ([State(4)], [State(4), State(0)]):
            labels = self.chain(states)
            summary = ev.verify("obs0", labels)
            with self.assertRaisesRegex(ValueError, "incomplete repair series"):
                ev.qualify_repair(summary, "f" * 64)

    def test_partial_apply_recovery_and_prefix_rollback(self):
        for count, sectors in ((3, 1), (3, 2), (3, 3), (2, 1)):
            with self.subTest(count=count, sectors=sectors):
                labels = self.chain([State(count, "A", sectors), State(count), State(0)])
                summary = ev.verify("obs0", labels)
                cut, single, batch = summary["passes"]
                self.assertEqual(cut["cut_sector"], sectors)
                self.assertEqual(cut["pending_sectors"], sectors)
                self.assertEqual(single["recovery_registry_writes"], sectors)
                self.assertEqual(single["rechecked"], ["proxy-undo" if count == 3 else "ethernet-undo"])
                self.assertEqual(len(batch["rechecked"]), count)
                self.assertTrue(summary["verified_rollback"])

    def test_inverse_cut_counts_and_full_proxy_delta(self):
        for count, left in ((3, 2), (3, 1), (3, 0), (2, 0)):
            with self.subTest(count=count, left=left):
                labels = self.chain([State(4), State(count, "U", left), State(count)])
                summary = ev.verify("obs0", labels)
                _, cut, single = summary["passes"]
                self.assertEqual(cut["cut_sector"], (3 if count == 3 else 1) - left)
                self.assertEqual(single["recovery_registry_writes"], left)
                if count == 2:
                    # The complete WinHTTP undo must precede the Ethernet cut.
                    files = self.work["R2-undo-2"]
                    raw = files["serial.log"].replace(ev.DURABLE + b"\r\n", b"", 1)
                    plan = ev.plan_for(files["result.json"], State(4), State(2, "U", 0), 3)
                    with self.assertRaisesRegex(ValueError, "durable write count"):
                        ev.transcript(raw, files["result.json"]["exercise"], plan, 2)

    def test_second_interruption_in_single_recovery_then_finish(self):
        for prior in ([State(3, "A", 2)], [State(4), State(3, "U", 2)]):
            with self.subTest(prior=prior):
                labels = self.chain([*prior, State(3, "U", 1), State(3), State(0)])
                result = ev.verify("obs0", labels)
                again, last = result["passes"][-3:-1]
                self.assertEqual(result["power_cuts"], 2)
                self.assertTrue(again["single_recovery"] and again["power_cut"])
                self.assertEqual(again["rechecked"], [])
                self.assertEqual(again["pending_action"], "proxy-undo")
                self.assertEqual(last["recovery_registry_writes"], 1)
                intent = self.work[again["name"]]["cut-intent.json"]
                intent["cut_sector"] = 2
                with self.assertRaisesRegex(ValueError, "cut intent"):
                    ev.verify("obs0", labels)

    def test_pending_label_and_commitment_are_checked_before_recovery(self):
        labels = self.chain([State(3, "A", 1)])
        summary = ev.verify("obs0", labels)
        self.assertEqual((summary["pending"], summary["pending_sectors"], summary["total_sectors"]),
                         ("proxy", 1, 3))
        with self.assertRaises(ValueError):
            ev.verify("obs0", [labels[0][:-1] + "2"])
        files = self.work["R1-apply-1"]
        for sector in (False, True, 0, 2, 4, None):
            files["result.json"]["cut_sector"] = sector
            with self.assertRaises(ValueError):
                ev.verify("obs0", labels)
        files["result.json"]["cut_sector"] = 1
        saved = json.loads(self.private["obs1.json"])
        saved["steps"][1]["pending_sectors"] = 2
        self.private["obs1.json"] = json.dumps(saved).encode()
        with self.assertRaisesRegex(ValueError, "readback summary"):
            ev.verify("obs0", labels)

    def test_completed_proxy_counts_come_from_projection_in_both_directions(self):
        labels = self.chain([State(4), State(0)], total=5)
        self.assertTrue(ev.verify("obs0", labels)["verified_rollback"])
        for name, old, new in (("R1-apply-1", State(0), State(4)), ("R2-undo-2", State(4), State(0))):
            proof = self.work[name]["result.json"]
            raw = self.work[name]["serial.log"]
            plan = ev.plan_for(proof, old, new, 5)
            for n in (4, 6):
                marker = ev.DURABLE + b"\r\n"
                altered = raw.replace(marker * 5, marker * n)
                self.assertNotEqual(altered, raw)
                with self.assertRaisesRegex(ValueError, "durable write count"):
                    ev.transcript(altered, proof["exercise"], plan, proof["attempt"])
            proof["cut_sector"] = 1
            with self.assertRaisesRegex(ValueError, "cut sector"):
                ev.plan_for(proof, old, new, 5)

    def test_single_cut_has_one_intent_without_false_readback(self):
        files = recovery(4, "A", 2, 1)
        proof, raw = files["result.json"], files["serial.log"]
        args = (proof, State(3, "A", 2), State(3, "U", 1), files["io.json"])
        plan = ev.single_recovery(*args, raw)
        for extra in (ev.common.READ, ev.DURABLE, b"KERNAID_PROXY_UNDO_OK",
                      b"KERNAID_OFFLINE_CONFIRM action=proxy-undo"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                ev.single_recovery(*args, raw + extra + b"\n")
        # A self-consistent pin which ends before the durable signal is insufficient.
        early = raw[:raw.index(ev.DURABLE)]
        record = dict(files["cut-intent.json"], pre_cut_serial_size=len(early),
                      pre_cut_serial_sha256=sha256(early).hexdigest())
        with self.assertRaisesRegex(ValueError, "recovery order"):
            ev.verify_intent(record, proof, raw, plan)
        proof["exercise"]["verified_action"] = "proxy-undo"
        with self.assertRaisesRegex(ValueError, "invalid local"):
            ev.single_recovery(*args, raw)

    def test_wrong_lab_and_cross_profile_media_are_rejected(self):
        for wrong in ("O4-apply-1:bad:3A1", "R1-apply-1:bad:3A", "R2-undo-1:bad:2U"):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                ev.parse("obs0", [wrong])
        labels = self.chain([State(3, "A", 1)])
        proof = self.work["R1-apply-1"]["result.json"]
        proof["bench"] = ev.common.bench.RC22.name
        with self.assertRaises(ValueError):
            ev.verify("obs0", labels)
        proof.update(ev.common.bench.identity(ev.common.bench.RC23))
        proof["usb_sha256"] = ev.common.bench.RC22_BUILDS["R1"]
        with self.assertRaises(ValueError):
            ev.verify("obs0", labels)


class FinalMediaTests(unittest.TestCase):
    pin = "f" * 64

    def coverage(self):
        def step(**kwargs):
            defaults = dict(usb_sha256=self.pin, full_auto=False, gemrouter=False, power_cut=False,
                            restored=False, pending=None, pending_action=None, single_recovery=False,
                            rechecked=[], recovery_registry_writes=None)
            return {**defaults, **kwargs}

        def proxy(n, apply=False, retry=False):
            return step(pending="proxy", pending_side="partial", pending_sectors=n, total_sectors=3,
                        pending_action="proxy-apply" if apply else "proxy-undo", single_recovery=retry,
                        power_cut=True, full_auto=not retry, gemrouter=apply)

        def finish(n):
            return step(single_recovery=True, rechecked=["proxy-undo"], recovery_registry_writes=n)

        def repair():
            return step(full_auto=True, gemrouter=True, rechecked=[a + "-apply" for a in ev.common.ACTIONS])

        return dict(passes=[
            proxy(2, apply=True), proxy(1, retry=True), finish(1),
            step(pending="ethernet", pending_action="ethernet-undo", power_cut=True, pending_sectors=0),
            step(single_recovery=True, rechecked=["ethernet-undo"], recovery_registry_writes=0),
            step(restored=True), repair(), proxy(2), finish(2), step(restored=True),
            proxy(1, apply=True), finish(1), step(restored=True), repair(),
        ])

    def test_require_the_whole_matrix_on_the_final_usb(self):
        series = self.coverage()
        valid = ev.qualify_media(series, self.pin)
        self.assertEqual((valid["apply_after"], valid["power_cuts"], valid["proxy_recovery_writes"]),
                         ([1, 2], 5, [1, 2, 1]))
        series["passes"] = self.coverage()["passes"][:6] + series["passes"]
        for trial in series["passes"][:6]:
            trial["usb_sha256"] = "e" * 64
        self.assertEqual(valid, ev.qualify_media(series, self.pin))
        for trial in series["passes"][6:12]:
            trial["usb_sha256"] = "e" * 64
        with self.assertRaises(ValueError):
            ev.qualify_media(series, self.pin)

    def test_reject_incomplete_or_repeated_sector_recovery(self):
        for index, field, value in [(0, "gemrouter", False), (1, "pending_sectors", 2),
                                    (2, "recovery_registry_writes", 2), (4, "recovery_registry_writes", 1),
                                    (8, "single_recovery", False), (-1, "rechecked", [])]:
            with self.subTest(index=index, field=field):
                series = self.coverage()
                series["passes"][index][field] = value
                with self.assertRaises(ValueError):
                    ev.qualify_media(series, self.pin)


if __name__ == "__main__":
    unittest.main()
