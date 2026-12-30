//! Fixed, local-only checks. The provider and webview cannot select commands,
//! pass parameters, or obtain their raw output.
use super::{
    FixedCommandFailure, FixedCommandOutput, Observation, QUALIFIED_MACOS_MAX_OUTPUT_BYTES,
    complete_macos_command, complete_macos_route_command, macos_resident as resident,
};
use kernaid_macos_pack::checks::{Check, Probe, Selection, investigate_with};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const STALE: &str = "Sessione macOS scaduta o disco cambiato. Ripeti la diagnosi.";

#[derive(serde::Deserialize)]
#[serde(tag = "mode", rename_all = "camelCase", deny_unknown_fields)]
enum Request {
    Prepare {},
    Execute { ticket: String, tools: Selection },
}

/// One resident window, one live continuation. This never holds a description,
/// a credential, a raw command response, or a provider response.
pub(super) struct Slot(Mutex<Option<Pending>>);

struct Pending {
    ticket: String,
    deadline: Instant,
    baseline: Vec<Observation>,
}

#[cfg(target_os = "macos")]
pub(super) static ACTIVE: Slot = Slot::new();

impl Slot {
    pub(super) fn dispatch(
        &self,
        follow_up: Option<serde_json::Value>,
        budget: Duration,
        inventory: impl FnOnce() -> Vec<Observation>,
        fresh_storage: impl FnOnce() -> (Observation, Observation),
        run: impl FnMut(
            &str,
            &[&str],
            Duration,
            usize,
        ) -> Result<FixedCommandOutput, FixedCommandFailure>,
    ) -> Result<super::MacosInventory, String> {
        let request = follow_up
            .map(serde_json::from_value::<Request>)
            .transpose()
            .map_err(|_| "Richiesta controlli macOS non valida.".to_owned())?;
        let started = Instant::now();
        let (mut observations, selection) = match &request {
            Some(Request::Execute { ticket, tools }) => {
                (self.consume(ticket, fresh_storage)?, Some(tools))
            }
            _ => {
                self.clear()?;
                (inventory(), None)
            }
        };
        let checks = collect(&observations, started + budget, selection, run);
        if started.elapsed() > budget {
            return Err("Tempo disponibile per i controlli macOS esaurito.".to_owned());
        }
        let ticket = if matches!(&request, Some(Request::Prepare {})) {
            self.prepare(&observations, &checks)?
        } else {
            None
        };
        if selection.is_some() {
            observations.clear();
        }
        Ok(super::MacosInventory {
            observations,
            checks,
            ticket,
        })
    }

    const fn new() -> Self {
        Self(Mutex::new(None))
    }

    fn clear(&self) -> Result<(), String> {
        self.0.lock().map_err(|_| STALE)?.take();
        Ok(())
    }

    fn prepare(
        &self,
        observations: &[Observation],
        checks: &[Check],
    ) -> Result<Option<String>, String> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        self.clear()?;
        if matches!(checks, [Check::SmartFailure | Check::StorageUnavailable]) {
            return Ok(None);
        }
        let names = [
            "macos.storage.identity",
            "macos.network.state",
            "macos.launchd.state",
            "macos.snapshots.inventory",
        ];
        let mut baseline = Vec::new();
        for name in names {
            let mut matching = observations.iter().filter(|item| item.collector == name);
            let Some(item) = matching.next() else {
                return Ok(None);
            };
            if matching.next().is_some()
                || !item.success
                || item.truncated
                || item.trust != "observed-untrusted"
            {
                return Ok(None);
            }
            baseline.push(item.clone());
        }
        let ticket = NEXT.fetch_add(1, Ordering::Relaxed).to_string();
        *self.0.lock().map_err(|_| STALE)? = Some(Pending {
            ticket: ticket.clone(),
            deadline: Instant::now() + Duration::from_secs(120),
            baseline,
        });
        Ok(Some(ticket))
    }

    fn consume(
        &self,
        ticket: &str,
        fresh_storage: impl FnOnce() -> (Observation, Observation),
    ) -> Result<Vec<Observation>, String> {
        let mut pending = self.0.lock().map_err(|_| STALE)?.take().ok_or(STALE)?;
        if pending.ticket != ticket || Instant::now() >= pending.deadline {
            return Err(STALE.to_owned());
        }
        let (storage, identity) = fresh_storage();
        if Instant::now() >= pending.deadline
            || identity.collector != "macos.storage.identity"
            || !identity.success
            || identity.truncated
            || identity.trust != "observed-untrusted"
            || identity.output != pending.baseline[0].output
        {
            return Err(STALE.to_owned());
        }
        pending.baseline.push(storage);
        Ok(pending.baseline)
    }
}

const MAX_TIME: Duration = Duration::from_secs(10);
const MAX_PROBE_TIME: Duration = Duration::from_secs(2);
const MEMORY_INTERVAL: Duration = Duration::from_secs(1);

pub(super) fn collect(
    observations: &[Observation],
    inventory_deadline: Instant,
    selection: Option<&Selection>,
    mut run: impl FnMut(
        &str,
        &[&str],
        Duration,
        usize,
    ) -> Result<FixedCommandOutput, FixedCommandFailure>,
) -> Vec<Check> {
    // Leave time for terminating a child and draining both capped pipes.
    let start = Instant::now();
    let deadline = (start + MAX_TIME).min(
        inventory_deadline
            .checked_sub(Duration::from_secs(4))
            .unwrap_or(start),
    );
    let mut read = |program: &'static str, args: &[&str], cap: usize| {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        if remaining < Duration::from_millis(100) {
            return None;
        }
        let result = run(program, args, remaining.min(MAX_PROBE_TIME), cap);
        if Instant::now() > deadline {
            return None;
        }
        if program == resident::ROUTE {
            let route = complete_macos_route_command(result).ok()?;
            // Exit 1 may reflect a command/permission error, not a missing route.
            match (route.exit_code, route.stderr.trim()) {
                (0, "") if !route.stdout.trim().is_empty() => Some(route),
                (1, "route: writing to routing socket: not in table")
                    if route.stdout.trim().is_empty() =>
                {
                    Some(route)
                }
                _ => None,
            }
        } else {
            complete_macos_command(result).ok()
        }
    };
    investigate_with(
        |name| {
            let mut matching = observations.iter().filter(|o| o.collector == name);
            let item = matching.next()?;
            (matching.next().is_none()
                && item.trust == "observed-untrusted"
                && item.success
                && !item.truncated)
                .then_some(item.output.as_str())
        },
        selection,
        |probe| match probe {
            Probe::Power => Some(read("/usr/bin/pmset", &["-g", "batt"], 4096)?.stdout),
            Probe::Memory | Probe::MemoryAfterDelay => {
                if probe == Probe::MemoryAfterDelay {
                    if deadline.saturating_duration_since(Instant::now()) <= MEMORY_INTERVAL {
                        return None;
                    }
                    std::thread::sleep(MEMORY_INTERVAL);
                }
                Some(read("/usr/bin/vm_stat", &[], 16384)?.stdout)
            }
            Probe::Network => {
                let nwi = read(
                    resident::SCUTIL,
                    &resident::NWI_ARGS,
                    QUALIFIED_MACOS_MAX_OUTPUT_BYTES,
                )?;
                let route = read(resident::ROUTE, &resident::ROUTE_ARGS, 16384)?;
                let dns = read(
                    resident::SCUTIL,
                    &resident::DNS_ARGS,
                    QUALIFIED_MACOS_MAX_OUTPUT_BYTES,
                )?;
                resident::normalize_network(&nwi.stdout, route.exit_code, &dns.stdout).ok()
            }
            Probe::UserServices => {
                let services = read(
                    resident::LAUNCHCTL,
                    &resident::LAUNCHCTL_ARGS,
                    QUALIFIED_MACOS_MAX_OUTPUT_BYTES,
                )?;
                resident::normalize_launchd_user(&services.stdout).ok()
            }
            Probe::Snapshots => {
                let snapshots = read(
                    resident::TMUTIL,
                    &resident::SNAPSHOT_ARGS,
                    QUALIFIED_MACOS_MAX_OUTPUT_BYTES,
                )?;
                let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
                resident::normalize_snapshots(&snapshots.stdout, now.as_secs()).ok()
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernaid_macos_pack::checks::NetworkState;
    use serde_json::json;

    fn observation(collector: &'static str, output: &str) -> Observation {
        Observation {
            collector,
            trust: "observed-untrusted",
            output: output.to_owned(),
            success: true,
            truncated: false,
        }
    }

    fn baseline() -> [Observation; 5] {
        [
            observation(
                "macos.storage.inventory",
                include_str!("../../../../packs/macos/fixtures/diagnostics/healthy/storage.json"),
            ),
            observation(
                "macos.network.state",
                include_str!(
                    "../../../../packs/macos/fixtures/diagnostics/incidents/network-route-missing.json"
                ),
            ),
            observation(
                "macos.launchd.state",
                include_str!(
                    "../../../../packs/macos/fixtures/diagnostics/incidents/launchd-failures.json"
                ),
            ),
            observation(
                "macos.apfs.capacity",
                include_str!(
                    "../../../../packs/macos/fixtures/diagnostics/incidents/apfs-low-space.json"
                ),
            ),
            observation(
                "macos.snapshots.inventory",
                include_str!(
                    "../../../../packs/macos/fixtures/diagnostics/incidents/snapshots-many.json"
                ),
            ),
        ]
    }

    fn output(stdout: &str) -> FixedCommandOutput {
        FixedCommandOutput {
            exit_code: 0,
            stdout: stdout.to_owned(),
            stderr: String::new(),
        }
    }

    #[test]
    fn provider_selection_is_single_use_and_retains_only_the_local_baseline() {
        let slot = Slot::new();
        let fresh = || {
            (
                baseline()[0].clone(),
                observation("macos.storage.identity", "single-test-device"),
            )
        };
        let first = slot
            .dispatch(
                Some(json!({"mode":"prepare"})),
                MAX_TIME,
                || {
                    let mut items = baseline().to_vec();
                    items.push(fresh().1);
                    items
                },
                fresh,
                |_, _, _, _| Err(FixedCommandFailure::TimedOut),
            )
            .expect("prepared");
        let ticket = first.ticket.expect("one continuation");
        let selection =
            json!({"mode":"execute","ticket":ticket,"tools":["snapshots","user-services"]});
        let mut calls = vec![];
        let second = slot
            .dispatch(
                Some(selection.clone()),
                MAX_TIME,
                Vec::new,
                fresh,
                |program, _, _, _| {
                    calls.push(program.to_owned());
                    match program {
                        resident::LAUNCHCTL => {
                            Ok(output("PID\tStatus\tLabel\n-\t0\tprivate-name\n"))
                        }
                        resident::TMUTIL => Ok(output("Snapshot dates for disk /:\n")),
                        _ => Err(FixedCommandFailure::Unavailable),
                    }
                },
            )
            .expect("selected read-only probes");
        assert_eq!(calls, [resident::LAUNCHCTL, resident::TMUTIL]);
        assert_eq!(
            serde_json::to_value(second).expect("receipt"),
            json!({
                "observations":[],
                "checks":[
                    {"tool":"user-services","before":1,"after":0},
                    {"tool":"snapshots","before":28,"after":0}
                ]
            })
        );
        assert!(
            slot.dispatch(
                Some(selection),
                MAX_TIME,
                Vec::new,
                fresh,
                |_, _, _, _| Err(FixedCommandFailure::Unavailable)
            )
            .is_err()
        );
    }

    #[test]
    fn rejected_selection_or_unstable_target_cannot_run_a_requested_probe() {
        let slot = Slot::new();
        let mut items = baseline().to_vec();
        items.push(observation("macos.storage.identity", "first"));
        let fresh = || {
            (
                baseline()[0].clone(),
                observation("macos.storage.identity", "second"),
            )
        };
        let mut calls = 0;
        let mut run = |_: &str, _: &[&str], _: Duration, _: usize| {
            calls += 1;
            Err(FixedCommandFailure::TimedOut)
        };
        for request in [
            json!({"mode":"execute","tools":["network","network"],"ticket":"1"}),
            json!({"mode":"execute","tools":[],"ticket":"1"}),
            json!({"mode":"execute","tools":["network","memory","power","snapshots"],"ticket":"1"}),
            json!({"mode":"execute","tools":["network"],"ticket":"1","args":["custom"]}),
            json!({"mode":"execute","tools":[{"power":null}],"ticket":"1"}),
            json!({"mode":"execute","tools":["/bin/user-input"],"ticket":"1"}),
            json!({"mode":"prepare","args":[]}),
        ] {
            assert!(serde_json::from_value::<Request>(request).is_err());
        }
        for expired in [true, false] {
            let ticket = slot.prepare(&items, &[]).expect("ready").expect("ticket");
            if expired {
                slot.0
                    .lock()
                    .expect("lock")
                    .as_mut()
                    .expect("slot")
                    .deadline = Instant::now();
            }
            let request = json!({"mode":"execute","ticket":ticket,"tools":["power"]});
            assert!(
                slot.dispatch(Some(request), MAX_TIME, Vec::new, fresh, &mut run)
                    .is_err()
            );
        }
        assert_eq!(calls, 0);
        assert!(
            slot.prepare(&items, &[Check::SmartFailure])
                .expect("storage guard")
                .is_none()
        );
    }

    #[test]
    fn replays_all_fixed_probes_and_serializes_only_aggregates() {
        let mut calls = Vec::new();
        let start = Instant::now();
        let results = collect(
            &baseline(),
            start + MAX_TIME,
            None,
            |program, args, timeout, cap| {
                assert!(timeout <= MAX_PROBE_TIME);
                assert!(cap <= QUALIFIED_MACOS_MAX_OUTPUT_BYTES);
                calls.push((program.to_owned(), args.join(" ")));
                Ok(output(match (program, args) {
                    ("/usr/bin/pmset", ["-g", "batt"]) => "Now drawing from 'AC Power'\n",
                    ("/usr/bin/vm_stat", []) => {
                        "Mach Virtual Memory Statistics: (page size of 4096 bytes)\nSwapouts: 12031.\n"
                    }
                    ("/usr/sbin/scutil", ["--nwi"]) => {
                        "Network information\nNetwork interfaces: en0\n"
                    }
                    ("/sbin/route", ["-n", "get", "default"]) => {
                        "route to: default\ngateway: 192.0.2.1"
                    }
                    ("/usr/sbin/scutil", ["--dns"]) => "nameserver[0] : 192.0.2.23",
                    ("/bin/launchctl", ["list"]) => "PID\tStatus\tLabel\n-\t0\tprivate-name\n",
                    ("/usr/bin/tmutil", ["listlocalsnapshotdates", "/"]) => {
                        "Snapshot dates for disk /:\n"
                    }
                    _ => return Err(FixedCommandFailure::Unavailable),
                }))
            },
        );
        assert!(start.elapsed() >= MEMORY_INTERVAL);
        assert_eq!(calls.len(), 8);
        assert_eq!(
            serde_json::to_value(results).expect("serializable receipts"),
            json!([
                {"tool":"power", "source":"ac", "percent":null},
                {"tool":"memory", "swapOutPages":0},
                {"tool":"network", "before":"no-route", "after":"configured"},
                {"tool":"user-services", "before":1, "after":0},
                {"tool":"snapshots", "before":28, "after":0}
            ])
        );
    }

    #[test]
    fn deadline_and_ambiguous_baseline_cannot_start_commands() {
        let mut calls = 0;
        let mut runner = |_: &str, _: &[&str], _: Duration, _: usize| {
            calls += 1;
            Err(FixedCommandFailure::Unavailable)
        };
        let mut items = baseline().to_vec();
        let expired = collect(&items, Instant::now(), None, &mut runner);
        assert!(matches!(
            expired[1],
            Check::Memory {
                swap_out_pages: None
            }
        ));
        items.push(items[0].clone());
        assert_eq!(
            collect(&items, Instant::now() + MAX_TIME, None, &mut runner),
            [Check::StorageUnavailable]
        );
        items.pop();
        items[0].truncated = true;
        assert_eq!(
            collect(&items, Instant::now() + MAX_TIME, None, &mut runner),
            [Check::StorageUnavailable]
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn permission_errors_do_not_confirm_a_missing_route() {
        for (error, expected) in [
            ("permission denied", None),
            (
                "route: writing to routing socket: not in table",
                Some(NetworkState::NoRoute),
            ),
        ] {
            let results = collect(
                &baseline(),
                Instant::now() + MAX_TIME,
                None,
                |program, _, _, _| match program {
                    resident::SCUTIL => {
                        Ok(output("Network information\nNetwork interfaces: en0\n"))
                    }
                    resident::ROUTE => Ok(FixedCommandOutput {
                        exit_code: 1,
                        stderr: error.to_string(),
                        ..output("")
                    }),
                    _ => Err(FixedCommandFailure::TimedOut),
                },
            );
            assert!(results.contains(&Check::Network {
                before: NetworkState::NoRoute,
                after: expected
            }));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "Run on a disposable, physically identified Mac with healthy storage"]
    fn resident_macos_local_checks_native_probe() {
        let started = Instant::now();
        let observations = crate::collect_macos_p0_observations();
        let results = collect(
            &observations,
            started + resident::P0_WALL_CLOCK_BUDGET,
            None,
            crate::run_fixed_command,
        );
        assert!(started.elapsed() <= resident::P0_WALL_CLOCK_BUDGET);
        assert!(
            matches!(
                results.as_slice(),
                [
                    Check::Power {
                        source: Some(_),
                        ..
                    },
                    Check::Memory {
                        swap_out_pages: Some(_)
                    },
                    ..
                ]
            ),
            "Power or memory probe incomplete"
        );
        for check in results.iter().skip(2) {
            assert!(
                matches!(
                    check,
                    Check::Network { after: Some(_), .. }
                        | Check::UserServices { after: Some(_), .. }
                        | Check::Snapshots { after: Some(_), .. }
                ),
                "A triggered follow-up probe did not complete"
            );
        }
    }
}
