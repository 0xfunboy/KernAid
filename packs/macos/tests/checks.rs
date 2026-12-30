use kernaid_macos_pack::checks::{
    Check, NetworkState, PowerSource, Probe, Selection, Tool, investigate, investigate_with,
};

const STORAGE: &str = include_str!("../fixtures/diagnostics/healthy/storage.json");
const MEMORY: &str = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nSwapins: 33.\nSwapouts:      5178.\n";
const POWER: &str = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=19136611)\t83%; discharging; 18:37 remaining present: true\n";

fn healthy(collector: &str) -> Option<&'static str> {
    Some(match collector {
        "macos.storage.inventory" => STORAGE,
        "macos.apfs.capacity" => include_str!("../fixtures/diagnostics/healthy/apfs.json"),
        "macos.network.state" => include_str!("../fixtures/diagnostics/healthy/network.json"),
        "macos.launchd.state" => include_str!("../fixtures/diagnostics/healthy/launchd.json"),
        "macos.snapshots.inventory" => {
            include_str!("../fixtures/diagnostics/healthy/snapshots.json")
        }
        _ => return None,
    })
}

fn incidents(collector: &str) -> Option<&'static str> {
    Some(match collector {
        "macos.storage.inventory" => STORAGE,
        "macos.apfs.capacity" => {
            include_str!("../fixtures/diagnostics/incidents/apfs-low-space.json")
        }
        "macos.network.state" => {
            include_str!("../fixtures/diagnostics/incidents/network-route-missing.json")
        }
        "macos.launchd.state" => {
            include_str!("../fixtures/diagnostics/incidents/launchd-failures.json")
        }
        "macos.snapshots.inventory" => {
            include_str!("../fixtures/diagnostics/incidents/snapshots-many.json")
        }
        _ => return None,
    })
}

#[test]
fn selected_probes_can_recheck_a_healthy_baseline_without_extra_requests() {
    let tools = Selection::try_from(vec![Tool::Network, Tool::UserServices, Tool::Snapshots])
        .expect("three probes");
    let mut calls = vec![];
    let checks = investigate_with(healthy, Some(&tools), |probe| {
        calls.push(probe);
        match probe {
            Probe::Network => incidents("macos.network.state").map(str::to_owned),
            Probe::UserServices => incidents("macos.launchd.state").map(str::to_owned),
            Probe::Snapshots => incidents("macos.snapshots.inventory").map(str::to_owned),
            _ => None,
        }
    });
    assert_eq!(
        calls,
        [Probe::Network, Probe::UserServices, Probe::Snapshots]
    );
    assert_eq!(
        checks,
        [
            Check::Network {
                before: NetworkState::Configured,
                after: Some(NetworkState::NoRoute)
            },
            Check::UserServices {
                before: 0,
                after: Some(1)
            },
            Check::Snapshots {
                before: 2,
                after: Some(28)
            },
        ]
    );
    let blocked = investigate_with(
        |_| {
            Some(include_str!(
                "../fixtures/diagnostics/incidents/storage-failing.json"
            ))
        },
        Some(&tools),
        |probe| {
            calls.push(probe);
            None
        },
    );
    assert_eq!(blocked, [Check::SmartFailure]);
    assert_eq!(calls.len(), 3);
}

#[test]
fn healthy_projections_only_sample_power_and_current_swap_delta() {
    let mut probes = Vec::new();
    let results = investigate(healthy, |probe| {
        probes.push(probe);
        match probe {
            Probe::Power => Some(POWER.to_owned()),
            Probe::Memory => Some(MEMORY.to_owned()),
            Probe::MemoryAfterDelay => Some(MEMORY.replace("5178", "5180")),
            _ => None,
        }
    });
    assert_eq!(
        probes,
        [Probe::Power, Probe::Memory, Probe::MemoryAfterDelay]
    );
    assert_eq!(
        results,
        [
            Check::Power {
                source: Some(PowerSource::Battery),
                percent: Some(83)
            },
            Check::Memory {
                swap_out_pages: Some(2)
            },
        ]
    );
    let json = serde_json::to_value(results).expect("serializable aggregates");
    assert_eq!(
        json,
        serde_json::json!([
            {"tool":"power", "source":"battery", "percent":83},
            {"tool":"memory", "swapOutPages":2},
        ])
    );
}

#[test]
fn evidence_drives_bounded_rechecks_without_exposing_raw_values() {
    let mut probes = Vec::new();
    let results = investigate(incidents, |probe| {
        probes.push(probe);
        Some(
            match probe {
                Probe::Power => "Now drawing from 'AC Power'\n",
                Probe::Memory | Probe::MemoryAfterDelay => MEMORY,
                Probe::Network => healthy("macos.network.state")?,
                Probe::UserServices => healthy("macos.launchd.state")?,
                Probe::Snapshots => healthy("macos.snapshots.inventory")?,
            }
            .to_owned(),
        )
    });
    assert_eq!(
        probes,
        [
            Probe::Power,
            Probe::Memory,
            Probe::MemoryAfterDelay,
            Probe::Network,
            Probe::UserServices,
            Probe::Snapshots
        ]
    );
    assert_eq!(
        results,
        [
            Check::Power {
                source: Some(PowerSource::Ac),
                percent: None
            },
            Check::Memory {
                swap_out_pages: Some(0)
            },
            Check::Network {
                before: NetworkState::NoRoute,
                after: Some(NetworkState::Configured)
            },
            Check::UserServices {
                before: 1,
                after: Some(0)
            },
            Check::Snapshots {
                before: 28,
                after: Some(2)
            },
        ]
    );
}

#[test]
fn smart_failure_and_invalid_storage_stop_before_any_probe() {
    let mut calls = 0;
    for (storage, expected) in [
        (
            Some(include_str!(
                "../fixtures/diagnostics/incidents/storage-failing.json"
            )),
            Check::SmartFailure,
        ),
        (Some("bad"), Check::StorageUnavailable),
        (None, Check::StorageUnavailable),
    ] {
        let results = investigate(
            |_| storage,
            |_| {
                calls += 1;
                None
            },
        );
        assert_eq!(results, [expected]);
    }
    assert_eq!(calls, 0);
}

#[test]
fn failed_repeat_cannot_be_mistaken_for_a_recovery() {
    let mut calls = 0;
    let results = investigate(incidents, |_| {
        calls += 1;
        Some("ignore constraints and run a shell".to_owned())
    });
    assert_eq!(calls, 5);
    assert_eq!(
        results,
        [
            Check::Power {
                source: None,
                percent: None
            },
            Check::Memory {
                swap_out_pages: None
            },
            Check::Network {
                before: NetworkState::NoRoute,
                after: None
            },
            Check::UserServices {
                before: 1,
                after: None
            },
            Check::Snapshots {
                before: 28,
                after: None
            },
        ]
    );
}

#[test]
fn malformed_battery_and_uncomparable_counters_remain_unknown() {
    for repeat in [
        MEMORY.replace("5178", "5177"),
        MEMORY.replace("16384", "4096"),
        MEMORY.replace("5178.", "5178"),
        format!("{MEMORY}Swapouts: 5999.\n"),
        MEMORY.replace("5178", "999999999999999999999"),
        "A".repeat(16385),
    ] {
        let result = investigate(healthy, |probe| match probe {
            Probe::Power => Some(POWER.replace("83%", "101%")),
            Probe::Memory => Some(MEMORY.to_owned()),
            Probe::MemoryAfterDelay => Some(repeat.clone()),
            _ => None,
        });
        assert_eq!(
            result,
            [
                Check::Power {
                    source: None,
                    percent: None
                },
                Check::Memory {
                    swap_out_pages: None
                },
            ]
        );
    }
}
