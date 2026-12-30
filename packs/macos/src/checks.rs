//! Desk-local follow-ups. The host implements this closed probe vocabulary.
//! Only typed aggregates may leave this module, never raw samples or service names.
use crate::{
    EvidenceInput, LaunchdProjection, NetworkProjection, SmartStatus, low_space, parse_apfs,
    parse_launchd, parse_network, parse_snapshots, parse_storage,
};
use serde::{Deserialize, Serialize};

/// Closed names shared by the macOS diagnosis schema and the Desk dispatcher.
/// A tool has no arguments. Even the second memory sample stays private.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tool {
    Power,
    Memory,
    Network,
    UserServices,
    Snapshots,
}

pub const TOOLS: [Tool; 5] = [
    Tool::Power,
    Tool::Memory,
    Tool::Network,
    Tool::UserServices,
    Tool::Snapshots,
];
pub const MAX_SELECTION: usize = 3;

#[derive(Debug, Deserialize)]
#[serde(try_from = "Vec<String>")]
pub struct Selection(Vec<Tool>);

impl TryFrom<Vec<String>> for Selection {
    type Error = &'static str;

    fn try_from(names: Vec<String>) -> Result<Self, Self::Error> {
        // Serde also accepts externally tagged objects for a unit enum. Only
        // literal names are part of the Desk protocol.
        if names.len() > MAX_SELECTION {
            return Err("Invalid check selection");
        }
        let tools = names
            .into_iter()
            .map(|name| serde_json::from_value::<Tool>(serde_json::Value::String(name)))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "Unknown check")?;
        Self::try_from(tools)
    }
}

impl TryFrom<Vec<Tool>> for Selection {
    type Error = &'static str;

    fn try_from(tools: Vec<Tool>) -> Result<Self, Self::Error> {
        if tools.is_empty()
            || tools.len() > MAX_SELECTION
            || tools
                .iter()
                .enumerate()
                .any(|(i, tool)| tools[..i].contains(tool))
        {
            return Err("Invalid check selection");
        }
        Ok(Self(tools))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Probe {
    Power,
    Memory,
    MemoryAfterDelay,
    Network,
    UserServices,
    Snapshots,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PowerSource {
    Ac,
    Battery,
    Ups,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkState {
    NoInterface,
    NoRoute,
    NoDns,
    Configured,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(
    tag = "tool",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum Check {
    StorageUnavailable,
    SmartFailure,
    Power {
        source: Option<PowerSource>,
        percent: Option<u8>,
    },
    Memory {
        swap_out_pages: Option<u32>,
    },
    Network {
        before: NetworkState,
        after: Option<NetworkState>,
    },
    UserServices {
        before: usize,
        after: Option<usize>,
    },
    Snapshots {
        before: u32,
        after: Option<u32>,
    },
}

fn evidence(raw: &str) -> EvidenceInput<'_> {
    EvidenceInput {
        id: "E-Desk-Local",
        body: raw.as_bytes(),
    }
}

fn network_state(network: NetworkProjection) -> NetworkState {
    if network.active_interfaces == 0 {
        NetworkState::NoInterface
    } else if !network.default_route_present {
        NetworkState::NoRoute
    } else if network.dns_servers == 0 {
        NetworkState::NoDns
    } else {
        NetworkState::Configured
    }
}

fn failures(services: LaunchdProjection) -> usize {
    services
        .services
        .iter()
        .filter(|item| item.last_exit_status.is_some_and(|code| code != 0))
        .count()
}

fn power(raw: &str) -> Option<(PowerSource, Option<u8>)> {
    if raw.len() > 4096 || raw.contains('\0') {
        return None;
    }
    let mut lines = raw.lines();
    let source = match lines.next()?.trim() {
        "Now drawing from 'Battery Power'" => PowerSource::Battery,
        "Now drawing from 'AC Power'" => PowerSource::Ac,
        "Now drawing from 'UPS Power'" => PowerSource::Ups,
        _ => return None,
    };
    let Some(line) = lines.next() else {
        return Some((source, None));
    };
    // Report the level of a single internal battery only. Never return an id.
    if lines.next().is_some() || !line.trim_start().starts_with("-InternalBattery-") {
        return Some((source, None));
    }
    let percentage = line
        .split_once("%;")?
        .0
        .split_ascii_whitespace()
        .next_back()?;
    if percentage.is_empty() || !percentage.bytes().all(|d| d.is_ascii_digit()) {
        return None;
    }
    let level = percentage.parse().ok()?;
    (level <= 100).then_some((source, Some(level)))
}

fn memory(raw: &str) -> Option<(u32, u64)> {
    if raw.len() > 16384 || raw.contains('\0') {
        return None;
    }
    let mut lines = raw.lines();
    let size = lines
        .next()?
        .strip_prefix("Mach Virtual Memory Statistics: (page size of ")?
        .strip_suffix(" bytes)")?
        .parse()
        .ok()?;
    if !matches!(size, 4096 | 16384) {
        return None;
    }
    let mut matches = lines.filter_map(|line| line.strip_prefix("Swapouts:"));
    let value = matches.next()?.trim().strip_suffix('.')?;
    if matches.next().is_some() || !value.bytes().all(|d| d.is_ascii_digit()) {
        return None;
    }
    Some((size, value.parse().ok()?))
}

// vm_stat counts since boot. A single high value says nothing about current I/O.
fn swap_delta(sample: &mut impl FnMut(Probe) -> Option<String>) -> Option<u32> {
    let (page, initial) = memory(&sample(Probe::Memory)?)?;
    let (next_page, current) = memory(&sample(Probe::MemoryAfterDelay)?)?;
    if page != next_page {
        return None;
    }
    current.checked_sub(initial)?.try_into().ok()
}

/// At most six requests. Each secondary branch depends on checked evidence
/// from this very collection. A failed repeat is unknown, never recovery.
pub fn investigate<'a>(
    projection: impl Fn(&'static str) -> Option<&'a str>,
    sample: impl FnMut(Probe) -> Option<String>,
) -> Vec<Check> {
    investigate_with(projection, None, sample)
}

/// Provider requests may repeat healthy observations. Storage safety takes
/// precedence and execution order is always decided locally.
pub fn investigate_with<'a>(
    projection: impl Fn(&'static str) -> Option<&'a str>,
    selection: Option<&Selection>,
    mut sample: impl FnMut(Probe) -> Option<String>,
) -> Vec<Check> {
    let Some(storage) =
        projection("macos.storage.inventory").and_then(|raw| parse_storage(evidence(raw)).ok())
    else {
        return vec![Check::StorageUnavailable];
    };
    if storage
        .devices
        .iter()
        .any(|d| d.smart_status == SmartStatus::Failing)
    {
        return vec![Check::SmartFailure];
    }
    let enabled = |tool, automatic| selection.map_or(automatic, |s| s.0.contains(&tool));
    let mut results = Vec::with_capacity(5);
    if enabled(Tool::Power, true) {
        let status = sample(Probe::Power).and_then(|raw| power(&raw));
        results.push(Check::Power {
            source: status.map(|value| value.0),
            percent: status.and_then(|value| value.1),
        });
    }
    if enabled(Tool::Memory, true) {
        results.push(Check::Memory {
            swap_out_pages: swap_delta(&mut sample),
        });
    }
    if let Some(before) = projection("macos.network.state")
        .and_then(|raw| parse_network(evidence(raw)).ok())
        .map(network_state)
        .filter(|state| enabled(Tool::Network, *state != NetworkState::Configured))
    {
        let after = sample(Probe::Network)
            .and_then(|raw| parse_network(evidence(&raw)).ok())
            .map(network_state);
        results.push(Check::Network { before, after });
    }
    if let Some(before) = projection("macos.launchd.state")
        .and_then(|raw| parse_launchd(evidence(raw)).ok())
        .map(failures)
        .filter(|count| enabled(Tool::UserServices, *count > 0))
    {
        let after = sample(Probe::UserServices)
            .and_then(|raw| parse_launchd(evidence(&raw)).ok())
            .map(failures);
        results.push(Check::UserServices { before, after });
    }
    if enabled(
        Tool::Snapshots,
        projection("macos.apfs.capacity")
            .and_then(|raw| parse_apfs(evidence(raw)).ok())
            .is_some_and(|info| low_space(&info.root_data_volume)),
    ) {
        if let Some(before) = projection("macos.snapshots.inventory")
            .and_then(|raw| parse_snapshots(evidence(raw)).ok())
        {
            let after =
                sample(Probe::Snapshots).and_then(|raw| parse_snapshots(evidence(&raw)).ok());
            results.push(Check::Snapshots {
                before: before.local_snapshots,
                after: after.map(|s| s.local_snapshots),
            });
        }
    }
    results
}
