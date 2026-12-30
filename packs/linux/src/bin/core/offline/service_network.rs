//! Offline inventory and separate fixed projections for the isolated lab.
//! A model cannot choose a registry path, adapter, command or replacement.
use super::{Hive, PAGE, Value, check, u32_at};

const NET: &str = "{4d36e972-e325-11ce-bfc1-08002be10318}";
const SYNTHETIC: &str = "{f8615163-df3e-46c5-913f-f2d2f965ed0e}";

fn guid(s: &str) -> bool {
    s.len() == 38
        && s != "{00000000-0000-0000-0000-000000000000}"
        && s.bytes().enumerate().all(|(i, b)| match i {
            0 => b == b'{',
            37 => b == b'}',
            9 | 14 | 19 | 24 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

fn identity(value: &Value<'_>) -> Option<String> {
    let len = value.bytes.len();
    check(
        value.kind == 1
            && (4..=192).contains(&len)
            && len % 2 == 0
            && value.bytes.ends_with(&[0, 0]),
    )?;
    value.bytes[..len - 2]
        .chunks_exact(2)
        .map(|p| {
            (p[1] == 0 && p[0].is_ascii_graphic()).then_some(p[0].to_ascii_lowercase() as char)
        })
        .collect()
}

fn path(hive: &mut Hive<'_>, mut root: u32, parts: &[&str]) -> Option<u32> {
    for name in parts {
        root = *hive.subkeys(root)?.get(*name)?;
    }
    Some(root)
}

fn slot(driver: &str) -> Option<&str> {
    let (class, index) = driver.split_once('\\')?;
    check(class == NET && index.len() == 4 && index.bytes().all(|c| c.is_ascii_digit()))?;
    Some(index)
}

fn flags(value: &Value<'_>) -> Option<(usize, u32)> {
    let raw = value.dword()?;
    check(raw <= 1)?;
    Some((value.offset?, raw))
}

pub(super) fn adapter(system: &[u8]) -> Option<(usize, u32)> {
    let (mut h, root) = Hive::open(system)?;
    let active = h.active_set(root, "netvsc")?;
    let enumerator = path(&mut h, active, &["enum"])?;
    let buses = h.subkeys(enumerator)?;
    // No PCI passthrough or choice of devices in this lab profile.
    check(!buses.contains_key("pci"))?;
    let bus = *buses.get("vmbus")?;
    let model = path(&mut h, bus, &[SYNTHETIC])?;
    let entries = h.subkeys(model)?;
    check(entries.len() == 1)?;
    let (instance, &device) = entries.first_key_value()?;
    check(guid(instance) && instance != SYNTHETIC)?;
    for key in [enumerator, bus, model, device] {
        check(u32_at(h.cell(key)?, 24)? == 0)?;
    }
    let pnp = h.values(device)?;
    let hardware = format!(r"vmbus\{SYNTHETIC}");
    let identifier = format!(r"{hardware}\{instance}");
    pnp.get("hardwareid")?
        .text(7, &format!("{hardware}\0vmbus\\{instance}\0"))?;
    pnp.get("compatibleids")?
        .text(7, &format!("{hardware}\0"))?;
    pnp.get("service")?.text(1, "netvsc")?;
    pnp.get("classguid")?.text(1, NET)?;
    check(
        matches!(pnp.get("capabilities")?.dword()?, 16 | 144)
            && !["upperfilters", "lowerfilters", "problem", "statusflags"]
                .iter()
                .any(|k| pnp.contains_key(*k)),
    )?;
    let driver = identity(pnp.get("driver")?)?;
    let driver_slot = slot(&driver)?;
    let class = path(&mut h, active, &["control", "class", NET])?;
    let entry = path(&mut h, class, &[driver_slot])?;
    let props = h.values(entry)?;
    for (field, expected) in [
        ("providername", "Microsoft"),
        ("infpath", "wnetvsc.inf"),
        ("infsection", "netvsc_device"),
        ("componentid", &hardware),
        ("matchingdeviceid", &hardware),
        ("deviceinstanceid", &identifier),
    ] {
        props.get(field)?.text(1, expected)?
    }
    check(
        props.get("*iftype")?.dword()? == 6
            && props.get("*mediatype")?.dword()? == 0
            && props.get("characteristics")?.dword()? == 4
            && !props.contains_key("upperfilters")
            && !props.contains_key("lowerfilters"),
    )?;
    let net_id = identity(props.get("netcfginstanceid")?)?;
    check(guid(&net_id))?;
    let link = path(
        &mut h,
        active,
        &["control", "network", NET, &net_id, "connection"],
    )?;
    h.values(link)?.get("pnpinstanceid")?.text(1, &identifier)?;
    path(
        &mut h,
        active,
        &["services", "tcpip", "parameters", "interfaces", &net_id],
    )?;
    let service = path(&mut h, active, &["services", "netvsc"])?;
    check(!h.subkeys(service)?.contains_key("startoverride"))?;
    let service = h.values(service)?;
    service
        .get("imagepath")?
        .text(2, r"\SystemRoot\System32\drivers\netvsc.sys")?;
    check(
        service.get("type")?.dword()? == 1
            && service.get("start")?.dword()? == 3
            && service.get("errorcontrol")?.dword()? == 1,
    )?;
    flags(pnp.get("configflags")?)
}

// Exact, non-configurable WinHTTP binary profiles. The final DWORD is an
// empty bypass list. Never print or rewrite arbitrary proxy addresses.
const DIRECT: &[u8; 20] = b"\x18\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0";
const LOOPBACK_X64: &[u8; 35] = b"\x28\0\0\0\0\0\0\0\x03\0\0\0\x0f\0\0\x00127.0.0.1:49149\0\0\0\0";
const LOOPBACK_X86: &[u8; 35] = b"\x18\0\0\0\0\0\0\0\x03\0\0\0\x0f\0\0\x00127.0.0.1:49149\0\0\0\0";
const INTERNET: &[&str] = &[
    "microsoft",
    "windows",
    "currentversion",
    "internet settings",
];

fn connections(hive: &mut Hive<'_>, root: u32) -> Option<[u32; 2]> {
    let policy = path(hive, root, &["policies", "microsoft"])?;
    let policy_keys = hive.subkeys(policy)?;
    if let Some(ie) = policy_keys.get("internet explorer") {
        check(!hive.subkeys(*ie)?.contains_key("control panel"))?;
    }
    let windows = *policy_keys.get("windows")?;
    let win = hive.subkeys(windows)?;
    check(!win.contains_key("windowsupdate") && !win.contains_key("networkisolation"))?;
    let internet = path(hive, windows, &["currentversion", "internet settings"])?;
    check(
        hive.values(internet)?
            .keys()
            .all(|k| k == "calllegacywcmpolicies")
            && hive.subkeys(internet)?.keys().all(|k| k == "cache")
            && u32_at(hive.cell(internet)?, 24)? == 0,
    )?;
    // Both WinHTTP views are required. The pristine 32-bit view may have
    // an empty Connections key. A fault must be identical in both views.
    let wow = path(hive, root, &["wow6432node"])?;
    check(!hive.subkeys(wow)?.contains_key("policies"))?;
    let mut keys = [0; 2];
    for (out, base) in keys.iter_mut().zip([root, wow]) {
        let settings = path(hive, base, INTERNET)?;
        let children = hive.subkeys(settings)?;
        let http = children.get("winhttp").copied();
        check(http.is_some() == (base == root))?;
        for key in std::iter::once(settings).chain(http) {
            check(
                hive.values(key)?
                    .keys()
                    .all(|k| !k.contains("proxy") && !k.contains("autoconfig")),
            )?;
        }
        let target = *children.get("connections")?;
        check(u32_at(hive.cell(target)?, 24)? == 0 && hive.subkeys(target)?.is_empty())?;
        *out = target;
    }
    Some(keys)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct View {
    max: usize,
    length: usize,
    data: usize,
    flags: u32,
}

fn access(binary: &[u8], capacity: &[u8], native: bool) -> Option<u32> {
    if binary == DIRECT {
        check(
            capacity.len() == 20
                || (capacity.len() == 36 && capacity[20..35].iter().all(|&b| b == 0)),
        )?;
        Some(1)
    } else {
        check(capacity.len() == 36 && binary == if native { LOOPBACK_X64 } else { LOOPBACK_X86 })?;
        Some(3)
    }
}

fn view(hive: &Hive<'_>, key: u32, native: bool) -> Option<View> {
    let nk = hive.cell(key)?;
    let values = hive.values(key)?;
    let value = values.get("winhttpsettings")?;
    check(values.len() == 1 && value.kind == 3 && value.offset.is_none())?;
    let list = hive.cell(u32_at(nk, 40)?)?;
    let id = u32_at(list, 0)?;
    let vk = hive.cell(id)?;
    check(u32_at(nk, 64)? == u32_at(vk, 4)?)?;
    let storage = u32_at(vk, 8)?;
    let flags = access(value.bytes, hive.cell(storage)?, native)?;
    Some(View {
        max: PAGE + key as usize + 4 + 64,
        length: PAGE + id as usize + 4 + 4,
        data: PAGE + storage as usize + 4,
        flags,
    })
}

fn locate(software: &[u8]) -> Option<(View, Option<View>)> {
    let (mut h, root) = Hive::open(software)?;
    let [x64, x86] = connections(&mut h, root)?;
    let native = view(&h, x64, true)?;
    if h.values(x86)?.is_empty() {
        check(native.flags == 1)?;
        return Some((native, None));
    }
    let wow = view(&h, x86, false)?;
    check(native.flags == wow.flags)?;
    Some((native, Some(wow)))
}

pub(super) fn proxy(software: &[u8]) -> Option<(usize, u32)> {
    let (native, _) = locate(software)?;
    Some((native.data + 8, native.flags))
}

pub(super) fn project(software: &mut [u8]) -> Option<usize> {
    let (native, wow) = locate(software)?;
    let wow = wow?;
    check(native.flags == 3 && wow.flags == 3)?;
    // locate() owns the proof of all bounds and disjointness. Preserve the
    // cell layout, including the final alignment byte outside the old value.
    for slot in [native, wow] {
        software[slot.max] = 20;
        software[slot.length] = 20;
        software[slot.data..slot.data + 20].copy_from_slice(DIRECT);
        software[slot.data + 20..slot.data + 35].fill(0);
    }
    if locate(software) == Some((View { flags: 1, ..native }, Some(View { flags: 1, ..wow }))) {
        return Some(native.data + 8);
    }
    // Restore both exact, previously checked encodings on failure.
    for (slot, source) in [(native, LOOPBACK_X64), (wow, LOOPBACK_X86)] {
        software[slot.max] = 35;
        software[slot.length] = 35;
        software[slot.data..slot.data + 35].copy_from_slice(source);
    }
    None
}

// Diagnostics only. Nothing here returns a token, a writable range or a
// repair status. Counts describe Enum registrations, including stale ones.
#[derive(Default)]
struct Counts {
    registered: usize,
    disabled: usize,
    unknown: usize,
}

impl Counts {
    fn record(&mut self, config: Option<&Value<'_>>) {
        self.registered += 1;
        match config.and_then(Value::dword) {
            Some(0) => {}
            Some(1) => self.disabled += 1,
            _ => self.unknown += 1,
        }
    }

    fn line(&self, label: &str) -> String {
        format!(
            "{label} · registrate {} · disabilitate {} · stato incerto {}",
            self.registered, self.disabled, self.unknown
        )
    }
}

fn ethernet_class(props: &super::BTreeMap<String, Value<'_>>, instance: &str) -> bool {
    let mut verified = false;
    for key in ["*iftype", "iftype"] {
        if let Some(value) = props.get(key) {
            if value.dword() != Some(6) {
                return false;
            }
            verified = true;
        }
    }
    verified
        && props
            .get("deviceinstanceid")
            .is_none_or(|v| v.text(1, instance).is_some())
        && props
            .get("classguid")
            .is_none_or(|v| v.text(1, NET).is_some())
        && props.get("*mediatype").is_none_or(|v| v.dword() == Some(0))
}

pub(super) fn adapter_overview(system: &[u8]) -> Option<Vec<String>> {
    let (mut h, root) = Hive::open(system)?;
    let select = path(&mut h, root, &["select"])?;
    let current = h.values(select)?.get("current")?.dword()?;
    check((1..=999).contains(&current))?;
    let set = path(&mut h, root, &[&format!("controlset{current:03}")])?;
    let enumerator = path(&mut h, set, &["enum"])?;
    let buses = h.subkeys(enumerator)?;
    let mut pci = Counts::default();
    let mut ethernet = Counts::default();
    let mut virtual_net = Counts::default();
    let mut incomplete = false;
    if let Some(&bus) = buses.get("pci") {
        let drivers = path(&mut h, set, &["control", "class", NET])
            .and_then(|class| h.subkeys(class))
            .unwrap_or_default();
        let models = h.subkeys(bus)?;
        check(models.len() <= 2048)?;
        let mut instances = 0;
        for (model, key) in models {
            let entries = h.subkeys(key)?;
            instances += entries.len();
            check(instances <= 4096)?;
            for (device, id) in entries {
                let Some(values) = h.values(id) else {
                    incomplete = true;
                    continue;
                };
                if values
                    .get("classguid")
                    .is_none_or(|v| v.text(1, NET).is_none())
                {
                    continue;
                }
                let config = values.get("configflags");
                pci.record(config);
                let driver = values.get("driver").and_then(identity);
                let class = driver
                    .as_deref()
                    .and_then(slot)
                    .and_then(|k| drivers.get(k));
                if class
                    .and_then(|id| h.values(*id))
                    .is_some_and(|props| ethernet_class(&props, &format!(r"pci\{model}\{device}")))
                {
                    ethernet.record(config);
                }
            }
        }
    }
    if let Some(&bus) = buses.get("vmbus")
        && let Some(&model) = h.subkeys(bus)?.get(SYNTHETIC)
    {
        let entries = h.subkeys(model)?;
        check(entries.len() <= 512)?;
        for id in entries.into_values() {
            let Some(values) = h.values(id) else {
                incomplete = true;
                continue;
            };
            if values
                .get("classguid")
                .is_some_and(|v| v.text(1, NET).is_some())
                && values
                    .get("service")
                    .is_some_and(|v| v.text(1, "netvsc").is_some())
            {
                virtual_net.record(values.get("configflags"));
            }
        }
    }
    let mut lines = vec![pci.line("Rete PCI")];
    if ethernet.registered != 0 {
        lines.push(ethernet.line("Di cui Ethernet PCI"));
    }
    if virtual_net.registered != 0 {
        lines.push(virtual_net.line("Rete virtuale Hyper-V"));
    }
    if incomplete {
        lines.push("Inventario parziale. Alcune voci del registro non sono leggibili.".into());
    }
    lines.push(
        "Le configurazioni possono essere storiche. Verifica presenza e collegamento in Windows."
            .into(),
    );
    Some(lines)
}

// Outer None denotes an unreadable path. An absent key is a distinct case.
fn optional(hive: &mut Hive<'_>, mut root: u32, parts: &[&str]) -> Option<Option<u32>> {
    for name in parts {
        let Some(&next) = hive.subkeys(root)?.get(*name) else {
            return Some(None);
        };
        root = next;
    }
    Some(Some(root))
}

fn update_policy(hive: &mut Hive<'_>, root: u32) -> Option<bool> {
    let path = &["policies", "microsoft", "windows", "windowsupdate"];
    let Some(wu) = optional(hive, root, path)? else {
        return Some(false);
    };
    if u32_at(hive.cell(wu)?, 36)? > 0 {
        return Some(true);
    }
    let Some(au) = optional(hive, wu, &["au"])? else {
        return Some(false);
    };
    Some(u32_at(hive.cell(au)?, 36)? > 0)
}

fn settings<'a>(hive: &mut Hive<'a>, root: u32) -> Option<Option<&'a [u8]>> {
    let Some(key) = optional(hive, root, INTERNET)? else {
        return Some(None);
    };
    let Some(key) = optional(hive, key, &["connections"])? else {
        return Some(None);
    };
    let values = hive.values(key)?;
    let Some(v) = values.get("winhttpsettings") else {
        return Some(None);
    };
    check(v.kind == 3 && v.offset.is_none())?;
    Some(Some(v.bytes))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Direct,
    Local,
    Static,
    Mixed,
}

fn loopback(endpoint: &str) -> Option<bool> {
    let server = if let Some((protocol, host)) = endpoint.split_once('=') {
        check(matches!(protocol, "http" | "https" | "ftp" | "socks"))?;
        host
    } else {
        endpoint
    };
    if let Ok(socket) = server.parse::<std::net::SocketAddr>() {
        check(socket.port() != 0)?;
        return Some(socket.ip().is_loopback());
    }
    let host = if let Some((host, port)) = server.rsplit_once(':') {
        check(port.parse::<u16>().ok()? != 0)?;
        host
    } else {
        server
    };
    check(
        !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }),
    )?;
    Some(
        host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::Ipv4Addr>()
                .is_ok_and(|address| address.is_loopback()),
    )
}

fn proxy_mode(raw: &[u8]) -> Option<Mode> {
    check(
        (20..=8192).contains(&raw.len())
            && matches!(u32_at(raw, 0)?, 24 | 40)
            && u32_at(raw, 4)? == 0,
    )?;
    let flags = u32_at(raw, 8)?;
    let n = u32_at(raw, 12)? as usize;
    let server = raw.get(16..)?.get(..n)?;
    let skip = u32_at(raw, 16 + n)? as usize;
    check(
        skip == raw.len().checked_sub(20 + n)?
            && raw[20 + n..]
                .iter()
                .all(|b| b.is_ascii_graphic() || *b == b' '),
    )?;
    if flags == 1 && n == 0 && skip == 0 {
        return Some(Mode::Direct);
    }
    check(matches!(flags, 2 | 3) && !server.is_empty() && server.is_ascii())?;
    let mut list = std::str::from_utf8(server).ok()?.split(';');
    let local = loopback(list.next()?)?;
    let mut mixed = false;
    for endpoint in list {
        mixed |= local != loopback(endpoint)?;
    }
    Some(if mixed {
        Mode::Mixed
    } else if local {
        Mode::Local
    } else {
        Mode::Static
    })
}

fn combined(native: Option<&[u8]>, wow: Option<&[u8]>) -> Option<Mode> {
    let mode = proxy_mode(native.or(wow)?)?;
    if let (Some(a), Some(b)) = (native, wow) {
        // The per-view version field differs even for the same proxy.
        if proxy_mode(b)? != mode || a[4..] != b[4..] {
            return Some(Mode::Mixed);
        }
    }
    Some(mode)
}

pub(super) fn proxy_overview(software: &[u8]) -> Option<Vec<String>> {
    let (mut h, root) = Hive::open(software)?;
    let wow = optional(&mut h, root, &["wow6432node"])?;
    let native = settings(&mut h, root);
    let other = if let Some(key) = wow {
        settings(&mut h, key)
    } else {
        Some(None)
    };
    let mode = native.zip(other).and_then(|(a, b)| combined(a, b));
    let summary = match mode {
        Some(Mode::Direct) => "WinHTTP · accesso diretto nelle impostazioni registrate.",
        Some(Mode::Local) => {
            "WinHTTP · proxy locale registrato. Verifica che il servizio sia attivo."
        }
        Some(Mode::Static) => {
            "WinHTTP · proxy statico registrato. Verifica la configurazione di rete."
        }
        Some(Mode::Mixed) => "WinHTTP · configurazione mista. Confronta le viste e i protocolli.",
        None => "WinHTTP · impostazioni assenti o non interpretabili.",
    };
    let policy = update_policy(&mut h, root).and_then(|found| match wow {
        Some(key) if !found => update_policy(&mut h, key),
        _ => Some(found),
    });
    let policy = match policy {
        Some(true) => {
            "Windows Update · valori di criterio registrati. Verifica la gestione aziendale."
        }
        Some(false) => "Windows Update · nessun valore di criterio nelle chiavi controllate.",
        None => "Windows Update · criteri non verificabili.",
    };
    Some(vec![summary.into(), policy.into()])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pci_evidence_requires_a_consistent_ethernet_driver() {
        let value = |bytes| Value {
            kind: 4,
            bytes,
            offset: Some(12),
        };
        let mut props = super::super::BTreeMap::new();
        let instance = r"pci\ven_1234&dev_5678\1";
        assert!(!ethernet_class(&props, instance));
        for field in ["iftype", "*iftype"] {
            props.clear();
            props.insert(field.to_owned(), value(&[6, 0, 0, 0]));
            assert!(ethernet_class(&props, instance));
            props.insert("*mediatype".into(), value(&[1, 0, 0, 0]));
            assert!(!ethernet_class(&props, instance));
            props.remove("*mediatype");
            props.insert(
                "deviceinstanceid".into(),
                Value {
                    kind: 1,
                    bytes: &[b'x', 0, 0, 0],
                    offset: None,
                },
            );
            assert!(!ethernet_class(&props, instance));
        }
        props.remove("deviceinstanceid");
        props.insert("iftype".into(), value(&[71, 0, 0, 0]));
        assert!(!ethernet_class(&props, instance));

        let mut counts = Counts::default();
        for flag in [
            None,
            Some(value(&[0, 0, 0, 0])),
            Some(value(&[1, 0, 0, 0])),
            Some(value(&[3, 0, 0, 0])),
        ] {
            counts.record(flag.as_ref());
        }
        assert_eq!(
            (counts.registered, counts.disabled, counts.unknown),
            (4, 1, 2)
        );
        assert!(super::super::adapter_overview(&[]).is_none());
    }

    #[test]
    fn winhttp_inventory_only_classifies_complete_settings() {
        fn proxy(server: &[u8]) -> Vec<u8> {
            let mut raw = LOOPBACK_X64[..12].to_vec();
            raw.extend_from_slice(&(server.len() as u32).to_le_bytes());
            raw.extend_from_slice(server);
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw
        }
        assert_eq!(combined(Some(DIRECT), None), Some(Mode::Direct));
        assert_eq!(
            combined(Some(LOOPBACK_X64), Some(LOOPBACK_X86)),
            Some(Mode::Local)
        );
        assert_eq!(
            combined(Some(DIRECT), Some(LOOPBACK_X86)),
            Some(Mode::Mixed)
        );
        assert_eq!(
            proxy_mode(&proxy(b"http=localhost:8080;https=[::1]:8080")),
            Some(Mode::Local)
        );
        assert_eq!(
            proxy_mode(&proxy(b"localhost.example:3128")),
            Some(Mode::Static)
        );
        assert_eq!(
            proxy_mode(&proxy(b"http=127.0.0.1:8080;https=proxy.example:8080")),
            Some(Mode::Mixed)
        );
        for unrecognized in [
            "",
            "a:0",
            "a:65536",
            "127.0.0.1:80@other",
            "x\0bad",
            "x\nbad",
            "x;",
        ] {
            assert_eq!(proxy_mode(&proxy(unrecognized.as_bytes())), None);
        }
        for len in 0..35 {
            assert_eq!(proxy_mode(&LOOPBACK_X64[..len]), None);
        }
        for at in [0, 4, 8, 12, 31] {
            let mut invalid = *LOOPBACK_X64;
            invalid[at..at + 4].fill(0xff);
            assert_eq!(combined(Some(&invalid), Some(DIRECT)), None);
        }
        assert!(super::super::proxy_overview(&[]).is_none());
    }

    #[test]
    fn winhttp_rejects_mixed_views_stale_data_and_arbitrary_addresses() {
        let mut storage = [0; 36];
        storage[..20].copy_from_slice(DIRECT);
        for native in [true, false] {
            assert_eq!(access(DIRECT, DIRECT, native), Some(1));
            assert_eq!(access(DIRECT, &storage, native), Some(1));
            storage[33] = 1;
            assert_eq!(access(DIRECT, &storage, native), None);
            storage[33] = 0;
        }
        for (native, bytes) in [(true, LOOPBACK_X64), (false, LOOPBACK_X86)] {
            storage[..35].copy_from_slice(bytes);
            assert_eq!(access(bytes, &storage, native), Some(3));
            assert_eq!(access(bytes, &storage, !native), None);
            assert_eq!(access(bytes, &storage[..35], native), None);
            assert_eq!(access(&bytes[..34], &storage, native), None);
            for offset in 0..35 {
                storage[offset] ^= 1;
                assert_eq!(access(&storage[..35], &storage, native), None);
                storage[offset] ^= 1;
            }
        }
        let mut invalid = [0; PAGE * 2];
        assert_eq!(super::super::inspect_proxy(&invalid), None);
        assert_eq!(super::super::apply_projection(&mut invalid), None);
        assert_eq!(invalid, [0; PAGE * 2]);
    }

    #[test]
    fn only_a_single_ordinary_net_slot_and_inline_boolean_flags() {
        assert_eq!(slot(&format!(r"{NET}\0001")), Some("0001"));
        for bad in ["", "001", "000a", r"0001\extra", "0010 "] {
            assert!(slot(&format!(r"{NET}\{bad}")).is_none());
        }
        assert!(slot(&format!(r"{SYNTHETIC}\0000")).is_none());
        for v in [0u32, 1, 2, 3, 0x400, 0x80000001, u32::MAX] {
            let bytes = v.to_le_bytes();
            assert_eq!(
                flags(&Value {
                    kind: 4,
                    bytes: &bytes,
                    offset: Some(12)
                })
                .is_some(),
                v <= 1
            );
            assert!(
                flags(&Value {
                    kind: 3,
                    bytes: &bytes,
                    offset: Some(12)
                })
                .is_none()
            );
            assert!(
                flags(&Value {
                    kind: 4,
                    bytes: &bytes,
                    offset: None
                })
                .is_none()
            );
        }
        assert!(super::super::inspect_adapter(&[]).is_none());
    }
}
