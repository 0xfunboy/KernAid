//! A disposable, fully synthetic REGF image. The normal hive reader,
//! projections, journal reader and restore transaction run unmodified.
use super::*;
use std::{collections::BTreeMap, fs as disk};

const NIC: Kind = Kind::Link(Link::Ethernet);
const ID: &str = "synthetic-volume";
const PAGE: usize = 4096;
const NIL: u32 = u32::MAX;

#[derive(Default)]
struct Key {
    keys: BTreeMap<&'static str, Key>,
    values: Vec<(&'static str, u32, Vec<u8>)>,
}

fn put(bytes: &mut [u8], at: usize, n: u32) {
    bytes[at..at + 4].copy_from_slice(&n.to_le_bytes());
}

fn cell(hive: &mut Vec<u8>, body: &[u8]) -> u32 {
    let start = hive.len();
    let size = (4 + body.len()).next_multiple_of(8);
    hive.extend((-(size as i32)).to_le_bytes());
    hive.extend(body);
    hive.resize(start + size, 0);
    (start - PAGE) as u32
}

impl Key {
    fn path(&mut self, names: &[&'static str]) -> &mut Self {
        let mut key = self;
        for &name in names {
            key = key.keys.entry(name).or_default();
        }
        key
    }

    fn dword(&mut self, name: &'static str, value: u32) {
        self.values.push((name, 4, value.to_le_bytes().to_vec()));
    }

    fn text(&mut self, name: &'static str, kind: u32, value: &str) {
        let bytes = value
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        self.values.push((name, kind, bytes));
    }

    fn encode(self, hive: &mut Vec<u8>, name: &str, parent: u32, refs: &mut u32) -> u32 {
        *refs += 1;
        let mut nk = vec![0; 76];
        nk[..2].copy_from_slice(b"nk");
        nk[2] = if parent == NIL { 0x2c } else { 0x20 };
        for (off, value) in [
            (16, parent),
            (20, self.keys.len() as u32),
            (28, NIL),
            (32, NIL),
            (36, self.values.len() as u32),
            (40, NIL),
            (44, 32),
            (48, NIL),
            (
                64,
                self.values
                    .iter()
                    .map(|(_, _, b)| b.len() as u32)
                    .max()
                    .unwrap_or_default(),
            ),
            (72, name.len() as u32),
        ] {
            put(&mut nk, off, value);
        }
        nk.extend(name.as_bytes());
        let id = cell(hive, &nk);
        let base = PAGE + id as usize + 4;
        if !self.keys.is_empty() {
            let mut index = vec![b'l', b'h', self.keys.len() as u8, 0];
            for (child, key) in self.keys {
                index.extend(key.encode(hive, child, id, refs).to_le_bytes());
                let tag = child.bytes().fold(0u32, |v, c| {
                    v.wrapping_mul(37)
                        .wrapping_add(c.to_ascii_uppercase() as u32)
                });
                index.extend(tag.to_le_bytes());
            }
            let ptr = cell(hive, &index);
            put(hive, base + 28, ptr);
        }
        if !self.values.is_empty() {
            let mut list = Vec::new();
            for (name, kind, bytes) in self.values {
                let mut vk = vec![0; 20];
                vk[..2].copy_from_slice(b"vk");
                vk[2] = name.len() as u8;
                if kind == 4 {
                    put(&mut vk, 4, 0x80000004);
                    vk[8..12].copy_from_slice(&bytes);
                } else {
                    put(&mut vk, 4, bytes.len() as u32);
                    put(&mut vk, 8, cell(hive, &bytes));
                }
                put(&mut vk, 12, kind);
                vk[16] = 1;
                vk.extend(name.as_bytes());
                list.extend(cell(hive, &vk).to_le_bytes());
            }
            let ptr = cell(hive, &list);
            put(hive, base + 40, ptr);
        }
        id
    }

    fn hive(self) -> Vec<u8> {
        let mut h = vec![0; PAGE + 32];
        let mut security = vec![0; 56];
        security[..2].copy_from_slice(b"sk");
        for (off, value) in [
            (4, 32),
            (8, 32),
            (16, 36),
            (20, 0x80040001),
            (24, 20),
            (28, 20),
            (36, 28),
            (40, 1),
            (48, 0x80002),
        ] {
            put(&mut security, off, value);
        }
        let sk = cell(&mut h, &security);
        let mut refs = 0;
        let root = self.encode(&mut h, "SYSTEM", NIL, &mut refs);
        put(&mut h, PAGE + sk as usize + 16, refs);
        let start = h.len();
        let size = (start + 8).next_multiple_of(PAGE);
        h.resize(size, 0);
        put(&mut h, start, (size - start) as u32);
        h[..4].copy_from_slice(b"regf");
        h[PAGE..PAGE + 4].copy_from_slice(b"hbin");
        h[112..144].fill(1);
        h[148..164].fill(2);
        h[164..168].copy_from_slice(b"rmtm");
        let bins = (size - PAGE) as u32;
        for (off, n) in [
            (4, 11),
            (8, 11),
            (20, 1),
            (24, 5),
            (32, 1),
            (36, root),
            (40, bins),
            (44, 1),
            (PAGE + 8, bins),
        ] {
            put(&mut h, off, n);
        }
        let checksum = h[..508].chunks_exact(4).fold(0u32, |v, bytes| {
            v ^ u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        });
        put(&mut h, 508, checksum);
        h
    }
}

fn system() -> Vec<u8> {
    let mut root = Key::default();
    let select = root.path(&["select"]);
    for (name, n) in [
        ("current", 1),
        ("default", 1),
        ("lastknowngood", 1),
        ("failed", 0),
    ] {
        select.dword(name, n);
    }
    let set = root.path(&["controlset001"]);
    for (name, kind, image, deps, privileges) in [
        (
            "spooler",
            0x110,
            r"%SystemRoot%\System32\spoolsv.exe",
            "RPCSS\0http\0",
            "SeTcbPrivilege\0SeImpersonatePrivilege\0SeAuditPrivilege\0SeChangeNotifyPrivilege\0SeAssignPrimaryTokenPrivilege\0SeLoadDriverPrivilege\0",
        ),
        (
            "wsearch",
            0x10,
            r"%SystemRoot%\System32\SearchIndexer.exe /Embedding",
            "RPCSS\0BrokerInfrastructure\0",
            "SeChangeNotifyPrivilege\0SeManageVolumePrivilege\0SeImpersonatePrivilege\0SeAssignPrimaryTokenPrivilege\0SeIncreaseQuotaPrivilege\0SeTcbPrivilege\0",
        ),
    ] {
        let key = set.path(&["services", name]);
        key.dword("start", 4);
        key.dword("type", kind);
        key.dword("errorcontrol", 1);
        key.dword("servicesidtype", 1);
        key.text("imagepath", 2, image);
        key.text("dependonservice", 7, deps);
        key.text("requiredprivileges", 7, privileges);
        key.text("objectname", 1, "LocalSystem");
        if name == "spooler" {
            key.text("group", 1, "SpoolerGroup");
        } else {
            key.dword("delayedautostart", 1);
        }
    }
    const CLASS: &str = "{4d36e972-e325-11ce-bfc1-08002be10318}";
    const MODEL: &str = "{f8615163-df3e-46c5-913f-f2d2f965ed0e}";
    const INSTANCE: &str = "{11111111-1111-1111-1111-111111111111}";
    const IFACE: &str = "{22222222-2222-2222-2222-222222222222}";
    let hardware = format!(r"vmbus\{MODEL}");
    let full = format!(r"{hardware}\{INSTANCE}");
    let dev = set.path(&["enum", "vmbus", MODEL, INSTANCE]);
    dev.text("hardwareid", 7, &format!("{hardware}\0vmbus\\{INSTANCE}\0"));
    dev.text("compatibleids", 7, &format!("{hardware}\0"));
    dev.text("service", 1, "netvsc");
    dev.text("classguid", 1, CLASS);
    dev.text("driver", 1, &format!(r"{CLASS}\0000"));
    dev.dword("capabilities", 16);
    dev.dword("configflags", 1);
    let props = set.path(&["control", "class", CLASS, "0000"]);
    for (name, val) in [
        ("providername", "Microsoft"),
        ("infpath", "wnetvsc.inf"),
        ("infsection", "netvsc_device"),
        ("componentid", &hardware),
        ("matchingdeviceid", &hardware),
        ("deviceinstanceid", &full),
        ("netcfginstanceid", IFACE),
    ] {
        props.text(name, 1, val);
    }
    props.dword("iftype", 6);
    props.dword("*mediatype", 0);
    props.dword("characteristics", 4);
    set.path(&["control", "network", CLASS, IFACE, "connection"])
        .text("pnpinstanceid", 1, &full);
    set.path(&["services", "tcpip", "parameters", "interfaces", IFACE]);
    let driver = set.path(&["services", "netvsc"]);
    driver.text("imagepath", 2, r"\SystemRoot\System32\drivers\netvsc.sys");
    driver.dword("type", 1);
    driver.dword("start", 3);
    driver.dword("errorcontrol", 1);
    root.hive()
}

pub(super) fn setup() -> Result<(tempfile::TempDir, std::path::PathBuf, Vec<u8>)> {
    let temp = tempfile::tempdir().map_err(|_| IO)?;
    let config = temp.path().join("Windows/System32/config");
    disk::create_dir_all(&config).map_err(|_| IO)?;
    let original = system();
    let log = super::super::service_hive::fixture_log(&original);
    disk::write(config.join("SYSTEM"), &original).map_err(|_| IO)?;
    disk::write(config.join("SYSTEM.LOG1"), log).map_err(|_| IO)?;
    Ok((temp, config, original))
}

pub(super) fn add_proxy_fixture(config: &Path) -> Result<Vec<u8>> {
    let mut root = Key::default();
    root.path(&[
        "policies",
        "microsoft",
        "windows",
        "currentversion",
        "internet settings",
    ]);
    for native in [true, false] {
        let view = if native {
            &mut root
        } else {
            root.path(&["wow6432node"])
        };
        let settings = view.path(&[
            "microsoft",
            "windows",
            "currentversion",
            "internet settings",
        ]);
        if native {
            settings.path(&["winhttp"]);
        }
        let mut bytes = vec![0; 34];
        put(&mut bytes, 0, 24);
        put(&mut bytes, 8, 3);
        put(&mut bytes, 12, 14);
        bytes[16..30].copy_from_slice(b"127.0.0.1:8080");
        settings
            .path(&["connections"])
            .values
            .push(("winhttpsettings", 3, bytes));
    }
    let hive = root.hive();
    let log = super::super::service_hive::fixture_log(&hive);
    disk::write(config.join("SOFTWARE"), &hive).map_err(|_| IO)?;
    disk::write(config.join("SOFTWARE.LOG1"), log).map_err(|_| IO)?;
    Ok(hive)
}

// No executable fixtures or relaxation of the activation policy. Construct
// a post-operation image directly from the production in-memory projection.
pub(super) fn stage(root: &Path, config: &Path, kind: Kind) -> Result<()> {
    let state = State::load(&Target::open(root, ID, false, kind)?)?;
    require(
        !state.changes.is_empty() && state.plan()?.apply.is_some(),
        STALE,
    )?;
    let dir = config.join(kind.dir());
    if !state.ready {
        disk::create_dir(&dir).map_err(|_| IO)?;
        disk::write(dir.join(kind.backup()), &state.original).map_err(|_| IO)?;
        disk::write(dir.join(SEAL), &state.manifest).map_err(|_| IO)?;
    }
    let mut history = state.journal.clone();
    history.extend_from_slice(b"AV");
    disk::write(dir.join(LOG), history).map_err(|_| IO)?;
    disk::write(config.join(kind.file()), state.at(state.changes.len())).map_err(|_| IO)?;
    Ok(())
}

#[test]
fn committed_system_chain_allows_only_exact_reverse_recovery() -> Result<()> {
    for [first, second] in [[Kind::Spooler, Kind::Search], [Kind::Search, Kind::Spooler]] {
        let (temp, config, original) = setup()?;
        let root = temp.path();
        stage(root, &config, first)?;
        stage(root, &config, second)?;
        let modified = disk::read(config.join("SYSTEM")).map_err(|_| IO)?;
        let log = disk::read(config.join("SYSTEM.LOG1")).map_err(|_| IO)?;
        assert!(!super::super::service_hive::network_logs_clean(
            &modified,
            &log,
            &[]
        ));
        stage(root, &config, NIC)?;
        for earlier in [first, second] {
            assert!(inspect_kind(root, ID, earlier).is_err());
        }
        for kind in [NIC, second, first] {
            let undo = inspect_kind(root, ID, kind)?.undo.ok_or(STALE)?;
            change_kind(root, ID, &undo, true, kind)?;
            assert!(reopened(root, ID, kind, true)?.journal_ref.is_some());
            assert!(change_kind(root, ID, &undo, true, kind).is_err());
            let expected =
                disk::read(config.join(kind.dir()).join(kind.backup())).map_err(|_| IO)?;
            assert_eq!(disk::read(config.join("SYSTEM")).map_err(|_| IO)?, expected);
        }
        assert_eq!(disk::read(config.join("SYSTEM")).map_err(|_| IO)?, original);
    }
    Ok(())
}

#[test]
fn ethernet_cannot_be_buried_under_another_system_change_without_log_coverage() -> Result<()> {
    let (temp, config, _) = setup()?;
    let root = temp.path();
    disk::remove_file(config.join("SYSTEM.LOG1")).map_err(|_| IO)?;
    stage(root, &config, NIC)?;
    for service in [Kind::Search, Kind::Spooler] {
        assert!(Target::open(root, ID, false, service).is_err());
        assert!(Target::open(root, ID, true, service).is_err());
    }
    let undo = inspect_kind(root, ID, NIC)?.undo.ok_or(STALE)?;
    change_kind(root, ID, &undo, true, NIC)?;
    stage(root, &config, Kind::Spooler)?;
    Ok(())
}

#[test]
fn second_service_binds_predecessor_even_without_log_coverage() -> Result<()> {
    for [first, second] in [[Kind::Spooler, Kind::Search], [Kind::Search, Kind::Spooler]] {
        let (temp, config, _) = setup()?;
        let root = temp.path();
        disk::remove_file(config.join("SYSTEM.LOG1")).map_err(|_| IO)?;
        stage(root, &config, first)?;
        let one = disk::read(config.join("SYSTEM")).map_err(|_| IO)?;
        let peer = config.join(first.dir());
        let before = State::load(&Target::open(root, ID, false, second)?)?.plan()?;
        disk::write(peer.join(LOG), b"AVURAV").map_err(|_| IO)?;
        let changed = State::load(&Target::open(root, ID, false, second)?)?.plan()?;
        assert_ne!(before.apply, changed.apply);
        disk::write(peer.join(LOG), b"AV").map_err(|_| IO)?;
        stage(root, &config, second)?;
        let both = disk::read(config.join("SYSTEM")).map_err(|_| IO)?;
        let undo = inspect_kind(root, ID, second)?.undo.ok_or(STALE)?;
        for item in [peer.join(first.backup()), peer.join(SEAL)] {
            let valid = disk::read(&item).map_err(|_| IO)?;
            let mut changed = valid.clone();
            *changed.last_mut().ok_or(STALE)? ^= 1;
            disk::write(&item, changed).map_err(|_| IO)?;
            assert!(inspect_kind(root, ID, second).is_err());
            disk::write(&item, valid).map_err(|_| IO)?;
        }
        disk::write(peer.join(LOG), b"AVURAV").map_err(|_| IO)?;
        assert!(change_kind(root, ID, &undo, true, second).is_err());
        disk::write(peer.join(LOG), b"AV").map_err(|_| IO)?;
        let tx = Transaction::begin_kind(root, ID, &undo, true, second)?;
        disk::write(peer.join(LOG), b"AVURAV").map_err(|_| IO)?;
        assert!(tx.finish(true).is_err());
        assert_eq!(disk::read(config.join("SYSTEM")).map_err(|_| IO)?, both);
        assert_eq!(pending_service(root)?, Some(second));
        disk::write(peer.join(LOG), b"AV").map_err(|_| IO)?;
        let recover = inspect_kind(root, ID, second)?.undo.ok_or(STALE)?;
        assert_ne!(undo, recover);
        change_kind(root, ID, &recover, true, second)?;
        assert_eq!(disk::read(config.join("SYSTEM")).map_err(|_| IO)?, one);
    }
    Ok(())
}

#[test]
fn pending_registry_edits_only_recover_exact_prefixes() -> Result<()> {
    for kind in REGISTRY {
        let (temp, config, _) = setup()?;
        let root = temp.path();
        add_proxy_fixture(&config)?;
        for prior in kind.prior_services() {
            stage(root, &config, prior)?;
        }
        let state = State::load(&Target::open(root, ID, false, kind)?)?;
        stage(root, &config, kind)?;
        let store = config.join(kind.dir());
        let live = config.join(kind.file());
        let log = store.join(LOG);
        // Simulate each durable prefix during apply, recovery of an interrupted
        // apply, and undo of a previously verified change.
        for history in [b"A".as_slice(), b"AU", b"AVU"] {
            for count in 0..=state.changes.len() {
                let prefix = state.at(count);
                disk::write(&log, history).map_err(|_| IO)?;
                disk::write(&live, &prefix).map_err(|_| IO)?;
                assert_eq!(pending_service(root)?, Some(kind));
                for other in REGISTRY.into_iter().filter(|k| *k != kind) {
                    assert!(Target::open(root, ID, true, other).is_err());
                }
                let plan = inspect_kind(root, ID, kind)?;
                assert!(plan.apply.is_none());
                if let Kind::Link(link) = kind {
                    let notice = pending_link_notice(root, ID, link);
                    assert_eq!(notice[..3], plan.lines[..3]);
                    let total = state.changes.len();
                    assert!(notice[1].contains(&format!("{}/{total}", total - count)));
                    assert_eq!(notice[2].starts_with("Nessun settore"), count == 0);
                    assert_eq!(notice[0].contains("Riparazione"), history == b"A");
                    assert_eq!(notice[0].contains("Ripristino"), history != b"A");
                }
                let undo = plan.undo.ok_or(STALE)?;
                assert!(change_kind(root, ID, &undo, false, kind).is_err());
                let mut torn = prefix.clone();
                torn[state.changes[0].offset] ^= 0x80;
                disk::write(&live, &torn).map_err(|_| IO)?;
                assert!(inspect_kind(root, ID, kind).is_err());
                if let Kind::Link(link) = kind {
                    let warning = pending_link_notice(root, ID, link).join(" ");
                    assert!(warning.contains("bloccato"));
                    assert!(!warning.contains("F3"));
                }
                assert!(change_kind(root, ID, &undo, true, kind).is_err());
                assert_eq!(disk::read(&live).map_err(|_| IO)?, torn);
                assert_eq!(disk::read(&log).map_err(|_| IO)?, history);
                disk::write(&live, &prefix).map_err(|_| IO)?;
                let commit = commit_kind(root, ID, &undo, true, kind)?;
                assert!(commit.confirm(root, ID)?.journal_ref.is_some());
                let end = if history == b"AVU" {
                    b"AVUR".as_slice()
                } else {
                    b"AUR"
                };
                assert_eq!(disk::read(&log).map_err(|_| IO)?, end);
                assert_eq!(pending_service(root)?, None);
                assert!(reopened(root, ID, kind, true)?.journal_ref.is_some());
                assert!(change_kind(root, ID, &undo, true, kind).is_err());
                assert_eq!(disk::read(&live).map_err(|_| IO)?, state.original);
                assert_eq!(
                    disk::read(store.join(kind.backup())).map_err(|_| IO)?,
                    state.original
                );
            }
        }
    }
    Ok(())
}

#[test]
fn winhttp_reopens_after_each_reverse_sector_and_before_closing_the_journal() -> Result<()> {
    let kind = Kind::Link(Link::Proxy);
    let (temp, config, system) = setup()?;
    let root = temp.path();
    let original = add_proxy_fixture(&config)?;
    let state = State::load(&Target::open(root, ID, false, kind)?)?;
    let total = state.changes.len();
    assert!(total >= 2);
    stage(root, &config, kind)?;
    let file = config.join(kind.file());
    let log = config.join(kind.dir()).join(LOG);
    // Drop every open descriptor after an intent or a durable sector.
    // Only the forward projection is staged. All undo writes use the real
    // transaction and a freshly obtained token, even when resuming U.
    for (start, history) in (1..=total)
        .map(|n| (n, b"A".as_slice()))
        .chain([(total, b"AV".as_slice())])
    {
        disk::write(&file, state.at(start)).map_err(|_| IO)?;
        disk::write(&log, history).map_err(|_| IO)?;
        let token = inspect_kind(root, ID, kind)?.undo.ok_or(STALE)?;
        drop(Transaction::begin_kind(root, ID, &token, true, kind)?);
        assert!(change_kind(root, ID, &token, true, kind).is_err());
        let mut interrupted = history.to_vec();
        interrupted.push(b'U');
        for remaining in (1..=start).rev() {
            let undo = inspect_kind(root, ID, kind)?.undo.ok_or(STALE)?;
            let mut tx = Transaction::begin_kind(root, ID, &undo, true, kind)?;
            tx.edit_to(remaining - 1)?;
            drop(tx);
            assert_eq!(disk::read(&log).map_err(|_| IO)?, interrupted);
            assert_eq!(disk::read(&file).map_err(|_| IO)?, state.at(remaining - 1));
            assert!(change_kind(root, ID, &undo, true, kind).is_err());
            assert!(reopened(root, ID, kind, true).is_err());
        }
        let plan = inspect_kind(root, ID, kind)?;
        assert!(plan.lines[2].starts_with("Nessun settore"));
        let undo = plan.undo.ok_or(STALE)?;
        let completed = commit_kind(root, ID, &undo, true, kind)?;
        assert!(completed.confirm(root, ID)?.journal_ref.is_some());
        interrupted.push(b'R');
        assert_eq!(disk::read(&log).map_err(|_| IO)?, interrupted);
        assert_eq!(disk::read(&file).map_err(|_| IO)?, original);
        assert_eq!(disk::read(config.join("SYSTEM")).map_err(|_| IO)?, system);
    }
    Ok(())
}

#[test]
fn winhttp_rejects_noncontiguous_sectors_and_partial_edits_without_writes() -> Result<()> {
    let kind = Kind::Link(Link::Proxy);
    let (temp, config, _) = setup()?;
    let root = temp.path();
    let original = add_proxy_fixture(&config)?;
    let state = State::load(&Target::open(root, ID, false, kind)?)?;
    stage(root, &config, kind)?;
    let file = config.join(kind.file());
    let log = config.join(kind.dir()).join(LOG);
    let mut invalid = Vec::new();
    for (i, edit) in state.changes.iter().enumerate() {
        let mut gap = state.at(i);
        if i > 0 {
            let earlier = &state.changes[i - 1];
            assert!(earlier.offset / 512 < edit.offset / 512);
            let region = earlier.offset..earlier.offset + earlier.bytes.len();
            gap[region.clone()].copy_from_slice(&original[region]);
            gap[edit.offset..edit.offset + edit.bytes.len()].copy_from_slice(&edit.bytes);
            invalid.push(gap);
        }
        if edit.bytes.len() > 1 {
            let mut torn = state.at(i);
            torn[edit.offset] = edit.bytes[0];
            invalid.push(torn);
        }
    }
    assert!(invalid.len() >= state.changes.len());
    for history in [b"A".as_slice(), b"AU", b"AVU"] {
        disk::write(&log, history).map_err(|_| IO)?;
        disk::write(&file, state.at(1)).map_err(|_| IO)?;
        let undo = inspect_kind(root, ID, kind)?.undo.ok_or(STALE)?;
        for bytes in &invalid {
            disk::write(&file, bytes).map_err(|_| IO)?;
            assert!(inspect_kind(root, ID, kind).is_err());
            assert!(commit_kind(root, ID, &undo, true, kind).is_err());
            assert_eq!(&disk::read(&file).map_err(|_| IO)?, bytes);
            assert_eq!(disk::read(&log).map_err(|_| IO)?, history);
        }
    }
    Ok(())
}

#[test]
fn failed_network_undo_retains_the_prefix_and_reopening_binds_the_exact_history() -> Result<()> {
    let kind = Kind::Link(Link::Proxy);
    let (temp, config, _) = setup()?;
    let root = temp.path();
    let original = add_proxy_fixture(&config)?;
    let state = State::load(&Target::open(root, ID, false, kind)?)?;
    stage(root, &config, kind)?;
    let file = config.join(kind.file());
    let log = config.join(kind.dir()).join(LOG);
    let token = inspect_kind(root, ID, kind)?.undo.ok_or(STALE)?;
    let mut tx = Transaction::begin_kind(root, ID, &token, true, kind)?;
    let left = state.changes.len() - 1;
    tx.fail_after = Some(left);
    assert!(tx.finish(true).is_err());
    assert_eq!(disk::read(&file).map_err(|_| IO)?, state.at(left));
    assert_eq!(disk::read(&log).map_err(|_| IO)?, b"AVU");
    let resume = inspect_kind(root, ID, kind)?.undo.ok_or(STALE)?;
    let completed = commit_kind(root, ID, &resume, true, kind)?;
    assert_eq!(disk::read(&file).map_err(|_| IO)?, original);
    disk::write(&log, b"AVURAVUR").map_err(|_| IO)?;
    assert!(completed.confirm(root, ID).is_err());
    // Invalid journal capacity must not strand U without room for R.
    let full = [b"AVUR".repeat(63), b"ARA".to_vec()].concat();
    for history in [full.clone(), [full, b"U".to_vec()].concat()] {
        disk::write(&log, &history).map_err(|_| IO)?;
        assert!(inspect_kind(root, ID, kind).is_err());
        assert_eq!(disk::read(&log).map_err(|_| IO)?, history);
        assert_eq!(disk::read(&file).map_err(|_| IO)?, original);
    }
    Ok(())
}

#[test]
fn a_changed_predecessor_cannot_be_substituted_before_or_during_undo() -> Result<()> {
    let (temp, config, _) = setup()?;
    let root = temp.path();
    for kind in [Kind::Spooler, Kind::Search, NIC] {
        stage(root, &config, kind)?;
    }
    let system = disk::read(config.join("SYSTEM")).map_err(|_| IO)?;
    assert!(inspect_kind(root, "different-volume", NIC).is_err());
    let undo = inspect_kind(root, ID, NIC)?.undo.ok_or(STALE)?;
    for kind in [Kind::Search, Kind::Spooler] {
        let dir = config.join(kind.dir());
        for item in [
            dir.join(kind.backup()),
            dir.join(SEAL),
            dir.join(LOG),
            config.join("SYSTEM.LOG1"),
        ] {
            let valid = disk::read(&item).map_err(|_| IO)?;
            let mut changed = valid.clone();
            *changed.last_mut().ok_or(STALE)? ^= 1;
            disk::write(&item, changed).map_err(|_| IO)?;
            assert!(inspect_kind(root, ID, NIC).is_err());
            disk::write(&item, valid).map_err(|_| IO)?;
        }
        disk::write(dir.join(LOG), b"AVURAV").map_err(|_| IO)?;
        assert!(change_kind(root, ID, &undo, true, NIC).is_err());
        disk::write(dir.join(LOG), b"AV").map_err(|_| IO)?;
    }
    let tx = Transaction::begin_kind(root, ID, &undo, true, NIC)?;
    let earlier = config.join(Kind::Spooler.dir()).join(LOG);
    disk::write(&earlier, b"AVURAV").map_err(|_| IO)?;
    assert!(tx.finish(true).is_err());
    assert_eq!(disk::read(config.join("SYSTEM")).map_err(|_| IO)?, system);
    disk::write(&earlier, b"AV").map_err(|_| IO)?;
    let recover = inspect_kind(root, ID, NIC)?.undo.ok_or(STALE)?;
    change_kind(root, ID, &recover, true, NIC)?;
    Ok(())
}
