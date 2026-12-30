//! Windows offline bench. No arbitrary paths, shell, driver or service changes.
//! Only the private lab feature can arm typed Windows transactions.
use super::{Device, inventory, locked, mark};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, mpsc::Sender};
#[cfg(feature = "rescue-windows-offline-lab")]
use std::time::Instant;

mod av;
#[cfg(feature = "rescue-windows-offline-lab")]
pub(crate) mod batch;
mod bcd;
mod bcd_gpt;
mod bcd_hive;
mod boot;
mod hosts;
mod integrity;
mod link;
pub(crate) use link::{Link, NetworkReport};
#[cfg(feature = "rescue-windows-offline-lab")]
mod quarantine;
mod runtime;
pub(crate) use runtime::{prepare_gpu, prepare_wifi};
mod service_hive;
#[cfg(feature = "rescue-windows-offline-lab")]
mod transfer;
#[cfg(feature = "rescue-windows-offline-lab")]
mod user_export;
mod user_files;
pub(crate) use av::ScanResult;
use hosts::Kind;
use runtime::{bounded, helper};
pub(crate) use user_files::{DataScope, Inventory};

type Result<T> = std::result::Result<T, String>;
type Progress = Sender<String>;
pub(super) static DISK_GATE: Mutex<()> = Mutex::new(());
const ROOT: &str = "/run/offline";
const STALE: &str = "Inventario cambiato o volume non disponibile. Ripeti la scansione.";
const UNSAFE: &str =
    "Volume occupato, sospeso o non integro. Spegni completamente Windows e controlla la copia.";
const CLOSED: &str =
    "Non posso confermare la chiusura del volume. Arresta Rescue prima di proseguire.";

#[derive(Clone, Debug)]
pub(super) enum Action {
    Inspect,
    Integrity,
    Inventory(DataScope),
    Export(DataScope, Option<String>),
    Quarantine(bool, Option<String>),
    Quick,
    Full,
    Update,
    Plan,
    ServicePlan,
    ServiceRecovery,
    ServiceApply(String),
    ServiceUndo(String),
    SearchPlan,
    SearchRecovery,
    SearchApply(String),
    SearchUndo(String),
    LinkInspect(Link, bool),
    NetworkInspect,
    LinkPlan(Link),
    LinkRecovery(Link),
    LinkApply(Link, String),
    LinkUndo(Link, String),
    BootPlan,
    BootRecovery,
    BootApply(String),
    BootUndo(String),
    Apply(String),
    Recovery,
    Undo(String),
}
#[derive(Clone, Debug, Default)]
pub(super) struct Report {
    pub lines: Vec<String>,
    pub inventory: Option<Inventory>,
    pub transfer: Option<&'static str>,
    pub av: Option<ScanResult>,
    pub apply: Option<String>,
    pub undo: Option<String>,
    pub summary: Option<String>,
    pub boot_repairable: bool,
    pub bcd: bool,
    pub hosts_repairable: bool,
    pub service_repairable: bool,
    pub search_repairable: bool,
    pub service_pending: bool,
    pub link_repairable: Option<Link>,
    pub link_verified: Option<Link>,
    pub journal_ref: Option<String>,
    pub network: Option<NetworkReport>,
    pub link_undo: Option<Link>,
}

pub(super) fn notify(tx: &Progress, s: impl Into<String>) -> Result<()> {
    tx.send(s.into())
        .map_err(|_| "Operazione interrotta.".into())
}
fn require(ok: bool, msg: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(msg.into()) }
}

fn partitions(disks: &[Device]) -> impl Iterator<Item = (&Device, &Device)> {
    disks
        .iter()
        .filter(|d| d.ro && d.disk_sequence != 0)
        .flat_map(|d| {
            d.children
                .iter()
                .filter(|p| {
                    p.ro && p.kind == "part"
                        && ((p.fstype.as_deref() == Some("ntfs") && !super::is_esp(p))
                            || (super::is_esp(p)
                                && p.fstype.as_deref() == Some("vfat")
                                && d.pttype.as_deref() == Some("gpt")
                                && p.size >= 32 << 20
                                && p.size <= 2 << 30))
                })
                .map(move |p| (d, p))
        })
}
pub(super) fn is_efi_target(disks: &[Device], index: usize) -> bool {
    partitions(disks)
        .nth(index)
        .is_some_and(|(_, p)| super::is_esp(p))
}
pub(super) fn targets(disks: &[Device]) -> Vec<String> {
    partitions(disks)
        .map(|(disk, part)| {
            format!(
                "{}  ·  {}  ·  {:.1} GiB  ·  disco {}",
                part.name,
                if super::is_esp(part) { "EFI" } else { "NTFS" },
                part.size as f64 / 1073741824.,
                disk.name
            )
        })
        .collect()
}

fn verify_device(dev: &Device) -> Result<File> {
    require(super::valid_name(&dev.name), STALE)?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(format!("/dev/{}", dev.name))
        .map_err(|_| STALE)?;
    let stat = f.metadata().map_err(|_| STALE)?;
    let rdev = stat.rdev();
    let id = format!("{}:{}", rustix::fs::major(rdev), rustix::fs::minor(rdev));
    require(
        stat.file_type().is_block_device() && id == dev.identity,
        STALE,
    )?;
    Ok(f)
}

struct Selected<'a> {
    disk: &'a Device,
    part: &'a Device,
    windows_checked: bool,
    _disk_pin: File,
    _part_pin: File,
    source: String,
    stable: String,
}
impl<'a> Selected<'a> {
    fn new(disks: &'a [Device], index: usize) -> Result<Self> {
        require(
            locked(disks) && inventory().as_deref() == Some(disks),
            STALE,
        )?;
        let (disk, part) = partitions(disks).nth(index).ok_or(STALE)?;
        let parent =
            fs::canonicalize(format!("/sys/class/block/{}", part.name)).map_err(|_| STALE)?;
        require(
            parent.parent()
                == fs::canonicalize(format!("/sys/block/{}", disk.name))
                    .ok()
                    .as_deref(),
            STALE,
        )?;
        let mut f = verify_device(part)?;
        let mut boot = [0u8; 512];
        f.read_exact(&mut boot).map_err(|_| STALE)?;
        if super::is_esp(part) && boot[65] & 1 != 0 {
            return Err("Partizione EFI segnata come non chiusa correttamente. Conserva KA-BCD8 e KA-RC7. Prima lavora su una copia verificata.".into());
        }
        require(
            boot[510..] == [85, 170]
                && if super::is_esp(part) {
                    &boot[82..90] == b"FAT32   "
                        && boot[67..71] != [0; 4]
                        && boot[16] == 2
                        && boot[65] & 1 == 0
                } else {
                    &boot[3..11] == b"NTFS    " && boot[72..80] != [0; 8]
                },
            STALE,
        )?;
        let mut bind = Sha256::new();
        bind.update(boot);
        bind.update(disk.size.to_le_bytes());
        bind.update(part.size.to_le_bytes());
        bind.update(fs::read(parent.join("start")).map_err(|_| STALE)?);
        Ok(Self {
            disk,
            part,
            windows_checked: false,
            _disk_pin: verify_device(disk)?,
            _part_pin: f,
            source: format!("/dev/{}", part.name),
            stable: format!("{:x}", bind.finalize()),
        })
    }
    fn current(&self) -> Result<()> {
        let seq = fs::read_to_string(format!("/sys/block/{}/diskseq", self.disk.name))
            .map_err(|_| STALE)?;
        require(
            seq.trim().parse::<u64>().ok() == Some(self.disk.disk_sequence),
            STALE,
        )?;
        verify_device(self.disk)?;
        verify_device(self.part)?;
        Ok(())
    }
    fn set(&self, dev: &Device, ro: bool) -> Result<()> {
        self.current()?;
        let path = format!("/dev/{}", dev.name);
        let rc = bounded(
            Command::new("/usr/sbin/blockdev")
                .args([if ro { "--setro" } else { "--setrw" }, &path]),
            5,
            None,
            "Protezione disco",
        )?;
        require(rc == 0, "Cambio di protezione del volume non riuscito.")
    }
}

fn mounts() -> Result<String> {
    fs::read_to_string("/proc/self/mounts").map_err(|_| CLOSED.into())
}
fn active(at: &str) -> Result<bool> {
    Ok(mounts()?
        .lines()
        .any(|s| s.split_ascii_whitespace().nth(1) == Some(at)))
}

fn do_mount(selected: &Selected, rw: bool, at: &str) -> Result<()> {
    let source = &selected.source;
    selected.current()?;
    require(!active(at)?, CLOSED)?;
    let existing = mounts()?;
    require(
        !existing
            .lines()
            .any(|s| s.split_ascii_whitespace().next() == Some(source)),
        UNSAFE,
    )?;
    if !Path::new(at).exists() {
        fs::create_dir(at).map_err(|_| CLOSED)?;
    }
    require(fs::symlink_metadata(at).is_ok_and(|s| s.is_dir()), CLOSED)?;
    let efi = super::is_esp(selected.part);
    if rw && !efi {
        let rc = bounded(
            helper("ntfs-3g.probe").arg("--readwrite").arg(source),
            12,
            None,
            "Stato NTFS",
        )?;
        mark(&format!("KERNAID_NTFS_PROBE code={rc}"));
        require(rc == 0, UNSAFE)?;
    }
    let opts = if rw {
        "rw,norecover,nodev,nosuid,noexec,noatime,uid=0,gid=0,umask=077"
    } else {
        "ro,norecover,nodev,nosuid,noexec,noatime,uid=0,gid=0,fmask=0133,dmask=0022"
    };
    let code = if efi {
        let mode = if rw { "rw,sync" } else { "ro" };
        let flags = format!(
            "{mode},nosuid,nodev,noexec,noatime,codepage=437,iocharset=iso8859-1,umask=077"
        );
        bounded(
            Command::new("/usr/bin/busybox")
                .args(["mount", "-t", "vfat", "-o", &flags, source, at]),
            12,
            None,
            "Apertura EFI",
        )?
    } else {
        bounded(
            helper("ntfs-3g").args(["-o", opts, source, at]),
            15,
            None,
            "Apertura NTFS",
        )?
    };
    mark(&format!(
        "KERNAID_{}_MOUNT write={} code={code}",
        if efi { "EFI" } else { "NTFS" },
        u8::from(rw)
    ));
    require(code == 0, UNSAFE)?;
    let list = mounts()?;
    let fields = list
        .lines()
        .map(|l| l.split_ascii_whitespace().collect::<Vec<_>>())
        .find(|fields| fields.get(1) == Some(&at))
        .ok_or(UNSAFE)?;
    require(
        fields.len() >= 4
            && fields[0] == source
            && fields[2] == if efi { "vfat" } else { "fuseblk" },
        UNSAFE,
    )?;
    let flags = fields[3].split(',').collect::<Vec<_>>();
    require(
        [if rw { "rw" } else { "ro" }, "nosuid", "nodev", "noexec"]
            .iter()
            .all(|f| flags.contains(f)),
        UNSAFE,
    )
}

fn close_volume(at: &str) -> Result<()> {
    if active(at)? {
        let rc = bounded(
            Command::new("/usr/bin/busybox").args(["umount", at]),
            15,
            None,
            "Chiusura NTFS",
        )?;
        require(rc == 0 && !active(at)?, CLOSED)?;
    }
    Ok(())
}

struct Lease<'a> {
    selected: &'a Selected<'a>,
    at: &'static str,
    writing: bool,
    valid: bool,
}
impl Lease<'_> {
    fn finish(&mut self) -> Result<()> {
        let unmount = close_volume(self.at);
        if self.writing {
            let part = self.selected.set(self.selected.part, true);
            let parent = self.selected.set(self.selected.disk, true);
            require(
                part.is_ok() && parent.is_ok() && inventory().is_some_and(|all| locked(&all)),
                CLOSED,
            )?;
        }
        unmount?;
        self.valid = false;
        Ok(())
    }
}
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if self.valid {
            let _ = self.finish();
        }
    }
}

fn with_volume<T>(
    target: &Selected,
    write: bool,
    task: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    with_mount(target, write, ROOT, task)
}

fn with_mount<T>(
    target: &Selected,
    write: bool,
    at: &'static str,
    task: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    require(!active(at)?, CLOSED)?;
    let mut lease = Lease {
        at,
        selected: target,
        writing: write,
        valid: true,
    };
    let result = (|| {
        if write {
            target.set(target.disk, false)?;
            target.set(target.part, false)?;
            // No other volume may become writable as a side effect.
            let now = inventory().ok_or(STALE)?;
            let disk = now
                .iter()
                .find(|d| {
                    d.name == target.disk.name && d.disk_sequence == target.disk.disk_sequence
                })
                .ok_or(STALE)?;
            for p in &disk.children {
                if p.name != target.part.name && !p.ro {
                    target.set(p, true)?;
                }
            }
            let now = inventory().ok_or(STALE)?;
            require(
                now.iter().all(|d| {
                    (d.ro || d.identity == target.disk.identity)
                        && d.children
                            .iter()
                            .all(|p| p.ro || p.identity == target.part.identity)
                }),
                STALE,
            )?;
        }
        do_mount(target, write, at)?;
        target.current()?;
        task(Path::new(at))
    })();
    lease.finish()?;
    result
}

fn regular(root: &Path, rel: &str, magic: &[u8]) -> bool {
    let mut path = root.to_path_buf();
    for piece in rel.split('/') {
        path.push(piece);
        if !fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_symlink()) {
            return false;
        }
    }
    let mut buf = vec![0u8; magic.len()];
    path.is_file()
        && File::open(path)
            .and_then(|mut f| f.read_exact(&mut buf))
            .is_ok()
        && buf == magic
}
fn windows(root: &Path) -> Result<()> {
    require(
        ["SYSTEM", "SOFTWARE"]
            .iter()
            .all(|name| regular(root, &format!("Windows/System32/config/{name}"), b"regf"))
            && regular(root, "Windows/System32/ntoskrnl.exe", b"MZ"),
        "Installazione Windows non identificabile. Nessuna modifica. Scegli un altro volume NTFS.",
    )
}
// Read only the bounded tail of known logs. An observed path, URL, service
// name or instruction must never reach the provider or select an operation.
fn log_counts(bytes: &[u8]) -> (usize, usize, usize) {
    let text = String::from_utf8_lossy(bytes)
        .replace('\0', "")
        .to_ascii_lowercase();
    let mut counts = (0, 0, 0);
    for line in text.lines() {
        counts.0 += usize::from(line.contains("[sr] cannot repair") || line.contains("0x80073712"));
        counts.1 += usize::from(line.contains("0x800f081f"));
        counts.2 += usize::from(line.trim_start().starts_with("!!!"));
    }
    counts
}
fn log_tail(root: &Path, rel: &str) -> Option<(usize, usize, usize)> {
    if !regular(root, rel, b"") {
        return None;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join(rel))
        .ok()?;
    let size = file.metadata().ok()?.len();
    let start = size.saturating_sub(512 * 1024);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut data = Vec::new();
    file.take(512 * 1024).read_to_end(&mut data).ok()?;
    Some(log_counts(&data))
}
fn check_link(root: &Path, target: &Selected, link: Link, read_only: bool) -> Result<Report> {
    let plan = match hosts::inspect_kind(root, &target.stable, Kind::Link(link)) {
        Ok(plan) => plan,
        Err(reason) => {
            let mut lines = hosts::overview(root, &target.stable, link).map_err(|_| reason)?;
            lines.push(
                "Solo diagnosi. Profilo fuori dai casi qualificati per la riparazione.".into(),
            );
            lines.push(link.verify().into());
            return Ok(Report {
                lines,
                ..Report::default()
            });
        }
    };
    let status = plan.lines.first().ok_or(STALE)?;
    let (which, fault) = Link::observation(status).ok_or(STALE)?;
    require(which == link, STALE)?;
    if fault {
        mark(match link {
            Link::Ethernet => "KERNAID_ETHERNET_DISABLED",
            Link::Proxy => "KERNAID_PROXY_LOOPBACK",
        });
    }
    let available =
        !read_only && cfg!(feature = "rescue-windows-offline-lab") && fault && plan.apply.is_some();
    let mut lines = vec![status.clone(), link.risk().into(), link.verify().into()];
    if read_only {
        lines.push("Solo diagnosi. Nessuna modifica in questa vista.".into());
    } else if available {
        lines.push(
            "G · Consulta GemRouter. P · Esamina il piano con backup prima di procedere.".into(),
        );
    } else if !cfg!(feature = "rescue-windows-offline-lab") {
        lines.push("Edizione diagnostica. Scritture disattivate.".into());
    } else if plan.undo.is_some() {
        lines.push("U · Esamina il ripristino del backup prima di avviare Windows.".into());
    } else if fault {
        lines.extend(plan.lines.iter().skip(1).cloned());
    }
    Ok(Report {
        summary: Some(status.clone()),
        link_repairable: available.then_some(link),
        link_undo: (cfg!(feature = "rescue-windows-offline-lab") && !fault && plan.undo.is_some())
            .then_some(link),
        lines,
        ..Report::default()
    })
}

fn network_report(root: &Path, target: &Selected) -> Report {
    let mut lines = vec!["Rete e Windows Update · Configurazione sul disco".into()];
    let mut network = NetworkReport::default();
    let mut complete = true;
    for link in [Link::Ethernet, Link::Proxy] {
        match check_link(root, target, link, false) {
            Ok(report) if report.summary.is_some() => {
                let observed = report
                    .summary
                    .as_deref()
                    .and_then(Link::observation)
                    .filter(|(which, _)| *which == link)
                    .map(|(_, fault)| fault);
                let eligible = observed == Some(true) && report.link_repairable == Some(link);
                let undo = observed == Some(false) && report.link_undo == Some(link);
                match link {
                    Link::Ethernet => {
                        network.ethernet = observed;
                        network.ethernet_plan = eligible;
                        network.ethernet_undo = undo;
                    }
                    Link::Proxy => {
                        network.proxy = observed;
                        network.proxy_plan = eligible;
                        network.proxy_undo = undo;
                    }
                }
                lines.push(report.lines[0].clone());
                lines.push(link.verify().into());
            }
            Ok(report) => lines.extend(report.lines),
            Err(reason) => {
                complete = false;
                lines.push(format!("{} · {reason}", link.label()));
            }
        }
    }
    lines.push(
        match hosts::inspect(root, &target.stable) {
            Ok(plan) if plan.apply.is_some() => "hosts · Blocco locale noto di Windows Update.",
            Ok(_) => "hosts · Nessun blocco locale noto per Windows Update.",
            Err(_) => "hosts · Controllo incompleto. Verifica le regole locali.",
        }
        .into(),
    );
    if network.proxy == Some(true) {
        lines.push(Link::Proxy.risk().into());
    }
    if !cfg!(feature = "rescue-windows-offline-lab") {
        lines.push("Edizione diagnostica. Scritture disattivate.".into());
    }
    if complete {
        mark("KERNAID_NETWORK_ONLY");
    }
    Report {
        network: Some(network),
        summary: Some(network.summary()),
        lines,
        ..Report::default()
    }
}

fn inspect(root: &Path, target: &Selected, action: &Action) -> Result<Report> {
    if super::is_esp(target.part) {
        if bcd::relevant(root, target)? {
            return bcd::diagnose(root, target);
        }
        return boot::diagnose(root, target);
    }
    windows(root)?;
    match hosts::pending_service(root) {
        Ok(None) => {}
        pending => {
            let line = match pending {
                Ok(Some(Kind::Spooler)) => {
                    "Stampa interrotta. F3 → annulla riparazione servizio di stampa → volume → U."
                }
                Ok(Some(Kind::Search)) => {
                    "Ricerca interrotta. F3 → annulla riparazione servizio di ricerca → volume → U."
                }
                Ok(Some(Kind::Link(Link::Ethernet))) => {
                    "Intervento interrotto. F3 → annulla riparazione scheda ethernet → volume → U."
                }
                Ok(Some(Kind::Link(Link::Proxy))) => {
                    "Intervento interrotto. F3 → annulla riparazione proxy winhttp → volume → U."
                }
                _ => {
                    "Registro operazioni non verificabile. Conserva i registri e i backup per il recupero."
                }
            };
            mark("KERNAID_SERVICE_RECOVERY_REQUIRED");
            return Ok(Report {
                service_pending: true,
                lines: vec![
                    "Verifica il registro di Windows prima di avviare il PC.".into(),
                    line.into(),
                    "Nessun nuovo intervento sul registro. Volume in sola lettura.".into(),
                ],
                ..Report::default()
            });
        }
    }
    if matches!(action, Action::Integrity) {
        return Ok(integrity::diagnose(root));
    }
    if let Action::LinkInspect(link, read_only) = action {
        let report = check_link(root, target, *link, *read_only)?;
        mark("KERNAID_OFFLINE_INSPECT_OK");
        return Ok(report);
    }
    if matches!(action, Action::NetworkInspect) {
        let report = network_report(root, target);
        mark("KERNAID_OFFLINE_INSPECT_OK");
        return Ok(report);
    }
    let mut lines = vec![
        "Windows rilevato · volume aperto in sola lettura.".into(),
        "Presenti il kernel e le intestazioni SYSTEM e SOFTWARE.".into(),
    ];
    let found = |name: &str| regular(root, name, b"");
    let pending = found("Windows/WinSxS/pending.xml");
    let dumps = found("Windows/MEMORY.DMP")
        || (root
            .join("Windows/Minidump")
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir())
            && root.join("Windows/Minidump").read_dir().is_ok_and(|d| {
                d.take(128).flatten().any(|e| {
                    e.file_type().is_ok_and(|t| t.is_file())
                        && e.file_name()
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .ends_with(".dmp")
                })
            }));
    let cbs = log_tail(root, "Windows/Logs/CBS/CBS.log");
    let dism = log_tail(root, "Windows/Logs/DISM/dism.log");
    let drivers = log_tail(root, "Windows/INF/setupapi.dev.log");
    let log_count = [cbs, dism, drivers].into_iter().flatten().count();
    let mut summary = format!("Log letti {log_count} di 3.");
    let flag = |v: bool| if v { "presente" } else { "non rilevato" };
    lines.push(format!(
        "Aggiornamento in sospeso (pending.xml) · {}",
        flag(pending)
    ));
    lines.push(format!(
        "Dump di arresto · {}   |   Log letti · {log_count} di 3 (ultimi 512 KiB)",
        flag(dumps)
    ));
    if cbs.is_some() || dism.is_some() {
        let c = cbs.unwrap_or_default();
        let d = dism.unwrap_or_default();
        let counts = format!(
            "CBS e DISM · righe su corruzione o riparazione fallita {} · 0x800F081F {}",
            c.0 + d.0,
            c.1 + d.1
        );
        summary.push_str(&format!(" {counts}."));
        lines.push(counts);
    }
    if let Some((_, _, errors)) = drivers {
        let counts = format!("SetupAPI · righe di errore nell’installazione driver {errors}");
        summary.push_str(&format!(" {counts}."));
        lines.push(counts);
    }
    if log_count > 0 {
        lines.push(
            "Gli errori nei log possono essere storici. Controlla l’esito dell’ultimo tentativo."
                .into(),
        );
    }
    let mut service = |kind: Kind, unavailable: &str| {
        let p = hosts::inspect_kind(root, &target.stable, kind);
        let line = p
            .as_ref()
            .ok()
            .and_then(|v| v.lines.first())
            .map(String::as_str)
            .filter(|s| *s == kind.status(true) || *s == kind.status(false))
            .unwrap_or(unavailable);
        lines.push(line.to_owned());
        summary.push(' ');
        summary.push_str(line);
        cfg!(feature = "rescue-windows-offline-lab") && p.is_ok_and(|plan| plan.apply.is_some())
    };
    let service_repairable = service(Kind::Spooler, "Stato dello spooler non verificabile.");
    let search_repairable = service(Kind::Search, "Stato di Windows Search non verificabile.");
    let hostplan = hosts::inspect(root, &target.stable);
    let hosts_repairable = cfg!(feature = "rescue-windows-offline-lab")
        && hostplan.as_ref().is_ok_and(|p| p.apply.is_some());
    let host = match hostplan {
        Ok(p) if p.apply.is_some() => {
            "Blocco locale di Windows Update rilevato in hosts. Premi P per esaminare il piano."
        }
        Ok(p) if p.undo.is_some() => "Backup hosts disponibile. Premi U per il ripristino.",
        Ok(_) => "Nessun reindirizzamento noto di Windows Update in hosts.",
        Err(_) => "Stato di hosts non verificabile. Nessun intervento automatico.",
    };
    lines.push(host.into());
    let boot = boot::diagnose(root, target)?;
    lines.extend(boot.lines);
    summary.push(' ');
    summary.push_str(&boot.summary.unwrap_or_default());
    lines.push(
        "La presenza dei file non prova che Windows si avvii. Verifica il sintomo dopo il riavvio."
            .into(),
    );
    mark("KERNAID_OFFLINE_INSPECT_OK");
    Ok(Report {
        lines,
        hosts_repairable,
        service_repairable,
        search_repairable,
        boot_repairable: boot.boot_repairable,
        summary: Some(format!(
            "Windows offline. pending.xml {}, dump {}. {summary} {}",
            flag(pending),
            flag(dumps),
            host.split('.').next().unwrap_or("")
        )),
        ..Report::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn count_only_known_log_signals_and_bound_reads() {
        let utf16: Vec<_> = "!!! failure\n[SR] Cannot repair x\nError 0x800F081F\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(log_counts(&utf16), (1, 1, 1));
        assert_eq!(log_counts(b"repaired\nno errors\n"), (0, 0, 0));
        let root = tempfile::tempdir().expect("fixture");
        let file = root.path().join("log");
        fs::write(&file, b"[SR] Cannot repair x\n").expect("seed");
        File::options()
            .write(true)
            .open(&file)
            .expect("log")
            .set_len(600 * 1024)
            .expect("padding");
        assert_eq!(log_tail(root.path(), "log"), Some((0, 0, 0)));
        std::os::unix::fs::symlink(&file, root.path().join("alias")).expect("link");
        assert_eq!(log_tail(root.path(), "alias"), None);
    }
}

#[cfg(feature = "rescue-windows-offline-lab")]
struct Approval {
    stable: String,
    seq: u64,
    part: String,
    undo: bool,
    file: Option<Kind>,
    token: String,
    created: Instant,
}
#[cfg(feature = "rescue-windows-offline-lab")]
static TICKET: Mutex<Option<Approval>> = Mutex::new(None);
// None is reserved for the existing EFI/BCD operation. NTFS grants are
// scoped to one specific file and one specific service, even on the same hive.
fn file_kind(action: &Action) -> Option<Kind> {
    match action {
        Action::BootPlan | Action::BootRecovery | Action::BootApply(_) | Action::BootUndo(_) => {
            None
        }
        Action::ServicePlan
        | Action::ServiceRecovery
        | Action::ServiceApply(_)
        | Action::ServiceUndo(_) => Some(Kind::Spooler),
        Action::SearchPlan
        | Action::SearchRecovery
        | Action::SearchApply(_)
        | Action::SearchUndo(_) => Some(Kind::Search),
        Action::LinkPlan(k)
        | Action::LinkRecovery(k)
        | Action::LinkApply(k, _)
        | Action::LinkUndo(k, _) => Some(Kind::Link(*k)),
        Action::LinkInspect(_, _) | Action::NetworkInspect => None,
        Action::Plan | Action::Recovery | Action::Apply(_) | Action::Undo(_) => Some(Kind::Hosts),
        Action::Inspect
        | Action::Integrity
        | Action::Export(_, _)
        | Action::Quarantine(_, _)
        | Action::Inventory(_)
        | Action::Update
        | Action::Quick
        | Action::Full => None,
    }
}
fn review(root: &Path, target: &Selected, undo: bool, file: Option<Kind>) -> Result<Report> {
    let boot = file.is_none();
    if file != Some(Kind::Hosts) && !cfg!(feature = "rescue-windows-offline-lab") {
        mark("KERNAID_OFFLINE_PLAN_DISABLED");
        return Ok(Report {
            lines: vec!["Edizione diagnostica. Scritture disattivate.".into()],
            ..Report::default()
        });
    }
    let bcd = boot && bcd::relevant(root, target)?;
    let mut plan = if bcd {
        bcd::review(root, target, undo)?
    } else if boot {
        boot::review(root, target, undo)?
    } else {
        windows(root)?;
        hosts::inspect_kind(root, &target.stable, file.ok_or(STALE)?)?
    };
    if !cfg!(feature = "rescue-windows-offline-lab") {
        mark("KERNAID_OFFLINE_PLAN_DISABLED");
        plan.lines
            .insert(0, "Edizione diagnostica. Scritture disattivate.".into());
        return Ok(Report {
            lines: plan.lines,
            ..Report::default()
        });
    }
    let token = if undo {
        plan.undo.clone()
    } else {
        plan.apply.clone()
    };
    if let Some(token) = token {
        #[cfg(not(feature = "rescue-windows-offline-lab"))]
        let _ = token;
        #[cfg(feature = "rescue-windows-offline-lab")]
        {
            *TICKET.lock().map_err(|_| STALE)? = Some(Approval {
                stable: target.stable.clone(),
                seq: target.disk.disk_sequence,
                part: target.part.identity.clone(),
                undo,
                file,
                token,
                created: Instant::now(),
            });
        }
    } else {
        plan.lines.insert(
            0,
            if undo {
                "Nessuna operazione di ripristino disponibile."
            } else {
                "Nessun nuovo intervento da autorizzare."
            }
            .into(),
        );
    }
    Ok(Report {
        lines: plan.lines,
        bcd,
        apply: if undo { None } else { plan.apply },
        undo: if undo { plan.undo } else { None },
        summary: None,
        ..Report::default()
    })
}

#[cfg(feature = "rescue-windows-offline-lab")]
fn execute(
    target: &Selected,
    token: &str,
    undo: bool,
    approval: Option<Approval>,
    file: Option<Kind>,
) -> Result<Report> {
    mark("KA_RC6_WRITER");
    let ticket = approval.ok_or(STALE)?;
    require(
        ticket.stable == target.stable
            && ticket.seq == target.disk.disk_sequence
            && ticket.part == target.part.identity
            && ticket.undo == undo
            && ticket.file == file
            && ticket.token == token
            && ticket.created.elapsed().as_secs() < 180,
        STALE,
    )?;
    let boot = file.is_none();
    if boot && token.starts_with("bcd8-") {
        return bcd::change(target, token, undo);
    }
    if boot {
        return boot::change(target, token, undo);
    }
    let kind = file.ok_or(STALE)?;
    with_volume(target, false, |root| {
        windows(root)?;
        let plan = hosts::inspect_kind(root, &target.stable, kind)?;
        require(
            if undo { plan.undo } else { plan.apply }.as_deref() == Some(token),
            STALE,
        )
    })?;
    let changed = with_volume(target, true, |root| {
        windows(root)?;
        hosts::change_kind(root, &target.stable, token, undo, kind)
    })?;
    let verified = with_volume(target, false, |root| {
        windows(root)?;
        hosts::reopened(root, &target.stable, kind, undo)
    })?;
    require(
        if undo {
            verified.undo.is_none() && changed.undo.is_none()
        } else {
            verified.undo.is_some() && verified.undo == changed.undo && verified.apply.is_none()
        },
        "Risultato non confermato dopo riapertura. Controlla il backup con U.",
    )?;
    if kind != Kind::Hosts {
        let status = kind.status(undo);
        require(verified.lines.first().is_some_and(|s| s == status), STALE)?;
        mark(match (kind, undo) {
            (Kind::Spooler, false) => "KERNAID_SERVICE_APPLY_OK",
            (Kind::Spooler, true) => "KERNAID_SERVICE_UNDO_OK",
            (Kind::Search, false) => "KERNAID_SEARCH_APPLY_OK",
            (Kind::Search, true) => "KERNAID_SEARCH_UNDO_OK",
            (Kind::Link(Link::Ethernet), false) => "KERNAID_ETHERNET_APPLY_OK",
            (Kind::Link(Link::Ethernet), true) => "KERNAID_ETHERNET_UNDO_OK",
            (Kind::Link(Link::Proxy), false) => "KERNAID_PROXY_APPLY_OK",
            (Kind::Link(Link::Proxy), true) => "KERNAID_PROXY_UNDO_OK",
            _ => return Err(STALE.into()),
        });
        let result = if undo {
            "Backup ripristinato. Registro identico all’originale."
        } else {
            "Configurazione riletta e verificata. U annulla prima del riavvio."
        };
        return Ok(Report {
            journal_ref: verified.journal_ref,
            link_verified: match kind {
                Kind::Link(link) => Some(link),
                _ => None,
            },
            lines: vec![
                status.into(),
                result.into(),
                "Backup e registro operazioni conservati sul volume.".into(),
                if undo {
                    "La configurazione iniziale è di nuovo attiva."
                } else {
                    kind.test()
                }
                .into(),
            ],
            summary: Some(format!(
                "{status} {result} Funzionamento in Windows non verificato."
            )),
            ..Report::default()
        });
    }
    mark(if undo {
        "KERNAID_OFFLINE_UNDO_OK"
    } else {
        "KERNAID_OFFLINE_APPLY_OK"
    });
    let message = if undo {
        "File hosts originale ripristinato. Rilettura verificata."
    } else {
        "Blocchi locali commentati. Rilettura verificata. Premi U per annullare."
    };
    Ok(Report{journal_ref:verified.journal_ref,lines:vec![message.into(),"Backup sul volume in Windows/System32/drivers/etc/KernAid-WU-v1.".into(),
        "Avvia Windows e controlla Windows Update. Il funzionamento del servizio non è ancora verificato.".into()],
        summary:Some(message.into()),..Report::default()})
}

pub(super) fn run(disks: Vec<Device>, index: usize, action: Action, tx: Progress) -> Report {
    let result = (|| -> Result<Report> {
        let _lock = DISK_GATE
            .try_lock()
            .map_err(|_| "Un controllo è già in corso.")?;
        #[cfg(feature = "rescue-windows-offline-lab")]
        let approval = TICKET.lock().map_err(|_| STALE)?.take();
        #[cfg(feature = "rescue-windows-offline-lab")]
        let transfer = transfer::take()?;
        notify(&tx, "Verifico il volume e la chiavetta…")?;
        let target = Selected::new(&disks, index)?;
        if super::is_esp(target.part)
            && !matches!(
                action,
                Action::Inspect
                    | Action::BootPlan
                    | Action::BootRecovery
                    | Action::BootApply(_)
                    | Action::BootUndo(_)
            )
        {
            return Err("Per questa operazione scegli il volume NTFS di Windows.".into());
        }
        runtime::prepare(&disks, &tx)?;
        let mut target = Selected::new(&disks, index).map(|fresh| {
            if fresh.stable == target.stable {
                Ok(fresh)
            } else {
                Err(STALE.to_owned())
            }
        })??;
        // A data partition and an ESP are not sufficient evidence for a new
        // installed loader. Check the unique basic-data candidate separately.
        // BitLocker stays closed, and has its own, stricter GPT constraints.
        if super::is_esp(target.part)
            && target.disk.children.iter().any(|d| {
                d.fstype.as_deref() == Some("ntfs")
                    && d.parttype.as_deref().is_some_and(|s| {
                        s.eq_ignore_ascii_case("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7")
                    })
            })
        {
            if let Ok(layout) = bcd_gpt::read(&target) {
                if layout.windows.is_some() && !layout.encrypted {
                    let check = with_volume(&target, false, |root| bcd::relevant(root, &target))?;
                    if check {
                        let index = partitions(&disks)
                            .position(|(d, p)| {
                                d.identity == target.disk.identity
                                    && fs::read_to_string(format!(
                                        "/sys/class/block/{}/partition",
                                        p.name
                                    ))
                                    .ok()
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                                        == Some(layout.number)
                            })
                            .ok_or(STALE)?;
                        let os = Selected::new(&disks, index)?;
                        target.windows_checked =
                            with_volume(&os, false, |root| Ok(windows(root).is_ok()))?;
                        require(bcd_gpt::read(&target)?.bind == layout.bind, STALE)?;
                    }
                }
            }
        }
        match action {
            Action::Export(_, _) | Action::Quarantine(_, _) => {
                #[cfg(feature = "rescue-windows-offline-lab")]
                return transfer::execute(&disks, &target, action, transfer, &tx);
                #[cfg(not(feature = "rescue-windows-offline-lab"))]
                {
                    let operation = match action {
                        Action::Export(scope, token) => {
                            if scope.protect && token.is_none() {
                                "Piano di copia"
                            } else {
                                "Copia selettiva"
                            }
                        }
                        Action::Quarantine(undo, token) => match (undo, token) {
                            (true, _) => "Ripristino dalla quarantena",
                            (false, None) => "Piano di isolamento",
                            _ => "Isolamento",
                        },
                        _ => return Err(STALE.into()),
                    };
                    Err(format!(
                        "{operation} disponibile solo nel laboratorio privato."
                    ))
                }
            }
            Action::Inventory(scope) => with_volume(&target, false, |root| {
                let inventory = user_files::count(root, scope, &tx)?;
                Ok(Report {
                    lines: inventory.lines(),
                    inventory: Some(inventory),
                    ..Report::default()
                })
            }),
            Action::Update => Ok(Report {
                lines: av::update(&tx)?,
                ..Report::default()
            }),
            Action::Inspect
            | Action::Integrity
            | Action::LinkInspect(_, _)
            | Action::NetworkInspect => {
                with_volume(&target, false, |root| inspect(root, &target, &action))
            }
            Action::ServicePlan
            | Action::ServiceRecovery
            | Action::LinkPlan(_)
            | Action::LinkRecovery(_)
            | Action::SearchPlan
            | Action::SearchRecovery
            | Action::Plan
            | Action::Recovery
            | Action::BootPlan
            | Action::BootRecovery => with_volume(&target, false, |root| {
                review(
                    root,
                    &target,
                    matches!(
                        action,
                        Action::Recovery
                            | Action::BootRecovery
                            | Action::ServiceRecovery
                            | Action::LinkRecovery(_)
                            | Action::SearchRecovery
                    ),
                    file_kind(&action),
                )
            }),
            Action::Quick | Action::Full => with_volume(&target, false, |root| {
                let (lines, summary, outcome) =
                    av::scan(root, matches!(action, Action::Full), &tx)?;
                Ok(Report {
                    lines,
                    av: Some(outcome),
                    summary: Some(summary),
                    ..Report::default()
                })
            }),
            Action::ServiceApply(ref token)
            | Action::ServiceUndo(ref token)
            | Action::LinkApply(_, ref token)
            | Action::LinkUndo(_, ref token)
            | Action::SearchApply(ref token)
            | Action::SearchUndo(ref token)
            | Action::Apply(ref token)
            | Action::Undo(ref token)
            | Action::BootApply(ref token)
            | Action::BootUndo(ref token) => {
                #[cfg(feature = "rescue-windows-offline-lab")]
                return execute(
                    &target,
                    token,
                    matches!(
                        action,
                        Action::Undo(_)
                            | Action::BootUndo(_)
                            | Action::ServiceUndo(_)
                            | Action::LinkUndo(_, _)
                            | Action::SearchUndo(_)
                    ),
                    approval,
                    file_kind(&action),
                );
                #[cfg(not(feature = "rescue-windows-offline-lab"))]
                {
                    let _ = token;
                    Err("Intervento disattivato.".into())
                }
            }
        }
    })();
    result.unwrap_or_else(|message| {
        mark("KERNAID_OFFLINE_FAILED");
        Report {
            lines: vec!["Operazione non completata.".into(), message],
            ..Report::default()
        }
    })
}
