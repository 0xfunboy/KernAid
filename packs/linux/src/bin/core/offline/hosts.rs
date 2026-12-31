//! Bench-only Windows operation. The caller retains the verified private NTFS
//! mount, excludes Windows/Fast Startup, binds the volume identity and consumes
//! local approval. A digest here is a change detector, never authorization.
//!
//! Never replace the NTFS file, reset its ACLs or truncate an alternate stream.
//! Each edit touches at most one sector of the unnamed data stream. A power cut can
//! leave a prefix of those edits. Only the exact before image and such prefixes
//! are eligible for recovery, and only while a matching intent is pending.
//! Modification time and NTFS archive status can change. Backups on this same
//! volume are for undo, not protection from disk failure or adversarial media.
use super::Link;
use rustix::fs::{self as fs, AtFlags, CWD, FileType, Mode, OFlags};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::net::IpAddr;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
#[path = "hosts_batch.rs"]
mod composite;
#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
pub(super) use composite::{BatchPlan, batch, check_step, step_token};

const DIR: &str = "KernAid-WU-v1";
const BACKUP: &str = "hosts.before";
const SEAL: &str = "plan.v1";
const LOG: &str = "phases.v1";
const LIMIT: usize = 256 * 1024;
const MAX_PHASES: usize = 256;
const MAX_CHANGES: usize = 16;
const STALE: &str = "Stato inatteso. Conserva file e backup, ripeti la diagnosi.";
const IO: &str = "Accesso al file o al backup non riuscito. Verifica il volume.";
const AMBIGUOUS: &str = "Formato o associazione ambigua in hosts. Serve una verifica manuale.";
const NAMES: &[&str] = &[
    "windowsupdate.microsoft.com",
    "update.microsoft.com",
    "windowsupdate.com",
    "download.windowsupdate.com",
    "au.download.windowsupdate.com",
    "fe2.update.microsoft.com",
    "sls.update.microsoft.com",
];

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug)]
pub(super) struct Plan {
    #[cfg(any(test, feature = "rescue-windows-offline-lab"))]
    pub journal_ref: Option<String>,
    pub lines: Vec<String>,
    pub apply: Option<String>,
    pub undo: Option<String>,
}

fn require(ok: bool, message: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(message.into()) }
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Debug)]
struct Edit {
    bytes: Vec<u8>,
    offset: usize,
    line: usize,
}

// Exact names only. Refuse mixed aliases, real addresses, alternative IP
// spellings, foreign syntax, non-ASCII active fields and malformed newlines.
// Do not return or log any labels, addresses or comments read from a disk.
fn edits(data: &[u8]) -> Result<Vec<Edit>> {
    require(data.len() <= LIMIT, AMBIGUOUS)?;
    let text = std::str::from_utf8(data).map_err(|_| AMBIGUOUS)?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut pos = text.len() - body.len();
    let mut changes = Vec::new();
    let mut ending = None;
    for (index, row) in body.split_inclusive('\n').enumerate() {
        let offset = pos;
        pos += row.len();
        let line = if let Some(line) = row.strip_suffix('\n') {
            let crlf = line.ends_with('\r');
            require(*ending.get_or_insert(crlf) == crlf, AMBIGUOUS)?;
            line.strip_suffix('\r').unwrap_or(line)
        } else {
            row
        };
        require(
            line.len() <= 4096
                && !line
                    .chars()
                    .any(|c| (c.is_control() && c != '\t') || c == '\u{feff}'),
            AMBIGUOUS,
        )?;
        let active = line.split_once('#').map_or(line, |(left, _)| left);
        require(active.is_ascii(), AMBIGUOUS)?;
        let mut fields = active.split_ascii_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        let ip: IpAddr = address.parse().map_err(|_| AMBIGUOUS)?;
        let mut wanted = 0;
        let mut total = 0;
        for field in fields {
            total += 1;
            require(
                field.len() <= 253
                    && field
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)),
                AMBIGUOUS,
            )?;
            if NAMES
                .iter()
                .any(|name| field.trim_end_matches('.').eq_ignore_ascii_case(name))
            {
                require(!field.ends_with('.'), AMBIGUOUS)?;
                wanted += 1;
            }
        }
        require(total > 0, AMBIGUOUS)?;
        if wanted == 0 {
            continue;
        }
        require(
            total == wanted
                && (ip.is_loopback() || address == "0.0.0.0")
                && changes.len() < MAX_CHANGES,
            AMBIGUOUS,
        )?;
        // A leading space can carry the comment marker. With no indentation
        // replace the first address byte; the verified backup retains it.
        changes.push(Edit {
            bytes: vec![b'#'],
            offset,
            line: index + 1,
        });
    }
    Ok(changes)
}

fn directory(parent: &File, name: &str) -> Result<File> {
    let fd = fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| IO)?;
    let entry = File::from(fd);
    require(info(&entry)?.dev() == info(parent)?.dev(), STALE)?;
    Ok(entry)
}

fn info(file: &File) -> Result<std::fs::Metadata> {
    file.metadata().map_err(|_| IO.into())
}

fn exists(parent: &File, name: &str) -> Result<bool> {
    match fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(_) => Err(IO.into()),
    }
}

fn check(parent: &File, name: &str, file: &File) -> Result<()> {
    let f = info(file)?;
    let entry = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| STALE)?;
    require(
        f.is_file()
            && f.nlink() == 1
            && f.dev() == info(parent)?.dev()
            && FileType::from_raw_mode(entry.st_mode).is_file()
            && entry.st_ino == f.ino()
            && entry.st_dev == f.dev()
            && entry.st_nlink == 1,
        STALE,
    )
}

fn regular(parent: &File, name: &str, mode: OFlags) -> Result<File> {
    let fd = fs::openat(
        parent,
        name,
        mode | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|_| IO)?;
    let f = File::from(fd);
    check(parent, name, &f)?;
    Ok(f)
}

fn read(file: &File, limit: usize) -> Result<Vec<u8>> {
    let size = info(file)?.len();
    require(size <= limit as u64, STALE)?;
    let mut bytes = vec![0; size as usize];
    file.read_exact_at(&mut bytes, 0).map_err(|_| IO)?;
    require(info(file)?.len() == size, STALE)?;
    Ok(bytes)
}

fn data(parent: &File, name: &str, limit: usize) -> Result<Vec<u8>> {
    read(&regular(parent, name, OFlags::RDONLY)?, limit)
}

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
fn durable(file: &File) -> Result<()> {
    file.sync_all()
        .map_err(|_| "Scrittura non confermata dal volume. Controlla il backup.".into())
}

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
fn create(parent: &File, name: &str, bytes: &[u8]) -> Result<()> {
    let file = regular(parent, name, OFlags::RDWR | OFlags::CREATE | OFlags::EXCL)?;
    file.write_all_at(bytes, 0).map_err(|_| IO)?;
    durable(&file)?;
    durable(parent)?;
    check(parent, name, &file)?;
    require(data(parent, name, bytes.len())? == bytes, STALE)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Hosts,
    Spooler,
    Search,
    Link(Link),
}
const REGISTRY: [Kind; 4] = [
    Kind::Spooler,
    Kind::Search,
    Kind::Link(Link::Ethernet),
    Kind::Link(Link::Proxy),
];

impl Kind {
    fn dir(self) -> &'static str {
        match self {
            Self::Hosts => DIR,
            Self::Spooler => "KernAid-SVC-v1",
            Self::Search => "KernAid-SEARCH-v1",
            Self::Link(Link::Ethernet) => "KernAid-ETH-v1",
            Self::Link(Link::Proxy) => "KernAid-PROXY-v1",
        }
    }
    fn backup(self) -> &'static str {
        if self == Self::Hosts {
            BACKUP
        } else if self == Self::Link(Link::Proxy) {
            "SOFTWARE.before"
        } else {
            "SYSTEM.before"
        }
    }
    fn file(self) -> &'static str {
        if self == Self::Hosts {
            "hosts"
        } else if self == Self::Link(Link::Proxy) {
            "SOFTWARE"
        } else {
            "SYSTEM"
        }
    }
    fn limit(self) -> usize {
        match self {
            Self::Hosts => LIMIT,
            Self::Link(Link::Proxy) => 128 << 20,
            _ => 32 << 20,
        }
    }
    fn service(self) -> Result<&'static str> {
        match self {
            Self::Spooler => Ok("Spooler"),
            Self::Search => Ok("WSearch"),
            Self::Hosts | Self::Link(_) => Err(STALE.into()),
        }
    }
    pub(super) fn status(self, disabled: bool) -> &'static str {
        match (self, disabled) {
            (Self::Spooler, true) => "Spooler di stampa · Avvio disabilitato.",
            (Self::Spooler, false) => "Spooler di stampa · Avvio automatico.",
            (Self::Search, true) => "Windows Search · Avvio disabilitato.",
            (Self::Search, false) => "Windows Search · Avvio automatico.",
            (Self::Hosts, _) => "",
            (Self::Link(link), _) => link.status(disabled),
        }
    }
    // A verified repair to another service on this hive is part of the
    // approved state, even when the changed byte is outside the log pages.
    fn prior_services(self) -> impl Iterator<Item = Kind> {
        [Kind::Spooler, Kind::Search]
            .into_iter()
            .filter(move |peer| self.file() == peer.file() && self != *peer)
    }

    pub(super) fn test(self) -> &'static str {
        if let Self::Link(link) = self {
            link.verify()
        } else if self == Self::Search {
            "Avvia Windows e verifica l’indicizzazione e la ricerca di un file."
        } else {
            "Avvia Windows e prova a stampare una pagina di test."
        }
    }
}

struct Target {
    kind: Kind,
    etc: File,
    file: File,
    id: String,
    logs: [Vec<u8>; 2],
}

fn windows_dir(root: &Path) -> Result<File> {
    require(root.is_absolute(), STALE)?;
    let fd = fs::openat(
        CWD,
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| IO)?;
    directory(&File::from(fd), "Windows")
}

// Both supported services live in SYSTEM. Never start the other operation
// while the first is interrupted, even if its changed byte is already visible.
fn journal_phase(config: &File, kind: Kind) -> Result<Option<u8>> {
    if !exists(config, kind.dir())? {
        return Ok(None);
    }
    let store = directory(config, kind.dir())?;
    let history = data(&store, LOG, MAX_PHASES)?;
    require(!data(&store, SEAL, 1024)?.is_empty(), STALE)?;
    let backup = regular(&store, kind.backup(), OFlags::RDONLY)?;
    require(
        (1..=kind.limit() as u64).contains(&info(&backup)?.len()),
        STALE,
    )?;
    phase(&history).map(Some)
}

pub(super) fn pending_service(root: &Path) -> Result<Option<Kind>> {
    let config = directory(&directory(&windows_dir(root)?, "System32")?, "config")?;
    let mut pending = None;
    for kind in REGISTRY {
        if matches!(journal_phase(&config, kind)?, Some(b'A' | b'U')) {
            require(pending.is_none(), STALE)?;
            pending = Some(kind);
        }
    }
    Ok(pending)
}

// Exact Microsoft binaries from the qualified reference image. These pins
// apply only to activation. Recovery must remain possible if a file is lost.
fn service_binary(root: &Path, kind: Kind) -> Result<()> {
    let (name, pin) = match kind {
        Kind::Hosts => return Ok(()),
        Kind::Link(Link::Ethernet) => (
            "netvsc.sys",
            "20c1bd29ba4746aad1fbdae543be39d94acda67c7c5e6e77f7db910c5c33b557",
        ),
        Kind::Link(Link::Proxy) => (
            "winhttp.dll",
            "d15f756221196eea7d2d8099bdb68f9500d8f2ad45ab7a0fb68bea100c44e7f8",
        ),
        Kind::Spooler => (
            "spoolsv.exe",
            "e570cdefbb4a75bcbe9a5c4389f5c17c57c3a18016c0107f701ae000b720a4d1",
        ),
        Kind::Search => (
            "SearchIndexer.exe",
            "4bcb53929a984ae8bc3e3be7a755059fcdbf92c882b980ba6b92db2d488d4f14",
        ),
    };
    let sys = directory(&windows_dir(root)?, "System32")?;
    let sys = if kind == Kind::Link(Link::Ethernet) {
        directory(&sys, "drivers")?
    } else {
        sys
    };
    // Component Store links are normal for these binaries. This read-only
    // path pins the exact name, inode, device and bytes. Never use it to
    // open a writer, a SYSTEM file, a log, or a backup.
    let f = File::from(
        fs::openat(
            &sys,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| IO)?,
    );
    let meta = info(&f)?;
    require(
        meta.is_file() && meta.nlink() > 0 && meta.dev() == info(&sys)?.dev(),
        STALE,
    )?;
    let bytes = read(&f, 16 << 20)?;
    let entry = fs::statat(&sys, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| STALE)?;
    require(
        entry.st_ino == meta.ino()
            && entry.st_dev == meta.dev()
            && entry.st_nlink == meta.nlink()
            && FileType::from_raw_mode(entry.st_mode).is_file(),
        STALE,
    )?;
    require(
        hash(&bytes) == pin,
        "Eseguibile del servizio non riconosciuto.",
    )
}

impl Target {
    fn open(root: &Path, identity: &str, write: bool, kind: Kind) -> Result<Self> {
        require(
            !identity.is_empty() && identity.len() <= 4096 && root.is_absolute(),
            STALE,
        )?;
        let mut etc = windows_dir(root)?;
        let mut logs = [Vec::new(), Vec::new()];
        if kind == Kind::Hosts {
            for component in ["System32", "drivers", "etc"] {
                etc = directory(&etc, component)?;
            }
        } else {
            if exists(&etc, "WinSxS")? {
                require(
                    !exists(&directory(&etc, "WinSxS")?, "pending.xml")?,
                    "Aggiornamento in sospeso. Registro protetto.",
                )?;
            }
            etc = directory(&directory(&etc, "System32")?, "config")?;
            for peer in REGISTRY.into_iter().filter(|k| *k != kind) {
                let phase = journal_phase(&etc, peer)?;
                require(
                    !matches!(phase, Some(b'A' | b'U')),
                    "Intervento interrotto sul registro. Ripristinalo per primo.",
                )?;
                // Ethernet must remain the outermost SYSTEM transaction.
                // Log coverage may omit its page, especially after a clean
                // shutdown. Do not rely on a log mismatch to enforce order.
                if matches!(kind, Kind::Spooler | Kind::Search)
                    && peer == Kind::Link(Link::Ethernet)
                {
                    require(
                        phase != Some(b'V'),
                        "Annulla prima la modifica Ethernet. Intervieni sui servizi prima della rete.",
                    )?;
                }
            }
            let [legacy, one, two] = if kind == Kind::Link(Link::Proxy) {
                ["SOFTWARE.LOG", "SOFTWARE.LOG1", "SOFTWARE.LOG2"]
            } else {
                ["SYSTEM.LOG", "SYSTEM.LOG1", "SYSTEM.LOG2"]
            };
            if exists(&etc, legacy)? {
                require(
                    info(&regular(&etc, legacy, OFlags::RDONLY)?)?.len() == 0,
                    "Registro legacy presente. Usa il ripristino di Windows.",
                )?;
            }
            for (slot, name) in logs.iter_mut().zip([one, two]) {
                if exists(&etc, name)? {
                    *slot = data(&etc, name, 32 << 20)?;
                    require(
                        slot.is_empty() || (slot.len() >= 512 && slot.starts_with(b"regf")),
                        "Formato del log di registro non riconosciuto.",
                    )?;
                }
            }
        }
        #[cfg(not(any(test, feature = "rescue-windows-offline-lab")))]
        let flags = {
            require(!write, STALE)?;
            OFlags::RDONLY
        };
        #[cfg(any(test, feature = "rescue-windows-offline-lab"))]
        let flags = if write { OFlags::RDWR } else { OFlags::RDONLY };
        let file = regular(&etc, kind.file(), flags)?;
        #[cfg(any(test, feature = "rescue-windows-offline-lab"))]
        if write {
            fs::flock(&file, fs::FlockOperation::NonBlockingLockExclusive)
                .map_err(|_| "Impossibile bloccare il file. Nessuna modifica.")?;
        }
        let id = format!(
            "{}:{}:{}",
            hash(identity.as_bytes()),
            info(&etc)?.ino(),
            info(&file)?.ino()
        );
        Ok(Self {
            kind,
            etc,
            file,
            id,
            logs,
        })
    }

    fn service_seal(
        &self,
        kind: Kind,
        original: &[u8],
        after: &[u8],
        offset: usize,
    ) -> Result<String> {
        let mut seal = format!(
            "KernAid.windows.service.v1\nfile={}\nbytes={}\nbefore={}\nafter={}\nservice={}\nstart_offset={}\n",
            self.id,
            original.len(),
            hash(original),
            hash(after),
            kind.service()?,
            offset
        );
        if self.logs.iter().any(|b| !b.is_empty()) {
            seal.push_str(&format!(
                "log1={}\nlog2={}\n",
                hash(&self.logs[0]),
                hash(&self.logs[1])
            ));
        }
        Ok(seal)
    }

    // Trace active service receipts back to the clean hive. Never substitute
    // a predecessor's backup for the backup of the current operation.
    fn registry_origin(&self, original: &[u8]) -> Result<Vec<ServiceStep>> {
        let mut steps = Vec::new();
        for kind in self.kind.prior_services() {
            match journal_phase(&self.etc, kind)? {
                None | Some(b'R') => continue,
                Some(b'V') => (),
                _ => return Err(STALE.into()),
            }
            let dir = directory(&self.etc, kind.dir())?;
            let history = data(&dir, LOG, MAX_PHASES)?;
            require(phase(&history)? == b'V', STALE)?;
            let before = data(&dir, kind.backup(), kind.limit())?;
            let (offset, start) =
                super::service_hive::inspect(&before, kind.service()?).ok_or(STALE)?;
            require(
                start == 4 && before.get(offset..offset + 4) == Some(&4u32.to_le_bytes()[..]),
                STALE,
            )?;
            steps.push(ServiceStep {
                kind,
                offset,
                before,
                history,
                seal: data(&dir, SEAL, 1024)?,
            });
        }
        // At most two predecessors. Discover order from exact bytes, not
        // timestamps, filenames, user input, or the order of the requests.
        if steps.len() == 2 && !steps[0].projects(original) {
            steps.swap(0, 1);
        }
        let mut origin = original;
        for step in &steps {
            require(
                step.projects(origin)
                    && super::service_hive::inspect(origin, step.kind.service()?)
                        == Some((step.offset, 2))
                    && step.seal
                        == self
                            .service_seal(step.kind, &step.before, origin, step.offset)?
                            .as_bytes(),
                STALE,
            )?;
            origin = &step.before;
        }
        if matches!(self.kind, Kind::Spooler | Kind::Search) || !steps.is_empty() {
            require(
                super::service_hive::logs_clean(origin, &self.logs[0], &self.logs[1]),
                "Log SYSTEM non consolidati o non verificabili. Nessuna modifica.",
            )?;
        }
        if matches!(self.kind, Kind::Link(_)) {
            require(
                super::service_hive::network_logs_clean(origin, &self.logs[0], &self.logs[1]),
                "Registro o log incompleti. Usa il ripristino di Windows.",
            )?;
        }
        Ok(steps)
    }

    fn current(&self) -> Result<Vec<u8>> {
        check(&self.etc, self.kind.file(), &self.file)?;
        read(&self.file, self.kind.limit())
    }
}

struct ServiceStep {
    kind: Kind,
    offset: usize,
    before: Vec<u8>,
    history: Vec<u8>,
    seal: Vec<u8>,
}

impl ServiceStep {
    fn projects(&self, after: &[u8]) -> bool {
        let at = self.offset;
        self.before.len() == after.len()
            && self.before.get(at) == Some(&4)
            && after.get(at) == Some(&2)
            && self.before[..at] == after[..at]
            && self.before[at + 1..] == after[at + 1..]
    }
}

struct State {
    predecessors: Vec<ServiceStep>,
    kind: Kind,
    original: Vec<u8>,
    changes: Vec<Edit>,
    count: usize,
    journal: Vec<u8>,
    manifest: String,
    ready: bool,
}

// A = apply pending, V = verified, U = undo pending, R = restored.
// The intent byte and its directory are durable before the first target write.
// On restart no auto-resume, no direction guessed from file contents.
fn phase(history: &[u8]) -> Result<u8> {
    let mut prev = b'R';
    for &next in history {
        require(
            matches!(
                (prev, next),
                (b'R', b'A') | (b'A', b'V' | b'U' | b'R') | (b'V', b'U') | (b'U', b'R')
            ),
            STALE,
        )?;
        prev = next;
    }
    Ok(prev)
}

// An edit is contained in one logical sector. Only a parser-verified, fixed
// projection can generate these bytes. A torn sector that matches neither
// endpoint fails the full-prefix comparison and is never overwritten.
fn link_edits(link: Link, original: &[u8]) -> Result<Vec<Edit>> {
    use super::service_hive::{apply_projection, inspect_adapter, inspect_proxy};
    const UNKNOWN: &str = "Profilo non riconosciuto o gestito. Nessuna modifica disponibile.";
    if link == Link::Ethernet {
        let (offset, flags) = inspect_adapter(original).ok_or(UNKNOWN)?;
        if flags == 0 {
            return Ok(vec![]);
        }
        require(
            flags == 1 && original.get(offset..offset + 4) == Some(&1u32.to_le_bytes()[..]),
            STALE,
        )?;
        let mut after = original.to_vec();
        after[offset] = 0;
        require(inspect_adapter(&after) == Some((offset, 0)), STALE)?;
        return Ok(vec![Edit {
            offset,
            line: 0,
            bytes: vec![0],
        }]);
    }
    let (offset, flags) = inspect_proxy(original).ok_or(UNKNOWN)?;
    if flags == 1 {
        return Ok(vec![]);
    }
    let mut after = original.to_vec();
    require(
        flags == 3
            && apply_projection(&mut after) == Some(offset)
            && inspect_proxy(&after) == Some((offset, 1)),
        STALE,
    )?;
    sector_edits(original, &after)
}

fn sector_edits(original: &[u8], after: &[u8]) -> Result<Vec<Edit>> {
    require(original.len() == after.len(), STALE)?;
    let mut changes = Vec::new();
    let mut n = 0;
    for (i, (a, b)) in original.chunks(512).zip(after.chunks(512)).enumerate() {
        if a == b {
            continue;
        }
        let mut diff = a
            .iter()
            .zip(b)
            .enumerate()
            .filter_map(|(idx, (x, y))| (x != y).then_some(idx));
        let start = diff.next().ok_or(STALE)?;
        let mut last = start;
        n += 1;
        for idx in diff {
            last = idx;
            n += 1;
        }
        require(n <= 40 && changes.len() < 8, STALE)?;
        changes.push(Edit {
            offset: i * 512 + start,
            line: 0,
            bytes: b[start..=last].to_vec(),
        });
    }
    require(!changes.is_empty(), STALE)?;
    Ok(changes)
}

// One projection for the ordinary transaction and the in-memory sequencer.
// The caller validates the logs against the original committed hive.
struct Projection {
    changes: Vec<Edit>,
    after: Vec<u8>,
    manifest: String,
}

impl Projection {
    fn derive(t: &Target, kind: Kind, original: &[u8]) -> Result<Self> {
        require(t.kind.file() == kind.file(), STALE)?;
        let changes = if kind == Kind::Hosts {
            edits(original)?
        } else if let Kind::Link(link) = kind {
            link_edits(link, original)?
        } else {
            let (offset, start) = super::service_hive::inspect(original, kind.service()?)
                .ok_or("Configurazione SYSTEM non riconosciuta. Intervento bloccato.")?;
            require(
                original.get(offset..offset + 4) == Some(&start.to_le_bytes()[..]),
                STALE,
            )?;
            match start {
                4 => vec![Edit {
                    offset,
                    line: 0,
                    bytes: vec![2],
                }],
                2 => Vec::new(),
                _ => return Err(STALE.into()),
            }
        };
        let mut after = original.to_vec();
        for edit in &changes {
            let range = edit.offset..edit.offset + edit.bytes.len();
            after
                .get_mut(range)
                .ok_or(STALE)?
                .copy_from_slice(&edit.bytes);
        }
        let manifest = if kind == Kind::Hosts {
            format!(
                "KernAid.windows.hosts.wu.v1\nfile={}\nbytes={}\nbefore={}\nafter={}\nlines={}\n",
                t.id,
                original.len(),
                hash(original),
                hash(&after),
                changes.len(),
            )
        } else if let Kind::Link(link) = kind {
            format!(
                "KernAid.windows.link.v1\nfile={}\nbytes={}\nbefore={}\nafter={}\noperation={}\nedits={}\nlog1={}\nlog2={}\n",
                t.id,
                original.len(),
                hash(original),
                hash(&after),
                match link {
                    Link::Ethernet => "ethernet",
                    Link::Proxy => "proxy",
                },
                changes.len(),
                hash(&t.logs[0]),
                hash(&t.logs[1])
            )
        } else {
            t.service_seal(
                kind,
                original,
                &after,
                changes.first().map_or(0, |e| e.offset),
            )?
        };
        Ok(Self {
            changes,
            after,
            manifest,
        })
    }
}

// Keep the ordinary single-step binding identical for projected and live
// states. A digest alone grants no permission to invoke a transaction.
fn operation_token<'a>(
    manifest: &str,
    ready: bool,
    count: usize,
    journal: &[u8],
    predecessors: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    undo: bool,
) -> String {
    let mut nonce = format!("{manifest}:{ready}:{count}:{}", hash(journal));
    for (seal, history) in predecessors {
        nonce.push_str(&format!(":{}:{}", hash(seal), hash(history)));
    }
    let direction = if undo { "undo" } else { "apply" };
    hash(format!("{direction}:{nonce}").as_bytes())
}

impl State {
    fn load(t: &Target) -> Result<Self> {
        let kind = t.kind;
        let now = t.current()?;
        let store = if exists(&t.etc, kind.dir())? {
            Some(directory(&t.etc, kind.dir())?)
        } else {
            None
        };
        let (original, journal, ready) = if let Some(ref dir) = store {
            let original = data(dir, kind.backup(), kind.limit())?;
            let ready = exists(dir, SEAL)?;
            let journal = if exists(dir, LOG)? {
                require(ready, STALE)?;
                data(dir, LOG, MAX_PHASES)?
            } else {
                Vec::new()
            };
            (original, journal, ready)
        } else {
            (now.clone(), Vec::new(), false)
        };
        let predecessors = match kind {
            Kind::Link(_) | Kind::Spooler | Kind::Search => t.registry_origin(&original)?,
            Kind::Hosts => Vec::new(),
        };
        let Projection {
            changes,
            manifest,
            after,
        } = Projection::derive(t, kind, &original)?;
        let count = changes
            .iter()
            .filter(|edit| {
                now.get(edit.offset..edit.offset + edit.bytes.len()) == Some(edit.bytes.as_slice())
            })
            .count();
        if let Some(ref dir) = store {
            if ready {
                require(data(dir, SEAL, 1024)? == manifest.as_bytes(), STALE)?;
            }
        }
        let state = Self {
            predecessors,
            kind,
            original,
            changes,
            count,
            journal,
            manifest,
            ready,
        };
        if count == state.changes.len() {
            require(now == after, STALE)?;
        } else {
            drop(after);
            require(now == state.at(count), STALE)?;
        }
        if matches!(kind, Kind::Spooler | Kind::Search) && count == 1 {
            require(
                super::service_hive::inspect(&now, kind.service()?)
                    == Some((state.changes[0].offset, 2)),
                STALE,
            )?;
        }
        let last = phase(&state.journal)?;
        // Never start an undo which cannot persist both intent and completion.
        // An existing U already holds the intent, but still needs room for R.
        let required = match last {
            b'A' | b'V' => 2,
            b'U' => 1,
            _ => 0,
        };
        require(
            state.journal.len() <= MAX_PHASES - required,
            "Registro operazioni pieno. Conserva il volume e il backup.",
        )?;
        match last {
            b'R' => require(count == 0, STALE)?,
            b'V' => require(count > 0 && count == state.changes.len(), STALE)?,
            _ => require(!state.changes.is_empty(), STALE)?,
        }
        Ok(state)
    }

    fn at(&self, count: usize) -> Vec<u8> {
        let mut bytes = self.original.clone();
        for edit in self.changes.iter().take(count) {
            bytes[edit.offset..edit.offset + edit.bytes.len()].copy_from_slice(&edit.bytes);
        }
        bytes
    }

    fn binding(&self, undo: bool) -> String {
        operation_token(
            &self.manifest,
            self.ready,
            self.count,
            &self.journal,
            self.predecessors
                .iter()
                .map(|step| (step.seal.as_slice(), step.history.as_slice())),
            undo,
        )
    }

    // State::load compared the entire hive with the precise permitted prefix.
    // Count only affected logical sectors. An interrupted apply followed by U
    // may never have written the suffix, so do not claim we rewrote it.
    fn interrupted_link(&self) -> Result<Vec<String>> {
        let Kind::Link(link) = self.kind else {
            return Err(STALE.into());
        };
        let title = match phase(&self.journal)? {
            b'A' => "Riparazione interrotta",
            b'U' => "Ripristino interrotto",
            _ => return Err(STALE.into()),
        };
        let total = self.changes.len();
        let same = total.checked_sub(self.count).ok_or(STALE)?;
        require(self.ready && total > 0, STALE)?;
        Ok(vec![
            format!("{} · {title}", link.label()),
            format!("Settori di 512 byte conformi al backup · {same}/{total}."),
            match self.count {
                0 => {
                    "Nessun settore da riscrivere. Resta da chiudere il registro operazioni.".into()
                }
                1 => "Resta da ripristinare 1 settore, poi chiudere il registro operazioni.".into(),
                n => format!(
                    "Restano da ripristinare {n} settori, poi chiudere il registro operazioni."
                ),
            },
        ])
    }

    fn plan(&self) -> Result<Plan> {
        let mut plan = Plan {
            #[cfg(any(test, feature = "rescue-windows-offline-lab"))]
            journal_ref: None,
            lines: Vec::new(),
            apply: None,
            undo: None,
        };
        if self.changes.is_empty() {
            plan.lines.push(
                if self.kind == Kind::Hosts {
                    "Nessun blocco locale noto di Windows Update in hosts."
                } else {
                    self.kind.status(false)
                }
                .into(),
            );
            return Ok(plan);
        }
        let last = phase(&self.journal)?;
        let undo = last != b'R';
        let token = self.binding(undo);
        if undo {
            plan.undo = Some(token);
        } else {
            if self.journal.len() > MAX_PHASES - 4 {
                if self.kind != Kind::Hosts {
                    plan.lines.push(self.kind.status(true).into());
                }
                plan.lines
                    .push("Registro operazioni pieno. Conserva il backup.".into());
                return Ok(plan);
            }
            plan.apply = Some(token);
        }
        if let Kind::Link(link) = self.kind {
            plan.lines = if matches!(last, b'A' | b'U') {
                self.interrupted_link()?
            } else {
                vec![link.status(self.count == 0).into()]
            };
            plan.lines.extend([
                match (link, undo) {
                    (Link::Ethernet, false) => {
                        "SYSTEM · Riabilita la sola scheda Ethernet virtuale (ConfigFlags 1 → 0)."
                    }
                    (Link::Ethernet, true) => "SYSTEM · Configurazione iniziale con scheda Ethernet disabilitata.",
                    (Link::Proxy, false) => "SOFTWARE · Ripristina WinHTTP diretto a 32 e 64 bit.",
                    (Link::Proxy, true) => "SOFTWARE · Configurazione iniziale con proxy locale a 32 e 64 bit.",
                }
                .into(),
                match (link, undo) {
                    (Link::Ethernet, true) => "Con la scheda disabilitata il PC può perdere la connessione.",
                    (Link::Proxy, true) => "Se il proxy locale è inattivo, Windows Update può restare senza connessione.",
                    (_, false) => link.risk(),
                }.into(),
                "Solo copia di laboratorio, Windows spento e registro integro.".into(),
                format!(
                    "Backup locale in System32/config/{}/{}.",
                    self.kind.dir(),
                    self.kind.backup()
                ),
                if undo {
                    "Verifico tutto il registro e il backup dopo la riapertura in sola lettura."
                } else {
                    "Rilettura integrale. Per annullare usa U prima di avviare Windows."
                }.into(),
                link.verify().into(),
            ]);
            return Ok(plan);
        }
        if self.kind != Kind::Hosts {
            plan.lines = vec![
                self.kind.status(self.count == 0).into(),
                format!("SYSTEM · Services/{}/Start · DWORD", self.kind.service()?),
                match last {
                    b'V' => "Ripristino del backup · da automatico (2) a disabilitato (4).",
                    b'A' | b'U' => "Operazione interrotta. Ripristina lo stato iniziale (4).",
                    _ => "Da disabilitato (4) ad automatico (2). Un solo byte.",
                }
                .into(),
                "Verifica che il servizio non sia disabilitato per scelta aziendale.".into(),
                "Solo copia di laboratorio, Windows spento e registro integro.".into(),
                format!(
                    "Backup locale in System32/config/{}/SYSTEM.before.",
                    self.kind.dir()
                ),
                "Rilettura integrale. Per annullare usa U prima di avviare Windows.".into(),
                if undo {
                    "Il ripristino riporta il servizio allo stato disabilitato."
                } else {
                    self.kind.test()
                }
                .into(),
            ];
            return Ok(plan);
        }
        plan.lines = vec![
            match last {
                b'V' => "Commenti verificati. Ripristino del file originale disponibile.",
                b'A' | b'U' => "Interruzione rilevata. Verifica e ripristina il backup.",
                _ => "Commenta solo i blocchi locali noti di Windows Update.",
            }
            .into(),
            "Windows/System32/drivers/etc/hosts".into(),
            format!(
                "Righe commentate {}/{} · # al primo byte della riga",
                self.count,
                self.changes.len()
            ),
            if undo {
                "Il ripristino riattiva le regole originali."
            } else {
                "Verifica che i blocchi non siano richiesti dall’azienda."
            }
            .into(),
            "Richiede Windows spento e volume NTFS integro.".into(),
            "Backup nella stessa cartella, KernAid-WU-v1/hosts.before.".into(),
            "Verifica byte per byte. Ripristino solo su stato riconosciuto.".into(),
            "Dopo l’avvio prova Windows Update per confermare l’esito.".into(),
        ];
        for rows in self.changes.chunks(6).rev() {
            let list = rows
                .iter()
                .map(|e| e.line.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            plan.lines.insert(2, format!("Righe interessate {list}"));
        }
        Ok(plan)
    }
}

// Pending A/U alone is insufficient to offer recovery. Reopen using the
// actual component, never the outer batch representative or overview parser.
pub(super) fn pending_link_notice(root: &Path, identity: &str, link: Link) -> Vec<String> {
    let measured = Target::open(root, identity, false, Kind::Link(link))
        .and_then(|target| State::load(&target))
        .and_then(|state| state.interrupted_link());
    let Ok(mut lines) = measured else {
        return vec![format!(
            "{} · Impossibile verificare il registro e il backup. Ripristino bloccato. Conserva i file per l’analisi.",
            link.label()
        )];
    };
    lines.push(
        if cfg!(feature = "rescue-windows-offline-lab") {
            match link {
                Link::Ethernet => "F3 → annulla riparazione scheda ethernet → stesso volume → U.",
                Link::Proxy => "F3 → annulla riparazione proxy winhttp → stesso volume → U.",
            }
        } else {
            "Edizione diagnostica. Per il recupero usa l’edizione di laboratorio."
        }
        .into(),
    );
    lines
}

// Read-only fallback for unqualified hardware. The flexible reader is never
// consulted by State::load, an approval, recovery or a write.
pub(super) fn overview(root: &Path, identity: &str, link: Link) -> Result<Vec<String>> {
    let t = Target::open(root, identity, false, Kind::Link(link))?;
    let bytes = t.current()?;
    require(
        super::service_hive::network_logs_clean(&bytes, &t.logs[0], &t.logs[1]),
        STALE,
    )?;
    let lines = match link {
        Link::Ethernet => super::service_hive::adapter_overview(&bytes),
        Link::Proxy => super::service_hive::proxy_overview(&bytes),
    };
    lines.filter(|x| !x.is_empty()).ok_or_else(|| STALE.into())
}

pub(super) fn inspect_kind(root: &Path, identity: &str, kind: Kind) -> Result<Plan> {
    let mut plan = State::load(&Target::open(root, identity, false, kind)?)?.plan()?;
    if plan.apply.is_some() && service_binary(root, kind).is_err() {
        plan.apply = None;
        plan.lines.truncate(1);
        plan.lines.push(
            "Componente Windows assente o diverso dal riferimento. Modifica bloccata.".into(),
        );
    }
    Ok(plan)
}

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
pub(super) fn reopened(root: &Path, identity: &str, kind: Kind, undo: bool) -> Result<Plan> {
    // The batch caller already checks a complete, pre-authorized terminal frame.
    read_completion(root, identity, kind, undo, None)
}

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
fn read_completion(
    root: &Path,
    identity: &str,
    kind: Kind,
    undo: bool,
    terminal: Option<&str>,
) -> Result<Plan> {
    let state = State::load(&Target::open(root, identity, false, kind)?)?;
    require(
        state.ready
            && !state.changes.is_empty()
            && terminal.is_none_or(|expected| state.binding(undo) == expected)
            && state.journal.last() == Some(if undo { &b'R' } else { &b'V' }),
        STALE,
    )?;
    if !undo {
        service_binary(root, kind)?;
    }
    let mut verified = state.plan()?;
    verified.journal_ref = Some(hash(state.manifest.as_bytes())[..12].to_ascii_uppercase());
    Ok(verified)
}

pub(super) fn inspect(root: &Path, identity: &str) -> Result<Plan> {
    inspect_kind(root, identity, Kind::Hosts)
}

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
struct Transaction<'a> {
    target: Target,
    root: &'a Path,
    identity: &'a str,
    state: State,
    store: File,
    log: File,
    #[cfg(test)]
    fail_after: Option<usize>,
}

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
impl<'a> Transaction<'a> {
    #[cfg(test)]
    fn begin(root: &'a Path, identity: &'a str, token: &str, undo: bool) -> Result<Self> {
        Self::begin_kind(root, identity, token, undo, Kind::Hosts)
    }
    fn begin_kind(
        root: &'a Path,
        identity: &'a str,
        token: &str,
        undo: bool,
        kind: Kind,
    ) -> Result<Self> {
        let target = Target::open(root, identity, true, kind)?;
        let mut state = State::load(&target)?;
        let plan = state.plan()?;
        let approved = if undo { plan.undo } else { plan.apply };
        require(approved.as_deref() == Some(token), STALE)?;
        if !undo {
            service_binary(root, kind)?;
        }
        if !exists(&target.etc, kind.dir())? {
            require(!undo && !state.ready, STALE)?;
            fs::mkdirat(
                &target.etc,
                kind.dir(),
                Mode::RUSR | Mode::WUSR | Mode::XUSR,
            )
            .map_err(|_| IO)?;
            durable(&target.etc)?;
            create(
                &directory(&target.etc, kind.dir())?,
                kind.backup(),
                &state.original,
            )?;
        }
        let store = directory(&target.etc, kind.dir())?;
        require(
            data(&store, kind.backup(), kind.limit())? == state.original,
            STALE,
        )?;
        if !state.ready {
            create(&store, SEAL, state.manifest.as_bytes())?;
            state.ready = true;
        }
        if !exists(&store, LOG)? {
            create(&store, LOG, b"")?;
        }
        let log = regular(&store, LOG, OFlags::RDWR)?;
        let mut tx = Self {
            target,
            root,
            identity,
            state,
            store,
            log,
            #[cfg(test)]
            fail_after: None,
        };
        tx.verify()?;
        if !undo {
            tx.record(b'A')?;
        } else if phase(&tx.state.journal)? != b'U' {
            tx.record(b'U')?;
        }
        Ok(tx)
    }

    fn verify(&self) -> Result<()> {
        let fresh = Target::open(self.root, self.identity, false, self.target.kind)?;
        require(
            fresh.id == self.target.id
                && fresh.logs == self.target.logs
                && info(&fresh.file)?.dev() == info(&self.target.file)?.dev(),
            STALE,
        )?;
        let dir = directory(&fresh.etc, self.target.kind.dir())?;
        require(info(&dir)?.ino() == info(&self.store)?.ino(), STALE)?;
        check(&dir, LOG, &self.log)?;
        // Compare with the exact bytes approved at begin_kind. Never
        // reinterpret a changed hive, journal, backup or manifest as a new plan.
        let kind = self.target.kind;
        for service in kind.prior_services() {
            let prior = self
                .state
                .predecessors
                .iter()
                .find(|step| step.kind == service);
            require(
                (journal_phase(&fresh.etc, service)? == Some(b'V')) == prior.is_some(),
                STALE,
            )?;
            if let Some(step) = prior {
                let store = directory(&fresh.etc, service.dir())?;
                require(
                    data(&store, LOG, MAX_PHASES)? == step.history
                        && data(&store, SEAL, 1024)? == step.seal
                        && data(&store, service.backup(), service.limit())? == step.before,
                    STALE,
                )?;
            }
        }
        require(
            data(&dir, SEAL, 1024)? == self.state.manifest.as_bytes()
                && data(&dir, LOG, MAX_PHASES)? == self.state.journal
                && data(&dir, kind.backup(), kind.limit())? == self.state.original
                && fresh.current()? == self.state.at(self.state.count),
            STALE,
        )
    }

    fn record(&mut self, step: u8) -> Result<()> {
        self.verify()?;
        let mut next = self.state.journal.clone();
        require(next.len() < MAX_PHASES, STALE)?;
        next.push(step);
        phase(&next)?;
        self.log
            .write_all_at(&[step], self.state.journal.len() as u64)
            .map_err(|_| IO)?;
        durable(&self.log)?;
        require(read(&self.log, MAX_PHASES)? == next, STALE)?;
        self.state.journal = next;
        self.verify()
    }

    fn edit_to(&mut self, destination: usize) -> Result<()> {
        while self.state.count != destination {
            self.verify()?;
            let old = self.state.count;
            if old < destination {
                service_binary(self.root, self.target.kind)?;
            }
            let next = if old > destination { old - 1 } else { old + 1 };
            let edit = &self.state.changes[old.min(next)];
            let offset = edit.offset;
            let value = if next > old {
                edit.bytes.as_slice()
            } else {
                &self.state.original[offset..offset + edit.bytes.len()]
            };
            self.target
                .file
                .write_all_at(value, offset as u64)
                .map_err(|_| IO)?;
            self.state.count = next;
            durable(&self.target.file)?;
            #[cfg(feature = "rescue-windows-offline-lab")]
            if self.target.kind != Kind::Hosts {
                super::mark("KERNAID_REGISTRY_WRITE_DURABLE");
            }
            self.verify()?;
            #[cfg(test)]
            require(
                self.fail_after != Some(next),
                "Injected verification failure",
            )?;
        }
        self.verify()
    }

    fn finish(mut self, undo: bool) -> Result<Commit> {
        let prior = self.state.count;
        let destination = if undo { 0 } else { self.state.changes.len() };
        let result = self
            .edit_to(destination)
            .and_then(|()| self.record(if undo { b'R' } else { b'V' }));
        if let Err(error) = result {
            // Reverse only an interrupted apply. A failed undo must never
            // reactivate the change. Leave U and the measured prefix in place
            // for a fresh inspection, including when only R remains to record.
            if !undo
                && self.state.count != prior
                && self.verify().is_ok()
                && matches!(phase(&self.state.journal), Ok(b'A'))
                && self.edit_to(prior).is_ok()
            {
                if prior == 0 {
                    self.record(b'R')?;
                }
                return Err(
                    "Verifica fallita. Ripristinati e verificati i byte precedenti.".into(),
                );
            }
            return Err(format!("{error} Prima di riprovare controlla il recupero."));
        }
        let mut plan = self.state.plan()?;
        if undo {
            plan.lines = vec![
                "Ripristino completato e verificato byte per byte.".into(),
                "Configurazione originale ripristinata.".into(),
                "Backup e registro conservati. Ripeti la diagnosi.".into(),
            ];
            plan.apply = None;
        }
        Ok(Commit {
            plan,
            kind: self.state.kind,
            undo,
            terminal: self.state.binding(undo),
        })
    }
}

// Ordinary recovery has no batch frame. Carry a full digest across the
// read-only remount, not just the short human-readable journal reference.
#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
pub(super) struct Commit {
    plan: Plan,
    kind: Kind,
    undo: bool,
    terminal: String,
}

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
impl Commit {
    pub(super) fn confirm(self, root: &Path, identity: &str) -> Result<Plan> {
        let verified = read_completion(root, identity, self.kind, self.undo, Some(&self.terminal))?;
        require(
            if self.undo {
                verified.undo.is_none() && self.plan.undo.is_none()
            } else {
                verified.undo.is_some()
                    && verified.undo == self.plan.undo
                    && verified.apply.is_none()
            },
            "Risultato non confermato dopo riapertura. Controlla il backup con U.",
        )?;
        Ok(verified)
    }
}

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
pub(super) fn commit_kind(
    root: &Path,
    identity: &str,
    token: &str,
    undo: bool,
    kind: Kind,
) -> Result<Commit> {
    Transaction::begin_kind(root, identity, token, undo, kind)?.finish(undo)
}

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
pub(super) fn change_kind(
    root: &Path,
    identity: &str,
    token: &str,
    undo: bool,
    kind: Kind,
) -> Result<Plan> {
    Ok(commit_kind(root, identity, token, undo, kind)?.plan)
}

#[cfg(test)]
pub(super) fn change(root: &Path, identity: &str, token: &str, undo: bool) -> Result<Plan> {
    Ok(Transaction::begin(root, identity, token, undo)?
        .finish(undo)?
        .plan)
}

#[cfg(test)]
#[path = "hosts_chain_test.rs"]
mod chain_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs as disk, os::unix::fs::symlink, path::PathBuf};
    use tempfile::TempDir;

    const ID: &str = "fixture-volume-a";
    const BEFORE: &[u8] = b"\xef\xbb\xbf# workbench\r\n127.0.0.1 localhost\r\n0.0.0.0 windowsupdate.microsoft.com\r\n\t::1 DOWNLOAD.WINDOWSUPDATE.COM # local";
    const AFTER: &[u8] = b"\xef\xbb\xbf# workbench\r\n127.0.0.1 localhost\r\n#.0.0.0 windowsupdate.microsoft.com\r\n#::1 DOWNLOAD.WINDOWSUPDATE.COM # local";

    fn setup() -> Result<(TempDir, PathBuf, String)> {
        let temp = tempfile::tempdir().map_err(|_| IO)?;
        let path = temp.path().join("Windows/System32/drivers/etc");
        disk::create_dir_all(&path).map_err(|_| IO)?;
        disk::write(path.join("hosts"), BEFORE).map_err(|_| IO)?;
        let token = inspect(temp.path(), ID)?.apply.ok_or(STALE)?;
        Ok((temp, path, token))
    }

    #[test]
    fn sector_prefixes_preserve_untouched_bytes_and_bound_the_projection() -> Result<()> {
        let original = vec![0x5a; 512 * 9];
        let mut after = original.clone();
        for pos in [1, 120, 511, 512, 980, 1024, 2019, 2048] {
            after[pos] = 0;
        }
        let changes = sector_edits(&original, &after)?;
        assert_eq!(changes.len(), 5);
        let state = State {
            predecessors: Vec::new(),
            kind: Kind::Link(Link::Proxy),
            original: original.clone(),
            changes,
            count: 0,
            journal: vec![b'A'],
            manifest: String::new(),
            ready: true,
        };
        for step in 0..=5 {
            let prefix = state.at(step);
            assert_eq!(prefix[..step * 512], after[..step * 512]);
            assert_eq!(prefix[step * 512..], original[step * 512..]);
        }
        assert!(sector_edits(&original, &original).is_err());
        assert!(sector_edits(&original, &after[1..]).is_err());
        after[5 * 512] = 0;
        after[6 * 512] = 0;
        after[7 * 512] = 0;
        assert_eq!(sector_edits(&original, &after)?.len(), 8);
        after[8 * 512] = 0;
        assert!(sector_edits(&original, &after).is_err());
        after.clone_from(&original);
        after[..41].fill(0);
        assert!(sector_edits(&original, &after).is_err());
        Ok(())
    }

    #[test]
    fn uncommitted_hive_pages_and_untrusted_binary_are_blocked() -> Result<()> {
        let (temp, _, _) = setup()?;
        let windows = temp.path().join("Windows/System32");
        let config = windows.join("config");
        disk::create_dir(&config).map_err(|_| IO)?;
        disk::write(config.join("SYSTEM"), b"regf").map_err(|_| IO)?;
        let mut raw = vec![0; 512];
        raw[..4].copy_from_slice(b"regf");
        disk::write(config.join("SYSTEM.LOG1"), &raw).map_err(|_| IO)?;
        let t = Target::open(temp.path(), ID, false, Kind::Spooler)?;
        assert!(t.registry_origin(&raw).is_err());
        let sealed = t.service_seal(Kind::Spooler, b"a", b"b", 32)?;
        raw[144] = 1;
        disk::write(config.join("SYSTEM.LOG1"), &raw).map_err(|_| IO)?;
        let other = Target::open(temp.path(), ID, false, Kind::Spooler)?;
        assert_ne!(other.service_seal(Kind::Spooler, b"a", b"b", 32)?, sealed);
        disk::write(windows.join("not-a-service"), b"MZ").map_err(|_| IO)?;
        disk::hard_link(windows.join("not-a-service"), windows.join("spoolsv.exe"))
            .map_err(|_| IO)?;
        assert!(service_binary(temp.path(), Kind::Spooler).is_err());
        Ok(())
    }

    #[test]
    fn interrupted_hive_blocks_the_other_service_until_reconciled() -> Result<()> {
        let (temp, _, _) = setup()?;
        let root = temp.path();
        let config = root.join("Windows/System32/config");
        disk::create_dir(&config).map_err(|_| IO)?;
        disk::write(config.join("SYSTEM"), b"regf").map_err(|_| IO)?;
        assert!(pending_service(root)?.is_none());
        for (one, other) in [(Kind::Spooler, Kind::Search), (Kind::Search, Kind::Spooler)] {
            let store = config.join(one.dir());
            disk::create_dir(&store).map_err(|_| IO)?;
            assert!(pending_service(root).is_err());
            assert!(Target::open(root, ID, false, other).is_err());
            disk::write(store.join(SEAL), b"seal").map_err(|_| IO)?;
            disk::write(store.join(one.backup()), b"regf").map_err(|_| IO)?;
            for h in ["A", "AU", "AVU", "AVUR", "AV", "VA"] {
                disk::write(store.join(LOG), h).map_err(|_| IO)?;
                if h == "VA" {
                    assert!(pending_service(root).is_err());
                } else {
                    let pending = h.ends_with(['A', 'U']);
                    assert!(pending_service(root)? == pending.then_some(one));
                }
                assert_eq!(
                    Target::open(root, ID, false, other).is_ok(),
                    matches!(h, "AV" | "AVUR")
                );
            }
            disk::write(store.join(LOG), "AVUR").map_err(|_| IO)?;
            assert!(service_binary(root, one).is_err());
            assert!(reopened(root, ID, one, true).is_err());
        }
        Ok(())
    }

    #[test]
    fn service_operations_refuse_stale_logs_pending_updates_and_unknown_hives() -> Result<()> {
        let (temp, _, host_token) = setup()?;
        let root = temp.path();
        let config = root.join("Windows/System32/config");
        let sxs = root.join("Windows/WinSxS");
        disk::create_dir(&config).map_err(|_| IO)?;
        disk::create_dir(&sxs).map_err(|_| IO)?;
        disk::write(config.join("SYSTEM"), b"regf").map_err(|_| IO)?;
        for kind in [Kind::Spooler, Kind::Search] {
            assert!(Target::open(root, ID, false, kind).is_ok());
            assert!(inspect_kind(root, ID, kind).is_err());
            assert!(change_kind(root, ID, &host_token, false, kind).is_err());
            for path in [
                sxs.join("pending.xml"),
                config.join("SYSTEM.LOG"),
                config.join("SYSTEM.LOG1"),
                config.join("SYSTEM.LOG2"),
            ] {
                disk::write(&path, b"pending").map_err(|_| IO)?;
                assert!(Target::open(root, ID, false, kind).is_err());
                disk::remove_file(path).map_err(|_| IO)?;
            }
            assert!(!config.join(kind.dir()).exists());
        }
        assert_eq!(disk::read(config.join("SYSTEM")).map_err(|_| IO)?, b"regf");
        assert_eq!(inspect(root, ID)?.apply, Some(host_token));
        Ok(())
    }

    #[test]
    fn only_explicit_local_update_blocks_are_eligible() -> Result<()> {
        for unsafe_input in [
            "0.0.0.0 windowsupdate.microsoft.com internal",
            "127.0.0.1 download.windowsupdate.com.",
            "10.1.2.3 download.windowsupdate.com",
            "0.0.0.0 windowsupdate.microsoft.com\0",
            "0.0.0.0 windowsupdate.microsoft.com\r\n# test\n",
            "127.0.0.1 windowsupdate.microsoft.com\r# test",
            "127.0.0.1 windowsupdate.microsoft.com \u{202e}corp",
            ":: windowsupdate.microsoft.com",
            "0.0.0.0 windowsupdate.microsoft.com\n::1",
        ] {
            assert!(edits(unsafe_input.as_bytes()).is_err());
        }
        assert!(edits(&[0xff, 0xfe, 0x41, 0]).is_err());
        assert!(edits(&vec![b'a'; LIMIT + 1]).is_err());
        assert!(
            edits(
                "0.0.0.0 windowsupdate.microsoft.com\n"
                    .repeat(MAX_CHANGES + 1)
                    .as_bytes()
            )
            .is_err()
        );
        assert!(
            edits(
                b"# 0.0.0.0 update.microsoft.com\n127.0.0.1 windowsupdate.microsoft.com.invalid"
            )?
            .is_empty()
        );
        assert_eq!(
            edits(b"0.0.0.0 update.microsoft.com windowsupdate.com")?.len(),
            1
        );
        assert_eq!(edits(BEFORE)?.len(), 2);
        assert!(edits(AFTER)?.is_empty());
        Ok(())
    }

    #[test]
    fn preserves_bytes_inode_and_backup_and_rejects_replay() -> Result<()> {
        let (temp, path, token) = setup()?;
        let file = path.join("hosts");
        let id = disk::metadata(&file).map_err(|_| IO)?.ino();
        assert!(!path.join(DIR).exists());
        assert!(change(temp.path(), "other-volume", &token, false).is_err());
        assert!(change(temp.path(), ID, &token, true).is_err());
        assert!(!path.join(DIR).exists());
        let done = change(temp.path(), ID, &token, false)?;
        assert!(done.apply.is_none());
        assert_eq!(disk::read(&file).map_err(|_| IO)?, AFTER);
        assert_eq!(
            disk::read(path.join(DIR).join(BACKUP)).map_err(|_| IO)?,
            BEFORE
        );
        assert!(change(temp.path(), ID, &token, false).is_err());
        let undo = done.undo.ok_or(STALE)?;
        assert_eq!(
            inspect(temp.path(), ID)?.undo.as_deref(),
            Some(undo.as_str())
        );
        change(temp.path(), ID, &undo, true)?;
        assert_eq!(disk::read(&file).map_err(|_| IO)?, BEFORE);
        assert_eq!(disk::metadata(&file).map_err(|_| IO)?.ino(), id);
        assert_eq!(
            disk::read(path.join(DIR).join(LOG)).map_err(|_| IO)?,
            b"AVUR"
        );
        assert!(change(temp.path(), ID, &token, false).is_err());
        let again = inspect(temp.path(), ID)?.apply.ok_or(STALE)?;
        assert_ne!(again, token);
        change(temp.path(), ID, &again, false)?;
        assert!(change(temp.path(), ID, &undo, true).is_err());
        Ok(())
    }

    #[test]
    fn interruption_at_each_forward_and_reverse_boundary() -> Result<()> {
        for prefix in 0..=2 {
            let (temp, path, token) = setup()?;
            {
                let mut tx = Transaction::begin(temp.path(), ID, &token, false)?;
                assert!(change(temp.path(), ID, &token, false).is_err());
                tx.edit_to(prefix)?;
            }
            let undo = inspect(temp.path(), ID)?.undo.ok_or(STALE)?;
            {
                let mut tx = Transaction::begin(temp.path(), ID, &undo, true)?;
                tx.edit_to(prefix.saturating_sub(1))?;
            }
            let resumed = inspect(temp.path(), ID)?.undo.ok_or(STALE)?;
            assert_ne!(undo, resumed);
            change(temp.path(), ID, &resumed, true)?;
            assert_eq!(disk::read(path.join("hosts")).map_err(|_| IO)?, BEFORE);
        }
        Ok(())
    }

    #[test]
    fn verification_failure_restores_only_owned_changes() -> Result<()> {
        for count in 1..=2 {
            let (temp, path, token) = setup()?;
            let mut tx = Transaction::begin(temp.path(), ID, &token, false)?;
            tx.fail_after = Some(count);
            assert!(tx.finish(false).is_err());
            assert_eq!(disk::read(path.join("hosts")).map_err(|_| IO)?, BEFORE);
            assert_eq!(disk::read(path.join(DIR).join(LOG)).map_err(|_| IO)?, b"AR");
            let next = inspect(temp.path(), ID)?.apply.ok_or(STALE)?;
            assert_ne!(token, next);
        }
        Ok(())
    }

    #[test]
    fn forged_backup_bad_history_and_third_states_are_preserved() -> Result<()> {
        for name in [BACKUP, SEAL, LOG, "hosts"] {
            let (temp, path, token) = setup()?;
            let undo = change(temp.path(), ID, &token, false)?.undo.ok_or(STALE)?;
            let item = if name == "hosts" {
                path.join(name)
            } else {
                path.join(DIR).join(name)
            };
            disk::write(&item, b"# changed").map_err(|_| IO)?;
            assert!(inspect(temp.path(), ID).is_err());
            assert!(change(temp.path(), ID, &undo, true).is_err());
            assert_eq!(disk::read(item).map_err(|_| IO)?, b"# changed");
        }
        let (temp, path, token) = setup()?;
        drop(Transaction::begin(temp.path(), ID, &token, false)?);
        let mut out_of_order = BEFORE.to_vec();
        let changes = edits(BEFORE)?;
        out_of_order[changes[1].offset] = b'#';
        disk::write(path.join("hosts"), &out_of_order).map_err(|_| IO)?;
        assert!(inspect(temp.path(), ID).is_err());
        assert_eq!(
            disk::read(path.join("hosts")).map_err(|_| IO)?,
            out_of_order
        );
        Ok(())
    }

    #[test]
    fn reject_hardlinks_symlink_and_parent_substitution() -> Result<()> {
        let (temp, path, token) = setup()?;
        let file = path.join("hosts");
        disk::hard_link(&file, path.join("copy")).map_err(|_| IO)?;
        assert!(change(temp.path(), ID, &token, false).is_err());
        let (temp, path, token) = setup()?;
        disk::rename(path.join("hosts"), path.join("saved")).map_err(|_| IO)?;
        symlink("saved", path.join("hosts")).map_err(|_| IO)?;
        assert!(change(temp.path(), ID, &token, false).is_err());
        let (temp, path, token) = setup()?;
        let mut tx = Transaction::begin(temp.path(), ID, &token, false)?;
        let original = path.with_file_name("original");
        disk::rename(&path, &original).map_err(|_| IO)?;
        symlink("original", &path).map_err(|_| IO)?;
        assert!(tx.edit_to(2).is_err());
        assert_eq!(disk::read(original.join("hosts")).map_err(|_| IO)?, BEFORE);
        Ok(())
    }
}
