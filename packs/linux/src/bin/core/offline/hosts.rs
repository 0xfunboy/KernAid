//! Bench-only Windows operation. The caller retains the verified private NTFS
//! mount, excludes Windows/Fast Startup, binds the volume identity and consumes
//! local approval. A digest here is a change detector, never authorization.
//!
//! Never replace the NTFS file, reset its ACLs or truncate an alternate stream.
//! Each comment changes ONE byte of the unnamed data stream. A power cut can
//! leave a prefix of those edits. Only the exact before image and such prefixes
//! are eligible for recovery, and only while a matching intent is pending.
//! Modification time and NTFS archive status can change. Backups on this same
//! volume are for undo, not protection from disk failure or adversarial media.
use rustix::fs::{self as fs, AtFlags, CWD, FileType, Mode, OFlags};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::net::IpAddr;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;

const DIR: &str = "KernAid-WU-v1";
const BACKUP: &str = "hosts.before";
const SEAL: &str = "plan.v1";
const LOG: &str = "phases.v1";
const LIMIT: usize = 256 * 1024;
const MAX_PHASES: usize = 256;
const MAX_CHANGES: usize = 16;
const STALE: &str = "Stato inatteso. Conserva file e backup, ripeti la diagnosi.";
const IO: &str = "Accesso a hosts o al backup non riuscito. Verifica il volume.";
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

struct Target {
    etc: File,
    file: File,
    id: String,
}

impl Target {
    fn open(root: &Path, identity: &str, write: bool) -> Result<Self> {
        require(
            !identity.is_empty() && identity.len() <= 4096 && root.is_absolute(),
            STALE,
        )?;
        let mut etc = File::from(
            fs::openat(
                CWD,
                root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|_| IO)?,
        );
        for component in ["Windows", "System32", "drivers", "etc"] {
            etc = directory(&etc, component)?;
        }
        #[cfg(not(any(test, feature = "rescue-windows-offline-lab")))]
        let flags = {
            require(!write, STALE)?;
            OFlags::RDONLY
        };
        #[cfg(any(test, feature = "rescue-windows-offline-lab"))]
        let flags = if write { OFlags::RDWR } else { OFlags::RDONLY };
        let file = regular(&etc, "hosts", flags)?;
        #[cfg(any(test, feature = "rescue-windows-offline-lab"))]
        if write {
            fs::flock(&file, fs::FlockOperation::NonBlockingLockExclusive)
                .map_err(|_| "Impossibile bloccare hosts. Nessuna modifica.")?;
        }
        let id = format!(
            "{}:{}:{}",
            hash(identity.as_bytes()),
            info(&etc)?.ino(),
            info(&file)?.ino()
        );
        Ok(Self { etc, file, id })
    }

    fn current(&self) -> Result<Vec<u8>> {
        check(&self.etc, "hosts", &self.file)?;
        read(&self.file, LIMIT)
    }
}

struct State {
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

impl State {
    fn load(t: &Target) -> Result<Self> {
        let now = t.current()?;
        let store = if exists(&t.etc, DIR)? {
            Some(directory(&t.etc, DIR)?)
        } else {
            None
        };
        let (original, journal, ready) = if let Some(ref dir) = store {
            let original = data(dir, BACKUP, LIMIT)?;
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
        let changes = edits(&original)?;
        let mut after = original.clone();
        let mut count = 0;
        for edit in &changes {
            after[edit.offset] = b'#';
            if now.get(edit.offset) == Some(&b'#') {
                count += 1;
            }
        }
        let manifest = format!(
            "KernAid.windows.hosts.wu.v1\nfile={}\nbytes={}\nbefore={}\nafter={}\nlines={}\n",
            t.id,
            original.len(),
            hash(&original),
            hash(&after),
            changes.len(),
        );
        if let Some(ref dir) = store {
            if ready {
                require(data(dir, SEAL, 1024)? == manifest.as_bytes(), STALE)?;
            }
        }
        let state = Self {
            original,
            changes,
            count,
            journal,
            manifest,
            ready,
        };
        require(now == state.at(count), STALE)?;
        match phase(&state.journal)? {
            b'R' => require(count == 0, STALE)?,
            b'V' => require(count > 0 && count == state.changes.len(), STALE)?,
            _ => require(!state.changes.is_empty(), STALE)?,
        }
        Ok(state)
    }

    fn at(&self, count: usize) -> Vec<u8> {
        let mut bytes = self.original.clone();
        for edit in self.changes.iter().take(count) {
            bytes[edit.offset] = b'#';
        }
        bytes
    }

    fn plan(&self) -> Result<Plan> {
        let mut plan = Plan {
            lines: Vec::new(),
            apply: None,
            undo: None,
        };
        if self.changes.is_empty() {
            plan.lines
                .push("Nessun blocco locale noto di Windows Update in hosts.".into());
            return Ok(plan);
        }
        let last = phase(&self.journal)?;
        let undo = last != b'R';
        let nonce = format!(
            "{}:{}:{}:{}",
            self.manifest,
            self.ready,
            self.count,
            hash(&self.journal)
        );
        if undo {
            plan.undo = Some(hash(format!("undo:{nonce}").as_bytes()));
        } else {
            if self.journal.len() > MAX_PHASES - 4 {
                plan.lines
                    .push("Registro operazioni pieno. Conserva il backup.".into());
                return Ok(plan);
            }
            plan.apply = Some(hash(format!("apply:{nonce}").as_bytes()));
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

pub(super) fn inspect(root: &Path, identity: &str) -> Result<Plan> {
    State::load(&Target::open(root, identity, false)?)?.plan()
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
    fn begin(root: &'a Path, identity: &'a str, token: &str, undo: bool) -> Result<Self> {
        let target = Target::open(root, identity, true)?;
        let mut state = State::load(&target)?;
        let plan = state.plan()?;
        let approved = if undo { plan.undo } else { plan.apply };
        require(approved.as_deref() == Some(token), STALE)?;
        if !exists(&target.etc, DIR)? {
            require(!undo && !state.ready, STALE)?;
            fs::mkdirat(&target.etc, DIR, Mode::RUSR | Mode::WUSR | Mode::XUSR).map_err(|_| IO)?;
            durable(&target.etc)?;
            create(&directory(&target.etc, DIR)?, BACKUP, &state.original)?;
        }
        let store = directory(&target.etc, DIR)?;
        require(data(&store, BACKUP, LIMIT)? == state.original, STALE)?;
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
        let fresh = Target::open(self.root, self.identity, false)?;
        require(
            fresh.id == self.target.id
                && info(&fresh.file)?.dev() == info(&self.target.file)?.dev(),
            STALE,
        )?;
        let dir = directory(&fresh.etc, DIR)?;
        require(info(&dir)?.ino() == info(&self.store)?.ino(), STALE)?;
        check(&dir, LOG, &self.log)?;
        let current = State::load(&fresh)?;
        require(
            current.ready
                && current.manifest == self.state.manifest
                && current.journal == self.state.journal
                && current.count == self.state.count,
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
            let next = if old > destination { old - 1 } else { old + 1 };
            let offset = self.state.changes[old.min(next)].offset;
            let value = if next > old {
                b'#'
            } else {
                self.state.original[offset]
            };
            self.target
                .file
                .write_all_at(&[value], offset as u64)
                .map_err(|_| IO)?;
            self.state.count = next;
            durable(&self.target.file)?;
            self.verify()?;
            #[cfg(test)]
            require(
                self.fail_after != Some(next),
                "Injected verification failure",
            )?;
        }
        self.verify()
    }

    fn finish(mut self, undo: bool) -> Result<Plan> {
        let prior = self.state.count;
        let destination = if undo { 0 } else { self.state.changes.len() };
        let result = self
            .edit_to(destination)
            .and_then(|()| self.record(if undo { b'R' } else { b'V' }));
        if let Err(error) = result {
            // Only reverse bytes just written by this operation. An unreadable
            // history, a moved target or an unknown value must stay untouched.
            if self.state.count != prior
                && self.verify().is_ok()
                && matches!(phase(&self.state.journal), Ok(b'A' | b'U'))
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
                "Le regole originali di hosts sono di nuovo attive.".into(),
                "Backup e registro conservati. Ripeti la diagnosi.".into(),
            ];
            plan.apply = None;
        }
        Ok(plan)
    }
}

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
pub(super) fn change(root: &Path, identity: &str, token: &str, undo: bool) -> Result<Plan> {
    Transaction::begin(root, identity, token, undo)?.finish(undo)
}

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
