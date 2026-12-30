//! Windows loader recovery on an explicitly selected Windows ESP or NTFS.
//! No firmware, NVRAM, policy, BCD or partition-table writes. Only restore
//! a missing pathname and only from a separately verified Microsoft image.
//! Never destroy a conflicting executable or an uncertain transaction.
use super::{Report, Result, Selected, hosts, mark, require};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Read;
#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const UNKNOWN: &str = "Versione non verificata o copia mancante. Usa il supporto Microsoft adatto.";
const MISMATCH: &str =
    "Stato inatteso. Conserva disco e copia KA-RC7. Nessun altro intervento automatico.";
const BAD: &str = "Volume o percorso non verificabile. Nessuna sostituzione.";
#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
const IO: &str =
    "Operazione incompleta. Conserva KA-RC7. Se B non trova un backup valido, fermati.";
const NO: &str = "Nessuna modifica compatibile per il volume selezionato.";
const CAP: u64 = 16 << 20;
const PRIVATE: bool = cfg!(feature = "rescue-windows-offline-lab");
pub(super) fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
pub(super) fn absent(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        _ => Err(BAD.into()),
    }
}
pub(super) fn regular(path: &Path, max: u64) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata().map_err(|_| BAD)?;
    require(meta.is_file() && meta.len() <= max, BAD)?;
    let fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| BAD)?;
    let m = fd.metadata().map_err(|_| BAD)?;
    require(
        m.ino() == meta.ino() && m.dev() == meta.dev() && m.is_file(),
        BAD,
    )?;
    let mut b = Vec::new();
    fd.take(max + 1).read_to_end(&mut b).map_err(|_| BAD)?;
    require(b.len() as u64 == meta.len(), BAD)?;
    Ok(b)
}
pub(super) fn directory(root: &Path, rel: &str) -> Result<PathBuf> {
    let mut p = root.to_owned();
    let dev = fs::symlink_metadata(root).map_err(|_| BAD)?.dev();
    for piece in rel.split('/') {
        p.push(piece);
        let m = p.symlink_metadata().map_err(|_| BAD)?;
        require(m.is_dir() && m.dev() == dev, BAD)?;
    }
    Ok(p)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Esp,
    Windows,
}
impl Kind {
    fn get(target: &Selected) -> Self {
        if crate::is_esp(target.part) {
            Self::Esp
        } else {
            Self::Windows
        }
    }
    fn label(self) -> &'static str {
        if self == Self::Esp {
            "Windows Boot Manager"
        } else {
            "Caricatore Windows"
        }
    }
    fn path(self) -> &'static str {
        if self == Self::Esp {
            "EFI/Microsoft/Boot/bootmgfw.efi"
        } else {
            "Windows/System32/winload.efi"
        }
    }
    fn reference(self) -> &'static str {
        if self == Self::Esp {
            "EFI/Boot/bootx64.efi"
        } else {
            "Windows/System32/Boot/winload.efi"
        }
    }
    fn kind(self) -> &'static str {
        if self == Self::Esp { "esp" } else { "ntfs" }
    }
}
fn checked_path(root: &Path, relative: &str) -> Result<PathBuf> {
    let (parent, leaf) = relative.rsplit_once('/').ok_or(BAD)?;
    Ok(directory(root, parent)?.join(leaf))
}
struct Evidence {
    kind: Kind,
    file: PathBuf,
    peer: PathBuf,
    store: PathBuf,
    data: Vec<u8>,
    plan: String,
    binding: String,
}
impl Evidence {
    fn collect(root: &Path, kind: Kind, stable: &str, bank: &Path) -> Result<Self> {
        let file = checked_path(root, kind.path())?;
        let peer = checked_path(root, kind.reference())?;
        let store = file.parent().ok_or(BAD)?.join("KA-RC7");
        let binding = match kind {
            Kind::Esp => {
                super::bcd::check_peer(file.parent().ok_or(BAD)?, "KA-BCD8")?;
                let bcd = checked_path(root, "EFI/Microsoft/Boot/BCD")?;
                let data = regular(&bcd, 64 << 20)?;
                require(
                    data.len() >= 4096 && data.starts_with(b"regf"),
                    "Archivio BCD non riconosciuto. Occorre controllare il supporto Windows.",
                )?;
                hash(&data)
            }
            Kind::Windows => {
                super::windows(root)?;
                require(
                    absent(&checked_path(root, "Windows/WinSxS/pending.xml")?)?,
                    "Aggiornamento in sospeso. Non modificare il caricatore.",
                )?;
                hash(&regular(
                    &checked_path(root, "Windows/System32/ntoskrnl.exe")?,
                    64 << 20,
                )?)
            }
        };
        let local = regular(&peer, CAP)?;
        require(
            local.len() >= 256 * 1024 && local.starts_with(b"MZ"),
            UNKNOWN,
        )?;
        // The bank is populated from the pinned ramdisk manifest only. A
        // locally found executable, a version string or a matching size alone
        // never permits the installation of a loader.
        let mut verified = None;
        for family in ["w11", "w10", "lab"] {
            let folder = bank.join(family);
            let name = if kind == Kind::Esp {
                "bootmgfw.efi"
            } else {
                "winload.efi"
            };
            let Ok(reference) = regular(&folder.join(name), CAP) else {
                continue;
            };
            if reference != local {
                continue;
            }
            if kind == Kind::Windows {
                let key = regular(&folder.join("kernel.sha256"), 64)?;
                if key != binding.as_bytes() {
                    continue;
                }
            }
            verified = Some(reference);
            break;
        }
        let data = verified.ok_or(UNKNOWN)?;
        let mut plan = format!(
            "KernAid.windows.boot.v1\nkind={}\nvolume={stable}\nprevious=absent\nreference={}\nbytes={}\n",
            kind.kind(),
            hash(&data),
            data.len()
        );
        if kind == Kind::Windows {
            let donor = fs::symlink_metadata(&peer).map_err(|_| BAD)?;
            plan.push_str(&format!("peer={}\nkernel={binding}\n", donor.ino()));
        }
        Ok(Self {
            kind,
            file,
            peer,
            store,
            data,
            plan,
            binding,
        })
    }
    fn check(&self, p: &Path) -> Result<()> {
        require(regular(p, CAP)? == self.data, MISMATCH)
    }
    fn owned_link(&self) -> Result<()> {
        self.check(&self.peer)?;
        self.check(&self.file)?;
        let a = fs::symlink_metadata(&self.peer).map_err(|_| BAD)?;
        let b = fs::symlink_metadata(&self.file).map_err(|_| BAD)?;
        require(
            a.ino() == b.ino() && a.dev() == b.dev() && a.nlink() > 1,
            MISMATCH,
        )
    }
    fn state(&self) -> Result<State> {
        let missing = absent(&self.file)?;
        if !missing {
            self.check(&self.file)?;
        }
        if absent(&self.store)? {
            return Ok(if missing { State::New } else { State::Healthy });
        }
        require(
            self.store.symlink_metadata().is_ok_and(|m| m.is_dir()),
            MISMATCH,
        )?;
        let plan = regular(&self.store.join("PLAN.TXT"), 2048)?;
        require(plan == self.plan.as_bytes(), MISMATCH)?;
        self.check(&self.store.join("BEFORE.BIN"))?;
        let ready = self.store.join("READY.BIN");
        let staged = !absent(&ready)?;
        if self.kind == Kind::Windows {
            require(!staged, MISMATCH)?;
            if !missing {
                self.owned_link()?;
            }
        } else {
            if staged {
                self.check(&ready)?
            }
            require(staged == missing, MISMATCH)?;
        }
        let log = regular(&self.store.join("LOG.TXT"), 128)?;
        let mut seq = State::Fresh;
        for step in &log {
            seq = match (seq, *step) {
                (State::Fresh, b'A') => State::Applying,
                (State::Applying, b'V') => State::Installed,
                (State::Applying, b'R') => State::Fresh,
                (State::Installed, b'U') => State::Undoing,
                (State::Undoing, b'R') => State::Fresh,
                (State::Undoing, b'V') => State::Installed,
                _ => return Err(MISMATCH.into()),
            };
        }
        require(log.len() <= 128, MISMATCH)?;
        match (seq, missing) {
            (State::Installed, true) | (State::Fresh, false) => Err(MISMATCH.into()),
            _ => Ok(seq),
        }
    }
    fn token(&self, state: State, undo: bool) -> Result<String> {
        require(
            if undo {
                matches!(state, State::Installed | State::Applying | State::Undoing)
            } else {
                matches!(state, State::New | State::Fresh)
            },
            NO,
        )?;
        let log = if state == State::New {
            vec![]
        } else {
            regular(&self.store.join("LOG.TXT"), 128)?
        };
        // Reserve room for both the next write and its subsequent rollback.
        require(
            if undo {
                log.len() <= if state == State::Installed { 126 } else { 127 }
            } else {
                log.len() <= 120
            },
            "Registro completo. Nessun nuovo intervento.",
        )?;
        Ok(hash(
            format!(
                "{}\n{}\n{state:?}\n{}\n{}\n{undo}",
                self.plan,
                self.binding,
                hash(&log),
                absent(&self.file)?
            )
            .as_bytes(),
        ))
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Healthy,
    New,
    Fresh,
    Applying,
    Installed,
    Undoing,
}
fn evidence(root: &Path, target: &Selected) -> Result<Evidence> {
    Evidence::collect(
        root,
        Kind::get(target),
        &target.stable,
        Path::new("/run/rescue/boot"),
    )
}
pub(super) fn diagnose(root: &Path, target: &Selected) -> Result<Report> {
    let kind = Kind::get(target);
    let status = evidence(root, target).and_then(|e| e.state());
    let missing = checked_path(root, kind.path())
        .and_then(|p| absent(&p))
        .ok();
    let ok = PRIVATE && matches!(status, Ok(State::New | State::Fresh));
    let detail = match status {
        Ok(State::Installed) => "Copia verificata, backup presente. B per esaminarlo.",
        Ok(State::Healthy) => "File presente e identico alla copia Microsoft verificata.",
        Ok(State::New | State::Fresh) if ok => {
            "File mancante. Copia Microsoft esatta disponibile. T per il piano."
        }
        Ok(State::Applying | State::Undoing) => {
            "Operazione interrotta. Esamina il ripristino con B."
        }
        _ if missing == Some(true) => {
            "File mancante. Ripristino automatico non disponibile per questa versione."
        }
        _ if missing == Some(false) => "File presente. Integrità o compatibilità non confermata.",
        _ => "Percorso non verificabile. Controlla il volume selezionato.",
    };
    let summary = format!("{} · {detail}", kind.label());
    let mut lines = vec![kind.path().to_string(), detail.into()];
    if kind == Kind::Esp {
        lines.push(
            "La diagnosi riguarda la partizione EFI. Windows e i dati BitLocker restano chiusi."
                .into(),
        );
        mark("KERNAID_OFFLINE_INSPECT_OK");
    }
    Ok(Report {
        lines,
        summary: Some(summary),
        boot_repairable: ok,
        ..Report::default()
    })
}
pub(super) fn review(root: &Path, target: &Selected, undo: bool) -> Result<hosts::Plan> {
    let e = evidence(root, target)?;
    let state = e.state()?;
    let token = e.token(state, undo)?;
    let mut lines = vec![e.kind.path().to_owned()];
    if undo {
        lines.push(if e.kind == Kind::Windows {
            "Rimuovo solo il collegamento creato nel percorso indicato. Conservo l’originale e il backup."
        } else {
            "Sposto il file ripristinato in KA-RC7. Nessuna cancellazione."
        }.into());
        lines.push("Il percorso tornerà assente. Windows potrebbe non avviarsi.".into());
    } else {
        lines.push("Manca il file. Ripristino la copia Microsoft verificata.".into());
        lines.push(format!(
            "Riscontro locale identico · {} byte.",
            e.data.len()
        ));
    }
    lines.extend([
        "Backup e registro KA-RC7 sullo stesso volume. B per recuperarli.".into(),
        "Nessuna modifica a BCD o firmware. Prepara la chiave BitLocker.".into(),
        "Verifica con un avvio di Windows. Solo per uso di laboratorio.".into(),
    ]);
    Ok(hosts::Plan {
        #[cfg(any(test, feature = "rescue-windows-offline-lab"))]
        journal_ref: None,
        lines,
        apply: (!undo).then(|| token.clone()),
        undo: undo.then_some(token),
    })
}

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
pub(super) mod writer {
    use super::*;
    use std::fs::File;
    pub(in super::super) fn syncdir(path: &Path) -> Result<()> {
        File::open(path)
            .and_then(|f| f.sync_all())
            .map_err(|_| IO.into())
    }
    pub(in super::super) fn fresh(path: &Path, data: &[u8]) -> Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| IO)?;
        f.write_all(data)
            .and_then(|_| f.sync_all())
            .map_err(|_| IO)?;
        require(regular(path, CAP)? == data, MISMATCH)
    }
    impl Evidence {
        fn log(&self, step: u8) -> Result<()> {
            let path = self.store.join("LOG.TXT");
            let mut bytes = regular(&path, 128)?;
            let meta = path.symlink_metadata().map_err(|_| IO)?;
            require(meta.nlink() == 1 && bytes.len() < 128, MISMATCH)?;
            bytes.push(step);
            let mut f = OpenOptions::new()
                .append(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)
                .map_err(|_| IO)?;
            f.write_all(&[step])
                .and_then(|_| f.sync_all())
                .map_err(|_| IO)?;
            require(regular(&path, 128)? == bytes, MISMATCH)
        }
        fn stage(&self, ready: &Path) -> Result<()> {
            fs::create_dir(&self.store).map_err(|_| IO)?;
            syncdir(self.store.parent().ok_or(IO)?)?;
            fresh(&self.store.join("PLAN.TXT"), self.plan.as_bytes())?;
            fresh(&self.store.join("BEFORE.BIN"), &self.data)?;
            fresh(&self.store.join("LOG.TXT"), &[])?;
            if self.kind == Kind::Esp {
                fresh(ready, &self.data)?;
                self.check(ready)?;
            }
            syncdir(&self.store)?;
            require(self.state()? == State::Fresh, MISMATCH)
        }
        // ntfs-3g cannot implement RENAME_NOREPLACE. A hard link is an
        // exclusive create, keeps the installation ACL, and can be verified
        // against the peer after remount. There is no replace fallback.
        fn ntfs_link(&self, undo: bool) -> Result<()> {
            let parent = self.file.parent().ok_or(IO)?;
            if undo {
                self.owned_link()?;
                fs::remove_file(&self.file).map_err(|_| IO)?;
                syncdir(parent)?;
                require(absent(&self.file)?, MISMATCH)?;
                self.check(&self.peer)
            } else {
                self.check(&self.peer)?;
                require(absent(&self.file)?, MISMATCH)?;
                fs::hard_link(&self.peer, &self.file).map_err(|_| IO)?;
                syncdir(parent)?;
                self.owned_link()
            }
        }
        fn move_file(&self, from: &Path, to: &Path) -> Result<()> {
            self.check(from)?;
            require(absent(to)?, MISMATCH)?;
            // Private mount, exclusive operation lock. Both paths are fixed and
            // on this filesystem. Never fall back to copying over an existing file.
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                from,
                rustix::fs::CWD,
                to,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(|_| IO)?;
            syncdir(&self.store)?;
            syncdir(self.file.parent().ok_or(IO)?)?;
            self.check(to)?;
            require(absent(from)?, MISMATCH)
        }
        pub(super) fn write(&self, token: &str, undo: bool) -> Result<()> {
            let state = self.state()?;
            require(self.token(state, undo)? == token, MISMATCH)?;
            let ready = self.store.join("READY.BIN");
            if state == State::New {
                self.stage(&ready)?
            }
            self.check(&self.peer)?;
            if state == State::Installed {
                self.log(b'U')?
            }
            if !undo {
                self.log(b'A')?
            }
            let (from, to) = if undo {
                (&self.file, &ready)
            } else {
                (&ready, &self.file)
            };
            let pending = self.state()?;
            require(
                matches!(pending, State::Applying | State::Undoing),
                MISMATCH,
            )?;
            if self.kind == Kind::Windows {
                if absent(&self.file)? != undo {
                    if let Err(err) = self.ntfs_link(undo) {
                        if self.state().ok() == Some(pending) {
                            if absent(&self.file)? == undo {
                                self.ntfs_link(!undo)?;
                            }
                            if absent(&self.file)? != undo {
                                self.log(if undo { b'V' } else { b'R' })?;
                            }
                        }
                        return Err(err);
                    }
                }
                require(absent(&self.file)? == undo, MISMATCH)?;
                self.check(&self.peer)?;
            } else if !absent(from)? {
                if let Err(e) = self.move_file(from, to) {
                    if self.state().ok() == Some(pending) {
                        if absent(from)? && self.check(to).is_ok() {
                            self.move_file(to, from)?;
                        }
                        if self.check(from).is_ok() && absent(to)? {
                            self.log(if undo { b'V' } else { b'R' })?;
                        }
                    }
                    return Err(e);
                }
            }
            require(self.state()? == pending, MISMATCH)?;
            if self.kind == Kind::Esp {
                self.check(to)?;
            }
            self.log(if undo { b'R' } else { b'V' })?;
            require(
                self.state()? == if undo { State::Fresh } else { State::Installed },
                MISMATCH,
            )
        }
    }
}
#[cfg(feature = "rescue-windows-offline-lab")]
pub(super) fn change(target: &Selected, token: &str, undo: bool) -> Result<Report> {
    super::with_volume(target, false, |root| {
        let e = evidence(root, target)?;
        require(e.token(e.state()?, undo)? == token, MISMATCH)
    })?;
    super::with_volume(target, true, |root| {
        evidence(root, target)?.write(token, undo)
    })?;
    super::with_volume(target, false, |root| {
        let e = evidence(root, target)?;
        require(
            e.state()? == if undo { State::Fresh } else { State::Installed },
            MISMATCH,
        )
    })?;
    mark(if undo {
        "KERNAID_BOOT_UNDO_OK"
    } else {
        "KERNAID_BOOT_APPLY_OK"
    });
    let msg = if undo {
        "Ripristinato lo stato precedente. Il percorso di avvio è di nuovo assente."
    } else {
        "File di avvio ripristinato e riletto. Ora prova ad avviare Windows."
    };
    Ok(Report {
        summary: Some(msg.into()),
        lines: vec![
            msg.into(),
            Kind::get(target).path().into(),
            "Backup sullo stesso volume in KA-RC7. Nessuna modifica al BCD.".into(),
        ],
        ..Report::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn seed() -> (tempfile::TempDir, Evidence) {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        for folder in ["EFI/Microsoft/Boot", "EFI/Boot", "bank/w11"] {
            fs::create_dir_all(base.join(folder)).unwrap();
        }
        let mut bytes = vec![43; 300000];
        bytes[..2].copy_from_slice(b"MZ");
        let mut bcd = vec![0; 4096];
        bcd[..4].copy_from_slice(b"regf");
        fs::write(base.join("EFI/Microsoft/Boot/BCD"), bcd).unwrap();
        fs::write(base.join(Kind::Esp.reference()), &bytes).unwrap();
        fs::write(base.join("bank/w11/bootmgfw.efi"), bytes).unwrap();
        let e = Evidence::collect(base, Kind::Esp, "test-id", &base.join("bank")).unwrap();
        (dir, e)
    }
    #[test]
    fn restore_missing_only_then_undo_and_reject_replay() {
        let (_d, e) = seed();
        let token = e.token(State::New, false).unwrap();
        e.write(&token, false).unwrap();
        assert_eq!(e.state().unwrap(), State::Installed);
        assert!(e.write(&token, false).is_err());
        let rollback = e.token(State::Installed, true).unwrap();
        e.write(&rollback, true).unwrap();
        assert!(absent(&e.file).unwrap());
        assert_eq!(regular(&e.store.join("LOG.TXT"), 16).unwrap(), b"AVUR");
        assert!(e.write(&token, false).is_err());
    }
    #[test]
    fn never_overwrite_an_unknown_existing_file() {
        let (_d, e) = seed();
        let token = e.token(State::New, false).unwrap();
        fs::write(&e.file, b"foreign").unwrap();
        assert!(e.write(&token, false).is_err());
        assert_eq!(fs::read(&e.file).unwrap(), b"foreign");
        assert!(!e.store.exists());
    }
    #[test]
    fn reject_modified_donor_or_backup() {
        let (d, e) = seed();
        fs::write(&e.peer, vec![4u8; 300000]).unwrap();
        assert!(Evidence::collect(d.path(), Kind::Esp, "test-id", &d.path().join("bank")).is_err());
        let (_d, e) = seed();
        e.write(&e.token(State::New, false).unwrap(), false)
            .unwrap();
        fs::write(e.store.join("BEFORE.BIN"), b"replaced").unwrap();
        assert!(e.state().is_err());
    }
    #[test]
    fn loader_family_kernel_and_pending_state_all_have_to_match() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path();
        for folder in [
            "Windows/System32/config",
            "Windows/System32/Boot",
            "Windows/WinSxS",
            "bank/w10",
            "bank/w11",
        ] {
            fs::create_dir_all(base.join(folder)).unwrap();
        }
        let mut data = vec![47; 300000];
        data[..2].copy_from_slice(b"MZ");
        let kernel = b"MZ-matching-kernel";
        let bank = base.join("bank");
        fs::write(base.join("Windows/System32/config/SYSTEM"), b"regf").unwrap();
        fs::write(base.join("Windows/System32/config/SOFTWARE"), b"regf").unwrap();
        fs::write(base.join("Windows/System32/ntoskrnl.exe"), kernel).unwrap();
        fs::write(base.join(Kind::Windows.reference()), &data).unwrap();
        fs::write(bank.join("w10/winload.efi"), &data).unwrap();
        fs::write(bank.join("w10/kernel.sha256"), hash(b"other")).unwrap();
        fs::write(bank.join("w11/kernel.sha256"), hash(kernel)).unwrap();
        let collect = || Evidence::collect(base, Kind::Windows, "test-ntfs", &bank);
        assert!(collect().is_err());
        fs::write(bank.join("w10/kernel.sha256"), hash(kernel)).unwrap();
        let e = collect().unwrap();
        let token = e.token(State::New, false).unwrap();
        fs::write(base.join("Windows/WinSxS/pending.xml"), b"pending").unwrap();
        assert!(collect().is_err());
        assert!(!e.file.exists() && !e.store.exists());
        fs::remove_file(base.join("Windows/WinSxS/pending.xml")).unwrap();
        collect().unwrap().write(&token, false).unwrap();
        assert_eq!(collect().unwrap().state().unwrap(), State::Installed);
        fs::write(
            base.join("Windows/System32/ntoskrnl.exe"),
            b"MZ-other-version",
        )
        .unwrap();
        assert!(collect().is_err());
    }
    #[test]
    fn ntfs_undo_requires_the_link_we_installed() {
        let (_d, mut e) = seed();
        e.kind = Kind::Windows;
        e.write(&e.token(State::New, false).unwrap(), false)
            .unwrap();
        let token = e.token(State::Installed, true).unwrap();
        fs::remove_file(&e.file).unwrap();
        fs::copy(&e.peer, &e.file).unwrap();
        assert!(e.write(&token, true).is_err());
        assert!(e.file.exists());
    }
    #[test]
    fn ntfs_pending_apply_and_undo_on_both_sides() {
        for journal in ["A", "AVU"] {
            for missing in [true, false] {
                let (_d, mut e) = seed();
                e.kind = Kind::Windows;
                e.write(&e.token(State::New, false).unwrap(), false)
                    .unwrap();
                fs::write(e.store.join("LOG.TXT"), journal).unwrap();
                if missing {
                    fs::remove_file(&e.file).unwrap();
                }
                e.write(&e.token(e.state().unwrap(), true).unwrap(), true)
                    .unwrap();
                assert_eq!(e.state().unwrap(), State::Fresh);
                assert!(e.peer.exists() && !e.file.exists());
            }
        }
    }
    #[test]
    fn refuse_exhausted_journal_before_writing() {
        let (_d, e) = seed();
        e.write(&e.token(State::New, false).unwrap(), false)
            .unwrap();
        e.write(&e.token(State::Installed, true).unwrap(), true)
            .unwrap();
        fs::write(e.store.join("LOG.TXT"), b"AVUR".repeat(31)).unwrap();
        assert!(e.token(e.state().unwrap(), false).is_err());
    }
    #[test]
    fn reconcile_pending_rename_on_either_side() {
        for after in [true, false] {
            let (_d, e) = seed();
            e.write(&e.token(State::New, false).unwrap(), false)
                .unwrap();
            fs::write(e.store.join("LOG.TXT"), b"A").unwrap();
            if !after {
                fs::rename(&e.file, e.store.join("READY.BIN")).unwrap();
            }
            let undo = e.token(e.state().unwrap(), true).unwrap();
            e.write(&undo, true).unwrap();
            assert!(absent(&e.file).unwrap());
            assert_eq!(e.state().unwrap(), State::Fresh);
        }
    }
}
