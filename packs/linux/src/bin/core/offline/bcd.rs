//! Windows UEFI BCD recovery. A plan describes a single named ESP, its GPT
//! and the exact missing file or damaged header. No editing of live policy,
//! no BCD import from the USB, and no shell or path provided by the model.
use super::boot::{absent, directory, hash, regular};
use super::{Report, Result, Selected, bcd_gpt as gpt, bcd_hive as hive, hosts, mark, require};
use std::path::{Path, PathBuf};
const LIMIT: u64 = 4 << 20;
const UNVERIFIED: &str = "Archivio o versione non verificabile. Nessuna modifica al BCD.";
const CONFLICT: &str =
    "Stato BCD inatteso. Conserva KA-BCD8 e la copia del disco. Nessuna sovrascrittura.";
const INELIGIBLE: &str = "Nessun intervento BCD compatibile. Controlla la diagnosi.";
const PRIVATE: bool = cfg!(feature = "rescue-windows-offline-lab");
// Windows PE 10, it-IT, Microsoft media. Only a byte-identical recovery
// of the known PE header is eligible, never construct an installed loader.
const PE_BCD: &str = "bff472748d463452679b3912c6e3317c23f310fc60d580c988f00237f2ab157f";
const PE_BOOT: &str = "c9e35a2dcc23fbe1a60e4ca5cadae4da3813ad4440c5837c7326c4794324d7fc";
fn optional(p: &Path) -> Result<Option<Vec<u8>>> {
    if absent(p)? {
        Ok(None)
    } else {
        regular(p, LIMIT).map(Some)
    }
}
pub(super) fn relevant(root: &Path, t: &Selected) -> Result<bool> {
    if !super::super::is_esp(t.part) {
        return Ok(false);
    }
    let dir = directory(root, "EFI/Microsoft/Boot")?;
    let p = dir.join("BCD");
    let bad_header = if absent(&p)? {
        true
    } else {
        let meta = p.symlink_metadata().map_err(|_| CONFLICT)?;
        require(meta.is_file(), CONFLICT)?;
        if meta.len() < 4096 {
            true
        } else {
            use std::{io::Read, os::unix::fs::OpenOptionsExt};
            let mut first = [0u8; 4];
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&p)
                .and_then(|mut f| f.read_exact(&mut first))
                .map_err(|_| CONFLICT)?;
            &first != b"regf"
        }
    };
    if bad_header {
        return Ok(true);
    }
    // An old journal must not hide an unrelated, newly missing boot manager.
    if absent(&dir.join("bootmgfw.efi"))? {
        return Ok(false);
    }
    Ok(!absent(&dir.join("KA-BCD8"))?)
}
// Both EFI writers use the same journal alphabet. Recheck at diagnosis,
// plan creation and on every mount, including immediately before writing.
pub(super) fn check_peer(dir: &Path, peer: &str) -> Result<()> {
    if absent(&dir.join(peer))? {
        return Ok(());
    }
    let folder = directory(dir, peer)?;
    let log = regular(&folder.join("LOG.TXT"), 128)?;
    require(
        phase_of(&log)? == Phase::Ready,
        "Altro intervento EFI attivo o interrotto. Verifica prima il relativo recupero.",
    )
}
fn phase_of(log: &[u8]) -> Result<Phase> {
    let mut phase = Phase::Ready;
    for byte in log {
        phase = match (phase, byte) {
            (Phase::Ready, b'A') => Phase::Applying,
            (Phase::Applying, b'V') => Phase::Installed,
            (Phase::Applying, b'R') => Phase::Ready,
            (Phase::Installed, b'U') => Phase::Undoing,
            (Phase::Undoing, b'R') => Phase::Ready,
            (Phase::Undoing, b'V') => Phase::Installed,
            _ => return Err(CONFLICT.into()),
        }
    }
    Ok(phase)
}
fn trusted_manager(dir: &Path) -> Result<Vec<u8>> {
    let manager = regular(&dir.join("bootmgfw.efi"), 16 << 20)?;
    require(
        ["w10", "w11", "lab"].into_iter().any(|family| {
            let p = Path::new("/run/rescue/boot")
                .join(family)
                .join("bootmgfw.efi");
            regular(&p, 16 << 20).is_ok_and(|bytes| bytes == manager)
        }),
        "Boot Manager non verificato. Non ricostruisco il BCD.",
    )?;
    Ok(manager)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    New,
    Ready,
    Applying,
    Installed,
    Undoing,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Files {
    Before,
    Between,
    After,
}
struct Job {
    dir: PathBuf,
    store: PathBuf,
    before: Vec<u8>,
    after: Vec<u8>,
    plan: String,
    target: String,
    encrypted: bool,
}
impl Job {
    fn gather(root: &Path, t: &Selected) -> Result<Self> {
        let dir = directory(root, "EFI/Microsoft/Boot")?;
        check_peer(&dir, "KA-RC7")?;
        let manager = trusted_manager(&dir)?;
        let layout = gpt::read(t)?;
        let store = dir.join("KA-BCD8");
        let before = if absent(&store)? {
            match optional(&dir.join("BCD"))? {
                None => Vec::new(),
                Some(v) => {
                    require(!v.is_empty(), UNVERIFIED)?;
                    v
                }
            }
        } else {
            directory(root, "EFI/Microsoft/Boot/KA-BCD8")?;
            regular(&store.join("BEFORE.BIN"), LIMIT)?
        };
        let (after, target) = match layout.windows {
            Some(os) => {
                require(
                    layout.encrypted || t.windows_checked,
                    "Installazione non verificata sulla partizione NTFS. Nessuna ricostruzione.",
                )?;
                let data = if before.is_empty() {
                    let alt = directory(root, "EFI/Boot")?.join("bootx64.efi");
                    require(regular(&alt, 16 << 20)? == manager, UNVERIFIED)?;
                    if layout.encrypted {
                        require(
                            layout.recovery
                                && hive::log_points_here(
                                    &regular(&dir.join("BCD.LOG"), LIMIT)?,
                                    layout.disk,
                                    layout.esp,
                                    os,
                                ),
                            "Volume cifrato senza riscontri sufficienti. Controlla la copia di Windows.",
                        )?;
                    }
                    hive::build(layout.disk, layout.esp, os).ok_or(UNVERIFIED)?
                } else {
                    hive::repair(&before).ok_or(UNVERIFIED)?
                };
                require(
                    hive::valid(&data) && hive::matches(&data, layout.disk, layout.esp, os),
                    UNVERIFIED,
                )?;
                (
                    data,
                    if layout.encrypted {
                        format!(
                            "Partizione {} cifrata · installazione non verificabile. Conferma il volume.",
                            layout.number
                        )
                    } else {
                        format!(
                            "Partizione Windows numero {} sullo stesso disco GPT.",
                            layout.number
                        )
                    },
                )
            }
            None => {
                require(
                    hash(&manager) == PE_BOOT && before.len() == 16384 && &before[..4] != b"regf",
                    UNVERIFIED,
                )?;
                let mut data = before.clone();
                data[..4].copy_from_slice(b"regf");
                require(hash(&data) == PE_BCD, UNVERIFIED)?;
                (
                    data,
                    "Supporto Windows PE 10 / WinRE · archivio di fabbrica verificato.".into(),
                )
            }
        };
        let plan = format!(
            "KernAid.windows.efi.bcd.v1\nvolume={}\ngpt={}\nmanager={}\nsource={}\nafter={}\n",
            t.stable,
            layout.bind,
            hash(&manager),
            if before.is_empty() {
                "absent".to_owned()
            } else {
                hash(&before)
            },
            hash(&after)
        );
        Ok(Job {
            dir,
            store,
            before,
            after,
            plan,
            target,
            encrypted: layout.encrypted,
        })
    }
    fn files(&self) -> Result<Files> {
        let active = optional(&self.dir.join("BCD"))?;
        let stage = optional(&self.store.join("READY.BIN"))?;
        let held = optional(&self.store.join("HELD.BIN"))?;
        let old = (!self.before.is_empty()).then_some(self.before.as_slice());
        let next = Some(self.after.as_slice());
        let x = (active.as_deref(), stage.as_deref(), held.as_deref());
        if x == (old, next, None) {
            Ok(Files::Before)
        } else if x == (next, None, old) {
            Ok(Files::After)
        } else if old.is_some() && x == (None, next, old) {
            Ok(Files::Between)
        } else {
            Err(CONFLICT.into())
        }
    }
    fn state(&self) -> Result<(Phase, Files, Vec<u8>)> {
        if absent(&self.store)? {
            let fresh = optional(&self.dir.join("BCD"))?;
            require(
                fresh.as_deref() == (!self.before.is_empty()).then_some(self.before.as_slice()),
                CONFLICT,
            )?;
            return Ok((Phase::New, Files::Before, Vec::new()));
        }
        require(
            self.store.symlink_metadata().is_ok_and(|m| m.is_dir())
                && regular(&self.store.join("PLAN.TXT"), 2048)? == self.plan.as_bytes()
                && regular(&self.store.join("BEFORE.BIN"), LIMIT)? == self.before
                && regular(&self.store.join("AFTER.BIN"), LIMIT)? == self.after,
            CONFLICT,
        )?;
        let bytes = regular(&self.store.join("LOG.TXT"), 128)?;
        let phase = phase_of(&bytes)?;
        let files = self.files()?;
        require(
            (phase != Phase::Ready || files == Files::Before)
                && (phase != Phase::Installed || files == Files::After),
            CONFLICT,
        )?;
        Ok((phase, files, bytes))
    }
    fn token(&self, undo: bool) -> Result<String> {
        let (phase, files, log) = self.state()?;
        require(
            if undo {
                matches!(phase, Phase::Installed | Phase::Applying | Phase::Undoing)
                    && log.len() <= if phase == Phase::Installed { 126 } else { 127 }
            } else {
                matches!(phase, Phase::New | Phase::Ready) && log.len() <= 124
            },
            INELIGIBLE,
        )?;
        Ok(format!(
            "bcd8-{}",
            hash(
                format!(
                    "{}\n{phase:?}\n{files:?}\n{}\n{undo}",
                    self.plan,
                    hash(&log)
                )
                .as_bytes()
            )
        ))
    }
    fn report(&self) -> Result<Report> {
        self.state()?;
        let restore = PRIVATE && self.token(true).is_ok();
        let ok = PRIVATE && !restore && self.token(false).is_ok();
        let detail = if restore {
            "Recupero disponibile."
        } else if !ok {
            "Piano non disponibile."
        } else if self.before.is_empty() {
            "File mancante. Ricostruzione disponibile."
        } else {
            "Struttura danneggiata. Ricostruzione disponibile."
        };
        let mut lines = vec![
            "EFI/Microsoft/Boot/BCD".into(),
            detail.into(),
            self.target.clone(),
        ];
        if self.encrypted {
            lines.push(
                "BitLocker chiuso. Prepara la chiave di ripristino prima di intervenire.".into(),
            );
        }
        if restore {
            lines.push("B apre il piano per tornare allo stato precedente.".into())
        } else if ok {
            lines.push("T mostra le modifiche previste. Nessuna scrittura eseguita.".into())
        }
        Ok(Report {
            bcd: true,
            boot_repairable: ok,
            summary: Some(format!("Archivio BCD · {detail}")),
            lines,
            ..Report::default()
        })
    }
}
pub(super) fn diagnose(root: &Path, t: &Selected) -> Result<Report> {
    mark("KERNAID_OFFLINE_INSPECT_OK");
    match Job::gather(root, t).and_then(|j| j.report()) {
        Ok(r) => {
            mark("KERNAID_BCD_INSPECT_OK");
            Ok(r)
        }
        Err(msg) => Ok(Report {
            bcd: true,
            summary: Some("Archivio BCD · Stato non verificato.".into()),
            lines: vec![
                "EFI/Microsoft/Boot/BCD".into(),
                msg,
                "Nessun intervento BCD autorizzato.".into(),
            ],
            ..Report::default()
        }),
    }
}
pub(super) fn review(root: &Path, t: &Selected, undo: bool) -> Result<hosts::Plan> {
    let j = Job::gather(root, t)?;
    let token = j.token(undo)?;
    let mut lines = vec!["EFI/Microsoft/Boot/BCD".to_owned(), j.target.clone()];
    if undo {
        lines.push(
            if j.before.is_empty() {
                "Sposto il BCD generato nella copia KA-BCD8. Il percorso tornerà assente."
            } else {
                "Ripristino l’archivio precedente con l’intestazione danneggiata."
            }
            .into(),
        );
        lines.push("Windows potrebbe tornare a non avviarsi.".into());
    } else if j.before.is_empty() {
        lines.push("Manca il BCD. Creo un avvio UEFI minimo per una sola installazione.".into());
        lines.push(
            "Conferma la partizione indicata. Non ricreo voci personalizzate o WinRE.".into(),
        );
    } else {
        lines.push(
            "Ripristino la firma iniziale del BCD. Le voci originali restano identiche.".into(),
        );
    }
    if j.encrypted {
        lines.push("BitLocker chiuso. Procedi solo con la chiave di recupero disponibile.".into())
    }
    lines.push("Copia e registro KA-BCD8 sullo stesso volume. B per il recupero.".into());
    lines.push("Riavvia dal dispositivo controllato. Nessuna modifica al firmware.".into());
    Ok(hosts::Plan {
        #[cfg(any(test, feature = "rescue-windows-offline-lab"))]
        journal_ref: None,
        lines,
        apply: (!undo).then(|| token.clone()),
        undo: undo.then_some(token),
    })
}

#[cfg(any(test, feature = "rescue-windows-offline-lab"))]
mod writer {
    use super::super::boot::writer::{fresh, syncdir};
    use super::*;
    use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt};
    const IO: &str = "Operazione BCD incompleta. Conserva KA-BCD8 e controlla il recupero con B.";
    impl Job {
        fn prepare(&self) -> Result<()> {
            // Publish only a fully sealed directory. Interrupted preparation
            // leaves the BCD untouched, and preserves earlier partial copies.
            let stage = (0..4)
                .map(|i| self.dir.join(format!("KA-B8T{i}")))
                .find(|p| absent(p) == Ok(true))
                .ok_or(CONFLICT)?;
            std::fs::create_dir(&stage).map_err(|_| IO)?;
            syncdir(&self.dir)?;
            fresh(&stage.join("PLAN.TXT"), self.plan.as_bytes())?;
            fresh(&stage.join("BEFORE.BIN"), &self.before)?;
            fresh(&stage.join("AFTER.BIN"), &self.after)?;
            fresh(&stage.join("READY.BIN"), &self.after)?;
            fresh(&stage.join("LOG.TXT"), &[])?;
            syncdir(&stage)?;
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                &stage,
                rustix::fs::CWD,
                &self.store,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(|_| IO)?;
            syncdir(&self.dir)?;
            require(self.state()?.0 == Phase::Ready, CONFLICT)
        }
        fn log(&self, byte: u8) -> Result<()> {
            let (_, _, mut log) = self.state()?;
            require(log.len() < 128, CONFLICT)?;
            let p = self.store.join("LOG.TXT");
            let mut fd = OpenOptions::new()
                .append(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&p)
                .map_err(|_| IO)?;
            fd.write_all(&[byte])
                .and_then(|_| fd.sync_all())
                .map_err(|_| IO)?;
            log.push(byte);
            require(regular(&p, 128)? == log, CONFLICT)
        }
        fn move_one(&self, from: &Path, to: &Path, want: &[u8]) -> Result<()> {
            require(absent(to)? && regular(from, LIMIT)? == want, CONFLICT)?;
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                from,
                rustix::fs::CWD,
                to,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(|_| IO)?;
            syncdir(&self.dir)?;
            syncdir(&self.store)?;
            require(absent(from)? && regular(to, LIMIT)? == want, CONFLICT)
        }
        fn transition(&self, undo: bool) -> Result<()> {
            let active = self.dir.join("BCD");
            let held = self.store.join("HELD.BIN");
            let ready = self.store.join("READY.BIN");
            let (phase, position, _) = self.state()?;
            require(matches!(phase, Phase::Applying | Phase::Undoing), CONFLICT)?;
            if undo {
                if position == Files::After {
                    self.move_one(&active, &ready, &self.after)?;
                }
                if self.files()? == Files::Between {
                    self.move_one(&held, &active, &self.before)?;
                }
            } else {
                if position == Files::Before && !self.before.is_empty() {
                    self.move_one(&active, &held, &self.before)?;
                }
                if self.files()? != Files::After {
                    self.move_one(&ready, &active, &self.after)?;
                }
            }
            require(
                self.state()?.1 == if undo { Files::Before } else { Files::After },
                CONFLICT,
            )
        }
        pub(super) fn write(&self, token: &str, undo: bool) -> Result<()> {
            require(self.token(undo)? == token, CONFLICT)?;
            let phase = self.state()?.0;
            if phase == Phase::New {
                self.prepare()?
            }
            if !undo {
                self.log(b'A')?
            } else if phase == Phase::Installed {
                self.log(b'U')?
            }
            let pending = self.state()?.0;
            if let Err(e) = self.transition(undo) {
                // Revert only a change made here with a fully identified state.
                // Never finish a prior interrupted repair when undoing it.
                if matches!(phase, Phase::New | Phase::Ready | Phase::Installed)
                    && self.state().is_ok_and(|s| s.0 == pending)
                {
                    self.transition(!undo)?;
                    self.log(if undo { b'V' } else { b'R' })?;
                }
                return Err(e);
            }
            self.log(if undo { b'R' } else { b'V' })?;
            require(
                self.state()?.0 == if undo { Phase::Ready } else { Phase::Installed },
                CONFLICT,
            )
        }
    }
}
#[cfg(feature = "rescue-windows-offline-lab")]
pub(super) fn change(t: &Selected, token: &str, undo: bool) -> Result<Report> {
    require(super::super::is_esp(t.part), INELIGIBLE)?;
    let expected = super::with_volume(t, false, |root| {
        let j = Job::gather(root, t)?;
        require(j.token(undo)? == token, CONFLICT)?;
        Ok(j.plan)
    })?;
    super::with_volume(t, true, |root| Job::gather(root, t)?.write(token, undo))?;
    super::with_volume(t, false, |root| {
        let j = Job::gather(root, t)?;
        require(
            j.plan == expected
                && j.state()?.0 == if undo { Phase::Ready } else { Phase::Installed },
            CONFLICT,
        )
    })?;
    mark(if undo {
        "KERNAID_BCD_UNDO_OK"
    } else {
        "KERNAID_BCD_APPLY_OK"
    });
    mark(if undo {
        "KERNAID_BOOT_UNDO_OK"
    } else {
        "KERNAID_BOOT_APPLY_OK"
    });
    let msg = if undo {
        "BCD riportato allo stato precedente. Windows potrebbe non avviarsi."
    } else {
        "BCD ricostruito e riletto. Verifica l’avvio di Windows o dell’ambiente di ripristino."
    };
    Ok(Report {
        bcd: true,
        summary: Some(msg.into()),
        lines: vec![
            msg.into(),
            "EFI/Microsoft/Boot/BCD".into(),
            "Backup sullo stesso volume in KA-BCD8. Nessuna modifica al firmware.".into(),
        ],
        ..Report::default()
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn both_efi_writers_reject_active_partial_and_invalid_peer_journals() {
        let root = tempfile::tempdir().unwrap();
        for peer in ["KA-RC7", "KA-BCD8"] {
            let dir = root.path().join(peer);
            check_peer(root.path(), peer).unwrap();
            fs::create_dir(&dir).unwrap();
            assert!(check_peer(root.path(), peer).is_err());
            for log in ["A", "AV", "AVU", "AVUV", "AVURA", "R", "ERR", "AUR"] {
                fs::write(dir.join("LOG.TXT"), log).unwrap();
                assert!(check_peer(root.path(), peer).is_err(), "{peer} {log}");
            }
            for log in ["", "AR", "AVUR", "AVUVUR", "ARAVUR"] {
                fs::write(dir.join("LOG.TXT"), log).unwrap();
                check_peer(root.path(), peer).unwrap();
            }
        }
    }
    fn seed(missing: bool) -> (tempfile::TempDir, Job) {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().to_path_buf();
        let after = hive::build([1; 16], [2; 16], [3; 16]).unwrap();
        let mut before = vec![];
        if !missing {
            before = after.clone();
            before[..4].copy_from_slice(b"bad!");
            fs::write(base.join("BCD"), &before).unwrap();
        }
        let j = Job {
            store: base.join("KA-BCD8"),
            dir: base,
            before,
            after,
            plan: "pinned".into(),
            target: "test".into(),
            encrypted: false,
        };
        (dir, j)
    }
    #[test]
    fn interrupted_last_undo_and_abandoned_staging() {
        let (_d, j) = seed(true);
        fs::create_dir(j.dir.join("KA-B8T0")).unwrap();
        j.write(&j.token(false).unwrap(), false).unwrap();
        assert!(j.dir.join("KA-B8T0").is_dir());
        let mut history = b"AVUR".repeat(31);
        history.extend_from_slice(b"AVU");
        fs::write(j.store.join("LOG.TXT"), history).unwrap();
        j.write(&j.token(true).unwrap(), true).unwrap();
        assert_eq!(j.state().unwrap().0, Phase::Ready);
        assert!(j.token(false).is_err());
    }
    #[test]
    fn both_cases_and_single_use() {
        for missing in [true, false] {
            let (_d, j) = seed(missing);
            let approval = j.token(false).unwrap();
            j.write(&approval, false).unwrap();
            assert!(j.write(&approval, false).is_err());
            assert_eq!(j.state().unwrap().0, Phase::Installed);
            assert_eq!(fs::read(j.dir.join("BCD")).unwrap(), j.after);
            j.write(&j.token(true).unwrap(), true).unwrap();
            assert_eq!(
                j.state().unwrap(),
                (Phase::Ready, Files::Before, b"AVUR".to_vec())
            );
            assert!(j.write(&approval, false).is_err());
        }
    }
    #[test]
    fn foreign_state_or_backup_blocks_undo() {
        for path in [
            "BCD",
            "KA-BCD8/BEFORE.BIN",
            "KA-BCD8/PLAN.TXT",
            "KA-BCD8/AFTER.BIN",
        ] {
            let (_d, j) = seed(false);
            j.write(&j.token(false).unwrap(), false).unwrap();
            let token = j.token(true).unwrap();
            fs::write(j.dir.join(path), b"foreign").unwrap();
            assert!(j.write(&token, true).is_err());
            assert_eq!(fs::read(j.dir.join(path)).unwrap(), b"foreign");
        }
    }
    #[test]
    fn undo_across_every_rename_boundary() {
        for phase in ["A", "AVU"] {
            for step in [0, 1, 2] {
                let (_d, j) = seed(false);
                j.write(&j.token(false).unwrap(), false).unwrap();
                fs::write(j.store.join("LOG.TXT"), phase).unwrap();
                if step < 2 {
                    fs::rename(j.dir.join("BCD"), j.store.join("READY.BIN")).unwrap();
                }
                if step < 1 {
                    fs::rename(j.store.join("HELD.BIN"), j.dir.join("BCD")).unwrap();
                }
                j.write(&j.token(true).unwrap(), true).unwrap();
                assert_eq!(j.state().unwrap().0, Phase::Ready);
                assert_eq!(fs::read(j.dir.join("BCD")).unwrap(), j.before);
            }
        }
    }
}
