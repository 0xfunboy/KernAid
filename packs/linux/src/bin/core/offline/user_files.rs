//! Metadata only, bounded to fixed personal folders on a single read-only mount.
//! Neither a filename nor a profile name is retained, logged or sent to chat.
use super::{Progress, Result, mark, notify};
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags};
use std::{
    fs::File,
    path::Path,
    time::{Duration, Instant},
};

pub(super) const TYPES: [(&str, &[&str], &[&str]); 7] = [
    ("PDF", &["pdf"], &["pdf"]),
    (
        "Foto",
        &["foto", "fotografie", "immagini", "immagine"],
        &[
            "jpg", "jpeg", "png", "heic", "heif", "webp", "bmp", "gif", "tif", "tiff", "dng",
            "cr2", "nef", "arw",
        ],
    ),
    (
        "Video",
        &["video", "filmati", "filmato"],
        &["mp4", "mov", "avi", "mkv", "webm", "m4v", "mts", "3gp"],
    ),
    (
        "Documenti",
        &["documenti", "office", "word", "excel", "testi"],
        &[
            "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "txt", "csv",
        ],
    ),
    (
        "Audio",
        &["audio", "musica", "canzoni"],
        &["mp3", "wav", "aac", "flac", "m4a", "ogg", "wma"],
    ),
    (
        "Archivi",
        &["archivi", "archivio"],
        &["zip", "rar", "7z", "tar", "gz"],
    ),
    (
        "Posta locale",
        &["posta", "mail", "email"],
        &["pst", "mbox", "eml", "msg"],
    ),
];
pub(super) const FOLDERS: &[&str] = &[
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "music",
    "videos",
];
pub(super) const MAX_ENTRIES: u32 = 150_000;
pub(super) const MAX_DEPTH: usize = 24;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DataScope {
    mask: u8,
    pub protect: bool,
}

impl DataScope {
    pub(crate) fn request(words: &[&str]) -> Option<Self> {
        let any = |set: &[&str]| words.iter().any(|w| set.contains(w));
        let mut mask = 0;
        for (index, (_, aliases, ext)) in TYPES.iter().enumerate() {
            if any(aliases) || any(ext) {
                mask |= 1 << index;
            }
        }
        let count = any(&[
            "conta",
            "quanti",
            "quante",
            "quanto",
            "inventario",
            "stima",
            "elenca",
            "trova",
            "dimensione",
            "spazio",
        ]);
        let copy = any(&[
            "salva",
            "salvare",
            "salvami",
            "salvate",
            "salvatemi",
            "salvataggio",
            "copia",
            "copiami",
            "copiate",
            "copiatemi",
            "copiare",
            "esporta",
            "proteggi",
            "conserva",
        ]) || words.windows(2).any(|p| p == ["al", "sicuro"])
            || any(&["backup"])
                && (mask != 0
                    || any(&["fai", "esegui", "crea", "effettua", "prima"])
                    || !any(&[
                        "annulla",
                        "ripristina",
                        "ripristino",
                        "verifica",
                        "controlla",
                        "rollback",
                    ]));
        if !(copy || count && mask != 0) {
            return None;
        }
        // A symptom such as "Windows non parte" is not a request to
        // exclude files. Unknown filters never authorize broader collection.
        let excluded = words.iter().enumerate().any(|(i, w)| {
            *w == "non"
                && !matches!(
                    words.get(i + 1).copied(),
                    Some("parte" | "funziona" | "va" | "risponde" | "stampa")
                )
                && !(words.get(i + 1) == Some(&"si") && words.get(i + 2) == Some(&"avvia"))
        });
        // A copy may include all profiles, so accept only explicit whole
        // categories. Unknown names, paths, dates and narrower formats
        // must never turn into an export of the broader group.
        let broad_copy = copy && words.iter().any(|w| !matches!(*w,
            "salva" | "salvare" | "salvami" | "salvate" | "salvatemi" | "salvataggio"
            | "copia" | "copiami" | "copiate" | "copiatemi" | "copiare" | "esporta"
            | "proteggi" | "conserva" | "metti" | "al" | "sicuro"
            | "backup" | "fai" | "esegui" | "crea" | "effettua"
            | "pdf" | "foto" | "fotografie" | "immagini" | "video" | "filmati"
            | "documenti" | "audio" | "archivi" | "posta" | "locale" | "mail" | "email"
            | "un" | "una" | "i" | "le" | "la" | "gli" | "il" | "l" | "dei"
            | "delle" | "degli" | "della" | "e" | "tutti" | "tutte" | "solo"
            | "su" | "sulla" | "chiavetta" | "usb" | "kernaiddata" | "prima"
            | "poi" | "ripristina" | "ripara" | "windows" | "non" | "parte"
            | "funziona" | "va" | "risponde" | "si" | "avvia" | "rete" | "update"
        ));
        if excluded
            || broad_copy
            || any(&[
                "escludi",
                "tranne",
                "eccetto",
                "app",
                "applicazione",
                "applicazioni",
                "programma",
                "programmi",
                "gestionale",
            ])
        {
            mask = 0;
        }
        Some(Self {
            mask,
            protect: copy,
        })
    }

    pub(super) fn includes(self, index: usize) -> bool {
        self.mask & (1 << index) != 0
    }

    pub(crate) fn description(self) -> String {
        if self.mask == 0 {
            return "Selezione non riconosciuta. Nessun conteggio automatico.".into();
        }
        TYPES
            .iter()
            .enumerate()
            .filter(|(i, _)| self.includes(*i))
            .map(|(_, item)| item.0)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Inventory {
    pub scope: DataScope,
    groups: [(u32, u64); TYPES.len()],
    excluded: u32,
    errors: u32,
    limited: bool,
    folders: u32,
}

impl Inventory {
    pub(crate) fn ready_for_export(&self, scope: DataScope) -> bool {
        self.scope == scope
            && scope.protect
            && !self.incomplete()
            && self.groups.iter().any(|(count, _)| *count > 0)
    }
    pub(crate) fn incomplete(&self) -> bool {
        self.limited || self.errors > 0 || self.folders == 0
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        let mut out = vec!["Solo inventario. Nessun file copiato o verificato.".into()];
        if self.scope.mask == 0 {
            if self.scope.protect {
                out.push("Copia bloccata. Non posso applicare filtri per nome, percorso, periodo o formato specifico. Per tutti i profili chiedi, ad esempio, «Salva PDF e foto».".into());
            }
            out.push("Richiedi una stima per PDF, foto, video, documenti, audio, archivi o posta locale.".into());
            out.push(
                "Le applicazioni richiedono un’esportazione specifica e una prova di ripristino."
                    .into(),
            );
            return out;
        }
        for (i, (files, bytes)) in self.groups.iter().enumerate() {
            if self.scope.includes(i) {
                out.push(format!(
                    "{} · {files} file · {bytes} byte ({:.1} MiB)",
                    TYPES[i].0,
                    *bytes as f64 / 1048576.0
                ));
            }
        }
        if self.incomplete() {
            out.push(
                "Conteggio incompleto. Percorsi non disponibili o limite di lettura raggiunto."
                    .into(),
            );
        }
        out.push(format!(
            "Voci o cartelle escluse · {}   Errori · {}",
            self.excluded, self.errors
        ));
        out.push("Stima per estensione nelle cartelle standard dei profili locali. Sono esclusi AppData, cartelle cloud dedicate e collegamenti.".into());
        out.push("La dimensione logica non garantisce che i contenuti siano disponibili. Verifica una copia su un altro supporto.".into());
        out
    }
}

struct Walk<'a> {
    total: u32,
    start: Instant,
    tx: &'a Progress,
    result: Inventory,
}

fn flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

impl Walk<'_> {
    fn visit(&mut self, folder: &File, depth: usize) -> Result<()> {
        let Some((mut entries, base)) = Dir::read_from(folder).ok().zip(fs::fstat(folder).ok())
        else {
            self.result.errors += 1;
            return Ok(());
        };
        while let Some(entry) = entries.read() {
            if self.result.limited {
                break;
            }
            if self.total >= MAX_ENTRIES || self.start.elapsed() >= Duration::from_secs(45) {
                self.result.limited = true;
                break;
            }
            self.total += 1;
            if self.total & 511 == 0 {
                notify(
                    self.tx,
                    format!("Stima locale · {} voci esaminate", self.total),
                )?;
            }
            let Ok(entry) = entry else {
                self.result.errors += 1;
                break;
            };
            let name = entry.file_name();
            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                continue;
            }
            let Ok(text) = name.to_str() else {
                self.result.excluded += 1;
                continue;
            };
            let lower = text.to_ascii_lowercase();
            if lower.starts_with('.')
                || lower.contains(['\\', ':', '/'])
                || lower.chars().any(char::is_control)
                || (depth == 0
                    && matches!(
                        lower.as_str(),
                        "default" | "default user" | "all users" | "defaultuser0"
                    ))
                || (depth == 1 && !FOLDERS.contains(&lower.as_str()))
            {
                self.result.excluded += 1;
                continue;
            }
            let Ok(stat) = fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW) else {
                self.result.errors += 1;
                continue;
            };
            let kind = FileType::from_raw_mode(stat.st_mode);
            if stat.st_dev != base.st_dev || stat.st_ino == base.st_ino {
                self.result.excluded += 1;
            } else if kind.is_dir() {
                if depth >= MAX_DEPTH {
                    self.result.errors += 1;
                    continue;
                }
                let Ok(child) = fs::openat(folder, name, flags(), Mode::empty()) else {
                    self.result.errors += 1;
                    continue;
                };
                if !fs::fstat(&child)
                    .is_ok_and(|s| s.st_dev == base.st_dev && s.st_ino == stat.st_ino)
                {
                    self.result.errors += 1;
                    continue;
                }
                if depth == 1 {
                    self.result.folders += 1;
                }
                self.visit(&File::from(child), depth + 1)?;
            } else if depth >= 2 && kind.is_file() && stat.st_nlink == 1 && stat.st_size >= 0 {
                let Some((_, ext)) = lower.rsplit_once('.') else {
                    continue;
                };
                if let Some(i) = TYPES
                    .iter()
                    .position(|t| t.2.contains(&ext))
                    .filter(|&idx| self.result.scope.includes(idx))
                {
                    let (n, bytes) = &mut self.result.groups[i];
                    if let Some(sum) = bytes.checked_add(stat.st_size as u64) {
                        *n += 1;
                        *bytes = sum;
                    } else {
                        self.result.errors += 1;
                    }
                }
            } else {
                self.result.excluded += 1;
            }
        }
        Ok(())
    }
}

pub(super) fn count(root: &Path, scope: DataScope, tx: &Progress) -> Result<Inventory> {
    const UNAVAILABLE: &str =
        "Profili Windows non accessibili su questo volume. Nessuna copia eseguita.";
    notify(tx, "Inventario locale dei profili Windows…")?;
    let mut walk = Walk {
        total: 0,
        start: Instant::now(),
        tx,
        result: Inventory {
            scope,
            ..Inventory::default()
        },
    };
    if scope.mask != 0 {
        let base = fs::open(root, flags(), Mode::empty()).map_err(|_| UNAVAILABLE)?;
        let users = fs::openat(&base, "Users", flags(), Mode::empty()).map_err(|_| UNAVAILABLE)?;
        if fs::fstat(&base).map_err(|_| UNAVAILABLE)?.st_dev
            != fs::fstat(&users).map_err(|_| UNAVAILABLE)?.st_dev
        {
            return Err(UNAVAILABLE.into());
        }
        walk.visit(&File::from(users), 0)?;
    }
    let result = walk.result;
    mark(&format!(
        "KERNAID_INVENTORY_DONE files={} excluded={} partial={}",
        result.groups.iter().map(|(n, _)| *n).sum::<u32>(),
        result.excluded,
        u8::from(result.incomplete())
    ));
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs as disk, os::unix::fs::symlink, sync::mpsc};

    #[test]
    fn copy_request_keeps_hold_even_for_unsupported_or_excluded_data() {
        let plain = DataScope::request(&["conta", "i", "pdf", "e", "le", "foto"]).unwrap();
        assert_eq!(plain.description(), "PDF, Foto");
        assert!(!plain.protect);
        for request in [
            &["windows", "non", "parte", "salvatemi", "i", "pdf"][..],
            &[
                "prima",
                "fai",
                "un",
                "backup",
                "dei",
                "pdf",
                "poi",
                "ripristina",
                "windows",
            ],
        ] {
            let scope = DataScope::request(request).unwrap();
            assert!(scope.protect && scope.description() == "PDF");
        }
        for request in [
            &["salva", "applicazione"][..],
            &["salva", "tutto", "tranne", "foto"],
            &["non", "salvare", "le", "foto"],
            &["backup", "gestionale"],
            &["salva", "i", "pdf", "senza", "le", "foto"],
            &["salva", "solo", "i", "jpg", "di", "mario"],
            &["salva", "solo", "i", "pdf", "del", "desktop"],
            &["annulla", "backup", "pdf"],
            &["salva", "jpg"],
            &["esporta", "i", "pdf", "2024"],
        ] {
            let scope = DataScope::request(request).unwrap();
            assert!(scope.protect && scope.mask == 0);
        }
        assert!(DataScope::request(&["ripristina", "backup", "spooler"]).is_none());
    }

    #[test]
    fn fixed_scope_excludes_links_and_other_profile_directories() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let profile = root.join("Users/Synthetic");
        for (path, bytes) in [
            ("Documents/sub/private.PDF", 7),
            ("Pictures/private.JPEG", 10),
            ("Downloads/other.zip", 12),
            ("AppData/data.pdf", 16),
            ("OneDrive/photo.png", 16),
        ] {
            let file = profile.join(path);
            disk::create_dir_all(file.parent().unwrap()).unwrap();
            disk::write(file, vec![42u8; bytes]).unwrap();
        }
        disk::write(root.join("other.pdf"), b"outside").unwrap();
        symlink(root.join("other.pdf"), profile.join("Pictures/link.pdf")).unwrap();
        symlink(root, profile.join("Pictures/directory")).unwrap();
        disk::hard_link(root.join("other.pdf"), profile.join("Downloads/extra.pdf")).unwrap();
        let scope = DataScope::request(&["salva", "pdf", "foto"]).unwrap();
        let (tx, _rx) = mpsc::channel();
        let found = count(root, scope, &tx).unwrap();
        assert_eq!(found.groups[0], (1, 7));
        assert_eq!(found.groups[1], (1, 10));
        assert!(found.groups[2..].iter().all(|p| *p == (0, 0)));
        assert!(found.excluded >= 5 && !found.incomplete());
        let lines = found.lines().join("\n");
        assert!(!lines.contains("private") && !lines.contains("Synthetic"));
        assert!(lines.contains("Nessun file copiato"));
        assert_eq!(disk::read(root.join("other.pdf")).unwrap(), b"outside");
    }

    #[test]
    fn users_root_and_cancellation_must_be_verified() {
        let temp = tempfile::tempdir().unwrap();
        let scope = DataScope::request(&["conta", "pdf"]).unwrap();
        let (tx, rx) = mpsc::channel();
        assert!(count(temp.path(), scope, &tx).is_err());
        symlink(temp.path(), temp.path().join("Users")).unwrap();
        assert!(count(temp.path(), scope, &tx).is_err());
        drop(rx);
        assert!(count(temp.path(), DataScope::default(), &tx).is_err());
    }
}
