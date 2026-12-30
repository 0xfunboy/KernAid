//! Windows offline quarantine. Operates on one confirmed, ordinary file at a time.
//! Only the scanner sees native paths. The UI shows the exact local plan.
//! NTFS hard links retain ACLs and streams. A link never replaces an existing name.
use super::*;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;

const BAD: &str = "File, collegamento o volume non sicuro. Conserva i dati ed esamina la copia.";
const DRIFT: &str =
    "File o quarantena cambiati. Non sovrascrivo uno stato diverso. Controlla il volume.";
const RECHECK: &str =
    "Isolamento non concluso. Conserva la cartella di quarantena. Con U verifica il recupero.";
const PREFIX: &str = "KA-QUARANTINE-";
const MAX: u64 = 64 << 20;
const LIMIT: usize = 256;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: String,
    volume: String,
    profile: String,
    name: String,
    bytes: u64,
    sha256: String,
    signature: String,
    daily: u32,
    nonce: String,
}

pub(super) struct Plan {
    rec: Record,
    undo: bool,
    scanned: u32,
}

fn safe_component(s: &str) -> bool {
    let stem = s
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    !stem.is_empty()
        && !s.starts_with(' ')
        && !s.ends_with([' ', '.'])
        && s.len() <= 118
        && !matches!(
            stem.as_str(),
            "CON" | "PRN" | "NUL" | "AUX" | "DEFAULT" | "PUBLIC" | "ALL USERS" | "DEFAULT USER"
        )
        && !(stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit())
        && s.chars()
            .all(|c| c.is_alphanumeric() || " ._()-".contains(c))
}
fn eligible(signature: &str) -> bool {
    !signature.is_empty()
        && signature.len() <= 90
        && signature
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        && !["heuristics.", "pua.", "encrypted.", "limits."]
            .iter()
            .any(|p| signature.to_ascii_lowercase().starts_with(p))
}
fn dir(path: &Path, dev: u64) -> Result<()> {
    require(
        fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && m.dev() == dev),
        BAD,
    )
}
fn missing(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        _ => Err(BAD.into()),
    }
}
fn checked(path: &Path, dev: u64, cap: u64) -> Result<(File, fs::Metadata)> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| BAD)?;
    let m = f.metadata().map_err(|_| BAD)?;
    require(
        m.is_file() && m.dev() == dev && (1..=cap).contains(&m.len()),
        BAD,
    )?;
    Ok((f, m))
}
fn digest(path: &Path, dev: u64) -> Result<(String, fs::Metadata)> {
    let (f, m) = checked(path, dev, MAX)?;
    let mut sha = Sha256::new();
    let n = std::io::copy(&mut f.take(MAX + 1), &mut sha).map_err(|_| BAD)?;
    require(n == m.len(), BAD)?;
    Ok((format!("{:x}", sha.finalize()), m))
}
fn sync(p: &Path) -> Result<()> {
    File::open(p)
        .and_then(|f| f.sync_all())
        .map_err(|_| RECHECK.into())
}
fn fresh(p: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)
        .map_err(|_| RECHECK.into())
}
fn root_dev(root: &Path) -> Result<u64> {
    Ok(fs::symlink_metadata(root).map_err(|_| BAD)?.dev())
}
fn downloads(root: &Path, profile: &str) -> Result<PathBuf> {
    require(safe_component(profile), BAD)?;
    let dev = root_dev(root)?;
    let mut p = root.to_owned();
    for d in ["Users", profile, "Downloads"] {
        p.push(d);
        dir(&p, dev)?;
    }
    Ok(p)
}
fn scan_files(root: &Path) -> Result<Vec<PathBuf>> {
    let dev = root_dev(root)?;
    dir(&root.join("Users"), dev)?;
    let mut paths = Vec::new();
    let mut entries = 0;
    for (i, u) in fs::read_dir(root.join("Users"))
        .map_err(|_| BAD)?
        .enumerate()
    {
        require(i < 128, BAD)?;
        let u = u.map_err(|_| BAD)?;
        let Some(profile) = u.file_name().to_str().map(String::from) else {
            continue;
        };
        if !safe_component(&profile)
            || !u.file_type().is_ok_and(|t| t.is_dir())
            || missing(&u.path().join("Downloads"))?
        {
            continue;
        }
        let folder = downloads(root, &profile)?;
        for entry in fs::read_dir(folder).map_err(|_| BAD)? {
            entries += 1;
            require(
                entries <= 4096,
                "Troppe voci in Download. Usa la scansione completa.",
            )?;
            let entry = entry.map_err(|_| BAD)?;
            let path = entry.path();
            let m = fs::symlink_metadata(&path).map_err(|_| BAD)?;
            if m.dev() == dev
                && m.is_file()
                && m.nlink() == 1
                && (1..=MAX).contains(&m.len())
                && entry.file_name().to_str().is_some_and(safe_component)
            {
                paths.push(path);
                require(
                    paths.len() <= LIMIT,
                    "Oltre 256 file idonei in Download. Usa la scansione completa.",
                )?;
            }
        }
    }
    require(
        !paths.is_empty(),
        "Nessun file idoneo in Download. Prova la scansione completa.",
    )?;
    paths.sort();
    Ok(paths)
}

// Match against the bounded list supplied to ClamAV. A line of output is
// never interpreted as an arbitrary path or a command.
fn detection(paths: &[PathBuf], obs: &av::Observation) -> Result<(PathBuf, String)> {
    require(
        obs.errors == 0 && obs.files > 0 && obs.files as usize == paths.len(),
        "Scansione non completa. Nessun isolamento.",
    )?;
    require(
        obs.infected != 0,
        "Nessun rilevamento nei file idonei di Download. Il controllo non copre il resto del volume.",
    )?;
    require(
        obs.infected == 1,
        "Più segnalazioni. Non isolo file in blocco. Esamina il rapporto completo.",
    )?;
    let tail = std::str::from_utf8(&obs.tail).map_err(|_| BAD)?;
    let (head, _) = tail.rsplit_once(av::SUMMARY).ok_or(BAD)?;
    let mut results = head.lines().filter_map(|line| line.strip_suffix(" FOUND"));
    let (path, signature) = results
        .next()
        .and_then(|s| s.rsplit_once(": "))
        .ok_or(BAD)?;
    require(
        results.next().is_none() && eligible(signature),
        "Avviso non classificabile con certezza. Nessun isolamento automatico.",
    )?;
    let selected = paths.iter().find(|p| p.to_str() == Some(path)).ok_or(BAD)?;
    Ok((selected.clone(), signature.to_owned()))
}

impl Plan {
    fn encoded(&self) -> Vec<u8> {
        serde_json::to_vec(&self.rec).unwrap_or_default()
    }
    fn folder(&self, root: &Path) -> PathBuf {
        root.join(format!("{PREFIX}{}", self.rec.nonce))
    }
    fn source(&self, root: &Path) -> Result<PathBuf> {
        require(safe_component(&self.rec.name), BAD)?;
        Ok(downloads(root, &self.rec.profile)?.join(&self.rec.name))
    }
    pub(super) fn token(&self) -> String {
        let mut h = Sha256::new();
        h.update([u8::from(self.undo)]);
        h.update(self.encoded());
        format!("{:x}", h.finalize())
    }
    pub(super) fn lines(&self) -> Vec<String> {
        vec![
        format!("Users / {} / Downloads / {}",self.rec.profile,self.rec.name),
        format!("ClamAV · {} · {} byte · {} file analizzati",self.rec.signature,self.rec.bytes,self.scanned),
        format!("SHA-256 · {}",self.rec.sha256),
        format!("Cartella sullo stesso volume · {PREFIX}{}",self.rec.nonce),
        if self.undo {"Ripristino nel percorso originale senza sovrascrivere. Il file è ancora sospetto. Non aprirlo.".into()}
        else {"S conferma la rimozione del solo nome indicato da Download dopo backup e verifica. U verifica il recupero con la stessa rilevazione.".into()},
        "I file .KAQ rimangono in chiaro sul disco. Non aprirli. Controllo limitato ai file diretti idonei di Download fino a 64 MiB.".into()]
    }
    fn matched(&self, path: &Path, dev: u64) -> Result<fs::Metadata> {
        let (sha, m) = digest(path, dev)?;
        require(sha == self.rec.sha256 && m.len() == self.rec.bytes, DRIFT)?;
        Ok(m)
    }
    fn store(&self, root: &Path) -> Result<PathBuf> {
        let dev = root_dev(root)?;
        let folder = self.folder(root);
        dir(&folder, dev)?;
        let (mut f, m) = checked(&folder.join("PLAN.JSON"), dev, 4096)?;
        let mut record = Vec::new();
        (&mut f)
            .take(4097)
            .read_to_end(&mut record)
            .map_err(|_| BAD)?;
        require(m.nlink() == 1 && self.encoded() == record, DRIFT)?;
        require(
            self.matched(&folder.join("BACKUP.KAQ"), dev)?.nlink() == 1,
            DRIFT,
        )?;
        Ok(folder)
    }
    fn names(&self, root: &Path) -> Result<(PathBuf, PathBuf)> {
        let file = self.source(root)?;
        let item = self.store(root)?.join("ITEM.KAQ");
        Ok(if self.undo {
            (item, file)
        } else {
            (file, item)
        })
    }
    pub(super) fn stage(&self, root: &Path) -> Result<()> {
        let dev = root_dev(root)?;
        let file = self.source(root)?;
        if !self.undo {
            require(self.matched(&file, dev)?.nlink() == 1, DRIFT)?;
            let folder = self.folder(root);
            fs::create_dir(&folder).map_err(|_| RECHECK)?;
            let mut manifest = fresh(&folder.join("PLAN.JSON"))?;
            manifest
                .write_all(&self.encoded())
                .and_then(|_| manifest.sync_all())
                .map_err(|_| RECHECK)?;
            let mut backup = fresh(&folder.join("BACKUP.KAQ"))?;
            let (src, _) = checked(&file, dev, MAX)?;
            require(
                std::io::copy(&mut src.take(MAX + 1), &mut backup).map_err(|_| RECHECK)?
                    == self.rec.bytes,
                RECHECK,
            )?;
            backup.sync_all().map_err(|_| RECHECK)?;
            drop(backup);
            sync(&folder)?;
            sync(root)?;
        }
        let (from, to) = self.names(root)?;
        let m = self.matched(&from, dev)?;
        if missing(&to)? {
            require(m.nlink() == 1, DRIFT)?;
            fs::hard_link(&from, &to).map_err(|_| RECHECK)?;
            sync(to.parent().ok_or(BAD)?)?;
        }
        self.staged(root)
    }
    pub(super) fn staged(&self, root: &Path) -> Result<()> {
        let dev = root_dev(root)?;
        let (a, b) = self.names(root)?;
        let original = self.matched(&a, dev)?;
        let alias = self.matched(&b, dev)?;
        require(
            original.nlink() == 2 && alias.nlink() == 2 && original.ino() == alias.ino(),
            DRIFT,
        )
    }
    pub(super) fn apply(&self, root: &Path) -> Result<()> {
        self.staged(root)?;
        let (from, to) = self.names(root)?;
        let dir = from.parent().ok_or(BAD)?;
        fs::remove_file(&from).map_err(|_| RECHECK)?;
        if sync(dir).and_then(|_| self.verify(root)).is_err() {
            // Only undo a removed link if ownership and the content still match.
            if missing(&from)? && self.matched(&to, root_dev(root)?)?.nlink() == 1 {
                fs::hard_link(&to, &from).map_err(|_| RECHECK)?;
                sync(dir)?;
                self.staged(root)?;
            }
            return Err(RECHECK.into());
        }
        Ok(())
    }
    pub(super) fn verify(&self, root: &Path) -> Result<()> {
        let (from, to) = self.names(root)?;
        require(
            missing(&from)? && self.matched(&to, root_dev(root)?)?.nlink() == 1,
            DRIFT,
        )
    }
}

fn active_item(root: &Path) -> Result<(Option<PathBuf>, usize)> {
    let mut found = None;
    let mut count = 0;
    for (i, e) in fs::read_dir(root).map_err(|_| BAD)?.enumerate() {
        require(i < 4096, BAD)?;
        let e = e.map_err(|_| BAD)?;
        let name = e.file_name();
        let Some(suffix) = name.to_str().and_then(|s| s.strip_prefix(PREFIX)) else {
            continue;
        };
        require(
            suffix.len() == 16 && suffix.bytes().all(|c| c.is_ascii_hexdigit()),
            BAD,
        )?;
        dir(&e.path(), root_dev(root)?)?;
        count += 1;
        if !missing(&e.path().join("ITEM.KAQ"))? {
            require(
                found.is_none(),
                "Più quarantene attive. Nessun recupero automatico.",
            )?;
            found = Some(e.path());
        }
    }
    Ok((found, count))
}

fn folder_id(volume: &str, profile: &str, name: &str, sha256: &str, count: usize) -> String {
    format!(
        "{:X}",
        Sha256::digest(format!("KA.Q1|{volume}|{profile}|{name}|{sha256}|{count}"))
    )[..16]
        .to_owned()
}

pub(super) fn plan(root: &Path, volume: &str, undo: bool, tx: &Progress) -> Result<Plan> {
    windows(root)?;
    let dev = root_dev(root)?;
    let (active, count) = active_item(root)?;
    if undo {
        let folder = active.ok_or("Nessun ITEM.KAQ attivo. Se manca il file, conserva la copia BACKUP.KAQ per il recupero assistito.")?;
        let (file, _) = checked(&folder.join("PLAN.JSON"), dev, 4096)?;
        let rec: Record = serde_json::from_reader(file.take(4097)).map_err(|_| BAD)?;
        require(
            rec.schema == "KernAid.Quarantine.v1"
                && rec.volume == volume
                && eligible(&rec.signature)
                && rec.nonce
                    == folder_id(
                        volume,
                        &rec.profile,
                        &rec.name,
                        &rec.sha256,
                        count.checked_sub(1).ok_or(DRIFT)?,
                    ),
            DRIFT,
        )?;
        let plan = Plan {
            rec,
            undo,
            scanned: 1,
        };
        require(plan.folder(root) == folder, DRIFT)?;
        let (item, dest) = plan.names(root)?;
        if missing(&dest)? {
            require(plan.matched(&item, dev)?.nlink() == 1, DRIFT)?;
        } else {
            plan.staged(root)?;
        }
        let paths = [item];
        let obs = av::check(&paths, false, true, tx)?;
        let changed = "Rilevazione non riconfermata. Conserva la quarantena integra per il recupero assistito.";
        let (_, signature) = detection(&paths, &obs).map_err(|_| changed)?;
        require(signature == plan.rec.signature, changed)?;
        return Ok(plan);
    }
    require(
        active.is_none(),
        "Quarantena già presente. Usa U per controllare il recupero.",
    )?;
    let paths = scan_files(root)?;
    let obs = av::check(&paths, false, true, tx)?;
    let (path, signature) = detection(&paths, &obs)?;
    let (sha256, stat) = digest(&path, dev)?;
    require(stat.nlink() == 1, DRIFT)?;
    let profile = path
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|p| p.to_str())
        .ok_or(BAD)?
        .to_owned();
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(BAD)?
        .to_owned();
    let nonce = folder_id(volume, &profile, &name, &sha256, count);
    let rec = Record {
        schema: "KernAid.Quarantine.v1".into(),
        volume: volume.into(),
        profile,
        name,
        bytes: stat.len(),
        sha256,
        signature,
        daily: obs.daily,
        nonce,
    };
    let plan = Plan {
        rec,
        undo,
        scanned: obs.files,
    };
    require(
        plan.source(root)? == path && missing(&plan.folder(root))?,
        DRIFT,
    )?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn seed(root: &Path) -> Result<Plan> {
        let p = root.join("Users/Lab/Downloads");
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("sample.txt"), b"synthetic data").unwrap();
        let (sha256, m) = digest(&p.join("sample.txt"), root_dev(root)?)?;
        let rec = Record {
            schema: "KernAid.Quarantine.v1".into(),
            volume: "a".repeat(64),
            profile: "Lab".into(),
            name: "sample.txt".into(),
            bytes: m.len(),
            sha256,
            signature: "Sample".into(),
            daily: 1,
            nonce: "1".repeat(16),
        };
        Ok(Plan {
            rec,
            undo: false,
            scanned: 1,
        })
    }
    #[test]
    fn reversible_preserves_backup_and_never_replaces_foreign_data() -> Result<()> {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let mut p = seed(root)?;
        let src = p.source(root)?;
        p.stage(root)?;
        p.staged(root)?;
        p.apply(root)?;
        p.verify(root)?;
        assert!(!src.exists());
        p.undo = true;
        fs::write(&src, b"third state").unwrap();
        assert!(p.stage(root).is_err());
        assert_eq!(fs::read(&src).unwrap(), b"third state");
        fs::remove_file(&src).unwrap();
        p.stage(root)?;
        p.apply(root)?;
        p.verify(root)?;
        assert_eq!(fs::read(&src).unwrap(), b"synthetic data");
        assert!(p.folder(root).join("BACKUP.KAQ").exists());
        Ok(())
    }
    #[test]
    fn cannot_cut_link_after_backup_or_path_changed() -> Result<()> {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let p = seed(root)?;
        p.stage(root)?;
        fs::write(p.folder(root).join("BACKUP.KAQ"), b"wrong").unwrap();
        assert!(p.apply(root).is_err());
        assert_eq!(fs::read(p.source(root)?).unwrap(), b"synthetic data");
        Ok(())
    }
    #[test]
    fn interrupted_link_can_be_undone() -> Result<()> {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let mut p = seed(root)?;
        p.stage(root)?;
        p.undo = true;
        p.stage(root)?;
        p.apply(root)?;
        p.verify(root)?;
        Ok(())
    }
    #[test]
    fn rejects_escape_paths_and_forged_findings() {
        for n in [
            "..",
            ".",
            "file:two",
            "..\\Windows",
            "x/y",
            "PRN",
            "x\n",
            "AUX.txt",
            "com3.sys",
            "file.",
        ] {
            assert!(!safe_component(n));
        }
        let paths = [PathBuf::from("/a/b.txt")];
        for line in [
            "/a/not.txt: A FOUND",
            "/a/b.txt: Heuristics.Encrypted.Zip FOUND",
            "/a/b.txt: PUA.Foo FOUND",
            "/a/b.txt: A FOUND\n/a/b.txt: B FOUND",
        ] {
            let report = av::Observation {
                files: 1,
                infected: 1,
                errors: 0,
                daily: 1,
                tail: format!("{line}\n{}", av::SUMMARY).into_bytes(),
            };
            assert!(detection(&paths, &report).is_err());
        }
    }
}
