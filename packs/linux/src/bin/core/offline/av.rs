//! ClamAV receives fixed arguments and a read-only mount. No path, sample,
//! signature name or scanner output crosses the report boundary to the AI.
use super::{
    Progress, Result, mark, notify,
    runtime::{HOME, bounded, helper},
};
use std::fs::{self, File, Permissions};
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};

const IO: &str = "Preparazione ClamAV in RAM non riuscita.";
const INVALID: &str = "Definizioni non valide. Verifica data e ora, poi aggiorna.";
const BUSY: &str = "Un controllo antivirus è già attivo.";
const BAD_REPORT: &str = "Rapporto ClamAV incompleto. Nessun verdetto affidabile.";
const DEFAULT: &str = "/run/rescue/db";
const CERTS: &str = "--cvdcertsdir=/run/rescue/certs";
const FAMILIES: [&str; 3] = ["main", "daily", "bytecode"];
const MAX_AGE: u64 = 7 * 86400;
const UID: u32 = 65534;
static ACTIVE: Mutex<Option<Ram>> = Mutex::new(None);

struct Ram(PathBuf);

impl Ram {
    // HOME is the private, verified ramdisk tree, never the mounted target.
    fn new(writable: bool) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = Path::new(HOME).join(format!("av-{}-{id}", std::process::id()));
        fs::create_dir(&path).map_err(|_| IO)?;
        let dir = Self(path);
        if writable {
            chown(&dir.0, Some(UID), Some(UID)).map_err(|_| IO)?;
        }
        fs::set_permissions(
            &dir.0,
            Permissions::from_mode(if writable { 0o700 } else { 0o755 }),
        )
        .map_err(|_| IO)?;
        Ok(dir)
    }
}

impl Drop for Ram {
    fn drop(&mut self) {
        // Only a directory this process created above. Nothing on NTFS.
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn av(name: &'static str, tmp: &Ram) -> Command {
    let mut cmd = helper(name);
    cmd.gid(UID)
        .uid(UID)
        .current_dir(&tmp.0)
        .env("HOME", &tmp.0)
        .env("TMPDIR", &tmp.0)
        .env("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
        .arg(CERTS);
    cmd
}

fn error(stage: &str, code: i32) {
    mark(&format!("KERNAID_AV_ERROR stage={stage} code={code}"));
}

fn run(cmd: &mut Command, seconds: u64, tx: &Progress, title: &str, stage: &str) -> Result<i32> {
    notify(tx, title.to_string())?;
    let code = bounded(cmd, seconds, Some(tx), title).inspect_err(|_| error(stage, -1))?;
    if code != 0 && !(stage == "scan" && code == 1) {
        error(stage, code);
    }
    Ok(code)
}

#[derive(Clone, Copy, Debug)]
struct Db {
    number: u32,
    epoch: u64,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| INVALID)?
        .as_secs())
}

fn header(name: &str, bytes: &[u8]) -> Result<Db> {
    let text = std::str::from_utf8(bytes).map_err(|_| INVALID)?;
    let fields: Vec<_> = text.trim().split(':').collect();
    if fields.len() != 9 || fields[0] != "ClamAV-VDB" {
        return Err(INVALID.into());
    }
    let number = fields[2].parse::<u32>().map_err(|_| INVALID)?;
    let count = fields[3].parse::<u32>().map_err(|_| INVALID)?;
    let level = fields[4].parse::<u32>().map_err(|_| INVALID)?;
    let epoch = fields[8].parse::<u64>().map_err(|_| INVALID)?;
    let known = match name {
        "main" => number >= 63 && count >= 1_000_000,
        "daily" => number >= 28225 && (1000..1_000_000).contains(&count),
        "bytecode" => number >= 339 && (1..1000).contains(&count),
        _ => false,
    };
    if !known || number > 99_999_999 || !(1..=90).contains(&level) || epoch == 0 {
        return Err(INVALID.into());
    }
    Ok(Db { number, epoch })
}

fn regular(path: &Path, limit: u64) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|_| INVALID)?;
    if !m.is_file() || m.nlink() != 1 || m.len() == 0 || m.len() > limit {
        return Err(INVALID.into());
    }
    Ok(())
}

fn entries(dir: &Path, name: &str) -> Result<(Db, [PathBuf; 2])> {
    let path = dir.join(format!("{name}.cvd"));
    regular(&path, 160 << 20)?;
    let mut first = [0; 512];
    File::open(&path)
        .and_then(|mut f| f.read_exact(&mut first))
        .map_err(|_| INVALID)?;
    let db = header(name, &first)?;
    let signature = dir.join(format!("{name}-{}.cvd.sign", db.number));
    regular(&signature, 1 << 20)?;
    Ok((db, [path, signature]))
}

fn copy_set(src: &Path, dest: &Ram, writable: bool) -> Result<()> {
    for family in FAMILIES {
        let (_, pair) = entries(src, family)?;
        for path in pair {
            let target = dest.0.join(path.file_name().ok_or(INVALID)?);
            let mut out = File::create_new(&target).map_err(|_| IO)?;
            let mut input = File::open(&path).map_err(|_| IO)?;
            std::io::copy(&mut input, &mut out).map_err(|_| IO)?;
            if writable {
                chown(&target, Some(UID), Some(UID)).map_err(|_| IO)?;
            }
            out.set_permissions(Permissions::from_mode(if writable { 0o600 } else { 0o444 }))
                .map_err(|_| IO)?;
        }
    }
    Ok(())
}

fn verify(dir: &Path, prior: Option<&Path>, tmp: &Ram, tx: &Progress) -> Result<Db> {
    let stamp = now()?;
    let mut daily = None;
    for name in FAMILIES {
        let (db, [file, _]) = entries(dir, name).inspect_err(|_| error("header", -2))?;
        if db.epoch > stamp + 300 {
            error("clock", -3);
            return Err(INVALID.into());
        }
        if let Some(old) = prior {
            let (last, _) = entries(old, name)?;
            if db.number < last.number || db.epoch < last.epoch {
                error("downgrade", -4);
                return Err(INVALID.into());
            }
        }
        let mut cmd = av("sigtool", tmp);
        cmd.args(["--fips-limits", "--verify"]).arg(file);
        if run(
            &mut cmd,
            75,
            tx,
            &format!("Verifico la firma ClamAV · {name}"),
            "verify",
        )? != 0
        {
            return Err(INVALID.into());
        }
        if name == "daily" {
            daily = Some(db);
        }
    }
    let daily = daily.ok_or(INVALID)?;
    if stamp.saturating_sub(daily.epoch) > MAX_AGE {
        error("expired", -5);
        return Err("Firme più vecchie di sette giorni. Aggiorna prima di scansionare.".into());
    }
    Ok(daily)
}

pub(super) fn update(tx: &Progress) -> Result<Vec<String>> {
    let mut active = ACTIVE.try_lock().map_err(|_| BUSY)?;
    let old = active
        .as_ref()
        .map_or(Path::new(DEFAULT), |d| d.0.as_path());
    let scratch = Ram::new(true)?;
    let stage = Ram::new(true)?;
    let config = Ram::new(false)?;
    let path = config.0.join("freshclam.conf");
    fs::write(
        &path,
        concat!(
            "DatabaseMirror database.clamav.net\nDatabaseOwner clamav\n",
            "ScriptedUpdates no\nFIPSCryptoHashLimits yes\nTestDatabases yes\n",
            "MaxAttempts 2\nConnectTimeout 10\nReceiveTimeout 30\n"
        ),
    )
    .map_err(|_| IO)?;
    fs::set_permissions(&path, Permissions::from_mode(0o444)).map_err(|_| IO)?;
    notify(
        tx,
        "Preparo una copia in RAM. Le firme attive restano disponibili.".to_owned(),
    )?;
    copy_set(old, &stage, true)?;
    let mut cmd = av("freshclam", &scratch);
    cmd.arg(format!("--config-file={}", path.display()))
        .arg(format!("--datadir={}", stage.0.display()))
        .arg("--quiet");
    if run(
        &mut cmd,
        180,
        tx,
        "Aggiorno le firme ufficiali ClamAV in RAM",
        "update",
    )? != 0
    {
        return Err("Aggiornamento non riuscito. Firme precedenti conservate.".into());
    }
    // Publish only the bounded signed pairs. Never load a directory writable
    // by the updater or import a config, log, local signature or .cld file.
    let next = Ram::new(false)?;
    copy_set(&stage.0, &next, false)?;
    drop(stage);
    let db = verify(&next.0, Some(old), &scratch, tx)?;
    *active = Some(next);
    mark(&format!("KERNAID_AV_UPDATED daily={}", db.number));
    Ok(vec![
        format!("Firme ufficiali verificate · daily {}", db.number),
        "Attive in RAM fino al riavvio. Chiavetta e Windows invariati.".into(),
    ])
}

fn targets(root: &Path, full: bool) -> Result<Vec<PathBuf>> {
    if !root.is_absolute() {
        return Err(IO.into());
    }
    let dir = fs::symlink_metadata(root).map_err(|_| IO)?;
    if !dir.is_dir() {
        return Err(IO.into());
    }
    if full {
        return Ok(vec![root.to_owned()]);
    }
    let mut paths = Vec::new();
    for relative in [
        "Windows/Temp",
        "Windows/System32/Tasks",
        "ProgramData/Microsoft/Windows/Start Menu/Programs/Startup",
    ] {
        let mut path = root.to_owned();
        let safe = relative.split('/').all(|part| {
            path.push(part);
            fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir() && m.dev() == dir.dev())
        });
        if safe {
            paths.push(path);
        }
    }
    if paths.is_empty() {
        return Err("Nessuna cartella rapida accessibile. Prova il volume completo.".into());
    }
    Ok(paths)
}

pub(super) const SUMMARY: &str = "----------- SCAN SUMMARY -----------";

// Keep only the tail, even for millions of detections. No log on the target.
fn capture(mut output: UnixStream) -> std::io::Result<Vec<u8>> {
    let mut tail = Vec::with_capacity(16384);
    let mut chunk = [0; 8192];
    loop {
        let count = output.read(&mut chunk)?;
        if count == 0 {
            return Ok(tail);
        }
        tail.extend_from_slice(&chunk[..count]);
        if tail.len() > 8192 {
            tail.drain(..tail.len() - 8192);
        }
    }
}

fn counts(bytes: &[u8], code: i32) -> Result<(u32, u32, u32)> {
    let text = String::from_utf8_lossy(bytes);
    let (_, summary) = text.rsplit_once(SUMMARY).ok_or(BAD_REPORT)?;
    let value = |label: &str, default: Option<u32>| -> Result<u32> {
        let mut entries = summary.lines().filter_map(|line| line.strip_prefix(label));
        let Some(n) = entries.next() else {
            return default.ok_or_else(|| BAD_REPORT.into());
        };
        if entries.next().is_some() {
            return Err(BAD_REPORT.into());
        }
        n.trim().parse::<u32>().map_err(|_| BAD_REPORT.into())
    };
    let files = value("Scanned files:", None)?;
    let infected = value("Infected files:", None)?;
    let errors = value("Total errors:", Some(0))?;
    if infected > files
        || !matches!(
            (code, infected, errors),
            (0, 0, 0) | (1, 1.., _) | (2, _, 1..)
        )
    {
        return Err(BAD_REPORT.into());
    }
    Ok((files, infected, errors))
}

// For technician display only. Do not trust a filename to describe an action,
// infer a repair target, or carry terminal controls into a local terminal.
fn local_alerts(root: &Path, bytes: &[u8], infected: u32) -> Vec<String> {
    let tail = String::from_utf8_lossy(bytes);
    let Some((alerts, _)) = tail.rsplit_once(SUMMARY) else {
        return Vec::new();
    };
    let Some(base) = root.to_str() else {
        return Vec::new();
    };
    alerts
        .lines()
        .filter_map(|line| {
            let body = line
                .strip_prefix(base)?
                .strip_prefix('/')?
                .strip_suffix(" FOUND")?;
            let (file, signature) = body.rsplit_once(": ")?;
            if file.is_empty()
                || file.len() > 240
                || signature.is_empty()
                || signature.len() > 90
                || !signature
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                || file.split('/').any(|s| matches!(s, "" | "." | ".."))
                || file.chars().any(|c| {
                    c.is_control()
                        || matches!(c,'\\'|':'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
                })
            {
                return None;
            }
            Some(format!("File · {file} · {signature}"))
        })
        .take(infected.min(3) as usize)
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScanResult {
    pub full: bool,
    pub files: u32,
    pub alerts: u32,
    pub errors: u32,
    pub daily: u32,
    pub quick_folders: usize,
}

impl ScanResult {
    pub(crate) fn incomplete(self) -> bool {
        self.files == 0 || self.errors > 0 || (!self.full && self.quick_folders != 3)
    }

    pub(crate) fn status(self) -> &'static str {
        if self.alerts > 0 {
            "Avvisi da verificare. Non aprire i file sospetti."
        } else if self.incomplete() {
            "Analisi incompleta. Nessun verdetto di sicurezza."
        } else {
            "Nessun rilevamento sui file analizzati. Copertura limitata."
        }
    }
}

pub(super) struct Observation {
    pub files:u32,
    pub infected:u32,
    pub errors:u32,
    pub daily:u32,
    pub tail:Vec<u8>
}

pub(super) fn check(paths:&[PathBuf],full:bool,listed:bool,tx:&Progress)->Result<Observation>{
    if paths.is_empty() || paths.iter().any(|p|!p.is_absolute()) {return Err(IO.into())}
    let active = ACTIVE.try_lock().map_err(|_| BUSY)?;
    let db = active
        .as_ref()
        .map_or(Path::new(DEFAULT), |d| d.0.as_path());
    let tmp = Ram::new(true)?;
    let daily = verify(db, None, &tmp, tx)?;
    let (reader, writer) = UnixStream::pair().map_err(|_| IO)?;
    let sink = std::thread::Builder::new()
        .spawn(move || capture(reader))
        .map_err(|_| IO)?;
    let mut cmd = av("clamscan", &tmp);
    cmd.args([
        "--fips-limits",
        "--official-db-only=yes",
        "--bytecode-unsigned=no",
        "--stdout",
        "--infected",
        if listed {"--recursive=no"} else {"--recursive=yes"},
        "--max-dir-recursion=40",
        "--cross-fs=no",
        "--follow-dir-symlinks=0",
        "--follow-file-symlinks=0",
        "--max-filesize=64M",
        "--max-scansize=256M",
        "--max-recursion=15",
        "--max-files=4000",
        "--max-scantime=0",
        "--alert-exceeds-max=yes",
        "--alert-encrypted=yes",
    ])
    .arg(format!("--database={}", db.display()))
    .arg(format!("--tempdir={}", tmp.0.display()))
    .args(paths)
    .stdout(Stdio::from(OwnedFd::from(writer)));
    let scope = if listed {"Download"} else if full { "volume completo" } else { "rapida" };
    let code = run(
        &mut cmd,
        if full { 3000 } else { 240 },
        tx,
        &format!("Scansione {scope} · ClamAV"),
        "scan",
    );
    drop(cmd);
    let tail = sink.join().map_err(|_| IO)?.map_err(|_| IO)?;
    let code = code?;
    let (files, infected, errors) = counts(&tail, code).inspect_err(|_| error("summary", code))?;
    mark(&format!(
        "KERNAID_AV_RESULT files={files} infected={infected} errors={errors}"
    ));

    Ok(Observation{files,infected,errors,daily:daily.number,tail})
}

pub(super) fn scan(
    root: &Path,
    full: bool,
    tx: &Progress,
) -> Result<(Vec<String>, String, ScanResult)> {
    let paths = targets(root, full)?;
    let scope = if full { "volume completo" } else { "rapida" };
    let Observation{files,infected,errors,daily,tail}=check(&paths,full,false,tx)?;
    let summary = format!(
        "ClamAV {scope} · file {files}, avvisi {infected}, errori {errors}. Max 64 MiB per file. Nessuna rimozione."
    );
    let outcome = ScanResult {
        full,
        files,
        alerts: infected,
        errors,
        daily,
        quick_folders: if full { 0 } else { paths.len() },
    };
    let mut lines = vec![
        format!("ClamAV · {scope} · firme daily {daily}"),
        format!("File analizzati {files} · Avvisi {infected} · Errori {errors}"),
        outcome.status().to_owned(),
    ];
    let alerts = local_alerts(root, &tail, infected);
    if infected as usize > alerts.len() {
        lines.push(format!(
            "Dettagli locali disponibili per {} avvisi su {infected}.",
            alerts.len()
        ));
    }
    lines.extend(alerts);
    lines.extend([
        "Anche archivi cifrati e limiti superati possono dare avvisi.".into(),
        "Solo file accessibili fino a 64 MiB. Collegamenti esclusi.".into(),
        "Nessuna rimozione o quarantena. Windows resta in sola lettura.".into(),
    ]);
    if !full {
        lines.push(format!(
            "Cartelle rapide disponibili {}/3 · temporanei, attività, avvio",
            paths.len()
        ));
    }
    Ok((lines, summary, outcome))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_scope_does_not_conflate_missing_files_or_errors_with_absence_of_alerts() {
        let quick = ScanResult {
            full: false,
            files: 31,
            alerts: 0,
            errors: 0,
            daily: 1,
            quick_folders: 3,
        };
        assert!(!quick.incomplete() && quick.status().contains("Copertura limitata"));
        for partial in [
            ScanResult {
                quick_folders: 2,
                ..quick
            },
            ScanResult { files: 0, ..quick },
            ScanResult {
                full: true,
                quick_folders: 0,
                errors: 1,
                ..quick
            },
        ] {
            assert!(partial.incomplete() && partial.status().contains("incompleta"));
        }
        let alerts = ScanResult {
            alerts: 1,
            errors: 2,
            ..quick
        };
        assert!(alerts.incomplete() && alerts.status().contains("Avvisi"));
    }

    #[test]
    fn summary_and_return_code_must_agree() -> Result<()> {
        let body = format!("{SUMMARY}\nScanned files: 31\nInfected files: 1\n");
        assert_eq!(counts(body.as_bytes(), 1)?, (31, 1, 0));
        assert!(counts(body.as_bytes(), 0).is_err());
        assert!(counts(b"Scanned files: 32\nInfected files: 0\n", 0).is_err());
        assert!(counts(format!("{body}Scanned files: 5\n").as_bytes(), 1).is_err());
        assert_eq!(
            counts(format!("{body}Total errors: 2\n").as_bytes(), 1)?,
            (31, 1, 2)
        );
        Ok(())
    }

    #[test]
    fn unsafe_alert_lines_are_never_shown() {
        let text = format!(
            "/tmp/a: Test FOUND\n/root/../a: Test FOUND\n/root/foo\u{202e}: Test FOUND\n/root/Windows/Temp/a.pdf: Test.ClamAV-1 FOUND\n{SUMMARY}\n"
        );
        assert_eq!(
            local_alerts(Path::new("/root"), text.as_bytes(), 3),
            vec!["File · Windows/Temp/a.pdf · Test.ClamAV-1"]
        );
        assert!(local_alerts(Path::new("/root"), text.as_bytes(), 0).is_empty());
    }

    #[test]
    fn database_families_require_expected_counts_versions_and_levels() -> Result<()> {
        let v = b"ClamAV-VDB:date:28225:350000:90:digest:signature:builder:1798525539";
        assert_eq!(header("daily", v)?.number, 28225);
        assert!(header("main", v).is_err());
        assert!(header("bytecode", v).is_err());
        assert!(header("daily", b"ClamAV-VDB:date:28223:350000:90:x:y:z:42").is_err());
        assert!(header("daily", b"ClamAV-VDB:date:28225:350000:91:x:y:z:42").is_err());
        Ok(())
    }

    #[test]
    fn quick_targets_skip_reparse_paths() -> Result<()> {
        let f = tempfile::tempdir().map_err(|_| IO)?;
        let path = f.path().join("Windows/Temp");
        fs::create_dir_all(&path).map_err(|_| IO)?;
        std::os::unix::fs::symlink(&path, f.path().join("ProgramData")).map_err(|_| IO)?;
        assert_eq!(targets(f.path(), false)?, vec![path]);
        assert_eq!(targets(f.path(), true)?, vec![f.path().to_owned()]);
        Ok(())
    }
}
