//! Windows selective copy, private lab only. The caller retains the disk gate,
//! pins distinct physical parents, verifies both private mounts, consumes the
//! local approval once and remounts the destination read-only for verification.
//! No path read from a manifest is ever used. Reconstruct the expected tree
//! from the read-only source on each pass. Never replace, append or remove.

use super::user_files::{FOLDERS, MAX_DEPTH, MAX_ENTRIES, TYPES};
use super::{DataScope, Progress, Result, mark, notify, require};
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, StatVfsMountFlags};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::time::{Duration, Instant};

const FORMAT: &str = "KernAid.windows.export.v1";
const MANIFEST: &str = "PLAN.JSON";
const DONE: &str = "DONE.TXT";
const LIMIT: usize = 16_384;
const MAX_MANIFEST: usize = 8 << 20;
const READ: &str = "Lettura incompleta. Nessuna copia confermata.";
const UNSAFE: &str = "Supporto, collegamento o nome non idoneo. Nessuna copia confermata.";
const CHANGED: &str = "Selezione cambiata. Ripeti il controllo dei supporti e dei dati.";
const COLLISION: &str = "Destinazione occupata o copia parziale non verificabile. Conserva i file esistenti e scegli un altro supporto.";
const WRITE: &str = "Scrittura non confermata. Conserva la copia parziale e verifica il supporto.";
const SPACE: &str = "Spazio insufficiente per file, cartelle e verifica. Scegli un altro supporto.";
const LARGE: &str =
    "Limite del laboratorio raggiunto. Riduci la selezione o esegui una copia separata.";
const EMPTY: &str = "Nessun file idoneo nelle categorie scelte. Nessuna copia eseguita.";

pub(super) struct Plan {
    pub token: String,
    pub lines: Vec<String>,
    pub files: u32,
    pub bytes: u64,
    pub folder: String,
}

struct Watch<'a> {
    tx: &'a Progress,
    start: Instant,
    last: Instant,
    buffer: Vec<u8>,
}

impl<'a> Watch<'a> {
    fn new(tx: &'a Progress) -> Result<Self> {
        notify(tx, "Verifica delle cartelle e degli hash in corso…")?;
        let now = Instant::now();
        Ok(Self {
            tx,
            start: now,
            last: now,
            buffer: vec![0; 256 * 1024],
        })
    }
    fn tick(&mut self) -> Result<()> {
        require(self.start.elapsed() < Duration::from_secs(900), LARGE)?;
        if self.last.elapsed() >= Duration::from_millis(500) {
            notify(
                self.tx,
                format!("Verifica dei dati · {} s", self.start.elapsed().as_secs()),
            )?;
            self.last = Instant::now();
        }
        Ok(())
    }

    fn digest(
        &mut self,
        mut input: File,
        expected: u64,
        mut output: Option<&mut File>,
    ) -> Result<String> {
        let mut hash = Sha256::new();
        let mut left = expected;
        while left != 0 {
            self.tick()?;
            let n = left.min(self.buffer.len() as u64) as usize;
            let block = &mut self.buffer[..n];
            input.read_exact(block).map_err(|_| READ)?;
            hash.update(&*block);
            if let Some(writer) = output.as_deref_mut() {
                writer.write_all(block).map_err(|_| WRITE)?;
            }
            left -= n as u64;
        }
        require(
            input.read(&mut [0]).map_err(|_| READ)? == 0
                && input
                    .metadata()
                    .is_ok_and(|s| s.len() == expected && s.nlink() == 1),
            CHANGED,
        )?;
        Ok(format!("{:x}", hash.finalize()))
    }
}

fn flags() -> OFlags {
    OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK
}

fn directory(parent: &File, name: &str) -> Result<File> {
    let child = File::from(
        fs::openat(
            parent,
            name,
            flags() | OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .map_err(|_| UNSAFE)?,
    );
    checked(parent, name, &child, true)?;
    Ok(child)
}

fn checked(parent: &File, name: &str, child: &File, dir: bool) -> Result<()> {
    let stat = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| UNSAFE)?;
    let meta = child.metadata().map_err(|_| UNSAFE)?;
    require(
        meta.dev() == parent.metadata().map_err(|_| UNSAFE)?.dev()
            && meta.dev() == stat.st_dev
            && meta.ino() == stat.st_ino
            && if dir {
                meta.is_dir()
            } else {
                meta.is_file() && meta.nlink() == 1 && stat.st_nlink == 1
            },
        UNSAFE,
    )
}

fn root(path: &Path, write: bool) -> Result<File> {
    require(path.is_absolute() && path != Path::new("/"), UNSAFE)?;
    let mut dir = File::from(
        fs::open(
            "/",
            flags() | OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .map_err(|_| UNSAFE)?,
    );
    for part in path.components().skip(1) {
        let Component::Normal(name) = part else {
            return Err(UNSAFE.into());
        };
        dir = File::from(
            fs::openat(
                &dir,
                name,
                flags() | OFlags::RDONLY | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .map_err(|_| UNSAFE)?,
        );
    }
    let mounted = fs::fstatvfs(&dir).map_err(|_| UNSAFE)?.f_flag;
    let required = StatVfsMountFlags::NODEV | StatVfsMountFlags::NOSUID | StatVfsMountFlags::NOEXEC;
    require(
        mounted.contains(required) && mounted.contains(StatVfsMountFlags::RDONLY) != write,
        UNSAFE,
    )?;
    Ok(dir)
}

fn regular(parent: &File, name: &str, create: bool) -> Result<File> {
    let mode = if create {
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL
    } else {
        OFlags::RDONLY
    };
    let file = File::from(
        fs::openat(parent, name, flags() | mode, Mode::RUSR | Mode::WUSR)
            .map_err(|_| if create { WRITE } else { READ })?,
    );
    checked(parent, name, &file, false)?;
    Ok(file)
}

fn durable(parent: &File, name: &str, file: &File) -> Result<()> {
    file.sync_all().map_err(|_| WRITE)?;
    parent.sync_all().map_err(|_| WRITE)?;
    checked(parent, name, file, false)
}

fn create_dir(parent: &File, name: &str) -> Result<File> {
    fs::mkdirat(parent, name, Mode::RUSR | Mode::WUSR | Mode::XUSR).map_err(|_| COLLISION)?;
    parent.sync_all().map_err(|_| WRITE)?;
    directory(parent, name)
}

fn compare(parent: &File, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = regular(parent, name, false)?;
    require(
        file.metadata().is_ok_and(|s| s.len() == bytes.len() as u64),
        COLLISION,
    )?;
    let mut data = vec![0; bytes.len()];
    file.read_exact(&mut data).map_err(|_| READ)?;
    require(data == bytes, COLLISION)
}

fn seal(parent: &File, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = regular(parent, name, true)?;
    file.write_all(bytes).map_err(|_| WRITE)?;
    durable(parent, name, &file)?;
    drop(file);
    compare(parent, name, bytes)
}

fn validate_name(s: &str) -> Result<()> {
    let base = s
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let reserved = matches!(
        base.as_str(),
        "CON" | "PRN" | "NUL" | "AUX" | "CONIN$" | "CONOUT$"
    ) || base
        .strip_prefix("COM")
        .or_else(|| base.strip_prefix("LPT"))
        .is_some_and(|n| {
            matches!(
                n,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        });
    require(
        !s.is_empty()
            && !reserved
            && !s.ends_with(['.', ' '])
            && !s.contains(['\\', '/', '<', '>', ':', '"', '|', '?', '*'])
            && !s.chars().any(|c| {
                c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            }),
        UNSAFE,
    )
}

fn walk_names(dir: &File, mut visit: impl FnMut(&str) -> Result<()>) -> Result<()> {
    let mut reader = Dir::read_from(dir).map_err(|_| READ)?;
    let mut visited = 0;
    while let Some(entry) = reader.read() {
        let entry = entry.map_err(|_| READ)?;
        let name = entry.file_name().to_str().map_err(|_| UNSAFE)?;
        if name == "." || name == ".." {
            continue;
        }
        visited += 1;
        require(visited <= MAX_ENTRIES, LARGE)?;
        visit(name)?;
    }
    Ok(())
}

#[derive(Serialize)]
struct Record {
    path: String,
    bytes: u64,
    sha256: String,
}

struct Index {
    files: Vec<Record>,
    excluded: u32,
    total: u64,
    visited: u32,
    names: usize,
    scope: DataScope,
}

impl Index {
    fn new(scope: DataScope) -> Self {
        Self {
            files: Vec::new(),
            excluded: 0,
            total: 0,
            visited: 0,
            names: 0,
            scope,
        }
    }

    fn visit(
        &mut self,
        dir: &File,
        relative: &str,
        depth: usize,
        watch: &mut Watch<'_>,
    ) -> Result<()> {
        walk_names(dir, |name| {
            self.visited += 1;
            require(self.visited <= MAX_ENTRIES, LARGE)?;
            watch.tick()?;
            let lower = name.to_ascii_lowercase();
            if name.starts_with('.')
                || depth == 0
                    && matches!(
                        lower.as_str(),
                        "default" | "default user" | "all users" | "defaultuser0"
                    )
                || depth == 1 && !FOLDERS.contains(&lower.as_str())
            {
                self.excluded += 1;
                return Ok(());
            }
            validate_name(name)?;
            let child = format!("{relative}/{name}");
            let entry = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| READ)?;
            let kind = FileType::from_raw_mode(entry.st_mode);
            if kind.is_dir() {
                require(depth < MAX_DEPTH, LARGE)?;
                let folder = directory(dir, name)?;
                return self.visit(&folder, &child, depth + 1, watch);
            }
            let selected = lower.rsplit_once('.').is_some_and(|(_, ext)| {
                TYPES
                    .iter()
                    .enumerate()
                    .any(|(i, group)| self.scope.includes(i) && group.2.contains(&ext))
            });
            // NTFS-3G exposes legacy Documents junctions as symbolic links.
            // Never descend into them. A requested file must still be regular.
            if kind.is_symlink() && !selected {
                self.excluded += 1;
                return Ok(());
            }
            require(kind.is_file(), UNSAFE)?;
            if depth < 2 || !selected {
                self.excluded += 1;
                return Ok(());
            }
            require(entry.st_nlink == 1 && entry.st_size >= 0, UNSAFE)?;
            require(
                child.encode_utf16().count() <= 226 && self.files.len() < LIMIT,
                LARGE,
            )?;
            self.names += child.len();
            require(self.names < MAX_MANIFEST / 2, LARGE)?;
            let file = regular(dir, name, false)?;
            let bytes = entry.st_size as u64;
            require(
                file.metadata()
                    .is_ok_and(|s| s.ino() == entry.st_ino && s.len() == bytes),
                CHANGED,
            )?;
            self.total = self.total.checked_add(bytes).ok_or(LARGE)?;
            self.files.push(Record {
                path: child,
                bytes,
                sha256: watch.digest(file, bytes, None)?,
            });
            Ok(())
        })
    }
}

#[derive(Serialize)]
struct Manifest<'a> {
    schema: &'static str,
    binding: &'a str,
    scope: &'a str,
    excluded: u32,
    files: &'a [Record],
}

struct Batch {
    index: Index,
    directories: BTreeSet<String>,
    manifest: Vec<u8>,
    plan: Plan,
}

#[derive(Default)]
struct State {
    exists: bool,
    dirs: BTreeSet<String>,
    complete: BTreeSet<usize>,
    done: bool,
}

fn components(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(move |(n, _)| &path[..n])
}

// All paths used below are made by Index::visit, never parsed from disk metadata.
fn parent_and_name<'a>(base: &File, path: &'a str) -> Result<(File, &'a str)> {
    let (parent, name) = path.rsplit_once('/').ok_or(UNSAFE)?;
    let mut at = base.try_clone().map_err(|_| READ)?;
    for segment in parent.split('/') {
        at = directory(&at, segment)?;
    }
    Ok((at, name))
}

fn capacity(
    available: u64,
    block: u64,
    missing_dirs: usize,
    sizes: impl Iterator<Item = u64>,
) -> Result<()> {
    require(
        (512..=1024 * 1024).contains(&block) && block.is_power_of_two(),
        SPACE,
    )?;
    let mut need = (missing_dirs as u64 + 1).checked_mul(block).ok_or(SPACE)?;
    for size in sizes {
        let clusters = size.div_ceil(block).checked_add(1).ok_or(SPACE)?;
        need = need
            .checked_add(clusters.checked_mul(block).ok_or(SPACE)?)
            .ok_or(SPACE)?;
    }
    require(
        need.checked_add(2 << 20).is_some_and(|n| n <= available),
        SPACE,
    )
}

impl Batch {
    fn new(source: &File, scope: DataScope, binding: &str, watch: &mut Watch<'_>) -> Result<Self> {
        require(
            binding.len() == 64 && binding.bytes().all(|c| c.is_ascii_hexdigit()) && scope.protect,
            UNSAFE,
        )?;
        let mut index = Index::new(scope);
        index.visit(&directory(source, "Users")?, "Users", 0, watch)?;
        require(!index.files.is_empty(), EMPTY)?;
        index.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        let mut directories = BTreeSet::new();
        let mut names = BTreeSet::new();
        for record in &index.files {
            for prefix in components(&record.path) {
                if directories.insert(prefix.to_owned()) {
                    require(directories.len() <= LIMIT, LARGE)?;
                    require(names.insert(prefix.to_uppercase()), COLLISION)?;
                }
            }
            require(names.insert(record.path.to_uppercase()), COLLISION)?;
        }
        let manifest = serde_json::to_vec(&Manifest {
            schema: FORMAT,
            binding,
            scope: &scope.description(),
            excluded: index.excluded,
            files: &index.files,
        })
        .map_err(|_| LARGE)?;
        require(manifest.len() <= MAX_MANIFEST, LARGE)?;
        let token = format!("{:x}", Sha256::digest(&manifest));
        let folder = format!("KA-DATI-{}", token[..16].to_ascii_uppercase());
        let plan = Plan {
            folder,
            files: index.files.len() as u32,
            bytes: index.total,
            token,
            lines: Vec::new(),
        };
        Ok(Self {
            index,
            directories,
            manifest,
            plan,
        })
    }

    fn seal_bytes(&self) -> String {
        format!("{}\n", self.plan.token)
    }

    fn follow(
        &self,
        dir: &File,
        prefix: &str,
        state: &mut State,
        watch: &mut Watch<'_>,
    ) -> Result<()> {
        walk_names(dir, |name| {
            watch.tick()?;
            if prefix.is_empty() && name == MANIFEST {
                return Ok(());
            }
            if prefix.is_empty() && name == DONE {
                compare(dir, name, self.seal_bytes().as_bytes())?;
                state.done = true;
                return Ok(());
            }
            let relative = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            if self.directories.contains(&relative) {
                require(state.dirs.insert(relative.clone()), COLLISION)?;
                return self.follow(&directory(dir, name)?, &relative, state, watch);
            }
            let i = self
                .index
                .files
                .binary_search_by(|f| f.path.cmp(&relative))
                .map_err(|_| COLLISION)?;
            let expected = &self.index.files[i];
            let f = regular(dir, name, false)?;
            require(
                f.metadata().is_ok_and(|s| s.len() == expected.bytes)
                    && watch.digest(f, expected.bytes, None)? == expected.sha256
                    && state.complete.insert(i),
                COLLISION,
            )
        })
    }

    fn state(&self, dest: &File, watch: &mut Watch<'_>) -> Result<State> {
        let mut state = State::default();
        let name = &self.plan.folder;
        // A case-sensitive NTFS mount may expose names that Windows treats
        // as aliases. Do not create a second spelling or merge their trees.
        let mut exact = false;
        walk_names(dest, |candidate| {
            watch.tick()?;
            if candidate.trim_end_matches(['.', ' ']).to_uppercase() == *name {
                require(candidate == name && !exact, COLLISION)?;
                exact = true;
            }
            Ok(())
        })?;
        match fs::statat(dest, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) if !exact => return Ok(state),
            Ok(s) if exact && FileType::from_raw_mode(s.st_mode).is_dir() => {}
            _ => return Err(COLLISION.into()),
        }
        let dir = directory(dest, name)?;
        compare(&dir, MANIFEST, &self.manifest).map_err(|_| COLLISION)?;
        state.exists = true;
        self.follow(&dir, "", &mut state, watch)?;
        require(
            !state.done || state.complete.len() == self.index.files.len(),
            COLLISION,
        )?;
        Ok(state)
    }

    fn check_space(&self, dest: &File, state: &State) -> Result<()> {
        if state.done {
            return Ok(());
        }
        let stat = fs::fstatvfs(dest).map_err(|_| SPACE)?;
        let unit = stat.f_frsize;
        let free = stat.f_bavail.checked_mul(unit).ok_or(SPACE)?;
        let block = unit.max(stat.f_bsize).max(4096);
        let todo = self
            .index
            .files
            .iter()
            .enumerate()
            .filter(|(i, _)| !state.complete.contains(i))
            .map(|(_, record)| record.bytes)
            .chain((!state.exists).then_some(self.manifest.len() as u64))
            .chain([self.seal_bytes().len() as u64]);
        capacity(free, block, self.directories.len() - state.dirs.len(), todo)
    }

    fn stage(
        &self,
        source: &File,
        dest: &File,
        state: &State,
        watch: &mut Watch<'_>,
    ) -> Result<()> {
        self.check_space(dest, state)?;
        if state.done {
            return Ok(());
        }
        notify(watch.tx, "Copia selettiva sul solo supporto scelto…")?;
        let root = if state.exists {
            directory(dest, &self.plan.folder)?
        } else {
            let folder = create_dir(dest, &self.plan.folder)?;
            seal(&folder, MANIFEST, &self.manifest)?;
            folder
        };
        compare(&root, MANIFEST, &self.manifest)?;
        mark("KERNAID_EXPORT_PENDING");
        // Sorted path prefixes put parents before children. Existing directories
        // were matched exactly by state(). Never merge with a late arrival.
        for path in self.directories.difference(&state.dirs) {
            watch.tick()?;
            if path == "Users" {
                create_dir(&root, path)?;
            } else {
                let (parent, name) = parent_and_name(&root, path)?;
                create_dir(&parent, name)?;
            }
        }
        for (i, record) in self.index.files.iter().enumerate() {
            if state.complete.contains(&i) {
                continue;
            }
            watch.tick()?;
            let (src, name) = parent_and_name(source, &record.path)?;
            let input = regular(&src, name, false)?;
            require(
                input.metadata().is_ok_and(|s| s.len() == record.bytes),
                CHANGED,
            )?;
            let (parent, name) = parent_and_name(&root, &record.path)?;
            let mut output = regular(&parent, name, true)?;
            let hash = watch.digest(input, record.bytes, Some(&mut output))?;
            require(hash == record.sha256, CHANGED)?;
            durable(&parent, name, &output)?;
            drop(output);
            require(
                watch.digest(regular(&parent, name, false)?, record.bytes, None)? == record.sha256,
                WRITE,
            )?;
            if i & 63 == 0 {
                notify(
                    watch.tx,
                    format!(
                        "File riletti e verificati · {} su {}",
                        i + 1,
                        self.plan.files
                    ),
                )?;
            }
        }
        seal(&root, DONE, self.seal_bytes().as_bytes())?;
        dest.sync_all().map_err(|_| WRITE)?;
        Ok(())
    }
}

enum Step<'a> {
    Review,
    Copy(&'a str),
    Check(&'a str),
}

fn perform(
    source: &File,
    dest: &File,
    scope: DataScope,
    binding: &str,
    step: Step<'_>,
    tx: &Progress,
) -> Result<Plan> {
    let mut watch = Watch::new(tx)?;
    let mut batch = Batch::new(source, scope, binding, &mut watch)?;
    if let Step::Copy(token) | Step::Check(token) = step {
        require(token == batch.plan.token, CHANGED)?;
    }
    let state = batch.state(dest, &mut watch)?;
    let files = batch.plan.files;
    let bytes = batch.plan.bytes;
    let resumed = state.complete.len();
    let folder = &batch.plan.folder;
    let categories = scope.description();
    let excluded = batch.index.excluded;
    let lines = match step {
        Step::Review => {
            batch.check_space(dest, &state)?;
            mark(&format!(
                "KERNAID_EXPORT_PLANNED files={files} bytes={bytes} resumed={resumed}"
            ));
            vec![
                format!("Categorie · {categories} · {files} file · {bytes} byte"),
                format!("Destinazione · {folder} · file già verificati {resumed}"),
                format!("Tutti i profili, solo cartelle locali standard · {excluded} esclusioni. Collegamenti, app e OneDrive esclusi."),
                "Dati e nomi dei file in chiaro. Usa soltanto un supporto dedicato e protetto.".into(),
                "Originali in sola lettura. Nessuna sovrascrittura. Solo contenuto dei file, senza ACL o flussi alternativi.".into(),
                "Verifica SHA-256 dopo la riapertura. Ripresa solo tra file completi. Se un file è parziale, conserva la cartella e usa un altro supporto.".into(),
                "Per rinunciare conserva gli originali. Nessun file verrà eliminato.".into(),
            ]
        }
        Step::Copy(_) => {
            batch.stage(source, dest, &state, &mut watch)?;
            mark(&format!(
                "KERNAID_EXPORT_STAGED files={files} bytes={bytes}"
            ));
            vec!["Copia da verificare dopo la riapertura del supporto in sola lettura.".into()]
        }
        Step::Check(_) => {
            require(state.done && resumed == files as usize, COLLISION)?;
            mark(&format!(
                "KERNAID_EXPORT_VERIFIED files={files} bytes={bytes}"
            ));
            vec![
                format!("Copia selettiva verificata · {files} file · {bytes} byte"),
                format!("Cartella · {folder} · {categories}"),
                "Contenuti riletti dal supporto in sola lettura e confrontati con SHA-256.".into(),
                format!("Escluse {excluded} voci o cartelle. Restano da verificare dati cloud, applicazioni e percorsi non standard."),
                "Conserva gli originali. Prima di intervenire prova il ripristino dei dati essenziali.".into(),
            ]
        }
    };
    batch.plan.lines = lines;
    Ok(batch.plan)
}

fn mounted(
    source: &Path,
    destination: &Path,
    scope: DataScope,
    binding: &str,
    step: Step<'_>,
    tx: &Progress,
) -> Result<Plan> {
    let src = root(source, false)?;
    let dst = root(destination, matches!(step, Step::Copy(_)))?;
    require(
        src.metadata().map_err(|_| UNSAFE)?.dev() != dst.metadata().map_err(|_| UNSAFE)?.dev(),
        UNSAFE,
    )?;
    perform(&src, &dst, scope, binding, step, tx)
}

pub(super) fn plan(
    source: &Path,
    destination: &Path,
    scope: DataScope,
    binding: &str,
    tx: &Progress,
) -> Result<Plan> {
    mounted(source, destination, scope, binding, Step::Review, tx)
}

pub(super) fn copy(
    source: &Path,
    destination: &Path,
    scope: DataScope,
    binding: &str,
    token: &str,
    tx: &Progress,
) -> Result<Plan> {
    mounted(source, destination, scope, binding, Step::Copy(token), tx)
}

pub(super) fn verify(
    source: &Path,
    destination: &Path,
    scope: DataScope,
    binding: &str,
    token: &str,
    tx: &Progress,
) -> Result<Plan> {
    mounted(source, destination, scope, binding, Step::Check(token), tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs as disk, os::unix::fs::symlink, sync::mpsc};
    use tempfile::TempDir;

    type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
    const A: &str = "Users/Fixture/Documents/Personale.PDF";
    const B: &str = "Users/Fixture/Pictures/album/Scatto.JpG";
    const BINDING: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    struct Lab {
        root: TempDir,
        source: File,
        target: File,
        scope: DataScope,
        tx: Progress,
        rx: mpsc::Receiver<String>,
    }
    impl Lab {
        fn new() -> TestResult<Self> {
            let root = tempfile::tempdir()?;
            let src = root.path().join("src");
            let dst = root.path().join("dst");
            for path in [
                "Users/Fixture/Documents",
                "Users/Fixture/Pictures/album",
                "Users/Fixture/OneDrive",
                "Users/Fixture/AppData",
            ] {
                disk::create_dir_all(src.join(path))?;
            }
            disk::create_dir(&dst)?;
            disk::write(src.join(A), b"synthetic pdf")?;
            disk::write(src.join(B), vec![17_u8; 300_000])?;
            disk::write(src.join("Users/Fixture/Documents/empty.pdf"), b"")?;
            disk::write(src.join("Users/Fixture/Documents/skipped.mp4"), b"video")?;
            disk::write(src.join("Users/Fixture/OneDrive/no.pdf"), b"cloud")?;
            disk::write(src.join("Users/Fixture/AppData/no.pdf"), b"application")?;
            let (tx, rx) = mpsc::channel();
            Ok(Self {
                source: File::open(src)?,
                target: File::open(dst)?,
                root,
                scope: DataScope::request(&["salva", "foto", "pdf"]).ok_or(EMPTY)?,
                tx,
                rx,
            })
        }
        // Exercise the data plane directly on two disposable directories.
        // The public wrappers still require distinct validated mounts.
        fn run(&self, step: Step<'_>) -> Result<Plan> {
            perform(
                &self.source,
                &self.target,
                self.scope,
                BINDING,
                step,
                &self.tx,
            )
        }
        fn seed(&self, partial: &[u8]) -> TestResult<Plan> {
            let batch = Batch::new(
                &self.source,
                self.scope,
                BINDING,
                &mut Watch::new(&self.tx)?,
            )?;
            let base = self.root.path().join("dst").join(&batch.plan.folder);
            disk::create_dir_all(base.join("Users/Fixture/Documents"))?;
            disk::write(base.join(MANIFEST), &batch.manifest)?;
            disk::write(base.join(A), partial)?;
            Ok(batch.plan)
        }
    }

    #[test]
    fn three_files_reopened_and_verified_including_empty_and_large_files() -> TestResult {
        let lab = Lab::new()?;
        let preview = lab.run(Step::Review)?;
        assert_eq!((preview.files, preview.bytes), (3, 300_013));
        assert_eq!(disk::read_dir(lab.root.path().join("dst"))?.count(), 0);
        let out = lab.run(Step::Copy(&preview.token))?;
        let checked = lab.run(Step::Check(&out.token))?;
        assert_eq!(checked.token, preview.token);
        let base = lab.root.path().join("dst").join(&out.folder);
        let manifest = disk::read(base.join(MANIFEST))?;
        assert_eq!(format!("{:x}", Sha256::digest(&manifest)), preview.token);
        assert_eq!(
            disk::read_to_string(base.join(DONE))?,
            format!("{}\n", preview.token)
        );
        let json: serde_json::Value = serde_json::from_slice(&manifest)?;
        let entries = json["files"].as_array().ok_or(READ)?;
        assert_eq!(entries.len(), 3);
        for path in [A, B, "Users/Fixture/Documents/empty.pdf"] {
            let bytes = disk::read(base.join(path))?;
            assert_eq!(disk::read(lab.root.path().join("src").join(path))?, bytes);
            let digest = format!("{:x}", Sha256::digest(&bytes));
            assert!(
                entries
                    .iter()
                    .any(|e| e["path"] == path && e["sha256"] == digest.as_str())
            );
        }
        assert!(!base.join("Users/Fixture/AppData").exists());
        assert!(!base.join("Users/Fixture/Documents/skipped.mp4").exists());
        for line in preview
            .lines
            .iter()
            .chain(&out.lines)
            .chain(&checked.lines)
            .cloned()
            .chain(lab.rx.try_iter())
        {
            assert!(
                !line.contains("Fixture")
                    && !line.contains("Personale")
                    && !line.contains("Scatto")
            );
        }
        Ok(())
    }

    #[test]
    fn resumes_only_at_a_verified_boundary_without_touching_existing_bytes() -> TestResult {
        let lab = Lab::new()?;
        let previous = lab.seed(b"synthetic pdf")?;
        let base = lab.root.path().join("dst").join(&previous.folder);
        let id = disk::metadata(base.join(A))?.ino();
        assert!(lab.run(Step::Check(&previous.token)).is_err());
        let next = lab.run(Step::Review)?;
        assert!(next.lines.iter().any(|s| s.contains("già verificati 1")));
        lab.run(Step::Copy(&next.token))?;
        lab.run(Step::Check(&next.token))?;
        assert_eq!(disk::metadata(base.join(A))?.ino(), id);
        assert_eq!(disk::read(base.join(A))?, b"synthetic pdf");
        assert_eq!(disk::read(base.join(B))?.len(), 300_000);
        Ok(())
    }

    #[test]
    fn incomplete_or_unrelated_destination_is_never_overwritten() -> TestResult {
        for sample in [&b"short"[..], &b"synthetic xyz"[..]] {
            let lab = Lab::new()?;
            let plan = lab.seed(sample)?;
            let base = lab.root.path().join("dst").join(&plan.folder);
            assert!(lab.run(Step::Review).is_err());
            assert!(lab.run(Step::Copy(&plan.token)).is_err());
            assert_eq!(disk::read(base.join(A))?, sample);
            assert!(!base.join(DONE).exists());
        }
        let lab = Lab::new()?;
        let plan = lab.run(Step::Review)?;
        let base = lab.root.path().join("dst").join(&plan.folder);
        disk::create_dir(&base)?;
        disk::write(base.join(MANIFEST), b"foreign")?;
        assert!(lab.run(Step::Copy(&plan.token)).is_err());
        assert_eq!(disk::read(base.join(MANIFEST))?, b"foreign");
        Ok(())
    }

    #[test]
    fn reject_links_wrong_names_and_windows_case_collisions() -> TestResult {
        for kind in 0..5 {
            let lab = Lab::new()?;
            let docs = lab.root.path().join("src/Users/Fixture/Documents");
            match kind {
                0 => symlink(docs.join("Personale.PDF"), docs.join("outside.pdf"))?,
                1 => symlink(lab.root.path(), docs.join("folder.pdf"))?,
                2 => disk::hard_link(docs.join("Personale.PDF"), docs.join("extra.pdf"))?,
                3 => disk::write(docs.join("personale.pdf"), b"case conflict")?,
                _ => disk::write(docs.join("AUX.pdf"), b"reserved name")?,
            }
            assert!(lab.run(Step::Review).is_err());
        }
        let lab = Lab::new()?;
        let plan = lab.run(Step::Review)?;
        symlink(
            lab.root.path().join("src"),
            lab.root.path().join("dst").join(&plan.folder),
        )?;
        assert!(lab.run(Step::Copy(&plan.token)).is_err());
        assert!(!lab.root.path().join("src").join(MANIFEST).exists());
        Ok(())
    }

    #[test]
    fn never_follow_legacy_profile_junctions() -> TestResult {
        let lab = Lab::new()?;
        let before = lab.run(Step::Review)?;
        let docs = lab.root.path().join("src/Users/Fixture/Documents");
        symlink(lab.root.path(), docs.join("My Music"))?;
        let plan = lab.run(Step::Review)?;
        assert_ne!(plan.token, before.token);
        assert!(lab.run(Step::Copy(&before.token)).is_err());
        let copy = lab.run(Step::Copy(&plan.token))?;
        let base = lab.root.path().join("dst").join(copy.folder);
        assert!(!base.join("Users/Fixture/Documents/My Music").exists());
        let manifest: serde_json::Value = serde_json::from_slice(&disk::read(base.join(MANIFEST))?)?;
        assert_eq!(manifest["files"].as_array().ok_or(READ)?.len(), 3);
        Ok(())
    }

    #[test]
    fn case_alias_at_destination_cannot_receive_another_spelling() -> TestResult {
        let lab = Lab::new()?;
        let plan = lab.run(Step::Review)?;
        let base = lab.root.path().join("dst");
        disk::create_dir(base.join(plan.folder.to_ascii_lowercase()))?;
        assert!(lab.run(Step::Copy(&plan.token)).is_err());
        assert_eq!(disk::read_dir(base)?.count(), 1);
        Ok(())
    }

    #[test]
    fn ownership_requires_same_binding_selection_and_unchanged_files() -> TestResult {
        let lab = Lab::new()?;
        let plan = lab.run(Step::Review)?;
        assert!(
            perform(
                &lab.source,
                &lab.target,
                lab.scope,
                &"a".repeat(64),
                Step::Copy(&plan.token),
                &lab.tx
            )
            .is_err()
        );
        let subset = DataScope::request(&["salva", "pdf"]).ok_or(EMPTY)?;
        assert!(
            perform(
                &lab.source,
                &lab.target,
                subset,
                BINDING,
                Step::Copy(&plan.token),
                &lab.tx
            )
            .is_err()
        );
        disk::write(lab.root.path().join("src").join(A), b"synthetic xyz")?;
        assert!(lab.run(Step::Copy(&plan.token)).is_err());
        assert_eq!(disk::read_dir(lab.root.path().join("dst"))?.count(), 0);
        Ok(())
    }

    #[test]
    fn remount_check_rejects_an_extra_entry_or_changed_bytes() -> TestResult {
        for extra in [false, true] {
            let lab = Lab::new()?;
            let plan = lab.run(Step::Review)?;
            lab.run(Step::Copy(&plan.token))?;
            let base = lab.root.path().join("dst").join(&plan.folder);
            let name = if extra { "extra" } else { A };
            disk::write(base.join(name), b"synthetic xyz")?;
            assert!(lab.run(Step::Check(&plan.token)).is_err());
            assert!(lab.run(Step::Copy(&plan.token)).is_err());
            assert_eq!(disk::read(base.join(name))?, b"synthetic xyz");
        }
        Ok(())
    }

    #[test]
    fn reject_insufficient_space_closed_progress_and_plain_directory() -> TestResult {
        assert!(capacity(1 << 20, 4096, 1, [1].into_iter()).is_err());
        assert!(capacity(1 << 27, 4096, 1, [1, 0, 5000].into_iter()).is_ok());
        assert!(capacity(u64::MAX, 4096, 1, [u64::MAX].into_iter()).is_err());
        let lab = Lab::new()?;
        let p = lab.run(Step::Review)?;
        let src = lab.root.path().join("src");
        let dst = lab.root.path().join("dst");
        assert!(plan(&src, &dst, lab.scope, BINDING, &lab.tx).is_err());
        assert!(copy(&src, &dst, lab.scope, BINDING, &p.token, &lab.tx).is_err());
        assert!(verify(&src, &dst, lab.scope, BINDING, &p.token, &lab.tx).is_err());
        drop(lab.rx);
        assert!(
            perform(
                &lab.source,
                &lab.target,
                lab.scope,
                BINDING,
                Step::Copy(&p.token),
                &lab.tx
            )
            .is_err()
        );
        assert_eq!(disk::read_dir(dst)?.count(), 0);
        Ok(())
    }
}
