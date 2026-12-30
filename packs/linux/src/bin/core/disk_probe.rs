//! Short direct reads from one explicitly selected, idle, protected SSD.
//! Disk contents never cross the read boundary. No mount, write or self-test.
use crate::{
    Device,
    offline::DISK_GATE,
    storage_health::{self, StorageDiskHealth, StorageHealthSnapshot, StorageHealthState},
    valid_name,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Seek, SeekFrom},
    os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, Instant},
};

const COUNT: usize = 64;
const CHUNK: usize = 64 * 1024;
const ALIGN: u64 = 4096;
const MIN_SIZE: u64 = 64 * 1024 * 1024;
const STALE: &str = "Identità o protezione del disco incerta. Aggiorna l’inventario.";
const BUSY: &str = "Disco occupato o uso incerto. Chiudi le altre operazioni.";
const SMART: &str = "SMART incerto o assente. Evita prove sul disco originale.";
const RISK: &str = "SMART a rischio. Ferma le prove e metti prima al sicuro i dati.";
const DIRECT: &str = "Lettura diretta non disponibile. Esito inconcludente.";
const TIMEOUT: &str = "Tempo limite raggiunto. Esito parziale, evita di insistere.";
const IO_FAILURE: &str = "Lettura incompleta o fallita. Ferma le prove e proteggi i dati.";
type Check<T> = Result<T, &'static str>;

fn smart(h: &StorageDiskHealth) -> Check<()> {
    if matches!(
        h.state,
        StorageHealthState::Failing | StorageHealthState::Degraded
    ) || h.overall_passed == Some(false)
        || h.media_errors.is_some_and(|v| v != 0)
        || h.critical_warning.is_some_and(|v| v != 0)
        || h.percentage_used.is_some_and(|v| v >= 90)
        || h.available_spare_percent.is_some_and(|v| v <= 10)
        || h.temperature_celsius.is_some_and(|v| v >= 70)
    {
        return Err(RISK);
    }
    if h.state != StorageHealthState::Healthy
        || !(h.overall_passed == Some(true) || h.critical_warning == Some(0))
    {
        return Err(SMART);
    }
    Ok(())
}

fn nodes(d: &Device) -> impl Iterator<Item = &Device> {
    std::iter::once(d).chain(&d.children)
}

fn selected_disk<'a>(
    disks: &'a [Device],
    health: &StorageHealthSnapshot,
    index: usize,
) -> Check<&'a Device> {
    let d = disks.get(index).ok_or(STALE)?;
    if !health.validate()
        || disks.len() != health.disks.len()
        || disks.windows(2).any(|p| p[0].name >= p[1].name)
        || health.disks[index].disk_ref != format!("disk-{}", index + 1)
    {
        return Err(STALE);
    }
    smart(&health.disks[index])?;
    if d.kind != "disk"
        || d.disk_sequence == 0
        || disks
            .iter()
            .filter(|x| x.disk_sequence == d.disk_sequence)
            .count()
            != 1
        || d.children
            .iter()
            .any(|p| p.kind != "part" || !p.children.is_empty())
        || nodes(d).any(|n| {
            !valid_name(&n.name)
                || !n.ro
                || n.identity.is_empty()
                || disks
                    .iter()
                    .flat_map(nodes)
                    .filter(|v| v.identity == n.identity || v.name == n.name)
                    .count()
                    != 1
        })
    {
        return Err(STALE);
    }
    if nodes(d).any(|n| {
        n.fstype.as_deref() == Some("iso9660")
            || n.label
                .as_deref()
                .is_some_and(|s| s.trim().to_ascii_uppercase().starts_with("KERNAID"))
    }) {
        return Err("Supporto di avvio o di lavoro escluso dalle prove.");
    }
    if d.size < MIN_SIZE || !d.size.is_multiple_of(ALIGN) {
        return Err("Dimensione del disco non adatta al campionamento.");
    }
    Ok(d)
}

fn attr(path: &Path, key: &str) -> Check<String> {
    fs::read_to_string(path.join(key))
        .map(|s| s.trim().to_owned())
        .map_err(|_| STALE)
}

fn identity(root: &Path, d: &Device) -> Check<()> {
    if attr(root, "diskseq")? != d.disk_sequence.to_string()
        || attr(root, "dev")? != d.identity
        || attr(root, "size")? != (d.size / 512).to_string()
        || attr(root, "ro")? != "1"
    {
        return Err(STALE);
    }
    Ok(())
}

fn unmounted(d: &Device, mounts: &str) -> Check<()> {
    if mounts.is_empty() {
        return Err(BUSY);
    }
    for row in mounts.lines() {
        let id = row.split_ascii_whitespace().nth(2).ok_or(BUSY)?;
        if nodes(d).any(|dev| dev.identity == id) {
            return Err(BUSY);
        }
    }
    Ok(())
}

fn ready(root: &Path, d: &Device) -> Check<()> {
    identity(root, d)?;
    if attr(root, "queue/rotational")? != "0"
        || attr(root, "removable")? != "0"
        || !root.join("device").is_dir()
    {
        return Err("Questa prova richiede un disco fisso non rotazionale.");
    }
    // Count partition entries from sysfs only. Never infer a new device
    // path from this enumeration, even when a partition was just added.
    let mut partitions = 0;
    for entry in fs::read_dir(root).map_err(|_| STALE)? {
        let entry = entry.map_err(|_| STALE)?;
        if entry.file_type().map_err(|_| STALE)?.is_dir()
            && entry
                .path()
                .join("partition")
                .try_exists()
                .map_err(|_| STALE)?
        {
            partitions += 1;
        }
    }
    if partitions != d.children.len() {
        return Err(STALE);
    }
    let inflight = attr(root, "inflight")?;
    if !inflight.split_ascii_whitespace().eq(["0", "0"]) {
        return Err(BUSY);
    }
    for n in nodes(d) {
        let path = if n.kind == "disk" {
            root.to_owned()
        } else {
            root.join(&n.name)
        };
        if attr(&path, "dev")? != n.identity
            || attr(&path, "ro")? != "1"
            || attr(&path, "size")? != (n.size / 512).to_string()
        {
            return Err(STALE);
        }
        if fs::read_dir(path.join("holders"))
            .map_err(|_| BUSY)?
            .next()
            .is_some()
        {
            return Err(BUSY);
        }
    }
    unmounted(
        d,
        &fs::read_to_string("/proc/self/mountinfo").map_err(|_| BUSY)?,
    )
}

fn io_error(e: io::Error) -> &'static str {
    match e.raw_os_error() {
        Some(libc::EBUSY) => BUSY,
        Some(libc::EOPNOTSUPP | libc::EINVAL) => DIRECT,
        _ => IO_FAILURE,
    }
}

fn pin(d: &Device) -> Check<File> {
    // O_EXCL on the entire block device also conflicts with mounts and
    // swap on its partitions. Never fall back to a shared or cached read.
    let mut disk = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_EXCL | libc::O_DIRECT)
        .open(Path::new("/dev").join(&d.name))
        .map_err(io_error)?;
    let stat = disk.metadata().map_err(|_| STALE)?;
    let id = stat.rdev();
    if !stat.file_type().is_block_device()
        || format!("{}:{}", rustix::fs::major(id), rustix::fs::minor(id)) != d.identity
        || disk.seek(SeekFrom::End(0)).map_err(|_| STALE)? != d.size
    {
        return Err(STALE);
    }
    Ok(disk)
}

#[repr(align(4096))]
struct Buffer([u8; CHUNK]);

#[derive(Default)]
struct Measurements {
    complete: usize,
    slowest: Duration,
}

fn sample(
    size: u64,
    deadline: Instant,
    stats: &mut Measurements,
    mut guard: impl FnMut() -> Check<()>,
    mut read: impl FnMut(&mut [u8], u64) -> io::Result<usize>,
) -> Check<()> {
    if size < MIN_SIZE || !size.is_multiple_of(ALIGN) {
        return Err(STALE);
    }
    let mut buffer = Buffer([0; CHUNK]);
    let last = (size - CHUNK as u64) / ALIGN;
    for i in 0..COUNT {
        guard()?;
        // Aligned windows include the start and end, even on very large disks.
        let offset = (last * i as u64 / (COUNT - 1) as u64) * ALIGN;
        let t = Instant::now();
        if t >= deadline {
            return Err(TIMEOUT);
        }
        let result = read(&mut buffer.0, offset);
        stats.slowest = stats.slowest.max(t.elapsed());
        buffer.0.fill(0);
        std::hint::black_box(&buffer.0);
        if result.map_err(io_error)? != CHUNK {
            return Err(IO_FAILURE);
        }
        guard()?;
        if Instant::now() >= deadline {
            return Err(TIMEOUT);
        }
        stats.complete += 1;
    }
    Ok(())
}

fn run(d: &Device, deadline: Instant) -> Check<Vec<String>> {
    let _lease = DISK_GATE.try_lock().map_err(|_| BUSY)?;
    let root = Path::new("/sys/block").join(&d.name);
    ready(&root, d)?;
    let file = pin(d)?;
    ready(&root, d)?;
    let fresh = storage_health::read_selected(&d.name).ok_or(SMART)?;
    smart(&fresh)?;
    ready(&root, d)?;
    let start = Instant::now();
    let mut stats = Measurements::default();
    let status = sample(
        d.size,
        deadline.min(start + Duration::from_secs(5)),
        &mut stats,
        || identity(&root, d),
        |buf, pos| file.read_at(buf, pos),
    );
    let elapsed = start.elapsed().as_millis();
    ready(&root, d)?;
    let title = status
        .err()
        .unwrap_or("Campioni leggibili. La superficie restante non è stata provata.");
    let temp = fresh
        .temperature_celsius
        .map(|v| format!(" · {v} °C"))
        .unwrap_or_default();
    Ok(vec![
        title.into(),
        format!("SMART prima del test · nessun allarme{temp}"),
        format!(
            "Letture complete · {}/{} da 64 KiB · {:.1} GiB totali",
            stats.complete,
            COUNT,
            d.size as f64 / 1073741824.
        ),
        format!(
            "Campionamento · {elapsed} ms · lettura più lenta {:.2} ms",
            stats.slowest.as_secs_f64() * 1000.
        ),
        "Nessuna scrittura. La prova non verifica l’integrità dei file.".into(),
    ])
}

pub(super) fn probe(
    disks: &[Device],
    health: &StorageHealthSnapshot,
    selected: usize,
) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    selected_disk(disks, health, selected)
        .and_then(|d| run(d, deadline))
        .unwrap_or_else(|reason| {
            vec![
                reason.into(),
                "Nessun esito valido per la superficie.".into(),
            ]
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Vec<Device>, StorageHealthSnapshot) {
        let mut disk: Device = serde_json::from_str(
            r#"{"type":"disk","name":"sda","maj:min":"8:0","size":134217728,"ro":true,
            "children":[{"type":"part","name":"sda1","maj:min":"8:1","size":67108864,"ro":true}]}"#,
        )
        .expect("fixture");
        disk.disk_sequence = 43;
        let health = StorageHealthSnapshot {
            schema_version: storage_health::SCHEMA_VERSION.into(),
            scope: storage_health::SCOPE.into(),
            kind: storage_health::KIND.into(),
            enumeration_status: storage_health::StorageEnumerationStatus::Complete,
            findings: Vec::new(),
            disks: vec![StorageDiskHealth {
                disk_ref: "disk-1".into(),
                state: StorageHealthState::Healthy,
                overall_passed: Some(true),
                critical_warning: None,
                media_errors: None,
                temperature_celsius: Some(33),
                available_spare_percent: None,
                percentage_used: None,
            }],
        };
        (vec![disk], health)
    }

    #[test]
    fn requires_a_single_explicit_protected_non_boot_device() {
        let (mut disks, mut health) = fixture();
        assert!(selected_disk(&disks, &health, 0).is_ok());
        assert!(selected_disk(&disks, &health, 1).is_err());
        health.disks[0].disk_ref = "disk-2".into();
        assert!(selected_disk(&disks, &health, 0).is_err());
        health.disks[0].disk_ref = "disk-1".into();
        disks[0].children[0].ro = false;
        assert!(selected_disk(&disks, &health, 0).is_err());
        disks[0].children[0].ro = true;
        disks[0].children[0].label = Some("kernaid".into());
        assert!(selected_disk(&disks, &health, 0).is_err());
        disks[0].children[0].label = None;
        disks[0].children[0].identity = "8:0".into();
        assert!(selected_disk(&disks, &health, 0).is_err());
        disks[0].children.clear();
        disks[0].disk_sequence = 0;
        assert!(selected_disk(&disks, &health, 0).is_err());
        disks[0].disk_sequence = 23;
        disks[0].name = "../sda".into();
        assert!(selected_disk(&disks, &health, 0).is_err());
    }

    #[test]
    fn no_mounts_on_parent_or_partitions_even_if_read_only() {
        let (disks, _) = fixture();
        for mount in ["", "broken", "42 12 8:0 / /disk ro", "41 12 8:1 / /part ro"] {
            assert_eq!(unmounted(&disks[0], mount), Err(BUSY));
        }
        assert!(unmounted(&disks[0], "43 12 8:11 / /other ro").is_ok());
    }

    #[test]
    fn contradictory_or_missing_smart_blocks_reading() {
        let (_, mut health) = fixture();
        let h = &mut health.disks[0];
        assert_eq!(smart(h), Ok(()));
        h.media_errors = Some(1);
        assert_eq!(smart(h), Err(RISK));
        h.media_errors = Some(0);
        h.overall_passed = None;
        assert_eq!(smart(h), Err(SMART));
        h.critical_warning = Some(0);
        assert_eq!(smart(h), Ok(()));
        h.temperature_celsius = Some(72);
        assert_eq!(smart(h), Err(RISK));
        h.temperature_celsius = None;
        h.state = StorageHealthState::Degraded;
        assert_eq!(smart(h), Err(RISK));
        h.state = StorageHealthState::PermissionUnavailable;
        assert_eq!(smart(h), Err(SMART));
    }

    #[test]
    fn bounded_windows_span_whole_device_without_overlap() {
        for size in [MIN_SIZE, MIN_SIZE + ALIGN, u64::MAX - ALIGN + 1] {
            let mut offsets = Vec::new();
            let mut stats = Measurements::default();
            let status = sample(
                size,
                Instant::now() + Duration::from_secs(10),
                &mut stats,
                || Ok(()),
                |b, pos| {
                    assert_eq!(b.as_ptr() as usize % ALIGN as usize, 0);
                    assert_eq!(pos % ALIGN, 0);
                    offsets.push(pos);
                    Ok(b.len())
                },
            );
            assert_eq!(status, Ok(()));
            assert_eq!(offsets.len(), COUNT);
            assert_eq!(stats.complete * CHUNK, 4 * 1024 * 1024);
            assert_eq!(offsets[0], 0);
            assert_eq!(offsets[COUNT - 1], size - CHUNK as u64);
            assert!(
                offsets
                    .windows(2)
                    .all(|pair| pair[0] + CHUNK as u64 <= pair[1])
            );
        }
    }

    #[test]
    fn short_read_error_timeout_or_changed_disk_stops_the_probe() {
        let mut stats = Measurements::default();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut reads = 0;
        let status = sample(
            MIN_SIZE,
            deadline,
            &mut stats,
            || Ok(()),
            |b, _| {
                reads += 1;
                Ok(if reads == 2 { 1 } else { b.len() })
            },
        );
        assert_eq!(status, Err(IO_FAILURE));
        assert_eq!((reads, stats.complete), (2, 1));
        assert_eq!(
            sample(
                MIN_SIZE,
                deadline,
                &mut stats,
                || Ok(()),
                |_, _| Err(io::Error::from_raw_os_error(libc::EIO))
            ),
            Err(IO_FAILURE)
        );
        assert_eq!(
            sample(
                MIN_SIZE,
                Instant::now(),
                &mut stats,
                || Ok(()),
                |_, _| {
                    reads += 1;
                    Ok(CHUNK)
                }
            ),
            Err(TIMEOUT)
        );
        assert_eq!(reads, 2);
        let mut guards = 0;
        let changed = sample(
            MIN_SIZE,
            deadline,
            &mut stats,
            || {
                guards += 1;
                if guards == 1 { Ok(()) } else { Err(STALE) }
            },
            |_, _| {
                reads += 1;
                Ok(CHUNK)
            },
        );
        assert_eq!(changed, Err(STALE));
        assert_eq!((reads, stats.complete), (3, 1));
    }
}
