//! Rescue console and GUI. Offline targets are selected locally from the protected inventory.
#![forbid(unsafe_code)]

use kernaid_linux_pack::{
    filesystem_health::{self, FilesystemHealthState},
    hardware,
    storage_health::{self, StorageHealthState},
};
use serde::Deserialize;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    process::{Command, ExitCode},
    sync::{OnceLock, mpsc},
    time::Duration,
};

#[path = "core/assistant.rs"]
mod assistant;
#[path = "core/hardware.rs"]
mod bench_hw;
#[path = "core/disk_probe.rs"]
mod disk_probe;
#[path = "core/drivers.rs"]
mod drivers;
#[path = "core/gui/mod.rs"]
mod gui;
#[path = "core/network.rs"]
mod network;
#[path = "core/offline/mod.rs"]
mod offline;
#[path = "core/probes.rs"]
mod probes;
#[path = "core/tools.rs"]
mod tools;
#[path = "core/triage.rs"]
mod triage;
#[path = "core/wifi.rs"]
mod wifi;

const SCAN_LIMIT: Duration = Duration::from_secs(8);
const PAGE: usize = 8;
const MAX_DISKS: usize = 32;

#[cfg(feature = "fixture-repair-lab")]
#[path = "core/lab.rs"]
mod lab;

#[derive(Debug, Deserialize, Eq, PartialEq)]
struct List {
    blockdevices: Vec<Device>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
struct Device {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "maj:min")]
    identity: String,
    size: u64,
    fstype: Option<String>,
    label: Option<String>,
    pttype: Option<String>,
    parttype: Option<String>,
    #[serde(skip)]
    disk_sequence: u64,
    ro: bool,
    #[serde(default)]
    children: Vec<Device>,
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

fn inventory() -> Option<Vec<Device>> {
    let output = Command::new("/usr/bin/busybox")
        .args([
            "timeout",
            "-s",
            "KILL",
            "12",
            "/usr/bin/lsblk",
            "--json",
            "--tree",
            "--bytes",
            "--properties-by",
            "blkid",
            "--output",
            "NAME,TYPE,MAJ:MIN,SIZE,FSTYPE,PTTYPE,PARTTYPE,RO,LABEL",
        ])
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > 512 * 1024 {
        return None;
    }
    let mut disks = serde_json::from_slice::<List>(&output.stdout)
        .ok()?
        .blockdevices;
    disks.retain(|d| d.kind == "disk");
    disks.sort_by(|a, b| a.name.cmp(&b.name));
    if disks.len() > MAX_DISKS
        || disks.windows(2).any(|p| p[0].name == p[1].name)
        || disks.iter().any(|d| {
            !valid_name(&d.name)
                || d.children.len() > 128
                || d.children
                    .iter()
                    .any(|v| !valid_name(&v.name) || v.kind != "part" || !v.children.is_empty())
        })
    {
        return None;
    }
    // The kernel assigns a new disk sequence even when a replacement reuses
    // the same name, major/minor pair and size. Do not retain disk serials.
    for disk in &mut disks {
        disk.disk_sequence = fs::read_to_string(format!("/sys/block/{}/diskseq", disk.name))
            .ok()?
            .trim()
            .parse()
            .ok()?;
    }
    Some(disks)
}

fn protect(disks: &[Device]) -> bool {
    // Set the volatile kernel read-only flag only. Verify it by enumerating again.
    for d in disks
        .iter()
        .flat_map(|d| std::iter::once(d).chain(&d.children))
    {
        if !d.ro
            && !Command::new("/usr/sbin/blockdev")
                .args(["--setro", &format!("/dev/{}", d.name)])
                .output()
                .is_ok_and(|o| o.status.success())
        {
            return false;
        }
    }
    true
}

fn locked(disks: &[Device]) -> bool {
    disks
        .iter()
        .all(|d| d.ro && d.children.iter().all(|v| v.ro))
}

fn mark(line: &str) {
    // A disconnected UART can stall on carrier or drain. Diagnostics are
    // best effort and must never exert backpressure on keyboard input.
    static EVENTS: OnceLock<mpsc::SyncSender<String>> = OnceLock::new();
    let sender = EVENTS.get_or_init(|| {
        let (send, receive) = mpsc::sync_channel::<String>(32);
        let _ = std::thread::Builder::new().spawn(move || {
            if let Ok(mut uart) = OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                .open("/dev/ttyS0")
            {
                for event in receive {
                    let _ = writeln!(uart, "{event}");
                }
            }
        });
        send
    });
    let _ = sender.try_send(line.to_owned());
}

fn boot() -> (&'static str, &'static str) {
    if !std::path::Path::new("/sys/firmware/efi").is_dir() {
        return ("bios", "n/a");
    }
    let read = |key| {
        fs::read(format!(
            "/sys/firmware/efi/efivars/{key}-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        ))
        .ok()
        .filter(|v| v.len() == 5)
        .map(|v| v[4])
    };
    (
        "uefi",
        match (read("SecureBoot"), read("SetupMode")) {
            (Some(1), Some(0)) => "1",
            (Some(0), _) => "0",
            _ => "?",
        },
    )
}

fn fs_name(device: &Device) -> &'static str {
    match device.fstype.as_deref() {
        Some("ext4") => "ext4",
        Some("ntfs") => "ntfs",
        Some("BitLocker" | "bitlocker") => "BitLocker",
        Some("crypto_LUKS") => "LUKS",
        Some("vfat") => "FAT",
        Some("iso9660") => "ISO",
        Some("swap") => "swap",
        Some("btrfs") => "Btrfs",
        Some("xfs") => "XFS",
        Some("LVM2_member") => "LVM",
        Some("linux_raid_member") => "RAID",
        Some("exfat") => "exFAT",
        _ => "n.d.",
    }
}

fn verdict(state: FilesystemHealthState) -> (&'static str, &'static str) {
    match state {
        FilesystemHealthState::Healthy => {
            ("healthy", "Nessun errore rilevato dal controllo limitato.")
        }
        FilesystemHealthState::RepairRequired => (
            "repair-required",
            "Errori rilevati. Clona prima di tentare un ripristino.",
        ),
        FilesystemHealthState::Degraded => (
            "degraded",
            "Risultato parziale. Verifica una copia del volume.",
        ),
        FilesystemHealthState::Unsupported => (
            "unsupported",
            "Esito non disponibile. Non escludere un guasto.",
        ),
    }
}

#[derive(Clone)]
struct Selection {
    reference: String,
    fs: &'static str,
    identity: String,
}

fn rows(
    disks: &[Device],
    health: &storage_health::StorageHealthSnapshot,
) -> (Vec<String>, Vec<Selection>) {
    let mut lines = Vec::new();
    let mut choices = Vec::new();
    for (i, d) in disks.iter().enumerate() {
        if fs_name(d) == "ISO" || d.children.iter().any(|v| fs_name(v) == "ISO") {
            lines.push(format!(
                "{}   Immagine ISO   |   Esclusa dalla verifica",
                d.name
            ));
            continue;
        }
        let reference = format!("disk-{}", i + 1);
        let sample = health
            .disks
            .get(i)
            .filter(|s| s.disk_ref == reference && health.disks.len() == disks.len());
        let (smart, stop) = match sample.map(|s| s.state) {
            Some(StorageHealthState::Healthy) => ("OK", false),
            Some(StorageHealthState::Degraded) => ("DEGRADATO", true),
            Some(StorageHealthState::Failing) => ("GUASTO", true),
            _ => ("n.d.", false),
        };
        let table = match d.pttype.as_deref() {
            Some("gpt") => "GPT",
            Some("dos") => "MBR",
            _ => "---",
        };
        let temperature = sample
            .and_then(|s| s.temperature_celsius)
            .map(|t| format!(" {t}C"))
            .unwrap_or_default();
        let capacity = if d.size < 1073741824 {
            format!("{} MiB", d.size / 1048576)
        } else {
            format!("{:.1} GiB", d.size as f64 / 1073741824.0)
        };
        lines.push(format!(
            "{}   {capacity}   {table}   SMART {smart}{temperature}",
            d.name
        ));
        if stop {
            lines.push("  ! Interrompi i test. Acquisisci una copia prima del recupero.".into());
        }
        if table == "GPT"
            && d.children
                .iter()
                .any(|v| matches!(fs_name(v), "ntfs" | "ext4" | "BitLocker"))
            && !d.children.iter().any(is_esp)
        {
            lines.push("  UEFI: ESP non rilevata qui. Verifica anche gli altri dischi.".into());
        }
        let volumes = if d.children.is_empty() {
            std::slice::from_ref(d)
        } else {
            &d.children
        };
        for (j, v) in volumes.iter().enumerate() {
            let fs = fs_name(v);
            let detail = match fs {
                "FAT" if is_esp(v) => "Partizione di sistema EFI".into(),
                _ if is_esp(v) => "ESP: FAT non rilevato".into(),
                "ext4" | "ntfs" if !stop => {
                    choices.push(Selection {
                        reference: if d.children.is_empty() {
                            reference.clone()
                        } else {
                            format!("{reference}/volume-{}", j + 1)
                        },
                        fs,
                        identity: v.identity.clone(),
                    });
                    format!("[{}] Verifica in sola lettura", choices.len())
                }
                "BitLocker" | "LUKS" => "Cifrato. Serve la chiave.".into(),
                "ISO" => "Supporto live".into(),
                _ => String::new(),
            };
            lines.push(format!(
                "  {:<12} {:>8.1} MiB   {:<9} {detail}",
                v.name,
                v.size as f64 / 1048576.0,
                fs
            ));
        }
    }
    if disks
        .iter()
        .all(|d| fs_name(d) == "ISO" || d.children.iter().any(|v| fs_name(v) == "ISO"))
    {
        lines.push("Nessun disco da testare. Verifica il controller e ripeti con R.".into());
    }
    (lines, choices)
}

fn is_esp(v: &Device) -> bool {
    v.parttype.as_deref().is_some_and(|id| {
        id.eq_ignore_ascii_case("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
            || id.eq_ignore_ascii_case("0xef")
    })
}

fn read_choice() -> String {
    print!("\n> ");
    let _ = io::stdout().flush();
    input_line()
}

fn input_line() -> String {
    let mut line = String::new();
    if io::stdin().read_line(&mut line).unwrap_or_default() == 0 {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    line.trim().to_ascii_lowercase()
}

fn scan() -> Option<(Vec<Device>, storage_health::StorageHealthSnapshot)> {
    let _lease = offline::DISK_GATE.try_lock().ok()?;
    let disks = inventory()
        .filter(|ds| protect(ds))
        .and_then(|_| inventory())
        .filter(|ds| locked(ds))?;
    let health = storage_health::collect_current_machine();
    (inventory()? == disks).then_some((disks, health))
}

struct Machine {
    mode: &'static str,
    secure: &'static str,
    cpu: String,
    ram: String,
}

fn machine() -> Machine {
    let (mode, secure) = probes::Probes::default()
        .run(Duration::from_secs(1), boot)
        .unwrap_or(("n.d.", "?"));
    let (processor, memory) = hardware::collect_cpu_and_memory();
    let cpu = processor
        .models
        .first()
        .map_or("n.d.", String::as_str)
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(56)
        .collect::<String>();
    let ram = memory
        .total_bytes
        .map(|n| format!("{} MiB", n / 1048576))
        .unwrap_or_else(|| "n.d.".into());
    Machine {
        mode,
        secure,
        cpu,
        ram,
    }
}

type Results = std::collections::BTreeMap<String, String>;

fn storage_warning(lines: &[String], results: &Results) -> bool {
    // A warning out of preview range still takes priority over all tests.
    lines.iter().any(|l| l.starts_with("  ! Interrompi"))
        || results
            .values()
            .any(|s| s.ends_with(": repair-required") || s.ends_with(": degraded"))
}

fn evidence(
    system: &str,
    lines: &[String],
    choices: &[Selection],
    results: &Results,
) -> (String, Vec<usize>) {
    let mut summary = system.to_owned();
    summary.push_str(&format!("Ethernet Rescue · {}\n", network::current().1));
    for (group, title) in [("net", "rete"), ("storage", "dischi"), ("input", "USB")] {
        summary.push_str(&format!(
            "Moduli {title} · {}\n",
            drivers::driver_status(group)
        ));
    }
    let danger = storage_warning(lines, results);
    if danger {
        summary.push_str(triage::STOP);
        summary.push('\n');
    }
    for line in lines.iter().take(32) {
        summary.push_str(line);
        summary.push('\n');
    }
    if lines.len() > 32 {
        summary.push_str("Inventario parziale.\n");
    }
    for result in results.values().take(16) {
        summary.push_str(result);
        summary.push('\n');
    }
    let available: Vec<_> = (1..=choices.len())
        .filter(|n| {
            !danger
                && !results.contains_key(&n.to_string())
                && summary.contains(&format!("[{n}] Verifica"))
        })
        .collect();
    summary.push_str(&format!(
        "Controlli disponibili non eseguiti: {available:?}\n"
    ));
    (summary, available)
}

fn check_volume(selected: &Selection) -> FilesystemHealthState {
    filesystem_health::collect_selected(&selected.reference, selected.fs, &selected.identity)
        .map_or(FilesystemHealthState::Unsupported, |s| s.state)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    if let Some(action) = args.next() {
        return match (action.as_str(), args.next(), args.next()) {
            ("--gui", None, None) => {
                if fs::read_to_string("/proc/cmdline")
                    .is_ok_and(|cmd| cmd.split_ascii_whitespace().any(|arg| arg == "kernaid.gpu"))
                {
                    mark("KERNAID_GPU_BOOT_REQUEST");
                    let disks = inventory()
                        .filter(|list| protect(list))
                        .and_then(|_| inventory())
                        .filter(|list| locked(list))
                        .unwrap_or_default();
                    if gui::gpu::prepare_driver(&disks).is_err() {
                        mark("KERNAID_GPU_BOOT_UNAVAILABLE");
                    }
                }
                gui::run().unwrap_or(ExitCode::FAILURE)
            }
            ("--wifi-client", Some(nic), None) => wifi::client(&nic),
            ("--drivers", Some(group), None) => drivers::run(&group),
            _ => ExitCode::FAILURE,
        };
    }
    if std::path::Path::new("/run/gui.failed").is_file() {
        mark("KERNAID_GUI_UNAVAILABLE");
    }
    let Machine {
        mode,
        secure,
        cpu,
        ram,
    } = machine();
    let mut probes = probes::Probes::default();
    let mut hardware_job = probes::Probes::default();
    loop {
        println!("\nInventario e verifica SMART in corso (attesa massima 8 s)...");
        let (stable, lines, choices) = match probes.run(SCAN_LIMIT, scan) {
            Some(Some((disks, health))) => {
                let (lines, choices) = rows(&disks, &health);
                (Some(disks), lines, choices)
            }
            Some(None) => (
                None,
                vec!["Inventario instabile o protezione non verificata. Ripeti con R.".into()],
                vec![],
            ),
            None => (
                None,
                vec![
                    "Dischi senza risposta. Diagnosi AI disponibile senza dati disco.".into(),
                    "Controlli sospesi. R riprova dopo la fine della richiesta in corso.".into(),
                ],
                vec![],
            ),
        };
        let mut page = 0;
        let mut results = std::collections::BTreeMap::<String, String>::new();
        let mut prior = String::new();
        let pages = lines.len().div_ceil(PAGE).max(1);
        let mut message =
            "Nessun volume montato. Per i dati importanti lavora su una copia.".to_owned();
        loop {
            print!(
                "\x1b[2J\x1b[H\x1b[1;36m  KernAid   /   Rescue AI   0.1.0-rc.20\x1b[0m      SOLA LETTURA\n\n"
            );
            let net = network::current();
            network::show(net);
            println!();
            println!("  {cpu}\n  RAM {ram}   |   {mode}   |   Secure Boot {secure}\n");
            for line in lines.iter().skip(page * PAGE).take(PAGE) {
                println!("  {line}");
            }
            println!("\n  n.d. = stato sconosciuto. NTFS: controllo limitato, senza riparazione.");
            println!("  \x1b[1;33m{message}\x1b[0m\n");
            println!(
                "  Numero + Invio  Verifica    N  Pagina {}/{}    R  Nuova scansione",
                page + 1,
                pages
            );
            println!("  H Hardware   C Rinnova rete   D Driver   S Spegni   B Riavvia   + Invio");
            #[cfg(feature = "fixture-repair-lab")]
            println!("  L  Laboratorio fstab in RAM (solo dati di esempio)");
            if stable.is_some() {
                mark(&format!(
                    "KERNAID_CORE_READY mode={mode} secure={secure} choices={}",
                    choices.len()
                ));
            } else {
                mark("KERNAID_CORE_INVENTORY_UNAVAILABLE");
            }
            let input = network::read_choice(net);
            match input.as_str() {
                "" | "ai" => {
                    if stable.is_some() && probes.run(SCAN_LIMIT, inventory).flatten() != stable {
                        break;
                    }
                    let (summary, available) = evidence(
                        &format!("CPU {cpu}, RAM {ram}, boot {mode}, Secure Boot {secure}\n"),
                        &lines,
                        &choices,
                        &results,
                    );
                    if let Err(error) = assistant::consult(&summary, &mut prior, &available) {
                        mark("KERNAID_AI_UNAVAILABLE");
                        println!("  {error}\n  Premi Invio per tornare alla diagnosi.");
                        read_choice();
                    }
                }
                #[cfg(feature = "fixture-repair-lab")]
                "l" => {
                    if lab::run().is_err() {
                        println!("  Verifica fallita. Laboratorio interrotto. Premi Invio.");
                        mark("KERNAID_LAB_FAILED");
                        read_choice();
                    }
                    break;
                }
                "s" => return ExitCode::from(20),
                "b" => return ExitCode::from(21),
                "r" => break,
                "c" => message = network::refresh().into(),
                "h" | "hardware" => {
                    println!("  Diagnostica hardware locale in corso…");
                    if let Some(lines) = hardware_job.run(Duration::from_secs(8), bench_hw::probe) {
                        print!("\x1b[2J\x1b[H");
                        println!("  Hardware   /   Prove rapide locali   /   Nessun invio\n");
                        for line in &lines {
                            println!("  {line}");
                        }
                        mark("KERNAID_CORE_HARDWARE_READY");
                    } else {
                        println!("  Prova occupata o scaduta. Esito incerto.");
                    }
                    println!("\n  Invio   Torna alla diagnosi");
                    read_choice();
                }
                "d" => {
                    drivers::display();
                    read_choice();
                }
                "n" => page = (page + 1) % pages,
                _ => {
                    if input.starts_with('0')
                        || input.len() > 4
                        || !input.bytes().all(|b| b.is_ascii_digit())
                    {
                        message = "Usa il numero accanto al volume e premi Invio.".into();
                        continue;
                    }
                    let Some(choice) = input
                        .parse::<usize>()
                        .ok()
                        .and_then(|n| n.checked_sub(1))
                        .and_then(|i| choices.get(i))
                    else {
                        message = "Selezione non disponibile.".into();
                        continue;
                    };
                    if probes.run(SCAN_LIMIT, inventory).flatten() != stable {
                        break;
                    }
                    println!(
                        "  Controllo {} in corso (30 s piu' verifica del disco)...",
                        choice.fs
                    );
                    let selected = choice.clone();
                    let Some(state) =
                        probes.run(Duration::from_secs(35), move || check_volume(&selected))
                    else {
                        break;
                    };
                    if probes.run(SCAN_LIMIT, inventory).flatten() != stable {
                        break;
                    }
                    let (code, advice) = verdict(state);
                    results.insert(input.clone(), format!("[{input}] {}: {code}", choice.fs));
                    message = format!("[{input}] {advice}");
                    mark(&format!("KERNAID_CORE_CHECK fs={} state={code}", choice.fs));
                }
            }
        }
    }
}
