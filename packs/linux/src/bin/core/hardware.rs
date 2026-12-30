//! Short local checks for Rescue. Only the local hardware or Wi-Fi UI can
//! request radio drivers. The passive measurement never requests a connection.
use super::{network, probes::Probes};
use std::{
    fs::{self, File},
    hint::black_box,
    io::{BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

// Keep independent deadlines. A stuck NIC or sensor must not make the other
// checks disappear. Retries cannot pile up workers for the same driver.
type Check = (&'static str, u64, fn() -> Vec<String>);
pub fn probe() -> Vec<String> {
    run(false)
}

/// Only for the local Hardware button or F6. A question, model request or
/// background refresh must never invoke the driver loader.
pub fn probe_on_request() -> Vec<String> {
    run(true)
}

fn run(manual: bool) -> Vec<String> {
    let checks: [Check; 6] = [
        ("CPU", 350, cpu),
        ("RAM", 1800, memory),
        ("Video", 600, graphics),
        ("Sensori", 500, sensors),
        (
            "Rete",
            if manual { 3900 } else { 750 },
            if manual { requested_links } else { links },
        ),
        ("Firmware", 400, firmware),
    ];
    static SLOTS: OnceLock<[Mutex<Probes>; 6]> = OnceLock::new();
    let slots = SLOTS.get_or_init(Default::default);
    let mut rows = Vec::new();
    for ((label, ms, check), slot) in checks.into_iter().zip(slots) {
        let output = slot
            .try_lock()
            .ok()
            .and_then(|mut worker| worker.run(Duration::from_millis(ms), check));
        if let Some(lines) = output {
            rows.extend(lines);
        } else {
            rows.push(format!(
                "{label} · prova occupata o scaduta. Esito incerto."
            ));
        }
    }
    rows
}

fn text(path: impl AsRef<Path>, limit: u64) -> Option<String> {
    let mut value = String::new();
    File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_string(&mut value)
        .ok()?;
    (value.len() as u64 <= limit).then_some(value)
}

fn number(path: impl AsRef<Path>) -> Option<u64> {
    text(path, 32)?.trim().parse().ok()
}

fn entries(path: &str, max: usize) -> Option<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for item in fs::read_dir(path).ok()? {
        if paths.len() == max {
            return None;
        }
        paths.push(item.ok()?.path());
    }
    Some(paths)
}

// All sums are exact integers below 2^53. Compare the two datapaths
// against the independently evaluated sum n(n+1)(2n+1)/6.
fn sums() -> (u64, f64) {
    let mut integer = 0u64;
    let mut float = 0f64;
    for i in 1u32..=65_536 {
        let a = u64::from(black_box(i));
        let b = f64::from(black_box(i));
        integer = integer.wrapping_add(a.wrapping_mul(a));
        float += b * b;
    }
    (integer, float)
}

fn cpu() -> Vec<String> {
    let expected = 93_827_139_731_456u64;
    let (a, b) = sums();
    let result = if a == expected && b == expected as f64 {
        "calcoli interi e decimali corretti su un thread. Prova breve."
    } else {
        "risultato inatteso. Ripeti il test e verifica la RAM."
    };
    vec![format!("CPU · {result}")]
}

fn kib(raw: &str, key: &str) -> Option<u64> {
    let mut rows = raw.lines().filter_map(|line| line.strip_prefix(key));
    let mut fields = rows.next()?.split_ascii_whitespace();
    let value = fields.next()?.parse().ok()?;
    (rows.next().is_none() && fields.next()? == "kB" && fields.next().is_none()).then_some(value)
}

fn sample_mib(raw: &str) -> Option<usize> {
    let free = kib(raw, "MemAvailable:")?;
    // Rescue never activates swap. Avoid exercising a pagefile if the
    // binary runs on another system or memory is under pressure.
    if kib(raw, "SwapTotal:")? != 0 || free < 128 * 1024 || free > kib(raw, "MemTotal:")? {
        return None;
    }
    Some(if free >= 512 * 1024 { 8 } else { 2 })
}

fn pattern(pass: u8, index: usize) -> u64 {
    let stamp = (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    match pass {
        0 => 0x5555_5555_5555_5555,
        1 => 0xaaaa_aaaa_aaaa_aaaa,
        2 => stamp,
        _ => !stamp,
    }
}

fn check_words(words: &mut [u64], pass: u8) -> bool {
    // Make the entire filled allocation observable before the reverse read.
    black_box(words)
        .iter()
        .enumerate()
        .rev()
        .all(|(i, &v)| v == pattern(pass, i))
}

fn exercise(words: &mut [u64]) -> bool {
    for pass in 0..4 {
        for (index, word) in words.iter_mut().enumerate() {
            *word = pattern(pass, index);
        }
        if !check_words(words, pass) {
            return false;
        }
    }
    !words.is_empty()
}

fn memory() -> Vec<String> {
    let Some(mib) = text("/proc/meminfo", 16384).as_deref().and_then(sample_mib) else {
        return vec!["RAM · test saltato. Verifica spazio libero e swap di Rescue.".into()];
    };
    let count = mib * 1024 * 1024 / size_of::<u64>();
    let mut words = Vec::new();
    if words.try_reserve_exact(count).is_err() {
        return vec!["RAM · impossibile riservare il campione. Prova saltata.".into()];
    }
    words.resize(count, 0);
    if exercise(&mut words) {
        vec![format!(
            "RAM · 4 sequenze su {mib} MiB senza errori. Copertura parziale."
        )]
    } else {
        vec!["RAM · dati discordanti. Sospendi le riparazioni e prova la memoria.".into()]
    }
}

fn pci() -> Option<Vec<String>> {
    let (mut video, mut bound, mut other_net, mut unbound) = (0, 0usize, 0, 0usize);
    for entry in entries("/sys/bus/pci/devices", 512)? {
        let raw = text(entry.join("class"), 32)?;
        let class = raw.trim().strip_prefix("0x")?;
        if class.len() != 6 {
            return None;
        }
        let driver = || entry.join("driver").try_exists().ok();
        match u32::from_str_radix(class, 16).ok()? >> 8 {
            0x0300..=0x03ff => {
                video += 1;
                bound += usize::from(driver()?);
            }
            // PCI 0280 includes Wi-Fi adapters but does not prove a radio.
            0x0280 => {
                other_net += 1;
                unbound += usize::from(!driver()?);
            }
            _ => {}
        }
    }
    let mut rows = vec![format!(
        "Video PCI · controller {video}, con driver {bound}."
    )];
    if other_net > 0 {
        rows.push(format!(
            "Rete PCI 0280 · {other_net} possibili Wi-Fi, senza driver {unbound}."
        ));
    }
    Some(rows)
}

fn drm() -> Option<String> {
    let mut cards = 0;
    let mut connected = 0;
    let mut measured = 0;
    let mut load = None;
    for entry in entries("/sys/class/drm", 128)? {
        let Some(id) = entry.file_name()?.to_str()?.strip_prefix("card") else {
            continue;
        };
        if id.parse::<u32>().is_ok() {
            cards += 1;
            let value = number(entry.join("device/gpu_busy_percent")).filter(|v| *v <= 100);
            load = load.max(value);
        } else if let Some(status) = text(entry.join("status"), 32) {
            match status.trim() {
                "connected" => {
                    connected += 1;
                    measured += 1;
                }
                "disconnected" => measured += 1,
                _ => {}
            }
        }
    }
    let screens = if measured > 0 {
        format!("{connected}/{measured}")
    } else {
        "n.d.".into()
    };
    let busy = load.map_or_else(|| "n.d.".into(), |v| format!("{v}%"));
    Some(format!(
        "DRM · schede {cards}, uscite connesse {screens}, carico max {busy}."
    ))
}

fn graphics() -> Vec<String> {
    let mut lines = pci().unwrap_or_else(|| vec!["PCI · inventario incompleto.".into()]);
    lines.push(drm().unwrap_or_else(|| "DRM · dati video non disponibili.".into()));
    lines.push("GPU · inventario e sensori. G per Vulkan e VRAM, V per lo schermo.".into());
    lines
}

fn temperature(path: &Path) -> Option<u64> {
    let mut highest = None;
    for channel in 1..=16 {
        let p = |suffix| path.join(format!("temp{channel}_{suffix}"));
        let Some(value) = number(p("input")).filter(|v| (1000..=150_000).contains(v)) else {
            continue;
        };
        if p("fault").try_exists().ok()? && number(p("fault")) != Some(0) {
            continue;
        }
        if p("enable").try_exists().ok()? && number(p("enable")) != Some(1) {
            continue;
        }
        highest = highest.max(Some(value));
    }
    highest
}

fn sensors() -> Vec<String> {
    let mut cpu = None;
    let mut gpu = None;
    if let Some(devices) = entries("/sys/class/hwmon", 64) {
        for path in devices {
            let Some(name) = text(path.join("name"), 64) else {
                continue;
            };
            match name.trim() {
                "coretemp" | "k10temp" | "zenpower" => cpu = cpu.max(temperature(&path)),
                "amdgpu" | "nouveau" | "i915" | "xe" => gpu = gpu.max(temperature(&path)),
                _ => {}
            }
        }
    }
    let show = |n: Option<u64>| n.map_or_else(|| "n.d.".into(), |v| format!("{} °C", v / 1000));
    vec![format!(
        "Sensori · massimi rilevati ora. CPU {}, GPU {}.",
        show(cpu),
        show(gpu)
    )]
}

// Linux WEXT (including cfg80211 compatibility) subtracts 256 only for dBm
// and appends a dot for newly updated levels. Unitless quality scores vary
// by driver and cannot be compared across radios or displayed as percent.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Signal {
    Dbm(i16),
    Quality(u8),
}

fn signal(raw: &str, interface: &str) -> Option<Signal> {
    let mut lines = raw.lines();
    if !lines.next()?.contains("Quality") || !lines.next()?.contains("level") {
        return None;
    }
    let mut sample = None;
    for row in lines {
        let (name, data) = row.rsplit_once(':')?;
        if name.trim() != interface {
            continue;
        }
        let fields: Vec<_> = data.split_ascii_whitespace().collect();
        if fields.len() != 10 || sample.is_some() {
            return None;
        }
        u16::from_str_radix(fields[0], 16).ok()?;
        let level = fields[2].strip_suffix('.')?.parse::<i16>().ok()?;
        let quality = fields[1]
            .strip_suffix('.')
            .unwrap_or(fields[1])
            .parse::<u8>()
            .ok()?;
        sample = match level {
            -127..=-1 => Some(Signal::Dbm(level)),
            1..=255 if fields[1].ends_with('.') && quality > 0 => Some(Signal::Quality(quality)),
            _ => return None,
        };
    }
    sample
}

#[derive(Default)]
struct Count {
    total: usize,
    linked: usize,
    unknown: usize,
}

impl Count {
    fn add(&mut self, carrier: Option<u64>) {
        self.total += 1;
        match carrier {
            Some(1) => self.linked += 1,
            Some(0) => {}
            _ => self.unknown += 1,
        }
    }
    fn summary(&self) -> String {
        if self.total == 0 {
            "nessuna interfaccia visibile".into()
        } else {
            format!(
                "link {}/{}, stato n.d. {}",
                self.linked, self.total, self.unknown
            )
        }
    }
}

// A loaded module alone does not establish that hardware was recognized.
// Only report known bindings observed on an actual wireless net interface.
// Do not expose names, MAC addresses or arbitrary link targets from sysfs.
fn bound_radio(target: &Path) -> Option<&'static str> {
    if target.parent()?.file_name()? != "module" {
        return None;
    }
    match target.file_name()?.to_str()? {
        "iwlwifi" => Some("Intel (iwlwifi)"),
        "mt7921e" => Some("MediaTek PCIe (mt7921e)"),
        "mt7921u" => Some("MediaTek USB (mt7921u)"),
        "ath5k" => Some("Atheros (ath5k)"),
        "ath9k" => Some("Atheros (ath9k)"),
        name if WIFI.split_ascii_whitespace().any(|known| known == name) => {
            if name.starts_with("rtw88_") {
                Some("Realtek (rtw88)")
            } else if name.starts_with("rtw89_") {
                Some("Realtek (rtw89)")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn link_stats(manual: bool) -> Option<Vec<String>> {
    let (mut wired, mut wifi) = (Count::default(), Count::default());
    let mut errors = Some(0u64);
    let mut speed = None;
    let mut strength = None;
    let mut quality = None;
    let radio = OnceLock::new();
    let mut bindings = std::collections::BTreeSet::new();
    let mut queried = false;
    for path in entries("/sys/class/net", 64)? {
        if number(path.join("type"))? != 1 {
            continue;
        }
        let carrier = number(path.join("carrier"));
        if path.join("wireless").try_exists().ok()? || path.join("phy80211").try_exists().ok()? {
            wifi.add(carrier);
            if manual
                && let Some(driver) = fs::read_link(path.join("device/driver/module"))
                    .ok()
                    .as_deref()
                    .and_then(bound_radio)
            {
                bindings.insert(driver);
            }
            if carrier == Some(1) {
                let name = path.file_name()?.to_str()?;
                let direct = if manual && !queried {
                    queried = true;
                    iw_reading(name).map(Signal::Dbm)
                } else {
                    None
                };
                match direct.or_else(|| {
                    radio
                        .get_or_init(|| text("/proc/net/wireless", 16384))
                        .as_deref()
                        .and_then(|s| signal(s, name))
                }) {
                    Some(Signal::Dbm(v)) => strength = strength.max(Some(v)),
                    Some(Signal::Quality(v)) => quality = Some(v),
                    None => {}
                }
            }
        } else if path.join("device").try_exists().ok()? {
            wired.add(carrier);
            if carrier == Some(1) {
                speed =
                    speed.max(number(path.join("speed")).filter(|v| (1..=1_600_000).contains(v)));
            }
            for file in ["statistics/rx_errors", "statistics/tx_errors"] {
                errors = errors.and_then(|total| total.checked_add(number(path.join(file))?));
            }
        }
    }
    let mut result = vec![format!("Ethernet · {}.", wired.summary())];
    if wired.total > 0 {
        let rate = speed.map_or_else(|| "n.d.".into(), |n| format!("{n} Mb/s"));
        let count = errors.map_or_else(|| "n.d.".into(), |n| n.to_string());
        result.push(format!(
            "Velocità max {rate} · errori RX+TX da avvio {count}."
        ));
    }
    result.push(format!("Wi-Fi · {}.", wifi.summary()));
    if !bindings.is_empty() {
        result.push(format!(
            "Driver Wi-Fi · {}.",
            bindings.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    if wifi.total > 0 {
        result.push(match (strength, quality) {
            (Some(v), _) => format!("Wi-Fi · segnale migliore rilevato {v} dBm."),
            (_, Some(v)) if wifi.linked == 1 => {
                format!("Wi-Fi · qualità {v} sulla scala del driver. RSSI n.d.")
            }
            _ => "Wi-Fi · segnale n.d. Controlla associazione e driver.".into(),
        });
    }
    result.push("Rete · osservazione locale. Accesso a Internet da verificare.".into());
    Some(result)
}

pub(super) fn net_disabled() -> bool {
    Path::new("/run/net-disabled").try_exists().unwrap_or(true)
        || network::current().0 == "disabled"
}

fn links() -> Vec<String> {
    check_links(false)
}

fn requested_links() -> Vec<String> {
    check_links(true)
}

fn check_links(manual: bool) -> Vec<String> {
    if net_disabled() {
        return vec!["Rete · disattivata in emergenza. Schede non interrogate.".into()];
    }
    let status = manual.then(load_wifi);
    let mut rows = link_stats(manual)
        .unwrap_or_else(|| vec!["Rete · inventario non disponibile o incompleto.".into()]);
    if let Some(status) = status {
        rows.insert(0, status.into());
    }
    rows
}

// Generated from the signed Debian 6.12.117 modules via rc17_wifi.py.
// Reject extra modules, reordered files or paths supplied by another source.
const WIFI: &str = "rfkill cfg80211 libarc4 mac80211 rtw88_core rtw88_pci \
    rtw88_8821c rtw88_8821ce rtw88_8822b rtw88_8822be rtw88_8822c rtw88_8822ce \
    rtw88_8723x rtw88_8723d rtw88_8723de usb_common usbcore rtw88_usb \
    rtw88_8821cu rtw88_8822bu rtw88_8822cu rtw88_8723du ath ath9k_hw \
    ath9k_common ath9k ath5k rtw89_core rtw89_pci rtw89_8851b rtw89_8851be \
    rtw89_8852a rtw89_8852ae rtw89_8852b_common rtw89_8852b rtw89_8852be \
    rtw89_8852bt rtw89_8852bte rtw89_8852c rtw89_8852ce rtw89_8922a \
    rtw89_8922ae ccm cmac crypto_null gcm cryptd crypto_simd gf128mul aesni_intel \
    iwlwifi iwlmvm mt76 mt76_connac_lib mt792x_lib mt7921_common mt7921e \
    mt76_usb mt792x_usb mt7921u";

fn radio_order() -> String {
    WIFI.split_ascii_whitespace()
        .map(|name| format!("/modules/{name}.ko\n"))
        .collect()
}

fn busybox() -> Command {
    let mut command = Command::new("/usr/bin/busybox");
    command
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

pub(super) fn load_wifi() -> &'static str {
    static STALLED: Mutex<Option<Child>> = Mutex::new(None);
    let Ok(mut stalled) = STALLED.try_lock() else {
        return "Wi-Fi · caricamento già in corso.";
    };
    if let Some(previous) = stalled.as_mut() {
        if !matches!(previous.try_wait(), Ok(Some(_))) {
            return "Wi-Fi · driver ancora occupato. Prova sospesa.";
        }
        *stalled = None;
    }
    let order = radio_order();
    if text("/modules/wifi", 4096).as_deref() != Some(&order) {
        return "Wi-Fi · elenco dei moduli assente o diverso. Caricamento sospeso.";
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut failures = 0;
    for name in WIFI.split_ascii_whitespace() {
        if Instant::now() >= deadline || net_disabled() {
            return "Wi-Fi · caricamento interrotto. Risultato parziale.";
        }
        let loaded = || Path::new(&format!("/sys/module/{name}")).is_dir();
        if loaded() {
            continue;
        }
        let path = format!("/modules/{name}.ko");
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            return "Wi-Fi · file del driver non valido. Caricamento sospeso.";
        }
        let Ok(mut child) = busybox().args(["insmod", &path]).spawn() else {
            return "Wi-Fi · caricatore non disponibile.";
        };
        loop {
            match child.try_wait() {
                Ok(Some(_)) => {
                    failures += usize::from(!loaded());
                    break;
                }
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(3)),
                _ => {
                    let _ = child.kill();
                    *stalled = Some(child);
                    return "Wi-Fi · driver lento. Prova interrotta per tempo scaduto.";
                }
            }
        }
    }
    if failures == 0 {
        "Wi-Fi · moduli caricati. Nessuna ricerca o connessione automatica."
    } else {
        "Wi-Fi · alcuni moduli non caricati. Copertura parziale."
    }
}

// Read only the signal field from the local nl80211 link report. Discard
// non-matching lines without building a string, logging or returning them.
fn iw_signal(stream: impl Read) -> Option<i16> {
    let mut prefix = b"signal:".as_slice();
    let mut payload = [0u8; 20];
    let mut pos = 0;
    let mut ignore = false;
    let mut value = None;
    for (n, item) in BufReader::new(stream).bytes().enumerate() {
        if n >= 8192 {
            return None;
        }
        let byte = item.ok()?;
        if byte == b'\n' {
            if !ignore && prefix.is_empty() {
                if value.is_some() {
                    return None;
                }
                let line = std::str::from_utf8(&payload[..pos]).ok()?;
                let mut fields = line.split_ascii_whitespace();
                let level = fields.next()?.parse::<i16>().ok()?;
                if !(-127..=-1).contains(&level)
                    || fields.next()? != "dBm"
                    || fields.next().is_some()
                {
                    return None;
                }
                value = Some(level);
            }
            prefix = b"signal:";
            pos = 0;
            ignore = false;
        } else if !ignore {
            if let Some((&expected, rest)) = prefix.split_first() {
                if prefix.len() == 7 && matches!(byte, b' ' | b'\t') {
                    continue;
                }
                if byte == expected {
                    prefix = rest;
                } else {
                    ignore = true;
                }
            } else {
                *payload.get_mut(pos)? = byte;
                pos += 1;
            }
        }
    }
    value
}

fn iw_reading(name: &str) -> Option<i16> {
    if name.is_empty()
        || name.len() > 15
        || !name.as_bytes()[0].is_ascii_alphabetic()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        || net_disabled()
    {
        return None;
    }
    // "link" queries only the current association. Never issue scan, connect,
    // power, regulatory, interface-up or rfkill commands.
    let mut child = busybox()
        .args([
            "timeout",
            "-s",
            "KILL",
            "1",
            "/usr/sbin/iw",
            "dev",
            name,
            "link",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let result = iw_signal(child.stdout.take()?);
    if child.wait().ok()?.success() {
        result
    } else {
        None
    }
}

// W is a separate, local-only action. Keep only the bounded field
// requested, dropping BSS, SSID, address and vendor lines immediately.
fn iw_fields(
    stream: impl Read,
    field: &[u8],
    mut accept: impl FnMut(&[u8]) -> Option<()>,
) -> Option<()> {
    let mut matched = Some(0);
    let mut value = [0; 24];
    let mut len = 0;
    for (n, item) in BufReader::new(stream).bytes().enumerate() {
        if n >= 2 << 20 {
            return None;
        }
        let byte = item.ok()?;
        if byte == b'\n' {
            if matched == Some(field.len()) {
                accept(&value[..len])?;
            }
            matched = Some(0);
            len = 0;
        } else if let Some(i) = matched {
            if let Some(expected) = field.get(i) {
                matched = (*expected == byte).then_some(i + 1);
            } else {
                *value.get_mut(len)? = byte;
                len += 1;
            }
        }
    }
    (matched == Some(0)).then_some(())
}

fn managed(stream: impl Read) -> Option<()> {
    let mut found = false;
    iw_fields(stream, b"\ttype ", |v| {
        (!found && v == b"managed").then_some(())?;
        found = true;
        Some(())
    })?;
    found.then_some(())
}

fn peak_signal(stream: impl Read) -> Option<i16> {
    let mut best = None;
    iw_fields(stream, b"\tsignal: ", |v| {
        let Some(value) = v.strip_suffix(b" dBm") else {
            return Some(());
        };
        let value = std::str::from_utf8(value.strip_prefix(b"-")?).ok()?;
        let (whole, fraction) = value.split_once('.')?;
        if !(1..=3).contains(&whole.len())
            || fraction.len() != 2
            || !whole
                .bytes()
                .chain(fraction.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let hundredths = whole.parse::<i32>().ok()? * 100 + fraction.parse::<i32>().ok()?;
        if !(100..=12700).contains(&hundredths) {
            return None;
        }
        let sample = -(hundredths as i16);
        best = Some(best.map_or(sample, |old: i16| old.max(sample)));
        Some(())
    })?;
    best
}

fn idle(flags: u64, oper: &str, carrier: Option<u64>) -> Option<bool> {
    // When administratively down Linux may return EINVAL for carrier.
    let up = flags & 1 != 0;
    (oper == "down"
        && flags & (0x40 | 0x10000) == 0
        && (carrier == Some(0) || (!up && carrier.is_none())))
    .then_some(up)
}

#[derive(PartialEq, Eq)]
pub(super) struct Radio {
    pub(super) name: String,
    index: u64,
    physical: PathBuf,
}

// A manual connection accepts any single managed radio exposed by the live
// kernel. The independent power-cycle/measurement trial requires a known module.
fn single_radio(require_known_driver: bool) -> Option<Radio> {
    let mut found = None;
    for path in entries("/sys/class/net", 64)? {
        let phy = path.join("phy80211");
        if !phy.try_exists().ok()? && !path.join("wireless").try_exists().ok()? {
            continue;
        }
        let name = path.file_name()?.to_str()?;
        let digits = name.strip_prefix("wlan")?;
        if found.is_some()
            || digits.is_empty()
            || digits.len() > 5
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || number(path.join("type"))? != 1
            || (require_known_driver
                && bound_radio(&fs::read_link(path.join("device/driver/module")).ok()?).is_none())
        {
            return None;
        }
        found = Some(Radio {
            name: name.into(),
            index: number(path.join("ifindex"))?,
            physical: phy.canonicalize().ok()?,
        });
    }
    found
}

impl Radio {
    pub(super) fn for_connection() -> Option<Self> {
        single_radio(false)
    }

    pub(super) fn managed_and_idle(&self, cancel: &AtomicBool) -> bool {
        self.query(false, cancel, managed).is_some() && self.state() == Some(false)
    }

    pub(super) fn state(&self) -> Option<bool> {
        let path = Path::new("/sys/class/net").join(&self.name);
        let flags = text(path.join("flags"), 32)?;
        let up = idle(
            u64::from_str_radix(flags.trim().strip_prefix("0x")?, 16).ok()?,
            text(path.join("operstate"), 32)?.trim(),
            number(path.join("carrier")),
        )?;
        (self.index > 0
            && number(path.join("ifindex"))? == self.index
            && path.join("phy80211").canonicalize().ok()? == self.physical
            && !path.join("master").try_exists().ok()?)
        .then_some(up)
    }

    pub(super) fn set_up(&self, up: bool) -> bool {
        if self.state() != Some(!up)
            || (up && (net_disabled() || single_radio(true).as_ref() != Some(self)))
        {
            return false;
        }
        busybox()
            .args([
                "timeout",
                "-s",
                "KILL",
                "2",
                "/usr/bin/busybox",
                "ip",
                "link",
                "set",
                &self.name,
                if up { "up" } else { "down" },
            ])
            .status()
            .is_ok_and(|s| s.success())
    }

    fn query<T: Send + 'static>(
        &self,
        scan: bool,
        cancel: &AtomicBool,
        parse: fn(std::process::ChildStdout) -> Option<T>,
    ) -> Option<T> {
        if net_disabled()
            || cancel.load(Ordering::Acquire)
            || self.state() != Some(scan)
            || single_radio(scan).as_ref() != Some(self)
        {
            return None;
        }
        let mut command = busybox();
        command.args([
            "timeout",
            "-s",
            "KILL",
            if scan { "20" } else { "2" },
            "/usr/sbin/iw",
            "dev",
            &self.name,
        ]);
        if scan {
            // Require a fresh passive scan. Never retry with active probing.
            command.args(["scan", "flush", "passive"]);
        } else {
            command.arg("info");
        }
        let mut child = command.stdout(Stdio::piped()).spawn().ok()?;
        let pipe = child.stdout.take()?;
        let reader = thread::Builder::new().spawn(move || parse(pipe));
        let end = Instant::now() + Duration::from_secs(if scan { 21 } else { 3 });
        loop {
            if reader.is_err()
                || cancel.load(Ordering::Acquire)
                || Instant::now() >= end
                || net_disabled()
            {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    return if status.success() {
                        reader.ok()?.join().ok()?
                    } else {
                        None
                    };
                }
                Ok(None) => thread::sleep(Duration::from_millis(40)),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
    }
}

pub(super) static RADIO_OPERATION: Mutex<()> = Mutex::new(());

pub(crate) fn passive_wifi(cancel: &AtomicBool) -> Vec<String> {
    let Ok(_guard) = RADIO_OPERATION.try_lock() else {
        return vec!["Prova Wi-Fi già in corso.".into()];
    };
    let unavailable =
        || vec!["Serve una sola radio Wi-Fi gestita e disattivata. Verifica F6.".into()];
    if net_disabled() {
        return vec!["Rete disattivata in emergenza. Nessuna prova.".into()];
    }
    let Some(radio) = single_radio(true) else {
        crate::mark("KERNAID_WIFI_TEST state=unavailable");
        return unavailable();
    };
    if radio.query(false, cancel, managed).is_none() || cancel.load(Ordering::Acquire) {
        return unavailable();
    }
    if !radio.set_up(true) {
        return if radio.state() == Some(false) {
            vec!["Attivazione non riuscita. Verifica il blocco radio.".into()]
        } else {
            vec!["Attivazione incerta. Riavvia Rescue per ripristinare lo stato.".into()]
        };
    }
    // Always return through cleanup after the owned transition, even on
    // malformed data, timeout, cancellation or disappeared hardware.
    let sample = radio.query(true, cancel, peak_signal);
    if radio.state() == Some(true) {
        radio.set_up(false);
    }
    if radio.state() != Some(false) {
        return vec!["Ripristino radio non verificato. Riavvia Rescue.".into()];
    }
    let result = if cancel.load(Ordering::Acquire) {
        "Ascolto interrotto.".into()
    } else if let Some(dbm) = sample {
        format!(
            "Segnale più forte rilevato · {:.2} dBm.",
            f32::from(dbm) / 100.0
        )
    } else {
        "Nessuna misura valida. Segnale assente o scansione non disponibile.".into()
    };
    vec![
        result,
        "Ascolto passivo concluso. Radio tornata inattiva.".into(),
    ]
}

fn esrt() -> Option<String> {
    let root = Path::new("/sys/firmware/efi/esrt");
    let total = number(root.join("fw_resource_count"))?;
    esrt_summary(total, |index, field| {
        let path = root.join(format!("entries/entry{index}")).join(field);
        u32::try_from(number(path)?).ok()
    })
}

fn esrt_summary(total: u64, read: impl Fn(u64, &str) -> Option<u32>) -> Option<String> {
    if total > 128 {
        return None;
    }
    let (mut systems, mut version, mut errors) = (0, 0, 0);
    for i in 0..total {
        if read(i, "fw_type")? == 1 {
            systems += 1;
            version = read(i, "fw_version")?;
        }
        if read(i, "last_attempt_status")? != 0 {
            errors += 1;
        }
    }
    let rev = if systems == 1 {
        version.to_string()
    } else {
        "n.d.".into()
    };
    Some(format!(
        "UEFI ESRT · voci {total}, versione sistema {rev}, codici di errore {errors}."
    ))
}

// Never expose raw DMI strings. Only return a normalized, valid calendar
// date. A date says nothing about the presence of a newer firmware.
fn bios_date(raw: &str) -> Option<String> {
    let date = raw.trim();
    if date.len() != 10 || !date.bytes().all(|v| v.is_ascii_digit() || v == b'/') {
        return None;
    }
    let mut fields = date.split('/');
    let month = fields.next()?.parse::<u32>().ok()?;
    let day = fields.next()?.parse::<u32>().ok()?;
    let year = fields.next()?.parse::<u32>().ok()?;
    if fields.next().is_some() || !(1980..=9999).contains(&year) {
        return None;
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let last = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    (1..=last)
        .contains(&day)
        .then(|| format!("{day:02}/{month:02}/{year:04}"))
}

fn firmware() -> Vec<String> {
    let info = if Path::new("/sys/firmware/efi").is_dir() {
        esrt().unwrap_or_else(|| "UEFI · dati ESRT non disponibili o incompleti.".into())
    } else {
        "Firmware · UEFI non esposto in questa sessione.".into()
    };
    let mut rows = vec![info];
    if let Some(date) = text("/sys/class/dmi/id/bios_date", 32)
        .as_deref()
        .and_then(bios_date)
    {
        rows.push(format!("BIOS · data dichiarata dal produttore {date}."));
    }
    rows.push("Firmware · sola lettura. Verifica gli aggiornamenti con il produttore.".into());
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_integer_and_float_against_closed_form() {
        let n = 65_536u64;
        let target = n * (n + 1) * (2 * n + 1) / 6;
        assert_eq!(sums(), (target, target as f64));
        assert!(cpu()[0].contains("corretti"));
    }

    #[test]
    fn checks_bits_and_address_aliasing_over_a_real_buffer() {
        let mut words = [0; 257];
        assert!(exercise(&mut words));
        assert!(!exercise(&mut []));
        for pass in 0..4 {
            for (i, word) in words.iter_mut().enumerate() {
                *word = pattern(pass, i);
            }
            assert!(check_words(&mut words, pass));
            words[128] ^= 1 << 63;
            assert!(!check_words(&mut words, pass));
            if pass >= 2 {
                words[128] = words[127];
                assert!(!check_words(&mut words, pass));
            }
        }
    }

    #[test]
    fn skips_unsafe_or_ambiguous_memory_readings() {
        let raw = "MemTotal: 1048576 kB\nMemAvailable: 524288 kB\nSwapTotal: 0 kB";
        assert_eq!(sample_mib(raw), Some(8));
        assert_eq!(sample_mib(&raw.replace("524288", "131072")), Some(2));
        for invalid in [
            "".into(),
            raw.replace("524288", "131071"),
            raw.replace("0 kB", "1 kB"),
            raw.replace("524288", "9999999"),
            raw.replace("kB", "MB"),
            format!("{raw}\n{raw}"),
        ] {
            assert_eq!(sample_mib(&invalid), None);
        }
    }

    #[test]
    fn wireless_requires_fresh_driver_measurements_with_known_units() {
        let raw = "Inter-| sta-| Quality\n face | tus | link level noise\n wlan0: 0000 66. -44. -256 0 0 0 0 0 0\n";
        assert_eq!(signal(raw, "wlan0"), Some(Signal::Dbm(-44)));
        assert_eq!(
            signal(&raw.replace("-44.", "71."), "wlan0"),
            Some(Signal::Quality(66))
        );
        assert_eq!(signal(raw, "wifi"), None);
        for invalid in ["0.", "999.", "-44", "-256.", "bad", "-44. 0"] {
            assert_eq!(signal(&raw.replace("-44.", invalid), "wlan0"), None);
        }
        assert_eq!(signal(&format!("{raw}{raw}"), "wlan0"), None);
    }

    #[test]
    fn link_report_requires_a_single_valid_bounded_measurement() {
        assert_eq!(
            iw_signal(b"discarded fields\n\tsignal: -62 dBm\nother\n".as_slice()),
            Some(-62)
        );
        for invalid in [
            "signal: -62 dBm\n signal: -61 dBm\n",
            "signal: -62 dB\n",
            "signal: -62 dBm extra\n",
            "signal: 62 dBm\n",
            "signal: -129 dBm\n",
            "SSID: signal: -62 dBm\n",
            "Not connected.\n",
            "signal: -62 dBm",
        ] {
            assert_eq!(iw_signal(invalid.as_bytes()), None);
        }
        let large = format!("signal: -62 dBm\n{}", "x".repeat(8192));
        assert_eq!(iw_signal(large.as_bytes()), None);
    }

    #[test]
    fn radio_peak_accepts_only_complete_bounded_dbm_fields() {
        let rows = b"BSS discarded\n\tSSID: signal: -2.00 dBm\n\tsignal: -78.05 dBm\n\tsignal: -51.25 dBm\n\tsignal: 75/100\n";
        assert_eq!(peak_signal(&rows[..]), Some(-5125));
        for invalid in [
            "-40",
            "-1.0",
            "0.00",
            "-128.00",
            "-999.99",
            "-4.XX",
            "-3.00 extra",
        ] {
            assert_eq!(
                peak_signal(format!("\tsignal: {invalid} dBm\n").as_bytes()),
                None
            );
        }
        assert_eq!(peak_signal(&b"\tsignal: -45.00 dBm"[..]), None);
        assert_eq!(peak_signal(std::io::repeat(b'\n').take(2_097_153)), None);
    }

    #[test]
    fn radio_requires_single_managed_type_and_unambiguous_idle_state() {
        assert_eq!(
            managed(&b"Interface ignored\n\ttype managed\n"[..]),
            Some(())
        );
        assert_eq!(managed(&b"\ttype monitor\n"[..]), None);
        assert_eq!(managed(&b"\ttype managed\n\ttype managed\n"[..]), None);
        assert_eq!(idle(0x1002, "down", None), Some(false));
        assert_eq!(idle(0x1003, "down", Some(0)), Some(true));
        assert_eq!(idle(0x1003, "down", None), None);
        assert_eq!(idle(0x1003, "down", Some(1)), None);
        assert_eq!(idle(0x1002, "unknown", Some(0)), None);
        assert_eq!(idle(0x11043, "up", Some(1)), None);
    }

    #[test]
    fn fixed_radio_dependencies_come_first() {
        let order = radio_order();
        let paths: Vec<_> = order.lines().collect();
        assert_eq!(paths.len(), 60);
        assert!(
            paths
                .iter()
                .all(|p| p.starts_with("/modules/") && p.ends_with(".ko"))
        );
        let position = |name: &str| paths.iter().position(|p| *p == name).expect("module");
        assert!(position("/modules/cfg80211.ko") < position("/modules/mac80211.ko"));
        assert!(position("/modules/usbcore.ko") < position("/modules/rtw88_usb.ko"));
        for chain in [
            &["cfg80211", "iwlwifi", "iwlmvm"][..],
            &[
                "mac80211",
                "mt76",
                "mt76_connac_lib",
                "mt792x_lib",
                "mt7921_common",
                "mt7921e",
            ],
            &["usbcore", "mt76_usb", "mt792x_usb", "mt7921u"],
        ] {
            for pair in chain.windows(2) {
                assert!(
                    position(&format!("/modules/{}.ko", pair[0]))
                        < position(&format!("/modules/{}.ko", pair[1]))
                );
            }
        }
    }

    #[test]
    fn radio_label_requires_a_known_driver_on_an_interface() {
        for (name, family) in [
            ("iwlwifi", "Intel"),
            ("mt7921e", "MediaTek PCIe"),
            ("mt7921u", "MediaTek USB"),
            ("rtw89_8852be", "Realtek"),
            ("ath9k", "Atheros"),
        ] {
            assert!(
                bound_radio(Path::new(&format!("../../module/{name}")))
                    .is_some_and(|label| label.starts_with(family))
            );
        }
        for other in [
            "iwlwifi",
            "../driver/iwlwifi",
            "../module/mt7922",
            "../module/rtw89_unknown",
            "../module/iwlmvm",
            "../module/iwlwifi\n",
        ] {
            assert_eq!(bound_radio(Path::new(other)), None);
        }
    }

    #[test]
    fn unknown_carriers_are_not_reported_as_disconnected() {
        let mut count = Count::default();
        assert!(count.summary().contains("nessuna interfaccia"));
        for carrier in [Some(0), Some(1), None, Some(2)] {
            count.add(carrier);
        }
        assert_eq!(count.summary(), "link 1/4, stato n.d. 2");
    }

    #[test]
    fn esrt_does_not_infer_current_version_when_ambiguous() {
        let source = |index, key: &str| match key {
            "fw_type" => Some(1),
            "fw_version" => Some(12345),
            "last_attempt_status" => Some(u32::from(index == 0)),
            _ => None,
        };
        let first = esrt_summary(1, source).expect("one system entry");
        assert!(first.contains("12345") && first.contains("errore 1"));
        let both = esrt_summary(2, source).expect("two system entries");
        assert!(both.contains("n.d.") && !both.contains("12345"));
        assert_eq!(esrt_summary(1, |_, _| None), None);
        assert_eq!(esrt_summary(129, source), None);
    }

    #[test]
    fn only_a_valid_bios_date_can_leave_dmi() {
        assert_eq!(bios_date("02/29/2024\n").as_deref(), Some("29/02/2024"));
        for bad in [
            "",
            "02/29/2025",
            "00/30/2026",
            "11/31/2026",
            "02/29/24",
            "01/01/2025\nserial",
            "serialtext",
        ] {
            assert_eq!(bios_date(bad), None);
        }
    }
}
