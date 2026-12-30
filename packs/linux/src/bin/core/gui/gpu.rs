//! Optional diagnostics in the live RAM filesystem. Never take over the framebuffer
//! once the GUI is running. GPU enumeration and driver calls stay in a helper process.
use std::{
    fs,
    io::Read,
    os::unix::fs::{FileTypeExt, symlink},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const ROOT: &str = "/run/kernaid-gpu";
const ICD: &str = "/run/kernaid-gpu/icd/intel_icd.json:/run/kernaid-gpu/icd/radeon_icd.json";
const INTEL: &str = "drm drm_kms_helper rc_core cec drm_display_helper wmi video \
    ttm drm_buddy i2c_algo_bit i915";
const AMD: &str = "drm gpu_sched ttm drm_kms_helper rc_core cec drm_display_helper amdxcp \
    drm_suballoc_helper drm_exec wmi video drm_ttm_helper drm_buddy i2c_algo_bit crc16 amdgpu";
const LIMIT: Duration = Duration::from_secs(75);
const MIB: u64 = 1 << 20;

fn command(binary: &str) -> Command {
    let mut cmd = Command::new(binary);
    cmd.env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn has_gpu(vendor: &str) -> bool {
    fs::read_dir("/sys/bus/pci/devices").is_ok_and(|nodes| {
        nodes.take(512).flatten().any(|entry| {
            let path = entry.path();
            fs::read_to_string(path.join("class")).is_ok_and(|s| s.starts_with("0x03"))
                && fs::read_to_string(path.join("vendor")).is_ok_and(|s| s.trim() == vendor)
        })
    })
}

pub(super) fn render_node_present() -> bool {
    (128..144).any(|minor| {
        fs::symlink_metadata(format!("/dev/dri/renderD{minor}"))
            .is_ok_and(|m| m.file_type().is_char_device())
    })
}

// Only called from the optional GPU boot entry, before opening /dev/fb0.
// The dependencies and module signatures are checked again by the packager.
pub(crate) fn prepare_driver(disks: &[crate::Device]) -> Result<(), String> {
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let option = |s| cmdline.split_ascii_whitespace().any(|arg| arg == s);
    if !option("kernaid.gpu") || option("nomodeset") {
        return Err("Modalità GPU non attiva.".into());
    }
    let candidates: Vec<_> = [("0x8086", "i915", INTEL), ("0x1002", "amdgpu", AMD)]
        .into_iter()
        .filter(|(vendor, _, _)| has_gpu(vendor))
        .collect();
    if candidates.is_empty() {
        return Err("Nessuna GPU Intel o AMD compatibile rilevata.".into());
    }
    crate::offline::prepare_gpu(disks)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    for (_, driver, order) in candidates {
        let target = format!("{ROOT}/firmware/{driver}");
        let link = format!("/lib/firmware/{driver}");
        if !Path::new(&target).is_dir()
            || (fs::read_link(&link).ok().as_deref() != Some(Path::new(&target))
                && symlink(&target, &link).is_err())
        {
            return Err("Firmware GPU non disponibile in RAM.".into());
        }
        for module in order.split_ascii_whitespace() {
            if Path::new(&format!("/sys/module/{module}")).is_dir() {
                continue;
            }
            let mut child = command("/usr/bin/busybox")
                .arg("insmod")
                .arg(format!("{ROOT}/modules/{module}.ko"))
                .spawn()
                .map_err(|_| "Caricamento driver GPU non disponibile.")?;
            loop {
                match child.try_wait() {
                    Ok(Some(code)) if code.success() => break,
                    Ok(Some(_)) => return Err(format!("Modulo {module} non disponibile.")),
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(40))
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = thread::Builder::new().spawn(move || child.wait());
                        return Err("Tempo scaduto durante il caricamento GPU.".into());
                    }
                }
            }
        }
    }
    if render_node_present() {
        Ok(())
    } else {
        Err("Nessun nodo di calcolo GPU disponibile.".into())
    }
}

fn report(state: &str, rows: Vec<String>) -> Vec<String> {
    crate::mark(&format!("KERNAID_GPU_TEST state={state}"));
    rows
}

fn unsupported() -> Vec<String> {
    let tip = if fs::read_to_string("/proc/cmdline")
        .is_ok_and(|s| s.split_ascii_whitespace().any(|arg| arg == "kernaid.gpu"))
    {
        "Controlla compatibilità di GPU, driver e firmware. Il rendering software è escluso."
    } else {
        "Riavvia la chiavetta e scegli la voce GPU. Se lo schermo resta nero usa l’avvio normale."
    };
    report(
        "unsupported",
        vec![
            "Test non eseguito. Nessuna GPU Vulkan utilizzabile.".into(),
            format!("Prossimo passo · {tip}"),
            "Compatibilità · Intel i915 e AMD amdgpu, con driver Vulkan supportato.".into(),
        ],
    )
}

struct ResultRow {
    vendor: u16,
    device: u16,
    integrated: bool,
    mib: u64,
    errors: u64,
    total: u8,
}

fn decode(data: &[u8], code: i32) -> Option<ResultRow> {
    let text = std::str::from_utf8(data).ok()?.strip_suffix('\n')?;
    let fields = text.split(' ').collect::<Vec<_>>();
    let ["KA_VK_1", id, chip, kind, size, "4", mismatches, count] = fields.as_slice() else {
        return None;
    };
    let vendor = u16::from_str_radix(id, 16).ok()?;
    let device = u16::from_str_radix(chip, 16).ok()?;
    let mib: u64 = size.parse().ok()?;
    let errors: u64 = mismatches.parse().ok()?;
    let total: u8 = count.parse().ok()?;
    if id.len() != 4
        || chip.len() != 4
        || !matches!(vendor, 0x8086 | 0x1002)
        || !matches!(*kind, "1" | "2")
        || !matches!(mib, 8 | 16 | 32 | 64 | 128)
        || !(1..=16).contains(&total)
        || errors > mib * MIB
        || !matches!((code, errors), (0, 0) | (22, 1..))
    {
        return None;
    }
    Some(ResultRow {
        vendor,
        device,
        integrated: *kind == "1",
        mib,
        errors,
        total,
    })
}

fn summarize(r: ResultRow) -> Vec<String> {
    let (state, verdict) = if r.errors != 0 {
        (
            "failed",
            "Dati discordanti. Ripeti la prova e verifica stabilità, temperature e driver.",
        )
    } else if r.integrated {
        (
            "partial",
            "Calcolo corretto su memoria condivisa. VRAM dedicata non verificata.",
        )
    } else {
        (
            "pass",
            "Calcolo e rilettura del campione GPU completati senza errori.",
        )
    };
    let kind = if r.integrated {
        "integrata"
    } else {
        "discreta"
    };
    report(state, vec![
        verdict.into(),
        format!("GPU · PCI {:04x}:{:04x} · {kind} · 1 esaminata su {} rilevate da Vulkan", r.vendor, r.device, r.total),
        format!("Memoria · {} MiB locali al dispositivo · 4 passaggi · {} parole discordanti",r.mib,r.errors),
        "Controllo · Due schemi alternati, dati calcolati per indirizzo e inversi. Confronto sulla CPU.".into(),
        "Copertura · Campione allocato dal driver. La residenza fisica e il resto della memoria non sono verificati.".into(),
    ])
}

pub(super) fn test(cancel: &AtomicBool, progress: impl Fn(u8, &'static str)) -> Vec<String> {
    static RUN: Mutex<Option<Child>> = Mutex::new(None);
    let stopped = || {
        report(
            "cancelled",
            vec!["Prova GPU interrotta. Risultato incompleto.".into()],
        )
    };
    let occupied = || {
        report(
            "failed",
            vec!["Una prova GPU precedente è ancora attiva.".into()],
        )
    };
    let failed = || {
        report(
            "failed",
            vec!["Prova GPU incompleta. Nessun risultato verificabile.".into()],
        )
    };
    let timeout = || {
        report(
            "timeout",
            vec!["Tempo scaduto. Il driver GPU non ha concluso la prova.".into()],
        )
    };
    if cancel.load(Ordering::Acquire) {
        return stopped();
    }
    if !render_node_present() {
        return unsupported();
    }
    let Ok(mut stalled) = RUN.try_lock() else {
        return occupied();
    };
    if let Some(previous) = stalled.as_mut()
        && !matches!(previous.try_wait(), Ok(Some(_)))
    {
        return occupied();
    }
    *stalled = None;
    progress(8, "Inizializzo Vulkan e il campione della memoria GPU");
    let Ok(mut child) = command("/run/kernaid-gpu/lib/ld-linux-x86-64.so.2")
        .args([
            "--library-path",
            "/run/kernaid-gpu/lib",
            "/run/kernaid-gpu/probe",
        ])
        .env("VK_DRIVER_FILES", ICD)
        .env("VK_ICD_FILENAMES", ICD)
        .env("MESA_SHADER_CACHE_DISABLE", "true")
        .env("XDG_CACHE_HOME", "/nonexistent")
        .env("HOME", "/nonexistent")
        .stdout(Stdio::piped())
        .spawn()
    else {
        return failed();
    };
    let started = Instant::now();
    let mut elapsed = 0;
    let code = loop {
        let status = child.try_wait();
        if let Ok(Some(status)) = status {
            break status.code();
        }
        if cancel.load(Ordering::Acquire) || status.is_err() || started.elapsed() >= LIMIT {
            let _ = child.kill();
            if !matches!(child.try_wait(), Ok(Some(_))) {
                *stalled = Some(child);
            }
            return if cancel.load(Ordering::Acquire) {
                stopped()
            } else if status.is_err() {
                failed()
            } else {
                timeout()
            };
        }
        let seconds = started.elapsed().as_secs();
        if seconds > elapsed {
            elapsed = seconds;
            progress(
                10 + seconds.min(75) as u8,
                "Calcolo GPU e confronto dei dati · tempo trascorso sul limite",
            );
        }
        thread::sleep(Duration::from_millis(80));
    };
    if cancel.load(Ordering::Acquire) {
        return stopped();
    }
    match code {
        Some(20) => unsupported(),
        Some(21) => report(
            "unsupported",
            vec!["Prova non eseguita. Memoria GPU o RAM insufficiente.".into()],
        ),
        Some(23) => timeout(),
        Some(code @ (0 | 22)) => {
            progress(98, "Verifico il risultato del confronto");
            let mut buf = Vec::new();
            if let Some(out) = child.stdout.take()
                && out.take(129).read_to_end(&mut buf).is_ok()
                && buf.len() <= 128
                && let Some(row) = decode(&buf, code)
            {
                summarize(row)
            } else {
                failed()
            }
        }
        _ => failed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_complete_hardware_result_can_pass() {
        let discrete = b"KA_VK_1 1002 7340 2 128 4 0 1\n";
        let shared = b"KA_VK_1 8086 9a40 1 32 4 0 2\n";
        let mismatch = b"KA_VK_1 1002 7340 2 128 4 1 1\n";
        assert!(decode(discrete, 0).is_some_and(|r| !r.integrated));
        assert!(decode(shared, 0).is_some_and(|r| r.integrated));
        assert!(decode(mismatch, 22).is_some_and(|r| r.errors == 1));
        assert!(decode(discrete, 22).is_none());
        assert!(decode(mismatch, 0).is_none());
        for bad in [
            "KA_CPU_ONLY 8086 1234 1 128 4 0 1\n",
            "KA_VK_1 8086 1234 4 128 4 0 1\n",
            "KA_VK_1 8086 1234 2 128 3 0 1\n",
            "KA_VK_1 8086 1234 2 128 4 0 0\n",
            "KA_VK_1 8086 1234 2 256 4 0 2\n",
            "KA_VK_1 8086 1234 2 128 4 0 2\nextra",
        ] {
            assert!(decode(bad.as_bytes(), 0).is_none());
        }
    }
}
