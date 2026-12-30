//! First-use materialization of the pinned tools. Do not mount the USB, run
//! helpers from it or trust filenames from its FAT. Every offset, length and
//! expected SHA-256 comes from the manifest in the booted initial RAM disk.
use super::{Device, Progress, Result, mark, notify, verify_device};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub(super) const HOME: &str = "/run/rescue";
type Index = (u64, Vec<(String, u64, String)>);
static READY: OnceLock<()> = OnceLock::new();

pub(super) fn helper(name: &'static str) -> Command {
    let mut cmd = Command::new("/run/rescue/lib/ld-linux-x86-64.so.2");
    cmd.env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/usr/sbin")
        .args(["--library-path", "/run/rescue/lib", "--inhibit-cache"])
        .arg(format!("{HOME}/bin/{name}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn read_pack(disks: &[Device], offset: u64, signature: &[u8; 12]) -> Result<File> {
    for disk in disks {
        for part in &disk.children {
            if part.size != 960 * 1024 * 1024 || !part.ro {
                continue;
            }
            let Ok(mut f) = verify_device(part) else {
                continue;
            };
            let mut magic = [0u8; 12];
            if f.seek(SeekFrom::Start(offset)).is_ok()
                && f.read_exact(&mut magic).is_ok()
                && &magic == signature
            {
                f.seek(SeekFrom::Start(offset + 512))
                    .map_err(|_| "Lettura USB interrotta.")?;
                return Ok(f);
            }
        }
    }
    Err("Reinserisci la chiavetta KernAid originale. Pacchetto strumenti non trovato.".into())
}

pub(super) fn prepare(disks: &[Device], tx: &Progress) -> Result<()> {
    if READY.get().is_some() {
        return Ok(());
    }
    let bytes =
        fs::read("/etc/kernaid-rescue6.json").map_err(|_| "Manifesto strumenti assente.")?;
    let (offset, index): Index =
        serde_json::from_slice(&bytes).map_err(|_| "Manifesto strumenti illeggibile.")?;
    if offset > 384 << 20 || index.is_empty() || index.len() > 512 {
        return Err("Indice non valido.".into());
    }
    let source = read_pack(disks, offset, b"KA-RC6-TOOLS")?;
    materialize(source, index, Some(tx), Pack::Rescue)?;
    let _ = READY.set(());
    mark("KERNAID_RC6_PACK_OK");
    Ok(())
}

pub(crate) fn prepare_gpu(disks: &[Device]) -> Result<()> {
    static GPU_READY: OnceLock<()> = OnceLock::new();
    if GPU_READY.get().is_some() {
        return Ok(());
    }
    let bytes = fs::read("/etc/kernaid-gpu17.json").map_err(|_| "Manifesto GPU assente.")?;
    let (offset, index): Index =
        serde_json::from_slice(&bytes).map_err(|_| "Manifesto GPU illeggibile.")?;
    if bytes.len() > 768 << 10 || offset != 537_100_800 || index.is_empty() || index.len() > 2048 {
        return Err("Indice GPU non valido.".into());
    }
    let size = index
        .iter()
        .try_fold(512_u64, |sum, (_, len, _)| sum.checked_add(*len));
    let available = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("MemAvailable:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        })
        .unwrap_or(0);
    if !size.is_some_and(|s| s <= 435 << 20 && available >= (s >> 10) + 524_288) {
        return Err("Risorse insufficienti per il pacchetto grafico.".into());
    }
    let source = read_pack(disks, offset, b"KA-RC17-GPU!")?;
    materialize(source, index, None, Pack::Gpu)?;
    let _ = GPU_READY.set(());
    mark("KERNAID_GPU_PACK_OK");
    Ok(())
}

pub(crate) fn prepare_wifi(disks: &[Device]) -> Result<()> {
    static READY: OnceLock<()> = OnceLock::new();
    if READY.get().is_some() {
        return Ok(());
    }
    let bytes = fs::read("/etc/kernaid-wifi18.json").map_err(|_| "Manifesto Wi-Fi assente.")?;
    let (offset, index): Index =
        serde_json::from_slice(&bytes).map_err(|_| "Manifesto Wi-Fi illeggibile.")?;
    let size = index
        .iter()
        .try_fold(512_u64, |sum, (_, len, _)| sum.checked_add(*len));
    if bytes.len() > 64 << 10
        || offset != 943_948_288
        || index.is_empty()
        || index.len() > 256
        || size.is_none_or(|s| s > 54 << 20)
    {
        return Err("Indice Wi-Fi non valido.".into());
    }
    let source = read_pack(disks, offset, b"KA-RC18-WIFI")?;
    materialize(source, index, None, Pack::Wifi)?;
    let _ = READY.set(());
    mark("KERNAID_WIFI_PACK_OK");
    Ok(())
}

enum Pack {
    Rescue,
    Gpu,
    Wifi,
}

// Independent staging areas keep optional packages out of the boot path.
fn materialize(
    mut source: File,
    index: Vec<(String, u64, String)>,
    tx: Option<&Progress>,
    pack: Pack,
) -> Result<()> {
    let (dir, home, prefix, limit) = match pack {
        Pack::Gpu => (
            "/run/gpu-loading",
            "/run/kernaid-gpu",
            "run/kernaid-gpu/",
            180,
        ),
        Pack::Wifi => (
            "/run/wifi-loading",
            "/run/kernaid-wifi",
            "run/kernaid-wifi/",
            54,
        ),
        Pack::Rescue => ("/run/rc6-loading", HOME, "run/rescue/", 160),
    };
    if Path::new(dir).exists() {
        return Err("Preparazione precedente incompleta. Riavvia Rescue.".into());
    }
    let load = || "Verifica del pacchetto fallita. Ricrea la chiavetta.".to_string();
    fs::create_dir(dir).map_err(|_| load())?;
    let result = (|| -> Result<()> {
        let mut buf = vec![0u8; 256 * 1024];
        let mut copied = 0u64;
        let mut last = Instant::now();
        for (name, len, want) in index {
            let rel = name.strip_prefix(prefix).ok_or_else(load)?;
            if rel.split('/').any(|p| matches!(p, "" | "." | ".."))
                || len > limit << 20
                || copied + len > 448 << 20
            {
                return Err(load());
            }
            let path = Path::new(dir).join(rel);
            let parent = path.parent().ok_or_else(load)?;
            fs::create_dir_all(parent).map_err(|_| load())?;
            for d in parent.ancestors().take_while(|d| d.starts_with(dir)) {
                fs::set_permissions(d, Permissions::from_mode(0o755)).map_err(|_| load())?;
            }
            let mut out = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)
                .map_err(|_| load())?;
            let mut hash = Sha256::new();
            let mut left = len;
            while left > 0 {
                let n = buf.len().min(left as usize);
                source.read_exact(&mut buf[..n]).map_err(|_| load())?;
                hash.update(&buf[..n]);
                out.write_all(&buf[..n]).map_err(|_| load())?;
                left -= n as u64;
                copied += n as u64;
                if let Some(tx) = tx.filter(|_| last.elapsed() > Duration::from_millis(450)) {
                    notify(
                        tx,
                        format!(
                            "Verifico strumenti e firme dalla USB · {} MiB",
                            copied >> 20
                        ),
                    )?;
                    last = Instant::now();
                }
            }
            if format!("{:x}", hash.finalize()) != want {
                return Err(load());
            }
            out.set_permissions(Permissions::from_mode(
                if matches!(pack, Pack::Gpu) || rel.starts_with("bin/") || rel.starts_with("lib/") {
                    0o555
                } else {
                    0o444
                },
            ))
            .map_err(|_| load())?;
        }
        fs::rename(dir, home).map_err(|_| load())?;
        Ok(())
    })();
    if let Err(e) = result {
        // Only the fresh staging tree we own in the live ramdisk.
        let _ = fs::remove_dir_all(dir);
        return Err(e);
    }
    Ok(())
}

pub(super) fn bounded(
    cmd: &mut Command,
    seconds: u64,
    tx: Option<&Progress>,
    title: &str,
) -> Result<i32> {
    let mut child = cmd
        .spawn()
        .map_err(|_| format!("{title} · avvio fallito."))?;
    let start = Instant::now();
    let mut last = 0;
    loop {
        if let Ok(Some(exit)) = child.try_wait() {
            return exit
                .code()
                .ok_or_else(|| format!("{title} · terminato dal sistema. Controlla la RAM."));
        }
        let elapsed = start.elapsed().as_secs();
        if elapsed >= seconds
            || (elapsed != last
                && tx.is_some_and(|sender| sender.send(format!("{title} · {elapsed} s")).is_err()))
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(if elapsed >= seconds {
                format!("{title} · tempo limite raggiunto, verifica incompleta.")
            } else {
                "Operazione interrotta.".into()
            });
        }
        last = elapsed;
        std::thread::sleep(Duration::from_millis(100));
    }
}
