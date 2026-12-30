//! Independent, fixed driver lists supplied by the verified image builder.
//! No bus scan, module name or command comes from the operator or the model.
use std::{
    fs, io,
    path::Path,
    process::{Child, Command, ExitCode},
    thread,
    time::{Duration, Instant},
};

fn module_name(path: &str) -> Option<&str> {
    path.strip_prefix("/modules/")?
        .strip_suffix(".ko")
        .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}

fn insert(path: &str, name: &str, stalled: &mut Vec<Child>) -> &'static str {
    let Ok(mut child) = Command::new("/usr/bin/busybox")
        .args(["insmod", path])
        .spawn()
    else {
        return "failed";
    };
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // Shared USB and virtual bus dependencies may already be loaded.
                return if status.success() || Path::new(&format!("/sys/module/{name}")).exists() {
                    "loaded"
                } else {
                    "skipped"
                };
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(3)),
            _ => {
                // kill cannot interrupt every kernel wait. Do not follow it
                // with a blocking wait, and bound the number left outstanding.
                let _ = child.kill();
                stalled.push(child);
                return "timeout";
            }
        }
    }
}

fn load(group: &str) -> io::Result<()> {
    let order = fs::read_to_string(format!("/modules/{group}"))?;
    let progress = format!("/run/{group}.current");
    let mut stalled = Vec::<Child>::new();
    for path in order.lines() {
        let name = module_name(path).ok_or(io::ErrorKind::InvalidData)?;
        stalled.retain_mut(|child| matches!(child.try_wait(), Ok(None)));
        if stalled.len() >= 3 {
            fs::write(format!("/run/{group}.stalled"), name)?;
            return Err(io::ErrorKind::TimedOut.into());
        }
        fs::write(&progress, name)?;
        let result = insert(path, name, &mut stalled);
        if result == "timeout" {
            fs::write(format!("/run/{group}.stalled"), name)?;
        }
        println!("{name} {result}");
    }
    fs::remove_file(progress)?;
    fs::write(format!("/run/{group}.done"), b"")
}

pub(super) fn run(group: &str) -> ExitCode {
    if !matches!(group, "input" | "storage" | "net")
        || (group == "net" && Path::new("/run/net-disabled").exists())
        || load(group).is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

pub(super) fn driver_status(group: &str) -> String {
    let name = |suffix| {
        fs::read_to_string(format!("/run/{group}.{suffix}"))
            .ok()
            .filter(|s| s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    };
    if let Some(s) = name("stalled") {
        return format!("Oltre 4 s  ·  {s}");
    }
    if std::path::Path::new(&format!("/run/{group}.done")).exists() {
        return "Scansione terminata".into();
    }
    name("current")
        .map(|s| format!("In corso  ·  {s}"))
        .unwrap_or_else(|| "Stato sconosciuto".into())
}

pub(super) fn display() {
    println!("\x1b[2J\x1b[H  KernAid   /   Driver di avvio\n");
    for (group, title) in [
        ("input", "Tastiera e USB"),
        ("storage", "Dischi"),
        ("net", "Rete"),
    ] {
        let read = |field: &str| {
            fs::read_to_string(format!("/run/{group}.{field}"))
                .ok()
                .filter(|s| module_name(&format!("/modules/{s}.ko")).is_some())
        };
        let state = if group == "net" && Path::new("/run/net-disabled").exists() {
            "disattivata in emergenza".to_owned()
        } else if Path::new(&format!("/run/{group}.done")).exists() {
            "scansione terminata".to_owned()
        } else if let Some(name) = read("current") {
            format!("in corso o interrotto su {name}")
        } else {
            "stato non disponibile".to_owned()
        };
        println!("  {title:<16}  {state}");
        if let Some(name) = read("stalled") {
            println!("                    Ultimo modulo oltre 4 s: {name}");
        }
    }
    println!("\n  Ethernet       {}", super::network::current().1);
    println!("\n  Una scansione terminata non garantisce il supporto di ogni scheda.");
    println!("  Se il guasto persiste, fotografa questa schermata. Invio per tornare.");
    super::mark("KERNAID_DRIVERS");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_flat_packaged_module_names() {
        assert_eq!(module_name("/modules/8139too.ko"), Some("8139too"));
        assert_eq!(module_name("/modules/virtio_net.ko"), Some("virtio_net"));
        for bad in [
            "../x",
            "/modules/.ko",
            "/modules/a/b.ko",
            "/modules/a.ko x.ko",
            "/other/x.ko",
        ] {
            assert_eq!(module_name(bad), None);
        }
    }
}
