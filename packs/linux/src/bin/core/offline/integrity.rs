//! Windows servicing evidence. No repair is attempted on Linux. Only a
//! projection with bounded counters is allowed out of the selected volume.
use super::{Path, Report, log_tail, mark, regular};
use std::fs;

const CAP: &str = "Riparazioni SFC e DISM";
const TOOLS: [&str; 4] = [
    "Windows/System32/sfc.exe",
    "Windows/System32/Dism.exe",
    "Windows/System32/dismapi.dll",
    "Windows/servicing/TrustedInstaller.exe",
];

#[derive(Default)]
struct Evidence {
    tools: usize,
    pending: Option<bool>,
    cbs: Option<(usize, usize, usize)>,
    dism: Option<(usize, usize, usize)>,
}
impl Evidence {
    fn report(self) -> Report {
        let pending = match self.pending {
            Some(true) => "presente",
            Some(false) => "non rilevato",
            None => "non verificabile",
        };
        let row = |name: &str, count: Option<(usize, usize, usize)>| match count {
            None => format!("{name} non leggibile."),
            Some((damage, source, _)) => {
                format!("{name} · errori di integrità {damage}, riferimenti a 0x800f081f {source}.")
            }
        };
        let cbs = row("CBS", self.cbs);
        let dism = row("DISM", self.dism);
        let context = if self.pending != Some(false) {
            "Verifica le operazioni in sospeso prima di tentare un’altra riparazione."
        } else if self.tools < TOOLS.len() {
            "Controlla i componenti mancanti o illeggibili in un ambiente Windows di recupero."
        } else if [self.cbs, self.dism].into_iter().flatten().any(|r| r.1 > 0) {
            "Verifica la disponibilità di una sorgente compatibile con il Windows selezionato."
        } else {
            "Verifica in Windows l’archivio componenti con DISM e i file protetti con SFC."
        };
        let checked = format!(
            "Componenti leggibili {} su 4. pending.xml {pending}.",
            self.tools
        );
        mark(&format!(
            "KERNAID_INTEGRITY_OBSERVED tools={} cbs={} dism={}",
            self.tools,
            self.cbs.is_some() as u8,
            self.dism.is_some() as u8
        ));
        Report{
            summary:Some(format!("{CAP} · {checked} {cbs} {dism}")),
            lines:vec![
                format!("{CAP} · controllo preliminare in sola lettura"),
                checked,
                "La presenza degli eseguibili non ne certifica l’integrità.".into(),
                cbs,dism,
                "Campione degli ultimi 512 KiB per registro. Gli errori possono essere storici.".into(),
                context.into(),
                "Prima di modificare Windows verifica un backup completo e la possibilità di ripristinarlo.".into(),
                "Rescue non ha eseguito SFC o DISM. Nessun file è stato modificato.".into(),
            ],
            ..Report::default()
        }
    }
}

pub(super) fn diagnose(root: &Path) -> Report {
    let store = root.join("Windows/WinSxS");
    let pending = if fs::symlink_metadata(&store).is_ok_and(|m| m.is_dir()) {
        match fs::symlink_metadata(store.join("pending.xml")) {
            Ok(info) if info.is_file() => Some(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(false),
            _ => None,
        }
    } else {
        None
    };
    Evidence {
        tools: TOOLS
            .iter()
            .filter(|name| regular(root, name, b"MZ"))
            .count(),
        pending,
        cbs: log_tail(root, "Windows/Logs/CBS/CBS.log"),
        dism: log_tail(root, "Windows/Logs/DISM/dism.log"),
    }
    .report()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unavailable_is_never_zero_or_healthy() {
        let r = Evidence::default().report();
        let s = r.summary.unwrap();
        assert!(
            s.contains("pending.xml non verificabile")
                && s.contains("CBS non leggibile")
                && s.contains("DISM non leggibile")
        );
        assert!(r.apply.is_none() && r.undo.is_none() && !r.boot_repairable);
    }
    #[test]
    fn logs_are_historical_and_never_a_plan() {
        let r = Evidence {
            tools: 4,
            pending: Some(false),
            cbs: Some(super::super::log_counts(
                b"[SR] Cannot repair private-file.exe\nprivate-name 0x800F081F",
            )),
            dism: Some((0, 0, 0)),
        }
        .report();
        let s = r.summary.unwrap();
        assert!(s.contains("0x800f081f 1") && s.contains("integrità 1") && !s.contains("private"));
        assert!(
            r.lines
                .iter()
                .any(|line| line.contains("sorgente compatibile"))
        );
        assert!(r.apply.is_none() && r.undo.is_none());
    }
}
