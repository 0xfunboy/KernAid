//! Short-lived local handoff for one volume in the current inventory.
//! Never retain chat, arbitrary output, device names, backups or plan tokens.
use super::desk::Task;
use crate::offline::{Inventory, Link, Report, ScanResult};

#[derive(Default)]
pub(super) struct Session {
    index: Option<usize>,
    pub(super) customer: bool,
    checked: Vec<&'static str>,
    inventory: Option<Inventory>,
    exported: Option<&'static str>,
    isolated: Option<&'static str>,
    av: Option<ScanResult>,
    pub(super) protected: bool,
    changes: Vec<Change>,
    incomplete: bool,
    pending: bool,
    waiting: bool,
    failed: bool,
    #[cfg(feature = "rescue-windows-offline-lab")]
    pub(super) technical_review: bool,
}

struct Change {
    component: &'static str,
    description: &'static str,
    undo: bool,
    reference: Option<String>,
}

impl Session {
    #[cfg(feature = "rescue-windows-offline-lab")]
    pub(super) fn batch_interrupted(&mut self) {
        self.failed = true;
        self.incomplete = true;
    }

    pub(super) fn select(&mut self, index: usize) {
        if self.index != Some(index) {
            *self = Self {
                index: Some(index),
                ..Self::default()
            };
        }
    }

    pub(super) fn record_transfer(&mut self, task: Task, result: Option<&'static str>) {
        if task == Task::ExportApply {
            self.exported = result;
            self.inventory = None;
        } else {
            self.isolated = result;
        }
        self.failed |= result.is_none();
    }
    pub(super) fn available(&self) -> bool {
        !self.checked.is_empty()
            || self.inventory.is_some()
            || self.exported.is_some()
            || self.isolated.is_some()
            || self.av.is_some()
            || self.protected
            || !self.changes.is_empty()
            || self.incomplete
            || self.failed
            || self.pending
    }

    pub(super) fn observe(&mut self, task: Task, report: &Report, complete: bool) {
        self.checked.clear();
        self.incomplete = !complete;
        if task == Task::Inventory {
            self.exported = None;
            self.inventory = report.inventory.filter(|_| complete);
            self.incomplete = self.inventory.is_none_or(|result| result.incomplete());
            return;
        }
        if matches!(task, Task::Quick | Task::Full) {
            self.av = report.av.filter(|result| {
                complete
                    && result.full == (task == Task::Full)
                    && result.alerts <= result.files
                    && if result.full {
                        result.quick_folders == 0
                    } else {
                        (1..=3).contains(&result.quick_folders)
                    }
            });
            self.incomplete = self.av.is_none_or(ScanResult::incomplete);
            return;
        }
        if task == Task::Inspect {
            self.pending = report.service_pending;
        }
        if !complete || self.pending {
            return;
        }
        if let Some(state) = report.network {
            if let (Some(nic), Some(proxy)) = (state.ethernet, state.proxy) {
                self.waiting = false;
                self.checked.push(Link::Ethernet.status(nic));
                self.checked.push(Link::Proxy.status(proxy));
            } else {
                self.incomplete = true;
            }
        } else if let Some((link, fault)) = report.summary.as_deref().and_then(Link::observation) {
            self.checked.push(link.status(fault));
        } else if report.summary.is_some() {
            self.checked.push(if report.bcd {
                "Verifica dell’archivio di avvio BCD sul volume scelto."
            } else {
                "Diagnosi del volume Windows in sola lettura."
            });
        } else {
            self.incomplete = true;
        }
    }

    pub(super) fn change(&mut self, task: Task, report: &Report, joint: bool) -> bool {
        self.checked.clear();
        self.failed = true;
        if report.service_pending
            || report.apply.is_some()
            || report.undo.is_some()
            || report.summary.is_none()
        {
            return false;
        }
        let (component, description) = match task {
            Task::LinkApply(k) | Task::LinkUndo(k) if report.link_verified == Some(k) => match k {
                Link::Ethernet => ("Ethernet", "Riattivazione della scheda di rete cablata"),
                Link::Proxy => (
                    "WinHTTP",
                    "Accesso diretto senza proxy per i servizi di Windows",
                ),
            },
            Task::ServiceApply | Task::ServiceUndo => {
                ("Spooler", "Avvio automatico del servizio di stampa")
            }
            Task::SearchApply | Task::SearchUndo => {
                ("Windows Search", "Avvio automatico della ricerca")
            }
            Task::Apply | Task::Undo => ("hosts", "Correzione degli indirizzi di Windows Update"),
            Task::BootApply | Task::BootUndo if report.bcd => {
                ("BCD", "Ricostruzione delle informazioni di avvio")
            }
            Task::BootApply | Task::BootUndo => ("Avvio", "Ripristino del file di avvio"),
            _ => return false,
        };
        let reference = report
            .journal_ref
            .as_ref()
            .filter(|s| s.len() == 12 && s.bytes().all(|c| c.is_ascii_hexdigit()))
            .map(|s| format!("KA-{}", s.to_ascii_uppercase()));
        if reference.is_none() && !matches!(task, Task::BootApply | Task::BootUndo) {
            return false;
        }
        self.failed = false;
        self.waiting = joint;
        self.pending = false;
        let undo = matches!(
            task,
            Task::Undo | Task::LinkUndo(_) | Task::SearchUndo | Task::ServiceUndo | Task::BootUndo
        );
        self.changes.retain(|c| c.component != component);
        self.changes.push(Change {
            component,
            description,
            undo,
            reference,
        });
        true
    }

    pub(super) fn rows(&self) -> Vec<(bool, String)> {
        let mut rows = vec![(true, "Interventi sul volume selezionato".into())];
        #[cfg(feature = "rescue-windows-offline-lab")]
        if self.technical_review {
            rows.push((false, "Il tecnico ha esaminato manualmente il piano dopo un secondo parere incerto di GemRouter.".into()));
        }
        if self.changes.is_empty() {
            rows.push((
                false,
                "Nessuna modifica verificata in questa sessione.".into(),
            ));
        }
        for change in &self.changes {
            let status = if change.undo { "Annullato" } else { "Eseguito" };
            let label = if self.customer {
                change.description.into()
            } else {
                format!("{} · {}", change.component, change.description)
            };
            let id = change
                .reference
                .as_deref()
                .filter(|_| !self.customer)
                .map_or_else(String::new, |s| format!(" · {s}"));
            rows.push((false, format!("{status} · {label}{id}")));
        }
        if !self.changes.is_empty() {
            rows.push((true, "Verificato prima del riavvio".into()));
            rows.push((
                false,
                "File riletti sul disco dopo ciascun intervento indicato.".into(),
            ));
        }
        if !self.checked.is_empty() {
            rows.push((true, "Ultimo controllo".into()));
            for line in &self.checked {
                let text = if self.customer {
                    if *line == Link::Ethernet.status(true) {
                        "La rete via cavo risulta disattivata."
                    } else if *line == Link::Ethernet.status(false) {
                        "La rete via cavo è abilitata nelle impostazioni."
                    } else if *line == Link::Proxy.status(true) {
                        "Windows è configurato per passare da un proxy locale."
                    } else if *line == Link::Proxy.status(false) {
                        "Windows è configurato per l’accesso diretto."
                    } else {
                        "È stato eseguito un controllo sul disco."
                    }
                } else {
                    *line
                };
                rows.push((false, text.into()));
            }
        }
        if let Some(message) = self.isolated {
            rows.push((true, "Quarantena".into()));
            rows.push((false, message.into()));
        }
        if let Some(message) = self.exported {
            rows.push((true, "Backup verificato".into()));
            rows.push((false, message.into()));
            rows.push((
                false,
                "Controlla le esclusioni. Le riparazioni restano sospese per questa sessione."
                    .into(),
            ));
        } else if self.protected {
            rows.push((true, "Copia da effettuare".into()));
            rows.push((false,"Riparazioni sospese per questa sessione. Esegui e verifica la copia su un supporto distinto prima di intervenire.".into()));
        }
        if let Some(inventory) = self.inventory {
            rows.push((true, "Ultimo inventario locale".into()));
            rows.extend(inventory.lines().into_iter().map(|line| (false, line)));
        }
        if let Some(scan) = self.av {
            let scope = if scan.full { "volume" } else { "rapida" };
            rows.push((true, format!("Ultima scansione ClamAV · {scope}")));
            rows.push((
                false,
                format!(
                    "File analizzati {} · Avvisi {} · Errori {}",
                    scan.files, scan.alerts, scan.errors
                ),
            ));
            rows.push((false, scan.status().into()));
            if !self.customer {
                rows.push((
                    false,
                    format!(
                        "Firme daily {} · File accessibili fino a 64 MiB. Collegamenti esclusi.",
                        scan.daily
                    ),
                ));
                if !scan.full {
                    rows.push((
                        false,
                        format!("Cartelle rapide disponibili {}/3", scan.quick_folders),
                    ));
                }
            }
            if self.isolated.is_none() {
                rows.push((
                    false,
                    "Nessuna quarantena automatica durante la scansione.".into(),
                ));
            }
        }
        rows.push((true, "Da verificare".into()));
        if self.av.is_some_and(|s| s.alerts > 0) {
            rows.push((false,"Mantieni il sistema isolato. Fai verificare gli avvisi, compresi eventuali archivi cifrati o file oltre i limiti.".into()));
        }
        if self.pending
            || self.waiting
            || self.failed
            || self.incomplete
            || self.av.is_some_and(ScanResult::incomplete)
            || self.inventory.is_some_and(|i| i.incomplete())
        {
            rows.push((false, if self.customer {
                "Verifica incompleta. Occorre un controllo del tecnico prima del riavvio."
            } else {
                "Controllo incompleto. Mantieni i backup e verifica lo stato del volume prima di riavviare."
            }.into()));
            return rows;
        }
        if self.protected
            || self.av.is_some_and(|s| s.alerts > 0)
            || self.changes.is_empty() && (self.inventory.is_some() || self.av.is_some())
        {
            if !self.protected && self.av.is_none_or(|s| s.alerts == 0) {
                rows.push((false,"La verifica è limitata ai file esaminati. Controlla separatamente i dati esclusi.".into()));
            }
            return rows;
        }
        rows.push((
            false,
            "Il funzionamento del sistema richiede una prova dopo l’avvio.".into(),
        ));
        if self.customer {
            return rows;
        }
        rows.push((true, "Prossimi passi".into()));
        if self.changes.iter().any(|change| change.reference.is_some()) {
            rows.push((false, "Annota i codici KA. In Windows apri KernAid e scegli «Da Rescue». Confronta i riferimenti e ripeti i controlli sul PC.".into()));
        }
        for change in &self.changes {
            if change.undo {
                rows.push((
                    false,
                    format!(
                        "{} · Il difetto iniziale può ripresentarsi dopo l’annullamento.",
                        change.component
                    ),
                ));
                continue;
            }
            rows.push((
                false,
                match change.component {
                    "Ethernet" => Link::Ethernet.verify(),
                    "WinHTTP" | "hosts" => {
                        "Controlla il proxy e cerca aggiornamenti senza installarli."
                    }
                    "Spooler" => "Verifica il servizio e stampa una pagina di prova.",
                    "Windows Search" => {
                        "Verifica il servizio e cerca un documento già indicizzato."
                    }
                    _ => "Verifica che Windows o l’ambiente di ripristino selezionato si avvii.",
                }
                .into(),
            ));
        }
        if self.changes.is_empty() {
            rows.push((
                false,
                "Consulta la diagnosi sul volume e verifica il sintomo segnalato.".into(),
            ));
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offline::NetworkReport;

    fn text(s: &Session) -> String {
        s.rows()
            .into_iter()
            .map(|(_, line)| line)
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn receipt(link: Link) -> Report {
        Report {
            journal_ref: Some("AB12FE0379CD".into()),
            link_verified: Some(link),
            summary: Some("testo privato".into()),
            lines: vec!["Altro testo locale".into()],
            ..Report::default()
        }
    }

    #[test]
    fn scan_receipt_requires_counts_for_the_actual_scope_and_hides_filenames() {
        let scan = ScanResult {
            full: true,
            files: 31,
            alerts: 1,
            errors: 0,
            daily: 1234,
            quick_folders: 0,
        };
        let mut session = Session::default();
        session.select(1);
        let mut report = Report {
            av: Some(scan),
            ..receipt(Link::Ethernet)
        };
        session.observe(Task::Full, &report, true);
        let shown = text(&session);
        assert!(shown.contains("31") && shown.contains("Avvisi 1") && shown.contains("1234"));
        assert!(shown.contains("Nessuna quarantena") && !shown.contains("testo"));
        session.record_transfer(Task::QApply, Some("Isolamento completato."));
        assert!(text(&session).contains("Isolamento completato."));
        assert!(!text(&session).contains("Nessuna quarantena"));
        assert!(!shown.contains("prova dopo l’avvio"));
        session.customer = true;
        assert!(text(&session).contains("Avvisi 1") && !text(&session).contains("1234"));
        session.observe(Task::Quick, &report, true);
        assert!(session.av.is_none() && session.incomplete);
        report.av = Some(ScanResult { files: 0, ..scan });
        session.observe(Task::Full, &report, true);
        assert!(session.av.is_none() && session.incomplete);
        session.observe(Task::Full, &Report::default(), true);
        assert!(session.av.is_none() && session.incomplete);
    }

    #[test]
    fn inventory_is_local_and_never_a_receipt_for_a_backup() {
        let mut session = Session::default();
        session.select(1);
        session.protected = true;
        session.observe(
            Task::Inventory,
            &Report {
                inventory: Some(Inventory::default()),
                ..receipt(Link::Ethernet)
            },
            true,
        );
        let rows = text(&session);
        assert!(rows.contains("Nessun file copiato") && rows.contains("Riparazioni sospese"));
        assert!(!rows.contains("testo") && !rows.contains("Eseguito"));
        session.select(2);
        assert!(!session.available());
    }

    #[test]
    fn display_uses_only_typed_evidence_and_resets_on_volume_change() {
        let mut session = Session::default();
        session.select(1);
        let receipt = receipt(Link::Ethernet);
        session.change(Task::LinkApply(Link::Ethernet), &receipt, true);
        assert!(text(&session).contains("incompleto"));
        let state = NetworkReport {
            ethernet: Some(false),
            proxy: Some(true),
            ..NetworkReport::default()
        };
        session.observe(
            Task::Inspect,
            &Report {
                network: Some(state),
                summary: Some(state.summary()),
                ..Report::default()
            },
            true,
        );
        let technical = text(&session);
        assert!(technical.contains("KA-AB12FE0379CD") && technical.contains("Eseguito"));
        assert!(
            technical.contains(Link::Ethernet.status(false)) && !technical.contains("incompleto")
        );
        assert!(!technical.contains("testo"));
        session.customer = true;
        let client = text(&session);
        assert!(
            client.contains("rete cablata") && !client.contains("KA-") && !client.contains("testo")
        );
        session.customer = false;
        session.change(Task::LinkUndo(Link::Ethernet), &receipt, false);
        assert!(text(&session).contains("Annullato") && !text(&session).contains("Eseguito"));
        session.select(1);
        assert!(session.available());
        session.select(2);
        assert!(!session.available() && !text(&session).contains("KA-"));
    }

    #[test]
    fn invalid_or_mismatched_results_never_become_completed_work() {
        for invalid in [
            Report::default(),
            receipt(Link::Proxy),
            Report {
                service_pending: true,
                ..receipt(Link::Ethernet)
            },
            Report {
                journal_ref: Some("not an identifier".into()),
                ..receipt(Link::Ethernet)
            },
            Report {
                apply: Some("ticket".into()),
                ..receipt(Link::Ethernet)
            },
        ] {
            let mut session = Session::default();
            session.change(Task::LinkApply(Link::Ethernet), &invalid, false);
            let report = text(&session);
            assert!(
                report.contains("incompleto")
                    && !report.contains("KA-")
                    && !report.contains("Eseguito")
            );
        }
    }
}
