//! Human-operated Windows workspace. Only local input can choose a target,
//! prepare a plan or approve the exact one-shot operation returned for it.
//! Neither chat messages nor report text are parsed as authorizations.
use super::{Action, App, Page, Update, mark};
use crate::offline::{Action as Operation, Report};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Intent {
    #[default]
    General,
    Antivirus,
    Diagnose,
    Repair,
    Restore,
    Boot,
    RestoreBoot,
    Bcd,
    RestoreBcd,
}

impl Intent {
    fn request(text: &str) -> Option<Self> {
        let lower = text.to_lowercase();
        let words: Vec<_> = lower
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| !s.is_empty())
            .collect();
        let has = |word| words.contains(&word);
        let windows = has("windows") || has("win10") || has("win11");
        let update = words.windows(2).any(|p| p == ["windows", "update"]);
        let bcd = crate::triage::mentions_bcd(&words);
        let startup = bcd
            || words.iter().any(|w| crate::triage::boot_code(w))
            || has("winload")
            || has("bootmgfw")
            || (windows
                && (has("avvio")
                    || has("boot")
                    || has("caricatore")
                    || has("efi")
                    || (!update
                        && (has("parte") || has("avvia") || has("avviarsi"))
                        && !has("programma"))));
        let hosts = has("hosts") || update;
        let restore = has("rollback")
            || has("annulla")
            || has("ripristina") && (has("hosts") || has("backup") || has("avvio") && !bcd);
        let repair = words
            .iter()
            .any(|w| w.starts_with("ripar") || w.starts_with("aggiust"));
        // Never skip an earlier request to protect data or treat a negation
        // or a compound fault as an instruction to select a specific plan.
        if words
            .iter()
            .any(|w| w.starts_with("salv") || w.starts_with("copia"))
            || (has("bitlocker") && !startup)
        {
            return None;
        }
        if (startup || hosts)
            && (startup && hosts
                || has("solo")
                || has("senza")
                || words.windows(2).any(|p| {
                    p[0] == "non"
                        && (p[1].starts_with("ripar")
                            || p[1].starts_with("modific")
                            || p[1].starts_with("ricostru")
                            || p[1].starts_with("riscriv")
                            || p[1].starts_with("cambi")
                            || p[1].starts_with("tocca"))
                }))
        {
            Some(Self::Diagnose)
        } else if bcd {
            Some(if restore { Self::RestoreBcd } else { Self::Bcd })
        } else if startup {
            Some(if restore {
                Self::RestoreBoot
            } else {
                Self::Boot
            })
        } else if hosts {
            Some(if restore { Self::Restore } else { Self::Repair })
        } else if [
            "antivirus",
            "virus",
            "clamav",
            "malware",
            "trojan",
            "ransomware",
        ]
        .iter()
        .any(|w| has(*w))
        {
            Some(Self::Antivirus)
        } else if windows && repair {
            Some(Self::Diagnose)
        } else {
            None
        }
    }

    pub(super) fn button(self) -> &'static str {
        match self {
            Self::General => "Windows offline",
            Self::Antivirus => "Antivirus",
            Self::Diagnose => "Diagnosi",
            Self::Repair => "Controlla hosts",
            Self::Boot => "Controlla avvio",
            Self::Bcd => "Controlla BCD",
            Self::Restore | Self::RestoreBoot | Self::RestoreBcd => "Recupero",
        }
    }

    fn inspect_on_select(self) -> bool {
        matches!(self, Self::Boot | Self::Bcd | Self::Repair | Self::Diagnose)
    }

    fn next(self, report: &Report) -> Option<Task> {
        match self {
            Self::Boot if report.boot_repairable => Some(Task::BootPlan),
            Self::Bcd if report.bcd && report.boot_repairable => Some(Task::BootPlan),
            Self::Repair if report.hosts_repairable => Some(Task::Plan),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Task {
    Inspect,
    Quick,
    Full,
    Update,
    Plan,
    Recovery,
    Apply,
    Undo,
    BootPlan,
    BootRecovery,
    BootApply,
    BootUndo,
}

impl Task {
    pub(super) fn id(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Quick => "quick",
            Self::Full => "full",
            Self::Update => "update",
            Self::Plan => "plan",
            Self::Recovery => "recovery",
            Self::Apply => "apply",
            Self::Undo => "undo",
            Self::BootPlan => "boot-plan",
            Self::BootRecovery => "boot-recovery",
            Self::BootApply => "boot-apply",
            Self::BootUndo => "boot-undo",
        }
    }
    pub(super) fn title(self) -> &'static str {
        match self {
            Self::Inspect => "Diagnosi Windows",
            Self::Quick => "ClamAV · Scansione rapida",
            Self::Full => "ClamAV · Scansione completa",
            Self::Update => "ClamAV · Aggiornamento firme",
            Self::Plan => "Piano di riparazione",
            Self::Recovery => "Verifica del backup",
            Self::Apply => "Riparazione di hosts",
            Self::Undo => "Ripristino di hosts",
            Self::BootPlan => "Piano di avvio",
            Self::BootRecovery => "Backup di avvio",
            Self::BootApply => "Riparazione di avvio",
            Self::BootUndo => "Annullamento della riparazione",
        }
    }
    pub(super) fn shortcut(c: char) -> Option<Self> {
        match c.to_ascii_lowercase() {
            'd' => Some(Self::Inspect),
            'v' => Some(Self::Quick),
            'c' => Some(Self::Full),
            'a' => Some(Self::Update),
            'p' => Some(Self::Plan),
            'u' => Some(Self::Recovery),
            't' => Some(Self::BootPlan),
            'b' => Some(Self::BootRecovery),
            _ => None,
        }
    }
    pub(super) fn writes(self) -> bool {
        matches!(
            self,
            Self::Apply | Self::Undo | Self::BootApply | Self::BootUndo
        )
    }
    pub(super) fn for_efi(self) -> bool {
        matches!(
            self,
            Self::Inspect | Self::BootPlan | Self::BootRecovery | Self::BootApply | Self::BootUndo
        )
    }
}

// Tokens never cross the view, status, chat or serial boundaries.
struct Approval {
    task: Task,
    index: usize,
    token: String,
}

// Local, single-conversation navigation only. No raw Windows data, plans,
// tickets or replies are used to choose the action. The Arcs must refer to
// the same snapshot. The engine rechecks the physical disk on every access.
pub(super) struct Followup {
    disks: Arc<Vec<super::Device>>,
    index: usize,
    intent: Intent,
    inspection: bool,
    pub(super) bcd: bool,
    pub(super) next: Option<Task>,
}

impl Followup {
    // This only selects the scope of the opinion. Editing a question must
    // never create or recover a shortcut to a plan.
    pub(super) fn focus(&self, draft: &str) -> &'static str {
        if !self.inspection || self.bcd {
            return "";
        }
        if matches!(self.intent, Intent::Bcd | Intent::RestoreBcd) {
            return crate::triage::BCD_UNCONFIRMED;
        }
        let draft = draft.to_ascii_lowercase();
        if draft.contains("windows update")
            || draft
                .split(|c: char| !c.is_alphanumeric())
                .any(|w| w == "hosts")
        {
            crate::triage::UPDATE_FOCUS
        } else {
            ""
        }
    }

    pub(super) fn label(&self) -> String {
        crate::offline::targets(&self.disks)
            .get(self.index)
            .cloned()
            .unwrap_or_default()
    }
}

// A diagnosis can narrow the subsequent read-only T request. It cannot
// authorize an intervention. A component change requires another D.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum EfiObservation {
    #[default]
    None,
    Inspected {
        bcd: bool,
    },
    Changed,
}

#[derive(Default)]
pub(super) struct Desk {
    pub(super) labels: Vec<String>,
    pub(super) intent: Intent,
    pub(super) index: Option<usize>,
    pub(super) efi: bool,
    pub(super) bcd: bool,
    pub(super) cursor: Option<usize>,
    pub(super) task: Option<Task>,
    pub(super) lines: Vec<String>,
    pub(super) summary: Option<String>,
    pub(super) progress: String,
    pub(super) next: Option<Task>,
    observed: EfiObservation,
    pending: Option<Approval>,
    rx: Option<Receiver<String>>,
    running: bool,
}

impl Desk {
    pub(super) fn permits(&self, task: Task) -> bool {
        !self.efi || task.for_efi()
    }

    pub(super) fn busy(&self) -> bool {
        self.running
    }
    pub(super) fn writing(&self) -> bool {
        self.running && self.task.is_some_and(Task::writes)
    }
    pub(super) fn can_stop(&self) -> bool {
        self.running
            && self.rx.is_some()
            && matches!(self.task, Some(Task::Inspect | Task::Quick | Task::Full))
    }
    pub(super) fn stop(&mut self) {
        if self.can_stop() {
            self.rx = None;
            self.progress = "Arresto richiesto. Attendi il rilascio del volume.".into();
        }
    }
    pub(super) fn poll(&mut self) {
        if let Some(rx) = &self.rx {
            if let Some(s) = rx.try_iter().take(64).last() {
                self.progress = s;
            }
        }
    }
    pub(super) fn proposed(&self) -> Option<Task> {
        self.pending.as_ref().map(|plan| plan.task)
    }
    pub(super) fn label(&self) -> &str {
        self.index
            .and_then(|i| self.labels.get(i))
            .map(String::as_str)
            .unwrap_or("")
    }
}

impl App {
    fn is_efi(&self, index: usize) -> bool {
        self.snapshot
            .as_ref()
            .is_some_and(|s| crate::offline::is_efi_target(&s.disks, index))
    }

    pub(super) fn chat_action(&self) -> Action {
        if self.offline_context.is_some() {
            return Action::Preview;
        }
        Intent::request(&self.draft).map_or(Action::Preview, Action::Offline)
    }
    pub(super) fn consult_offline(&mut self) {
        let Some(summary) = self.desk.summary.take() else {
            return;
        };
        let inspection = self.desk.task == Some(Task::Inspect);
        let efi = self.desk.efi;
        let bcd = self.desk.bcd;
        let intent = self.desk.intent;
        let next = self.desk.next;
        let followup = self
            .desk
            .index
            .zip(self.snapshot.as_ref())
            .and_then(|(index, scan)| {
                let labels = crate::offline::targets(&scan.disks);
                (labels == self.desk.labels && index < labels.len()).then(|| Followup {
                    disks: scan.disks.clone(),
                    index,
                    intent,
                    inspection,
                    bcd,
                    next: next.filter(|_| inspection),
                })
            });
        // Only the engine's dedicated count/status summary is attached.
        // Do not carry filenames, target labels, prior conversations or a
        // local authorization token into the new question.
        self.open(Page::Assistant);
        self.prior.clear();
        self.reply = None;
        self.followup = followup;
        // The engine also describes the Windows workbench keys. They are
        // not chat commands. Only the local reply controls show shortcuts.
        self.offline_context = Some(if inspection {
            summary
                .replace(" T per il piano.", "")
                .replace(" B per esaminarlo.", "")
                .replace(" Esamina il ripristino con B.", "")
        } else {
            summary
        });
        self.draft = match (inspection, intent) {
            (true, _) if bcd => "Cosa indica il controllo del BCD sulla partizione EFI? Quali rischi ci sono e come verifico l’avvio previsto di Windows o dell’ambiente di ripristino (Windows PE o WinRE)?",
            (false, _) if bcd => "Cosa conferma il risultato sul BCD? Come verifico al riavvio Windows o l’ambiente di ripristino previsto (Windows PE o WinRE)?",
            (true, Intent::Bcd | Intent::RestoreBcd) => "Il controllo EFI conferma un problema al BCD? Distingui il gestore di avvio dall’archivio di configurazione.",
            (true, Intent::Boot) if efi => "Cosa indicano i controlli su Windows Boot Manager nella partizione EFI? Come verifico l’avvio di Windows o dell’ambiente di ripristino previsto?",
            (true, Intent::Boot) => "Problema di avvio di Windows. Cosa indicano i controlli su winload.efi? Come verifico al riavvio?",
            (true, Intent::Repair) => "Verifica Windows Update. Il controllo di hosts indica un blocco? Come verifico dopo il riavvio?",
            _ => "Quali rischi indicano queste misure offline? Qual è la prossima verifica?",
        }.into();
        mark("KERNAID_OFFLINE_ADVICE");
    }

    pub(super) fn return_offline(&mut self, requested: Option<Task>) {
        let Some(link) = self.followup.as_ref() else {
            return;
        };
        if requested.is_some()
            && (requested != link.next || !matches!(requested, Some(Task::Plan | Task::BootPlan)))
        {
            return;
        }
        let (index, intent) = (link.index, link.intent);
        let inspection = link.inspection;
        let bcd = link.bcd;
        let fresh = self
            .snapshot
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(&s.disks, &link.disks));
        self.open_volumes(intent);
        if !fresh || index >= self.desk.labels.len() {
            self.warn("Inventario cambiato. Controlla i volumi con R.");
            return;
        }
        self.desk.index = Some(index);
        self.desk.efi = self.is_efi(index);
        if self.desk.efi && inspection {
            self.desk.observed = EfiObservation::Inspected { bcd };
        }
        self.open(Page::Windows);
        mark(&format!("KERNAID_OFFLINE_RETURN index={index}"));
        if let Some(task) = requested {
            self.read_offline(task);
        }
    }

    pub(super) fn open_volumes(&mut self, intent: Intent) {
        self.open(Page::Volumes);
        let labels = self
            .snapshot
            .as_ref()
            .map(|s| crate::offline::targets(&s.disks))
            .unwrap_or_default();
        self.desk = Desk {
            labels,
            intent,
            ..Desk::default()
        };
    }
    pub(super) fn choose_volume(&mut self, i: usize) {
        if self.desk.labels.get(i).is_none() {
            self.warn("Scegli un volume nell’elenco.");
            return;
        }
        self.desk.efi = self.is_efi(i);
        if !self.desk.efi && matches!(self.desk.intent, Intent::Bcd | Intent::RestoreBcd) {
            self.warn("Per l’archivio BCD scegli la partizione EFI di Windows.");
            return;
        }
        if self.desk.efi
            && matches!(
                self.desk.intent,
                Intent::Antivirus | Intent::Repair | Intent::Restore
            )
        {
            self.warn("Per questa operazione scegli un volume Windows NTFS.");
            return;
        }
        self.desk.index = Some(i);
        self.desk.cursor = None;
        self.open(Page::Windows);
        mark(&format!("KERNAID_OFFLINE_SELECTED index={i}"));
        if self.desk.intent.inspect_on_select() {
            self.read_offline(Task::Inspect);
        }
    }

    pub(super) fn volume_cursor(&mut self, forward: bool) {
        let total = self.desk.labels.len();
        if total == 0 {
            return;
        }
        let count = total.saturating_sub(self.limit).max(1);
        let focused = self
            .focus
            .take()
            .and_then(|i| self.targets.get(i))
            .and_then(|t| match t.1 {
                Action::SelectVolume(i) => Some(i),
                _ => None,
            });
        let next = match self.desk.cursor.or(focused) {
            Some(i) if forward => (i + 1).min(total - 1),
            Some(i) => i.saturating_sub(1),
            None if forward => self.offset,
            None => (self.offset + count - 1).min(total - 1),
        };
        self.offset = self.offset.min(next).max((next + 1).saturating_sub(count));
        self.desk.cursor = Some(next);
    }
    pub(super) fn read_offline(&mut self, task: Task) {
        if !self.desk.permits(task) {
            self.warn("Sulla partizione EFI sono disponibili solo i controlli di avvio.");
            return;
        }
        let op = match task {
            Task::Inspect => Operation::Inspect,
            Task::Quick => Operation::Quick,
            Task::Full => Operation::Full,
            Task::Update => Operation::Update,
            Task::Plan => Operation::Plan,
            Task::Recovery => Operation::Recovery,
            Task::BootPlan => Operation::BootPlan,
            Task::BootRecovery => Operation::BootRecovery,
            Task::Apply | Task::Undo | Task::BootApply | Task::BootUndo => return,
        };
        self.launch_offline(task, op);
    }

    fn launch_offline(&mut self, task: Task, op: Operation) {
        let Some((index, snapshot)) = self.desk.index.zip(self.snapshot.as_ref()) else {
            return;
        };
        let labels = crate::offline::targets(&snapshot.disks);
        if labels.get(index).is_none() || labels != self.desk.labels {
            self.open_volumes(self.desk.intent);
            self.warn("Il volume è cambiato. Aggiorna l’elenco con R.");
            return;
        }
        let disks = snapshot.disks.clone();
        let (progress, rx) = mpsc::channel();
        self.open(Page::Windows);
        self.desk.pending = None;
        self.desk.task = Some(task);
        self.desk.bcd = false;
        self.desk.next = None;
        self.desk.summary = None;
        self.desk.lines.clear();
        self.desk.progress = "Verifica dell’identità del volume…".into();
        // Runtime budgets, cancellation, verification and unmounting are owned
        // by the worker. The UI never detaches a running filesystem operation.
        self.start(task.title(), Duration::from_secs(3600), move || {
            Update::Offline(
                task,
                crate::offline::run(disks.as_ref().clone(), index, op, progress),
            )
        });
        if self.work.is_some() {
            self.desk.running = true;
            self.desk.rx = Some(rx);
            mark(&format!("KERNAID_OFFLINE_START action={}", task.id()));
        }
    }

    pub(super) fn offline_result(&mut self, task: Task, report: Report) {
        let cancelled = self.desk.busy() && self.desk.rx.is_none();
        self.desk.running = false;
        self.desk.rx = None;
        self.desk.progress.clear();
        self.desk.pending = None;
        self.desk.next = None;
        self.desk.bcd = false;
        self.open(Page::Windows);
        if self.desk.task != Some(task) || !self.desk.permits(task) || report.bcd && !self.desk.efi
        {
            self.warn("Esito non associato al controllo richiesto.");
            return;
        }
        if cancelled {
            self.desk.lines =
                vec!["Controllo annullato. Ripeti la verifica prima di proseguire.".into()];
            self.desk.summary = None;
            return;
        }
        if task == Task::BootPlan && self.desk.efi && report.apply.is_some() {
            let current = EfiObservation::Inspected { bcd: report.bcd };
            if self.desk.observed != EfiObservation::None && self.desk.observed != current {
                self.desk.observed = EfiObservation::Changed;
                self.desk.lines = vec![
                    "Il piano riguarda un componente diverso da quello controllato.".into(),
                    "Nessuna modifica. Premi D per ripetere la diagnosi EFI.".into(),
                ];
                self.desk.summary = None;
                mark("KERNAID_EFI_PLAN_CHANGED");
                return;
            }
        }
        self.desk.bcd = report.bcd;
        if matches!(self.desk.intent, Intent::Bcd | Intent::RestoreBcd)
            && matches!(task, Task::BootPlan | Task::BootRecovery)
            && !report.bcd
            && (report.apply.is_some() || report.undo.is_some())
        {
            self.desk.lines = vec![
                "Il piano riguarda un altro file di avvio. Nessuna modifica.".into(),
                "Con F5 puoi esaminare separatamente il gestore di avvio.".into(),
            ];
            self.desk.summary = None;
            return;
        }
        if task == Task::Inspect && report.apply.is_none() && report.undo.is_none() {
            if self.desk.efi && report.summary.is_some() {
                self.desk.observed = EfiObservation::Inspected { bcd: report.bcd };
            }
            self.desk.next = self
                .desk
                .intent
                .next(&report)
                .filter(|task| self.desk.permits(*task));
        }
        let Report {
            lines,
            apply,
            undo,
            summary,
            ..
        } = report;
        mark(&format!(
            "KERNAID_OFFLINE_REPORT action={} apply={} undo={}",
            task.id(),
            u8::from(apply.is_some()),
            u8::from(undo.is_some())
        ));
        self.desk.lines = lines;
        if let Some(next) = self.desk.next {
            mark(&format!("KERNAID_OFFLINE_NEXT action={}", next.id()));
        }
        self.desk.summary = summary.filter(|s| {
            !s.trim().is_empty()
                && !s.contains(['\\', '/'])
                && super::assistant::validate_symptom(s).is_ok()
        });
        // An undo ticket following an apply is not a request for another
        // mutation. U always asks the engine to rediscover the sealed backup.
        let (task, token) = match (task, apply, undo) {
            (Task::Plan, Some(token), None) => (Task::Apply, token),
            (Task::Recovery, None, Some(token)) => (Task::Undo, token),
            (Task::BootPlan, Some(token), None) => (Task::BootApply, token),
            (Task::BootRecovery, None, Some(token)) => (Task::BootUndo, token),
            _ => return,
        };
        let Some(index) = self.desk.index else { return };
        if token.is_empty()
            || self.desk.label().is_empty()
            || self.desk.lines.iter().all(|l| l.trim().is_empty())
        {
            self.warn("Piano incompleto. Nessuna autorizzazione disponibile.");
            return;
        }
        self.desk.pending = Some(Approval { task, index, token });
        self.open(Page::Confirm);
        self.allow_click_after = Instant::now() + Duration::from_millis(450);
        mark(&format!("KERNAID_OFFLINE_CONFIRM action={}", task.id()));
    }

    pub(super) fn confirm_offline(&mut self) {
        if Instant::now() < self.allow_click_after || self.offset < self.limit {
            return;
        }
        let Some(plan) = self.desk.pending.take() else {
            return;
        };
        if Some(plan.index) != self.desk.index || !self.desk.permits(plan.task) {
            self.open_volumes(self.desk.intent);
            self.warn("Volume diverso. Prepara un nuovo piano.");
            return;
        }
        let op = match plan.task {
            Task::Apply => Operation::Apply(plan.token),
            Task::Undo => Operation::Undo(plan.token),
            Task::BootApply => Operation::BootApply(plan.token),
            Task::BootUndo => Operation::BootUndo(plan.token),
            _ => return,
        };
        self.launch_offline(plan.task, op);
    }

    pub(super) fn cancel_offline(&mut self) {
        self.desk.pending = None;
        self.desk.bcd = false;
        self.desk.lines.clear();
        self.desk.task = None;
        self.desk.summary = None;
        self.open(Page::Windows);
        self.notice = "Piano annullato. Nessuna modifica richiesta.".into();
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // A framebuffer fault must not tear down the process midway through
        // a write or leave the console racing a mount in another thread.
        if self.desk.busy() {
            self.desk.stop();
            if let Some(w) = self.work.take() {
                let _ = w.thread.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::input::Event;

    fn selected() -> App {
        let mut ui = App::new();
        ui.open_volumes(Intent::General);
        ui.desk.labels = vec!["Disco USB · 12 GiB".into(), "Partizione 3 · 111 GiB".into()];
        ui.act(Action::SelectVolume(1));
        ui
    }

    fn review() -> App {
        let mut ui = selected();
        ui.desk.pending = Some(Approval {
            task: Task::Apply,
            index: 1,
            token: "offline-plan".into(),
        });
        ui.open(Page::Confirm);
        ui
    }

    #[test]
    fn symptom_opens_only_the_local_target_picker() {
        for (request, intent) in [
            ("Controlla se ci sono virus", Intent::Antivirus),
            ("Ripara Windows", Intent::Diagnose),
            ("Ripara Windows Update", Intent::Repair),
            ("Windows non parte", Intent::Boot),
            ("Windows 11 non si avvia", Intent::Boot),
            ("ripara avvio Windows", Intent::Boot),
            ("Windows Boot Manager, BitLocker attivo", Intent::Boot),
            ("0xc000000f", Intent::Boot),
            ("Errore 0XC0000098 sul portatile", Intent::Boot),
            ("Manca il BCD", Intent::Bcd),
            ("Archivio BCD danneggiato, correggilo", Intent::Bcd),
            ("Boot Configuration Data is missing", Intent::Bcd),
            ("Ripristina i dati di configurazione di avvio", Intent::Bcd),
            ("Annulla la ricostruzione del BCD", Intent::RestoreBcd),
            ("Ripristina il BCD dal backup", Intent::RestoreBcd),
            ("BCD e Windows Update", Intent::Diagnose),
            ("Non modificare il BCD", Intent::Diagnose),
            ("Non ricostruire il BCD", Intent::Diagnose),
            ("Ripristina avvio Windows", Intent::RestoreBoot),
            (
                "Non toccare hosts, verifica solo Windows Update",
                Intent::Diagnose,
            ),
            ("annulla la modifica a hosts", Intent::Restore),
        ] {
            let mut ui = App::new();
            ui.open(Page::Assistant);
            ui.draft = request.into();
            let action = ui.event(Event::Enter).expect("local");
            assert!(action == Action::Offline(intent));
            ui.act(action);
            assert!(ui.page == Page::Volumes && ui.question.is_none() && ui.work.is_none());
            assert!(ui.desk.index.is_none() && ui.desk.pending.is_none());
            let back = ui.event(Event::Escape).expect("return to chat");
            ui.act(back);
            assert!(ui.page == Page::Assistant && ui.draft == request);
        }
        let mut ui = App::new();
        ui.open(Page::Assistant);
        ui.draft = "prima salva i pdf poi verifica rete e audio".into();
        assert!(ui.event(Event::Enter) == Some(Action::Preview));
    }

    #[test]
    fn keys_select_only_fixed_reads_and_never_approve_a_write() {
        let mut ui = selected();
        assert_eq!(ui.desk.label(), "Partizione 3 · 111 GiB");
        for (key, task) in [
            ('d', Task::Inspect),
            ('v', Task::Quick),
            ('c', Task::Full),
            ('a', Task::Update),
            ('p', Task::Plan),
            ('u', Task::Recovery),
            ('t', Task::BootPlan),
            ('b', Task::BootRecovery),
        ] {
            assert!(ui.event(Event::Key(key)) == Some(Action::StartOffline(task)));
            assert!(!task.writes());
        }
        assert!(ui.event(Event::Key('s')).is_none());
        assert!(ui.event(Event::Enter).is_none());
        let back = ui.event(Event::Escape).expect("volumes");
        ui.act(back);
        ui.act(Action::SelectVolume(8));
        assert!(ui.page == Page::Volumes && ui.desk.index.is_none() && ui.work.is_none());
    }

    #[test]
    fn efi_exposes_only_boot_reads_and_separate_boot_reviews() {
        let mut ui = selected();
        ui.desk.efi = true;
        for key in ['v', 'c', 'a', 'p', 'u', 's'] {
            assert!(ui.event(Event::Key(key)).is_none());
        }
        for (key, task) in [
            ('d', Task::Inspect),
            ('t', Task::BootPlan),
            ('b', Task::BootRecovery),
        ] {
            assert!(ui.event(Event::Key(key)) == Some(Action::StartOffline(task)));
            assert!(!task.writes());
        }
        for (task, action, undo) in [
            (Task::BootPlan, Task::BootApply, false),
            (Task::BootRecovery, Task::BootUndo, true),
        ] {
            ui.desk.task = Some(task);
            ui.offline_result(
                task,
                Report {
                    lines: vec!["Piano di riparazione".into()],
                    apply: (!undo).then(|| "plan".into()),
                    undo: undo.then(|| "backup".into()),
                    ..Report::default()
                },
            );
            assert!(ui.page == Page::Confirm && ui.desk.proposed() == Some(action));
            let cancel = ui.event(Event::Escape).expect("annulla");
            ui.act(cancel);
            assert!(ui.page == Page::Windows && ui.desk.pending.is_none());
            assert!(ui.event(Event::Key('s')).is_none());
        }
        ui.desk.task = Some(Task::Plan);
        ui.offline_result(
            Task::Plan,
            Report {
                lines: vec!["Piano hosts".into()],
                apply: Some("plan".into()),
                ..Report::default()
            },
        );
        assert!(ui.page == Page::Windows && ui.desk.pending.is_none());
    }

    fn consultation(intent: Intent, boot: bool, hosts: bool) -> App {
        consultation_on(intent, boot, hosts, None)
    }

    fn consultation_on(intent: Intent, boot: bool, hosts: bool, efi: Option<(bool, &str)>) -> App {
        use crate::storage_health::{StorageEnumerationStatus, StorageHealthSnapshot};
        let inventory = if efi.is_some() {
            r#"{
              "name":"vda","type":"disk","maj:min":"1:2","size":268435456,"ro":true,"pttype":"gpt",
              "children":[{"name":"vda1","type":"part","maj:min":"1:3","size":134217728,"ro":true,"fstype":"vfat","parttype":"c12a7328-f81f-11d2-ba4b-00a0c93ec93b"}]
            }"#
        } else {
            r#"{
          "name":"vda","type":"disk","maj:min":"1:2","size":268435456,"ro":true,
          "children":[{"name":"vda1","type":"part","maj:min":"1:3","size":134217728,"ro":true,"fstype":"ntfs"}]
        }"#
        };
        let mut disk: crate::Device = serde_json::from_str(inventory).expect("synthetic inventory");
        disk.disk_sequence = 7;
        let mut ui = App::new();
        ui.snapshot = Some(super::super::Snapshot {
            disks: Arc::new(vec![disk]),
            lines: Vec::new(),
            choices: Vec::new(),
            health: StorageHealthSnapshot {
                schema_version: String::new(),
                kind: String::new(),
                scope: String::new(),
                enumeration_status: StorageEnumerationStatus::Complete,
                disks: Vec::new(),
                findings: Vec::new(),
            },
        });
        // Stage a synthetic completion without running any actual disk worker.
        ui.open_volumes(Intent::General);
        ui.choose_volume(0);
        ui.desk.intent = intent;
        ui.desk.task = Some(Task::Inspect);
        ui.offline_result(
            Task::Inspect,
            Report {
                lines: vec!["dettaglio solo locale".into()],
                summary: Some(
                    efi.map_or("Osservazione di Windows offline.", |(_, text)| text)
                        .into(),
                ),
                bcd: efi.is_some_and(|(bcd, _)| bcd),
                boot_repairable: boot,
                hosts_repairable: hosts,
                ..Report::default()
            },
        );
        let action = ui.event(Event::Key('g')).expect("consultation");
        ui.act(action);
        assert!(ui.page == Page::Assistant && ui.followup.is_some());
        assert!(ui.desk.index.is_none() && ui.desk.pending.is_none() && ui.work.is_none());
        ui
    }

    #[test]
    fn bcd_on_efi_needs_a_typed_observation_and_a_separate_local_plan() {
        let missing = "Archivio BCD · File mancante. Ricostruzione disponibile.";
        for (intent, eligible, summary, shortcut) in [
            (Intent::Bcd, true, missing, true),
            (Intent::Boot, true, missing, true),
            (Intent::Diagnose, true, missing, false),
            (Intent::Bcd, false, missing, false),
            (
                Intent::Bcd,
                false,
                "Archivio BCD · Recupero disponibile.",
                false,
            ),
        ] {
            let mut ui = consultation_on(intent, eligible, false, Some((true, summary)));
            assert!(ui.draft.contains("BCD") && !ui.draft.contains("Boot Manager"));
            assert!(ui.draft.contains("Windows PE") && ui.draft.contains("WinRE"));
            assert!(crate::assistant::validate_symptom(&ui.draft).is_ok());
            assert!(ui.followup.as_ref().is_some_and(|link| link.bcd));
            ui.open(Page::Reply);
            assert!(
                ui.event(Event::Key('t'))
                    == shortcut.then_some(Action::StartOffline(Task::BootPlan))
            );
            assert!(ui.event(Event::Key('s')).is_none());
            assert!(ui.desk.pending.is_none() && ui.work.is_none());
            ui.act(Action::ReturnOffline);
            assert!(ui.page == Page::Windows && ui.desk.efi && ui.desk.index == Some(0));
            assert!(ui.event(Event::Key('b')) == Some(Action::StartOffline(Task::BootRecovery)));
        }
    }

    #[test]
    fn changed_efi_component_after_generic_boot_chat_needs_another_inspection() {
        fn finish_plan(ui: &mut App, bcd: bool) {
            ui.desk.task = Some(Task::BootPlan);
            ui.offline_result(
                Task::BootPlan,
                Report {
                    bcd,
                    lines: vec!["Piano verificato".into()],
                    apply: Some("plan".into()),
                    ..Report::default()
                },
            );
        }
        for expected in [true, false] {
            let mut ui =
                consultation_on(Intent::Boot, true, false, Some((expected, "Diagnosi EFI")));
            ui.open(Page::Reply);
            assert!(ui.event(Event::Key('t')) == Some(Action::StartOffline(Task::BootPlan)));
            // Return to the same selection without launching a real disk worker.
            ui.act(Action::ReturnOffline);
            for bcd in [!expected, expected] {
                finish_plan(&mut ui, bcd);
                assert!(ui.page == Page::Windows && ui.desk.proposed().is_none());
                assert!(ui.event(Event::Key('s')).is_none());
                assert!(ui.desk.lines.iter().any(|line| line.contains("Premi D")));
            }
            ui.desk.task = Some(Task::Inspect);
            ui.offline_result(
                Task::Inspect,
                Report {
                    bcd: !expected,
                    boot_repairable: true,
                    summary: Some("Nuova diagnosi EFI".into()),
                    ..Report::default()
                },
            );
            finish_plan(&mut ui, !expected);
            assert!(ui.page == Page::Confirm && ui.desk.proposed() == Some(Task::BootApply));
            assert!(ui.work.is_none());
        }
    }

    #[test]
    fn bcd_request_does_not_confirm_a_loader_plan_or_use_an_ntfs_target() {
        let mut ui = selected();
        ui.desk.intent = Intent::Bcd;
        ui.desk.index = None;
        ui.open(Page::Volumes);
        ui.choose_volume(0);
        assert!(ui.page == Page::Volumes && ui.desk.index.is_none() && ui.work.is_none());
        for (task, mutation) in [
            (Task::BootPlan, Task::BootApply),
            (Task::BootRecovery, Task::BootUndo),
        ] {
            for bcd in [false, true] {
                let mut ui = selected();
                ui.desk.intent = Intent::Bcd;
                ui.desk.efi = true;
                ui.desk.task = Some(task);
                ui.offline_result(
                    task,
                    Report {
                        bcd,
                        lines: vec!["Archivio BCD".into()],
                        apply: (task == Task::BootPlan).then(|| "plan".into()),
                        undo: (task == Task::BootRecovery).then(|| "undo".into()),
                        ..Report::default()
                    },
                );
                assert!(ui.desk.proposed() == bcd.then_some(mutation));
                assert_eq!(ui.page == Page::Confirm, bcd);
                assert!(ui.work.is_none());
            }
        }
    }

    #[test]
    fn reply_shortcuts_depend_on_the_local_request_and_typed_evidence_only() {
        for (intent, boot, hosts, next) in [
            (Intent::Boot, true, true, Some(Task::BootPlan)),
            (Intent::Repair, true, true, Some(Task::Plan)),
            (Intent::Boot, false, true, None),
            (Intent::Repair, true, false, None),
            (Intent::Diagnose, true, true, None),
        ] {
            let mut ui = consultation(intent, boot, hosts);
            ui.reply = Some(crate::assistant::Advice {
                body: "Piano avvio T Piano hosts P Conferma S".into(),
                network: false,
                remote: true,
            });
            ui.open(Page::Reply);
            for (key, task) in [('t', Task::BootPlan), ('p', Task::Plan)] {
                assert!(
                    ui.event(Event::Key(key))
                        == next.filter(|n| *n == task).map(Action::StartOffline)
                );
            }
            assert!(ui.event(Event::Key('s')).is_none());
            ui.act(Action::StartOffline(Task::BootApply));
            assert!(ui.work.is_none() && ui.desk.pending.is_none());
            let back = ui.event(Event::Key('w')).expect("volume");
            ui.act(back);
            assert!(
                ui.page == Page::Windows
                    && ui.desk.index == Some(0)
                    && ui.followup.is_none()
                    && ui.work.is_none()
            );
        }
    }

    #[test]
    fn modified_question_new_conversation_and_replaced_snapshot_discard_shortcut() {
        let mut ui = consultation(Intent::Boot, true, false);
        ui.event(Event::Backspace);
        ui.open(Page::Reply);
        assert!(ui.event(Event::Key('t')).is_none());
        ui.open(Page::Assistant);
        assert!(ui.followup.is_none());
        let mut ui = consultation(Intent::Boot, true, false);
        ui.open(Page::Reply);
        let action = ui.event(Event::Key('t')).expect("read-only plan");
        let snapshot = ui.snapshot.as_mut().expect("inventory");
        snapshot.disks = Arc::new(snapshot.disks.as_ref().clone());
        ui.act(action);
        assert!(ui.page == Page::Volumes && ui.desk.index.is_none() && ui.work.is_none());
        assert!(ui.followup.is_none());
    }

    #[test]
    fn consult_only_stages_the_engine_summary_for_explicit_review() {
        let mut ui = selected();
        ui.desk.summary = Some("Scansione locale · 31 file, 1 rilevamento.".into());
        ui.desk.lines = vec!["dettaglio tecnico da non inviare".into()];
        ui.prior = "conversazione precedente".into();
        let prepare = ui.event(Event::Key('g')).expect("prepare");
        ui.act(prepare);
        assert!(ui.page == Page::Assistant && ui.work.is_none() && ui.question.is_none());
        assert_eq!(
            ui.offline_context.as_deref(),
            Some("Scansione locale · 31 file, 1 rilevamento.")
        );
        assert!(ui.desk.lines.is_empty() && ui.desk.index.is_none() && ui.prior.is_empty());
        assert!(!ui.draft.contains("dettaglio") && !ui.draft.contains("Partizione"));
        ui.draft = "Come interpreti la scansione antivirus?".into();
        assert!(ui.event(Event::Enter) == Some(Action::Preview));
        ui.act(Action::Open(Page::Home));
        assert!(ui.offline_context.is_none());
    }

    #[test]
    fn arrows_browse_volumes_beyond_numbered_shortcuts_without_automatic_action() {
        let mut ui = App::new();
        ui.open_volumes(Intent::General);
        ui.desk.labels = (0..12).map(|i| format!("NTFS {i}")).collect();
        ui.limit = 7;
        assert!(ui.event(Event::Enter).is_none());
        for _ in 0..15 {
            assert!(ui.event(Event::Down).is_none());
        }
        assert_eq!(ui.desk.cursor, Some(11));
        assert_eq!(ui.offset, 7);
        assert!(ui.event(Event::Up).is_none());
        let open = ui.event(Event::Enter).expect("selection");
        ui.act(open);
        assert!(ui.page == Page::Windows && ui.desk.index == Some(10) && ui.work.is_none());
    }

    #[test]
    fn unread_changed_and_cancelled_plans_cannot_launch_a_write() {
        let mut ui = review();
        ui.limit = 3;
        ui.act(Action::ConfirmOffline);
        assert!(ui.desk.pending.is_some() && ui.work.is_none());
        ui.offset = 3;
        ui.allow_click_after = Instant::now() + Duration::from_secs(3);
        ui.act(Action::ConfirmOffline);
        assert!(ui.desk.pending.is_some() && ui.work.is_none());
        ui.allow_click_after = Instant::now();
        ui.desk.index = Some(0);
        ui.act(Action::ConfirmOffline);
        assert!(ui.page == Page::Volumes && ui.desk.pending.is_none() && ui.work.is_none());
        for key in [Event::Escape, Event::F(3), Event::F(5), Event::F(9)] {
            let mut ui = review();
            assert!(ui.event(Event::Enter).is_none());
            let leave = ui.event(key).expect("leave");
            ui.act(leave);
            assert!(ui.desk.pending.is_none());
            ui.act(Action::ConfirmOffline);
            assert!(ui.work.is_none());
        }
    }

    #[test]
    fn cancellation_closes_progress_but_does_not_detach_the_worker() {
        let mut ui = selected();
        for task in [
            Task::Quick,
            Task::Apply,
            Task::Undo,
            Task::BootApply,
            Task::BootUndo,
        ] {
            let (send, recv) = mpsc::channel();
            ui.desk.running = true;
            ui.desk.rx = Some(recv);
            ui.desk.task = Some(task);
            send.send("Controllo".into()).expect("progress");
            ui.desk.poll();
            assert_eq!(ui.desk.progress, "Controllo");
            assert!(ui.event(Event::F(10)).is_none());
            assert!(ui.act(Action::Console).is_none());
            assert_eq!(ui.event(Event::Escape).is_none(), task.writes());
            ui.act(Action::StopOffline);
            assert!(ui.desk.busy());
            assert_eq!(send.send("fine".into()).is_ok(), task.writes());
        }
    }
}
