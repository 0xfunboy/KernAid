//! A single local consent covers a frozen, ordered set of typed steps.
//! The consultation sees public status sentences, never the proposal.
use super::*;
use crate::offline::{Link, batch};
use desk::Task;
use std::sync::mpsc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Command {
    Prepare(bool),
    Discuss,
    Review,
    Confirm,
    Back,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Reading,
    Ready,
    Discussing,
    Confirm,
    Writing,
    Complete,
    Failed,
}
pub(super) struct Session {
    pub phase: Phase,
    pub mask: u8,
    execution_mask: u8,
    pub undo: bool,
    pub text: String,
    saved: Option<Box<desk::Desk>>,
    proposal: Option<Box<batch::Proposal>>,
}
pub(super) enum ResultPage {
    Prepared(Result<Box<batch::Proposal>, String>),
    Executed(batch::Outcome),
}
impl Session {
    fn log(&self, event: &str) {
        mark(&format!(
            "KERNAID_BATCH_{event} undo={} count={}",
            u8::from(self.undo),
            self.execution_mask.count_ones()
        ));
    }
    fn fail(&mut self, reason: &str) {
        self.log("FAILED");
        self.phase = Phase::Failed;
        self.proposal = None;
        self.text.push_str(&format!("\n{reason}\nTorna all’elenco con L. Controlla prima eventuali operazioni interrotte, poi premi U per verificare i backup."));
    }
}
fn selection(app: &App, desk: &desk::Desk) -> Option<(usize, u8)> {
    let snap = app.snapshot.as_ref()?;
    let i = desk.index?;
    if app.protect_data
        || crate::storage_warning(&snap.lines, &app.results)
        || desk.labels.get(i).is_none()
        || crate::offline::targets(&snap.disks) != desk.labels
    {
        return None;
    }
    Some((i, desk.batch_mask()?))
}
impl App {
    pub(super) fn discussing(&self) -> bool {
        self.full
            .as_ref()
            .is_some_and(|s| s.phase == Phase::Discussing)
    }
    pub(super) fn batch_key(&self, key: char) -> Option<Action> {
        use Command::*;
        let key = key.to_ascii_lowercase();
        let cmd = match self.page {
            Page::Reply if self.discussing() && key == 'p' => Review,
            Page::Windows => match self.full.as_ref().map(|s| s.phase) {
                None if self.desk.batch_mask().is_some() && matches!(key, 'a' | 'u') => {
                    Prepare(key == 'u')
                }
                Some(Phase::Ready) if key == 'g' && !self.full.as_ref()?.undo => Discuss,
                Some(Phase::Ready) if key == 'p' => Review,
                Some(Phase::Confirm) if key == 's' => Confirm,
                Some(_) if key == 'l' => Back,
                _ => return None,
            },
            _ => return None,
        };
        Some(Action::Batch(cmd))
    }
    fn prepare_batch(&mut self, undo: bool) {
        if self.page != Page::Windows || self.full.is_some() {
            return;
        }
        let Some((index, mask)) = selection(self, &self.desk) else {
            self.warn("Controlla il volume e gli avvisi di sicurezza prima di continuare.");
            return;
        };
        let Some(disks) = self.snapshot.as_ref().map(|s| s.disks.clone()) else {
            return;
        };
        let mut s = Session {
            phase: Phase::Reading,
            undo,
            mask,
            execution_mask: mask,
            proposal: None,
            saved: None,
            text: String::new(),
        };
        s.log("PREFLIGHT");
        self.open(Page::Windows);
        let (tx, rx) = mpsc::channel();
        self.start(
            "Verifico i componenti richiesti…",
            Duration::from_secs(600),
            move || {
                Update::Batch(Box::new(ResultPage::Prepared(
                    batch::prepare(disks, index, mask, undo, tx).map(Box::new),
                )))
            },
        );
        if self.work.is_some() {
            self.desk.batch_work(Some(rx));
        } else {
            s.fail("Controllo non avviato.");
        }
        self.full = Some(s);
    }

    pub(super) fn batch_command(&mut self, cmd: Command) {
        use Command::*;
        if let Prepare(undo) = cmd {
            return self.prepare_batch(undo);
        }
        let Some(mut s) = self.full.take() else {
            return;
        };
        let on_disk = self.page == Page::Windows;
        if cmd == Back && on_disk {
            self.open(Page::Windows);
            return;
        }
        let from_chat = self.page == Page::Reply && s.phase == Phase::Discussing;
        if !(on_disk
            && matches!(
                (s.phase, cmd),
                (Phase::Ready, Discuss | Review) | (Phase::Confirm, Confirm)
            )
            || from_chat && cmd == Review)
            || cmd == Discuss && s.undo
        {
            self.full = Some(s);
            return;
        }
        if from_chat {
            let Some(saved) = s.saved.take() else {
                return;
            };
            self.desk = *saved;
            self.open(Page::Windows);
        }
        let Some(plan) = s.proposal.take() else {
            return;
        };
        let current = selection(self, &self.desk).is_some_and(|(index, mask)| {
            mask == s.mask
                && s.execution_mask == plan.execution_mask()
                && self
                    .snapshot
                    .as_ref()
                    .is_some_and(|snap| plan.current(&snap.disks, index, mask, s.undo))
        });
        if !current {
            s.text.clear();
            s.fail("Piano scaduto o volume cambiato. Ripeti il controllo.");
            self.full = Some(s);
            return;
        }
        match cmd {
            Discuss => {
                s.saved = Some(Box::new(std::mem::take(&mut self.desk)));
                s.phase = Phase::Discussing;
                self.open(Page::Assistant);
                self.followup = None;
                self.reply = None;
                self.prior.clear();
                self.offline_context = Some(plan.summary());
                self.draft="Analizza insieme i guasti Windows rilevati. Valuta rischi e verifiche dopo il riavvio per ciascun componente.".into();
                s.proposal = Some(plan);
                mark("KERNAID_OFFLINE_ADVICE");
            }
            Review => {
                self.open(Page::Windows);
                self.targets.clear();
                self.allow_click_after = Instant::now() + Duration::from_millis(450);
                s.phase = Phase::Confirm;
                s.proposal = Some(plan);
                s.log("CONFIRM");
            }
            Confirm => {
                if self.offset < self.limit
                    || Instant::now() < self.allow_click_after
                    || !self
                        .targets
                        .iter()
                        .any(|(_, a)| *a == Action::Batch(Confirm))
                {
                    s.proposal = Some(plan);
                    self.warn("Leggi tutto il piano prima di confermare.");
                } else {
                    s.phase = Phase::Writing;
                    self.open(Page::Windows);
                    self.targets.clear();
                    s.log("AUTHORIZED");
                    if !s.undo && s.mask & 8 != 0 {
                        mark("KERNAID_WINHTTP_DIRECT_CONFIRMED");
                    }
                    let (tx, rx) = mpsc::channel();
                    self.start(
                        "Eseguo e verifico il piano…",
                        Duration::from_secs(3600),
                        move || Update::Batch(Box::new(ResultPage::Executed(plan.execute(tx)))),
                    );
                    if self.work.is_some() {
                        self.desk.batch_work(Some(rx));
                    } else {
                        s.fail("Intervento non avviato.");
                    }
                }
            }
            _ => return,
        }
        self.full = Some(s);
    }

    pub(super) fn finish_batch(&mut self, result: ResultPage) {
        self.desk.batch_work(None);
        self.offset = 0;
        self.focus = None;
        self.targets.clear();
        let Some(s) = self.full.as_mut() else {
            return;
        };
        match result {
            ResultPage::Prepared(Ok(plan)) => {
                let execution = plan.execution_mask();
                if s.phase != Phase::Reading
                    || execution == 0
                    || execution & !s.mask != 0
                    || !s.undo && execution != s.mask
                {
                    s.fail("Piano diverso dalla richiesta. Ripeti il controllo.");
                    return;
                }
                s.execution_mask = execution;
                s.text = plan.lines().join("\n");
                s.proposal = Some(plan);
                s.phase = if s.undo { Phase::Confirm } else { Phase::Ready };
                s.log("READY");
                if s.undo {
                    self.allow_click_after = Instant::now() + Duration::from_millis(450);
                    s.log("CONFIRM");
                }
            }
            ResultPage::Prepared(Err(err)) => s.fail(&err),
            ResultPage::Executed(out) => {
                s.text.clear();
                if s.phase != Phase::Writing {
                    s.fail("Piano non attivo. Verifica lo stato del disco.");
                    return;
                }
                let mut pending = s.execution_mask;
                let count = out.verified.len();
                for (bit, report) in out.verified {
                    let (name, task) = match (bit, s.undo) {
                        (1, false) => ("Stampa", Task::ServiceApply),
                        (1, true) => ("Stampa", Task::ServiceUndo),
                        (2, false) => ("Ricerca", Task::SearchApply),
                        (2, true) => ("Ricerca", Task::SearchUndo),
                        (4, false) => ("Ethernet", Task::LinkApply(Link::Ethernet)),
                        (4, true) => ("Ethernet", Task::LinkUndo(Link::Ethernet)),
                        (8, false) => ("WinHTTP", Task::LinkApply(Link::Proxy)),
                        (8, true) => ("WinHTTP", Task::LinkUndo(Link::Proxy)),
                        _ => break,
                    };
                    let order = if s.undo { [8, 4, 2, 1] } else { [1, 2, 4, 8] };
                    if order.into_iter().find(|b| pending & b != 0) != Some(bit)
                        || !self.handoff.change(task, &report, false)
                    {
                        break;
                    }
                    if let Some(list) = self.desk.worklist.as_mut() {
                        list.verified(task);
                    }
                    pending &= !bit;
                    s.text.push_str(&format!(
                        "{name}   ·   Verificato su disco   ·   KA-{}\n",
                        report.journal_ref.unwrap_or_default().to_ascii_uppercase()
                    ));
                }
                if let Some(err) = out.error {
                    s.fail(&err);
                } else if pending != 0 || count != s.execution_mask.count_ones() as usize {
                    s.fail("Ricevute incomplete. Verifica lo stato del disco.");
                } else {
                    s.phase = Phase::Complete;
                    if s.execution_mask != s.mask {
                        s.text.push_str(&format!(
                            "\nRipristino verificato · {count} di {}. Gli altri componenti sono rimasti invariati.",
                            s.mask.count_ones()
                        ));
                    } else if s.undo {
                        s.text
                            .push_str("\nRipristinata la configurazione precedente.");
                    } else {
                        s.text.push_str("\nRiavvia Windows e verifica le funzioni. Per annullare prima del riavvio, torna all’elenco con L e premi U.");
                    }
                    s.log("DONE");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn session(phase: Phase) -> Session {
        Session {
            phase,
            mask: 15,
            execution_mask: 15,
            undo: false,
            proposal: None,
            saved: None,
            text: String::new(),
        }
    }
    #[test]
    fn recovery_needs_exact_receipts_in_reverse_order_and_counts_only_active_steps() {
        for (bits, complete) in [
            (vec![2, 1], true),
            (vec![], false),
            (vec![2], false),
            (vec![1, 2], false),
            (vec![2, 1, 1], false),
            (vec![2, 1, 4], false),
        ] {
            let mut a = App::new();
            a.open(Page::Windows);
            let mut state = session(Phase::Writing);
            state.undo = true;
            state.execution_mask = 3;
            a.full = Some(state);
            let verified = bits
                .into_iter()
                .map(|bit| {
                    let report = crate::offline::Report {
                        journal_ref: Some("0123456789ab".into()),
                        summary: Some("Ripristinato".into()),
                        ..Default::default()
                    };
                    (bit, report)
                })
                .collect();
            a.finish_batch(ResultPage::Executed(batch::Outcome {
                verified,
                error: None,
            }));
            let end = a.full.as_ref().unwrap();
            assert_eq!(end.phase == Phase::Complete, complete);
            assert_eq!(end.text.contains("2 di 4"), complete);
        }
    }

    #[test]
    fn only_a_frozen_consultation_can_return_to_a_batch() {
        let mut a = App::new();
        a.open(Page::Assistant);
        a.full = Some(session(Phase::Discussing));
        a.open(Page::Review);
        a.open(Page::Assistant);
        a.open(Page::Reply);
        assert!(a.event(Event::Key('p')) == Some(Action::Batch(Command::Review)));
        assert!(a.event(Event::Key('s')).is_none());
        a.open(Page::Assistant);
        assert!(a.full.is_none());
        a.full = Some(session(Phase::Discussing));
        a.event(Event::Key('x'));
        assert!(a.full.is_none());
        a.full = Some(session(Phase::Discussing));
        a.clear_scan();
        assert!(a.full.is_none());
    }
    #[test]
    fn review_or_navigation_cannot_replay_approval() {
        let mut a = App::new();
        a.open(Page::Windows);
        a.full = Some(session(Phase::Ready));
        assert!(a.event(Event::Key('s')).is_none());
        assert!(a.event(Event::Key('1')).is_none());
        assert!(a.event(Event::Key('p')) == Some(Action::Batch(Command::Review)));
        a.full = Some(session(Phase::Confirm));
        let last = a.event(Event::Key('s')).unwrap();
        let cancel = a.event(Event::Escape).unwrap();
        a.act(cancel);
        a.act(last);
        assert!(a.full.is_none() && a.work.is_none() && !a.desk.busy());
        a.full = Some(session(Phase::Complete));
        a.act(last);
        assert!(a.work.is_none() && !a.desk.busy());
        a.act(Action::Open(Page::Home));
        assert!(a.full.is_none());
    }
}
