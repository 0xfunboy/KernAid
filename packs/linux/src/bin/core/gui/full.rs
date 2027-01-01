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
    Clarify,
    ToggleContext(u8),
    ToggleEvidence(u8),
    PreviewContext,
    TechnicalReview,
    Review,
    Confirm,
    Back,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    Initial,
    Offered,
    Editing(u8),
    Submitted,
    Escalated,
    Manual,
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
    reviewed: bool,
    context: Context,
    observed: u8,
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
    // Called only for a successful remote answer. This enables a read-only
    // comparison, never a write, and is tied to this exact set of findings.
    pub(super) fn accept_review(&mut self, review: Option<assistant::BatchReview>) -> bool {
        let Some(s) = self.full.as_mut().filter(|s| s.phase == Phase::Discussing) else {
            return false;
        };
        s.reviewed = !s.undo
            && matches!(review,
            Some(assistant::BatchReview::LocalChecks { mask }) if mask == s.mask);
        if s.context == Context::Initial
            && !s.undo
            && matches!(review, Some(assistant::BatchReview::Recheck{mask}) if mask == s.mask)
        {
            s.context = Context::Offered;
        } else if s.context == Context::Submitted
            && !s.undo
            && matches!(review,Some(assistant::BatchReview::Recheck{mask}) if mask==s.mask)
            && s.observed == s.mask & 12
        {
            // A second caution ends the automatic route. An operator with
            // complete evidence may inspect a fresh plan in assisted mode.
            s.context = Context::Escalated;
            mark(&format!(
                "KERNAID_TECH_REVIEW_AVAILABLE count={}",
                s.mask.count_ones()
            ));
        }
        s.reviewed
    }

    pub(super) fn technical_review_available(&self) -> bool {
        self.page == Page::Reply
            && self.discussing()
            && self.full.as_ref().is_some_and(|s| {
                !s.reviewed
                    && !s.undo
                    && s.context == Context::Escalated
                    && s.observed == s.mask & 12
            })
    }

    pub(super) fn can_clarify(&self) -> bool {
        self.page == Page::Reply
            && self.discussing()
            && self
                .full
                .as_ref()
                .is_some_and(|s| !s.undo && !s.reviewed && s.context == Context::Offered)
    }

    pub(super) fn context_selection(&self) -> Option<(u8, u8)> {
        let s = self.full.as_ref()?;
        if self.page == Page::Reply
            && self.discussing()
            && !s.undo
            && !s.reviewed
            && let Context::Editing(bits) = s.context
        {
            return Some((s.mask, bits));
        }
        None
    }
    pub(super) fn network_observations(&self) -> u8 {
        self.full.as_ref().map_or(0, |s| s.observed)
    }

    pub(super) fn ready_for_recheck(&self) -> bool {
        self.discussing() && self.full.as_ref().is_some_and(|s| s.reviewed)
    }
    pub(super) fn batch_key(&self, key: char) -> Option<Action> {
        use Command::*;
        let key = key.to_ascii_lowercase();
        let cmd = match self.page {
            Page::Reply if key == 'c' && self.can_clarify() => Clarify,
            Page::Reply if ('1'..='4').contains(&key) && self.context_selection().is_some() => {
                ToggleContext(1 << (key as u8 - b'1'))
            }
            Page::Reply if ('5'..='6').contains(&key) && self.context_selection().is_some() => {
                ToggleEvidence(4 << (key as u8 - b'5'))
            }
            Page::Reply if self.ready_for_recheck() && key == 'p' => Review,
            Page::Reply if self.technical_review_available() && key == 'm' => TechnicalReview,
            Page::Reply if self.discussing() && key == 'l' => Back,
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
            reviewed: false,
            context: Context::Initial,
            observed: 0,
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

    fn clarify_batch(&mut self, cmd: Command) {
        use Command::*;
        let offered = self.can_clarify();
        let editing = self.context_selection();
        let Some(s) = self.full.as_ref() else { return };
        match cmd {
            Clarify if offered && assistant::batch_context(s.mask).is_some() => {
                let Some(s) = self.full.as_mut() else { return };
                s.context = Context::Editing(0);
                self.offset = 0;
                self.limit = 0;
                self.allow_click_after = Instant::now() + Duration::from_millis(300);
                mark(&format!(
                    "KERNAID_CONTEXT_OPEN count={}",
                    s.mask.count_ones()
                ));
            }
            ToggleContext(bit) if bit.is_power_of_two() && bit & s.mask != 0 => {
                let Some((_, bits)) = editing else { return };
                let Some(s) = self.full.as_mut() else { return };
                s.context = Context::Editing(bits ^ bit);
                let change = if bits & bit == 0 { "SET" } else { "CLEAR" };
                mark(&format!("KERNAID_CONTEXT_{change} bit={bit}"));
            }
            ToggleEvidence(bit)
                if editing.is_some()
                    && bit & s.mask != 0
                    && assistant::previous_observation(bit).is_some() =>
            {
                let Some(s) = self.full.as_mut() else { return };
                s.observed ^= bit;
                let change = if s.observed & bit == 0 {
                    "CLEAR"
                } else {
                    "SET"
                };
                mark(&format!("KERNAID_EVIDENCE_{change} bit={bit}"));
            }
            PreviewContext if editing == Some((s.mask, s.mask)) && self.offset == self.limit => {
                let (Some(proposal), Some(saved)) = (s.proposal.as_ref(), s.saved.as_ref()) else {
                    return;
                };
                let mask = s.mask;
                let summary = proposal.summary();
                if !selection(self, saved).is_some_and(|(index, current)| {
                    mask == current
                        && self
                            .snapshot
                            .as_ref()
                            .is_some_and(|snap| proposal.bound_to(&snap.disks, index, mask, false))
                }) {
                    self.warn("Il volume o i dati sono cambiati. Ripeti il controllo.");
                    self.full = None;
                    return;
                }
                let Some(mut pending) = self.full.take() else {
                    return;
                };
                pending.context = Context::Submitted;
                let observed = pending.observed;
                self.open(Page::Assistant);
                self.full = Some(pending);
                self.offline_context = Some(summary);
                self.draft.clear();
                self.prior.clear();
                self.reply = None;
                self.preview_question(Some(assistant::BatchContext { mask, observed }));
                return;
            }
            _ => return,
        }
        self.focus = None;
        self.targets.clear();
    }

    pub(super) fn batch_command(&mut self, cmd: Command) {
        use Command::*;
        if matches!(
            cmd,
            Clarify | ToggleContext(_) | ToggleEvidence(_) | PreviewContext
        ) {
            return self.clarify_batch(cmd);
        }
        if let Prepare(undo) = cmd {
            return self.prepare_batch(undo);
        }
        let manual = cmd == TechnicalReview && self.technical_review_available();
        let Some(mut s) = self.full.take() else {
            return;
        };
        let on_disk = self.page == Page::Windows;
        if cmd == Back && on_disk {
            self.open(Page::Windows);
            return;
        }
        let from_chat = self.page == Page::Reply && s.phase == Phase::Discussing;
        if from_chat && cmd == Back {
            self.open(Page::Windows);
            if let Some(saved) = s.saved.take() {
                self.desk = *saved;
            }
            return;
        }
        if !(on_disk
            && matches!(
                (s.phase, cmd),
                (Phase::Ready, Discuss | Review) | (Phase::Confirm, Confirm)
            )
            || from_chat && (manual || cmd == Review && s.reviewed && !s.undo))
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
                && self.snapshot.as_ref().is_some_and(|snap| {
                    if from_chat {
                        plan.bound_to(&snap.disks, index, mask, false)
                    } else {
                        plan.current(&snap.disks, index, mask, s.undo)
                    }
                })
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
            Review | TechnicalReview if from_chat => {
                if manual {
                    s.context = Context::Manual;
                    mark(&format!(
                        "KERNAID_TECH_REVIEW_STARTED count={}",
                        s.mask.count_ones()
                    ));
                }
                self.targets.clear();
                self.offset = 0;
                self.limit = 0;
                s.text.clear();
                s.phase = Phase::Reading;
                let (tx, rx) = mpsc::channel();
                self.start(
                    "Ricontrollo il disco e confronto ogni passaggio con il piano iniziale…",
                    Duration::from_secs(600),
                    move || {
                        Update::Batch(Box::new(ResultPage::Prepared(
                            plan.revalidate(tx).map(Box::new),
                        )))
                    },
                );
                if self.work.is_some() {
                    self.desk.batch_work(Some(rx));
                } else {
                    s.fail("Ricontrollo non avviato.");
                }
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
                if s.reviewed || s.undo || s.context == Context::Manual {
                    s.phase = Phase::Confirm;
                    if s.context == Context::Manual {
                        s.text.insert_str(0,"Revisione manuale · GemRouter ha segnalato dubbi.\nVolume e piano riletti e invariati. Verifica le misure e i criteri del PC. Se resta un dubbio annulla con Esc.\n");
                        mark("KERNAID_TECH_REVALIDATED");
                    } else if s.reviewed {
                        s.text.insert_str(
                            0,
                            "Verifica locale completata. Volume e piano invariati.\n",
                        );
                        mark("KERNAID_REVIEW_REVALIDATED");
                    } else {
                        s.log("READY");
                    }
                    self.allow_click_after = Instant::now() + Duration::from_millis(450);
                    s.log("CONFIRM");
                } else {
                    s.phase = Phase::Ready;
                    s.log("READY");
                }
            }
            ResultPage::Prepared(Err(err)) => s.fail(&err),
            ResultPage::Executed(out) => {
                s.text.clear();
                if s.phase != Phase::Writing {
                    self.handoff.batch_interrupted();
                    s.fail("Piano non attivo. Verifica lo stato del disco.");
                    return;
                }
                let mut pending = s.execution_mask;
                if s.context == Context::Manual {
                    self.handoff.technical_review = true;
                    s.text
                        .push_str("Revisione manuale del tecnico dopo i dubbi di GemRouter.\n");
                } else if s.reviewed {
                    s.text
                        .push_str("Consulto GemRouter e conferma locale del piano.\n");
                }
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
                    self.handoff.batch_interrupted();
                    s.fail(&err);
                } else if pending != 0 || count != s.execution_mask.count_ones() as usize {
                    self.handoff.batch_interrupted();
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
            reviewed: false,
            context: Context::Initial,
            observed: 0,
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
    fn a_partial_success_does_not_clear_the_reboot_warning() {
        let mut a = App::new();
        a.open(Page::Windows);
        a.handoff.select(1);
        a.full = Some(session(Phase::Writing));
        a.finish_batch(ResultPage::Executed(batch::Outcome {
            verified: vec![(
                1,
                crate::offline::Report {
                    journal_ref: Some("0123456789ab".into()),
                    summary: Some("Stampa".into()),
                    ..Default::default()
                },
            )],
            error: Some("Secondo componente non verificato".into()),
        }));
        assert!(a.handoff.available());
        assert!(
            a.handoff
                .rows()
                .iter()
                .any(|(_, row)| row.contains("Mantieni i backup"))
        );
        assert!(a.full.as_ref().is_some_and(|s| s.phase == Phase::Failed));
    }
    #[test]
    fn only_a_frozen_consultation_can_return_to_a_batch() {
        let mut a = App::new();
        a.open(Page::Assistant);
        a.full = Some(session(Phase::Discussing));
        a.open(Page::Review);
        a.open(Page::Assistant);
        a.open(Page::Reply);
        assert!(a.event(Event::Key('p')).is_none());
        assert!(!a.accept_review(None));
        assert!(!a.accept_review(Some(assistant::BatchReview::LocalChecks { mask: 3 })));
        assert!(!a.accept_review(Some(assistant::BatchReview::Recheck { mask: 15 })));
        a.act(Action::Batch(Command::Review));
        assert!(a.discussing() && a.work.is_none() && !a.ready_for_recheck());
        assert!(a.accept_review(Some(assistant::BatchReview::LocalChecks { mask: 15 })));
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
    fn clarification_is_scoped_revocable_and_never_approves_a_write() {
        let mut a = App::new();
        a.open(Page::Reply);
        a.full = Some(session(Phase::Discussing));
        assert!(!a.can_clarify());
        assert!(!a.accept_review(Some(assistant::BatchReview::Recheck { mask: 3 })));
        assert!(!a.can_clarify());
        assert!(!a.accept_review(Some(assistant::BatchReview::Recheck { mask: 15 })));
        assert!(a.can_clarify());
        let clarify = a.event(Event::Key('c')).unwrap();
        a.act(clarify);
        assert_eq!(a.context_selection(), Some((15, 0)));
        assert_eq!(a.network_observations(), 0);
        for (key, expected) in [('5', 4), ('6', 12), ('5', 8), ('6', 0)] {
            let toggle = a.event(Event::Key(key)).unwrap();
            a.act(toggle);
            assert_eq!(a.network_observations(), expected);
            assert_eq!(a.context_selection(), Some((15, 0)));
        }
        for invalid in [0, 3, 16, 255] {
            a.act(Action::Batch(Command::ToggleContext(invalid)));
        }
        assert_eq!(a.context_selection(), Some((15, 0)));
        for (i, key) in "1234".chars().enumerate() {
            let toggle = a.event(Event::Key(key)).unwrap();
            a.act(toggle);
            assert_eq!(a.context_selection(), Some((15, (2 << i) - 1)));
            assert!(a.event(Event::Key('p')).is_none());
            assert!(a.event(Event::Key('s')).is_none());
            assert!(a.work.is_none() && a.question.is_none());
        }
        a.act(Action::Batch(Command::ToggleContext(8)));
        let send = a.event(Event::Enter).unwrap();
        a.act(send);
        assert_eq!(a.context_selection(), Some((15, 7)));
        assert!(a.work.is_none() && a.question.is_none());
        a.act(Action::Open(Page::Home));
        a.act(send);
        assert!(a.full.is_none() && a.question.is_none());
    }

    #[test]
    fn technical_review_is_scoped_to_complete_evidence_and_cannot_start_a_write() {
        for observed in [0, 4, 8, 12] {
            for response in [
                None,
                Some(assistant::BatchReview::Recheck { mask: 3 }),
                Some(assistant::BatchReview::Recheck { mask: 15 }),
            ] {
                let mut a = App::new();
                a.open(Page::Reply);
                let mut s = session(Phase::Discussing);
                s.context = Context::Submitted;
                s.observed = observed;
                a.full = Some(s);
                assert!(!a.accept_review(response));
                let allowed = observed == 12
                    && matches!(response, Some(assistant::BatchReview::Recheck { mask: 15 }));
                assert_eq!(a.technical_review_available(), allowed);
                assert_eq!(a.event(Event::Key('m')).is_some(), allowed);
                assert!(a.event(Event::Key('p')).is_none());
                assert!(a.event(Event::Key('s')).is_none());
                a.act(Action::Batch(Command::Confirm));
                assert!(a.work.is_none() && !a.desk.busy());
                a.open(Page::Home);
                a.act(Action::Batch(Command::TechnicalReview));
                assert!(a.work.is_none() && a.full.is_none());
            }
        }
    }

    #[test]
    fn second_recheck_ends_the_discussion_without_approval_or_retry() {
        let mut a = App::new();
        a.open(Page::Reply);
        let mut s = session(Phase::Discussing);
        s.context = Context::Submitted;
        a.full = Some(s);
        assert!(!a.accept_review(Some(assistant::BatchReview::Recheck { mask: 15 })));
        for key in ['c', 'p', 's'] {
            assert!(a.event(Event::Key(key)).is_none());
        }
        a.act(Action::Batch(Command::Clarify));
        assert!(a.context_selection().is_none() && !a.ready_for_recheck());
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
