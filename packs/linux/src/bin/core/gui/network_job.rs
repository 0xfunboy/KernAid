//! One technician-selected Windows volume. A joint diagnosis offers at most
//! one plan and one backup at a time. Only the local engine issues tickets.
use super::{
    desk::{Intent, Task},
    mark,
};
use crate::offline::{Link, NetworkReport, Report};

impl Intent {
    pub(super) fn network(self) -> bool {
        matches!(
            self,
            Self::NetworkOnly | Self::RepairNetwork | Self::RestoreNetwork
        )
    }

    // Both components must be explicitly named under a single imperative.
    // An extra clause, a negation, or a request for advice stays diagnostic.
    pub(super) fn network_request(words: &[&str]) -> Self {
        let words = words.strip_prefix(&["per", "favore"]).unwrap_or(words);
        let words = words.strip_suffix(&["per", "favore"]).unwrap_or(words);
        let (mode, targets) = match words {
            [
                "ripara" | "aggiusta" | "sistema" | "risolvi" | "correggi" | "ripristina",
                rest @ ..,
            ]
            | [
                "puoi",
                "riparare" | "sistemare" | "risolvere" | "aggiustare",
                rest @ ..,
            ] => (Self::RepairNetwork, rest),
            ["annulla", "la", "riparazione", rest @ ..]
            | ["annulla", "riparazione", rest @ ..]
            | ["annulla", "le", "modifiche", rest @ ..]
            | ["rollback", rest @ ..] => (Self::RestoreNetwork, rest),
            _ => return Self::NetworkOnly,
        };
        let component = |words: &[&str]| {
            let words = match words {
                [
                    "la" | "il" | "gli" | "di" | "della" | "del" | "degli" | "a" | "alla" | "al",
                    rest @ ..,
                ] => rest,
                _ => words,
            };
            match words {
                ["rete" | "ethernet" | "lan" | "internet" | "connessione"]
                | ["rete" | "connessione", "cablata" | "ethernet" | "internet"]
                | ["scheda" | "adattatore", "ethernet" | "lan"]
                | ["scheda", "di", "rete"] => Some(Link::Ethernet),
                ["windows", "update"]
                | ["aggiornamenti", "di", "windows"]
                | ["proxy", "winhttp"]
                | ["winhttp"] => Some(Link::Proxy),
                _ => None,
            }
        };
        if let Some(i) = targets.iter().position(|w| matches!(*w, "e" | "ed")) {
            let pair = (component(&targets[..i]), component(&targets[i + 1..]));
            if matches!(
                pair,
                (Some(Link::Ethernet), Some(Link::Proxy))
                    | (Some(Link::Proxy), Some(Link::Ethernet))
            ) {
                return mode;
            }
        }
        Self::NetworkOnly
    }
}

fn measurements(report: &Report) -> Option<NetworkReport> {
    let state = report.network?;
    let (ethernet, proxy) = (state.ethernet?, state.proxy?);
    if report.service_pending
        || report.apply.is_some()
        || report.undo.is_some()
        || report.link_verified.is_some()
        || state.ethernet_plan && !ethernet
        || state.proxy_plan && !proxy
        || state.ethernet_undo && ethernet
        || state.proxy_undo && proxy
    {
        return None;
    }
    let summary = report.summary.as_deref()?;
    if summary != state.summary()
        || NetworkReport::observation(summary) != Some((Some(ethernet), Some(proxy)))
    {
        return None;
    }
    Some(state)
}

/// Never stores an approval token. In particular a consultation can retain
/// the route to a read-only plan, but cannot create or execute that plan.
#[derive(Clone, Copy, Default)]
pub(super) struct NetworkJob {
    current: Option<NetworkReport>,
    expected: Option<(Task, NetworkReport)>,
    restoring: bool,
}

impl NetworkJob {
    pub(super) fn awaiting_recheck(self) -> bool {
        self.expected.is_some()
    }

    pub(super) fn clear(&mut self) {
        self.current = None;
    }

    pub(super) fn plan(self, intent: Intent) -> Option<Task> {
        if intent != Intent::RepairNetwork || self.restoring {
            return None;
        }
        let state = self.current?;
        state
            .ethernet_plan
            .then_some(Task::LinkPlan(Link::Ethernet))
            .or(state.proxy_plan.then_some(Task::LinkPlan(Link::Proxy)))
    }

    fn backup(self, intent: Intent) -> Option<Task> {
        if !matches!(intent, Intent::RepairNetwork | Intent::RestoreNetwork) {
            return None;
        }
        // Reverse the order of the two independent plans in this workflow.
        let state = self.current?;
        state
            .proxy_undo
            .then_some(Task::LinkRecovery(Link::Proxy))
            .or(state
                .ethernet_undo
                .then_some(Task::LinkRecovery(Link::Ethernet)))
    }

    pub(super) fn route(self, intent: Intent, task: Task) -> Task {
        match task {
            Task::Plan => self.plan(intent).unwrap_or(task),
            Task::Recovery => self.backup(intent).unwrap_or(task),
            _ => task,
        }
    }

    pub(super) fn permits(self, intent: Intent, task: Task) -> bool {
        match task {
            Task::Inspect => true,
            Task::LinkPlan(k) | Task::LinkApply(k) => self.plan(intent) == Some(Task::LinkPlan(k)),
            Task::LinkRecovery(k) | Task::LinkUndo(k) => {
                self.backup(intent) == Some(Task::LinkRecovery(k))
            }
            _ => false,
        }
    }

    pub(super) fn verified(&mut self, task: Task, report: &Report) -> bool {
        let Some(before) = self.current.take() else {
            return false;
        };
        let kind = match task {
            Task::LinkApply(k) | Task::LinkUndo(k) => k,
            _ => return false,
        };
        if report.link_verified != Some(kind)
            || report.service_pending
            || report.apply.is_some()
            || report.undo.is_some()
        {
            return false;
        }
        self.restoring |= matches!(task, Task::LinkUndo(_));
        self.expected = Some((task, before));
        true
    }

    pub(super) fn inspect(&mut self, report: &Report) -> Result<Option<Task>, &'static str> {
        self.clear();
        let current = measurements(report);
        let checked = self.expected.map(|(task, _)| task);
        if let Some((task, before)) = self.expected {
            let ok = current.is_some_and(|after| {
                let (kind, undo) = match task {
                    Task::LinkApply(k) => (k, false),
                    Task::LinkUndo(k) => (k, true),
                    _ => return false,
                };
                match kind {
                    Link::Ethernet => {
                        after.ethernet == Some(undo)
                            && after.ethernet_undo != undo
                            && before.proxy == after.proxy
                            && before.proxy_undo == after.proxy_undo
                    }
                    Link::Proxy => {
                        after.proxy == Some(undo)
                            && after.proxy_undo != undo
                            && before.ethernet == after.ethernet
                            && before.ethernet_undo == after.ethernet_undo
                    }
                }
            });
            mark(&format!(
                "KERNAID_NETWORK_RECHECK action={} ok={}",
                task.id(),
                u8::from(ok)
            ));
            if !ok {
                return Err(
                    "Rilettura incoerente. Interventi sospesi. Verifica il backup e ripeti D.",
                );
            }
            self.expected = None;
        }
        self.current = current;
        current
            .ok_or("Misure incomplete o incoerenti. Solo diagnosi. Ripeti il controllo con D.")?;
        Ok(checked)
    }

    pub(super) fn guidance(self, intent: Intent) -> &'static str {
        match (self.plan(intent), self.backup(intent)) {
            (Some(Task::LinkPlan(Link::Ethernet)), _) => {
                "P · Esamina Ethernet. Prosegui solo se la scheda deve essere attiva."
            }
            (Some(Task::LinkPlan(Link::Proxy)), _) => {
                "P · Esamina WinHTTP. Scegli l’accesso diretto solo se previsto."
            }
            (_, Some(Task::LinkRecovery(Link::Proxy))) => {
                "U · Esamina il backup WinHTTP prima di riavviare."
            }
            (_, Some(Task::LinkRecovery(Link::Ethernet))) => {
                "U · Esamina il backup Ethernet prima di riavviare."
            }
            _ if intent == Intent::NetworkOnly => {
                "Solo diagnosi. Nessuna modifica disponibile in questa vista."
            }
            _ if intent == Intent::RestoreNetwork || self.restoring => {
                "Nessun altro ripristino verificato."
            }
            _ => "Nessun piano disponibile per questa configurazione.",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Intent::{RepairNetwork, RestoreNetwork};
    use Link::{Ethernet, Proxy};

    fn observed(ethernet: bool, proxy: bool) -> Report {
        let state = NetworkReport {
            ethernet: Some(ethernet),
            proxy: Some(proxy),
            ethernet_plan: ethernet,
            proxy_plan: proxy,
            ethernet_undo: !ethernet,
            proxy_undo: !proxy,
        };
        Report {
            network: Some(state),
            summary: Some(state.summary()),
            ..Report::default()
        }
    }

    fn receipt(kind: Link) -> Report {
        Report {
            link_verified: Some(kind),
            ..Report::default()
        }
    }

    #[test]
    fn each_action_requires_fresh_measurements_and_backups_in_reverse_order() {
        let mut job = NetworkJob::default();
        assert!(job.inspect(&observed(true, true)).is_ok());
        assert!(job.plan(RepairNetwork) == Some(Task::LinkPlan(Ethernet)));
        assert!(job.backup(RepairNetwork).is_none());
        assert!(!job.permits(RepairNetwork, Task::LinkApply(Proxy)));
        for (intent, step, kind, after) in [
            (
                RepairNetwork,
                Task::LinkApply(Ethernet),
                Ethernet,
                observed(false, true),
            ),
            (
                RepairNetwork,
                Task::LinkApply(Proxy),
                Proxy,
                observed(false, false),
            ),
            (
                RestoreNetwork,
                Task::LinkUndo(Proxy),
                Proxy,
                observed(false, true),
            ),
            (
                RestoreNetwork,
                Task::LinkUndo(Ethernet),
                Ethernet,
                observed(true, true),
            ),
        ] {
            let undo = intent == RestoreNetwork;
            let key = if undo { Task::Recovery } else { Task::Plan };
            let read = if undo {
                Task::LinkRecovery(kind)
            } else {
                Task::LinkPlan(kind)
            };
            assert!(job.route(intent, key) == read);
            assert!(job.permits(intent, read) && job.permits(intent, step));
            assert!(job.verified(step, &receipt(kind)));
            assert!(job.plan(intent).is_none() && job.backup(intent).is_none());
            assert!(!job.permits(intent, read) && !job.permits(intent, step));
            assert!(job.inspect(&after) == Ok(Some(step)));
            assert!(!job.permits(intent, step));
        }
        assert!(job.backup(RestoreNetwork).is_none());
        assert!(job.plan(RepairNetwork).is_none());
    }

    #[test]
    fn bad_receipt_stale_hive_missing_backup_or_peer_change_cannot_unlock_proxy() {
        let step = Task::LinkApply(Ethernet);
        let mut job = NetworkJob::default();
        assert!(job.inspect(&observed(true, true)).is_ok());
        for report in [receipt(Proxy), Report::default()] {
            let mut session = job;
            assert!(!session.verified(step, &report));
            assert!(session.plan(RepairNetwork).is_none());
        }
        assert!(job.verified(step, &receipt(Ethernet)));
        let mut no_backup = observed(false, true);
        no_backup.network.as_mut().expect("state").ethernet_undo = false;
        for wrong in [
            observed(true, true),
            observed(false, false),
            no_backup,
            Report::default(),
        ] {
            assert!(job.inspect(&wrong).is_err());
            assert!(!job.permits(RepairNetwork, Task::LinkPlan(Proxy)));
            assert!(job.backup(RepairNetwork).is_none());
        }
        assert!(job.inspect(&observed(false, true)) == Ok(Some(step)));
        assert!(job.plan(RepairNetwork) == Some(Task::LinkPlan(Proxy)));
    }

    #[test]
    fn diagnostic_edition_and_ambiguous_intent_cannot_recover_permissions() {
        let mut unavailable = observed(true, true);
        let state = unavailable.network.as_mut().expect("state");
        state.ethernet_plan = false;
        state.proxy_plan = false;
        let mut job = NetworkJob::default();
        assert!(job.inspect(&unavailable).is_ok());
        assert!(job.plan(RepairNetwork).is_none() && job.backup(RepairNetwork).is_none());
        assert!(job.inspect(&observed(false, true)).is_ok());
        for task in [
            Task::LinkPlan(Proxy),
            Task::LinkApply(Proxy),
            Task::LinkRecovery(Ethernet),
            Task::LinkUndo(Ethernet),
        ] {
            assert!(!job.permits(Intent::NetworkOnly, task));
        }
        assert!(!job.permits(RestoreNetwork, Task::LinkPlan(Proxy)));
        assert!(job.backup(RestoreNetwork) == Some(Task::LinkRecovery(Ethernet)));
    }
}
