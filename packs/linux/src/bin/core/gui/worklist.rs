//! A list is navigation on one selected volume. It has no read or write
//! operation of its own. Each topic reuses a single existing local workflow.
use super::desk::{Intent, Task};
use crate::offline::Link;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Topics(u8);

const PRINT: u8 = 1;
const SEARCH: u8 = 2;
const ETHERNET: u8 = 4;
const UPDATE: u8 = 8;
const NETWORK: u8 = ETHERNET | UPDATE;

impl Topics {
    #[cfg(feature = "rescue-windows-offline-lab")]
    pub(super) fn mask(self) -> u8 {
        self.0
    }
    // Match the entire question. Permit omitted commas between noun phrases
    // with an explicit article, e.g. "la stampa la ricerca la rete e ...".
    pub(super) fn parse(lower: &str) -> Option<Self> {
        let text = lower
            .trim()
            .trim_end_matches(['.', '?', '!'])
            .replace(',', " , ");
        let words: Vec<_> = text.split_whitespace().collect();
        let words = words.strip_prefix(&["per", "favore"]).unwrap_or(&words);
        let words = words.strip_suffix(&["per", "favore"]).unwrap_or(words);
        // A symptom alone must remain diagnostic. Match a trailing explicit
        // repair request as well as a leading one. Never skip other clauses.
        let mut rest = match words {
            [
                "ripara" | "aggiusta" | "sistema" | "risolvi" | "correggi",
                rest @ ..,
            ]
            | [
                "puoi",
                "riparare" | "sistemare" | "risolvere" | "aggiustare",
                rest @ ..,
            ] => rest,
            [
                "non",
                "funzionano" | "vanno",
                items @ ..,
                ",",
                "risolvi" | "ripara" | "sistema",
            ]
            | [
                items @ ..,
                "non",
                "funzionano" | "vanno",
                ",",
                "risolvi" | "ripara" | "sistema",
            ] => items,
            _ => return None,
        };
        let mut found = 0;
        loop {
            rest = match rest {
                ["il" | "lo" | "la" | "gli", tail @ ..] => tail,
                _ => rest,
            };
            let (item, tail) = match rest {
                ["servizio" | "spooler", "di", "stampa", tail @ ..]
                | ["stampa" | "spooler" | "stampante", tail @ ..] => (PRINT, tail),
                ["servizio", "di", "ricerca", "di", "windows", tail @ ..]
                | ["servizio", "di", "ricerca", tail @ ..]
                | ["ricerca", "di", "windows", tail @ ..]
                | ["windows", "search", tail @ ..]
                | ["ricerca" | "wsearch" | "indicizzazione", tail @ ..] => (SEARCH, tail),
                ["scheda", "ethernet", tail @ ..]
                | ["rete", "ethernet" | "cablata", tail @ ..]
                | ["rete" | "ethernet", tail @ ..] => (ETHERNET, tail),
                ["windows", "update", tail @ ..]
                | ["aggiornamenti", "di", "windows", tail @ ..]
                | ["proxy", "winhttp", tail @ ..]
                | ["winhttp", tail @ ..] => (UPDATE, tail),
                _ => return None,
            };
            if found & item != 0 {
                return None;
            }
            found |= item;
            rest = match tail {
                [] => break,
                ["," | "e" | "ed", next @ ..] => next,
                ["il" | "lo" | "la" | "gli", ..] => tail,
                _ => return None,
            };
        }
        let services = found & (PRINT | SEARCH);
        match found & NETWORK {
            0 if services == (PRINT | SEARCH) => Some(Self(found)),
            NETWORK if services != 0 => Some(Self(found)),
            _ => None,
        }
    }

    pub(super) fn intent(self, number: u8) -> Option<Intent> {
        match number {
            1 if self.0 & PRINT != 0 => Some(Intent::Service),
            2 if self.0 & SEARCH != 0 => Some(Intent::Search),
            3 if self.0 & NETWORK == NETWORK => Some(Intent::RepairNetwork),
            _ => None,
        }
    }
}

// Keep only the order of local, verified operations, never an approval,
// question, path or backup. A new session must rediscover backups with U.
#[derive(Clone)]
pub(super) struct Worklist {
    pub(super) topics: Topics,
    checked: u8,
    changes: Vec<Task>,
    network_left: Option<Link>,
}

impl Worklist {
    pub(super) fn new(topics: Topics) -> Self {
        Self {
            topics,
            checked: 0,
            changes: Vec::new(),
            network_left: None,
        }
    }

    pub(super) fn observe(&mut self, intent: Intent) {
        self.checked |= match intent {
            Intent::Service => PRINT,
            Intent::Search => SEARCH,
            Intent::RepairNetwork => NETWORK,
            _ => 0,
        };
    }

    // Only a label for the list. Reopening the item always starts another
    // read-only inspection. No plan, token or authority survives navigation.
    pub(super) fn network_observation(&mut self, next: Option<Task>) {
        self.network_left = match next {
            Some(Task::LinkPlan(k)) => Some(k),
            _ => None,
        };
    }

    pub(super) fn permits(&self, task: Task) -> bool {
        let scope = match task {
            Task::ServicePlan | Task::ServiceApply | Task::ServiceRecovery | Task::ServiceUndo => 1,
            Task::SearchPlan | Task::SearchApply | Task::SearchRecovery | Task::SearchUndo => 2,
            Task::LinkPlan(_) | Task::LinkApply(_) | Task::LinkRecovery(_) | Task::LinkUndo(_) => 3,
            Task::Inspect => return true,
            _ => return false,
        };
        if self.topics.intent(scope).is_none() {
            return false;
        }
        let last = self.changes.last().copied();
        match task {
            Task::ServiceRecovery | Task::ServiceUndo => {
                last.is_none_or(|t| t == Task::ServiceApply)
            }
            Task::SearchRecovery | Task::SearchUndo => last.is_none_or(|t| t == Task::SearchApply),
            Task::LinkRecovery(k) | Task::LinkUndo(k) => {
                last.is_none_or(|t| t == Task::LinkApply(k))
            }
            Task::ServicePlan | Task::ServiceApply => {
                !self.changes.contains(&Task::ServiceApply)
                    && !self.changes.contains(&Task::LinkApply(Link::Ethernet))
            }
            Task::SearchPlan | Task::SearchApply => {
                !self.changes.contains(&Task::SearchApply)
                    && !self.changes.contains(&Task::LinkApply(Link::Ethernet))
            }
            Task::LinkPlan(k) | Task::LinkApply(k) => !self.changes.contains(&Task::LinkApply(k)),
            _ => false,
        }
    }

    pub(super) fn verified(&mut self, task: Task) {
        if !self.permits(task) {
            return;
        }
        match task {
            Task::ServiceApply | Task::SearchApply | Task::LinkApply(_) => self.changes.push(task),
            Task::ServiceUndo | Task::SearchUndo | Task::LinkUndo(_) => {
                self.changes.pop();
            }
            _ => return,
        }
        super::mark(&format!(
            "KERNAID_WORKLIST_CHANGE action={} remaining={}",
            task.id(),
            self.changes.len()
        ));
    }

    pub(super) fn status(&self, number: u8) -> &'static str {
        let bits = match number {
            1 => PRINT,
            2 => SEARCH,
            3 => NETWORK,
            _ => return "",
        };
        if number == 3 {
            let nic = self.changes.contains(&Task::LinkApply(Link::Ethernet));
            let proxy = self.changes.contains(&Task::LinkApply(Link::Proxy));
            return match (nic, proxy, self.network_left) {
                (true, true, _) => "Ethernet e WinHTTP verificati su disco",
                (true, false, Some(Link::Proxy)) => "Ethernet verificata · Resta WinHTTP",
                (true, false, _) => "Ethernet verificata su disco",
                (false, true, _) => "WinHTTP verificato su disco",
                (_, _, Some(Link::Proxy)) => "Esamina il piano WinHTTP",
                (_, _, Some(Link::Ethernet)) => "Esamina il piano Ethernet",
                _ if self.checked & NETWORK != 0 => "Controllo eseguito",
                _ => "Da controllare",
            };
        }
        if self.changes.iter().any(|task| {
            matches!(
                (number, task),
                (1, Task::ServiceApply) | (2, Task::SearchApply)
            )
        }) {
            "Modifica verificata su disco"
        } else if self.checked & bits != 0 {
            "Controllo eseguito"
        } else {
            "Da controllare"
        }
    }

    pub(super) fn reverse(&self) -> String {
        let steps = self
            .changes
            .iter()
            .rev()
            .filter_map(|task| match task {
                Task::ServiceApply => Some("1 Stampa"),
                Task::SearchApply => Some("2 Ricerca"),
                Task::LinkApply(Link::Ethernet) => Some("3 Ethernet"),
                Task::LinkApply(Link::Proxy) => Some("3 WinHTTP"),
                _ => None,
            })
            .collect::<Vec<_>>();
        if steps.is_empty() {
            if self.topics.intent(3).is_some() {
                "Prima i servizi, poi la rete. Annulla le modifiche in ordine inverso.".into()
            } else {
                "Per annullare, parti dall’ultima modifica e procedi a ritroso.".into()
            }
        } else {
            format!("Ordine di annullamento · {}", steps.join(" → "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Link::{Ethernet, Proxy};

    #[test]
    fn requires_a_closed_list_of_distinct_requested_components() {
        for text in [
            "ripara la stampa la ricerca di windows la rete e windows update",
            "non funzionano la stampante, la ricerca, la scheda ethernet e windows update, risolvi",
            "stampa, indicizzazione, rete e windows update non vanno, sistema per favore",
            "per favore risolvi windows update, la rete, il servizio di stampa e windows search!",
            "puoi riparare lo spooler di stampa, il proxy winhttp, wsearch ed ethernet?",
        ] {
            let topics = Topics::parse(text).expect("worklist");
            assert!(topics.intent(1) == Some(Intent::Service));
            assert!(topics.intent(2) == Some(Intent::Search));
            assert!(topics.intent(3) == Some(Intent::RepairNetwork));
            assert!(topics.intent(0).is_none() && topics.intent(4).is_none());
        }
        for text in [
            "ripara lo spooler e il proxy winhttp",
            "ripara la rete e windows update",
            "esamina stampa e ricerca",
            "non funzionano la stampa e la ricerca",
            "non funzionano la stampa e la ricerca, non riparare",
            "la stampante e la ricerca non vanno, risolvi solo la stampa",
            "ripara la stampa o la ricerca",
            "ripara rete e stampa",
            "ripara la stampa, la ricerca e windows update",
            "ripara la stampa, la ricerca e il wifi",
            "ripara la stampa, la ricerca e non la rete e windows update",
            "ripara la stampa e la ricerca senza modificare i servizi",
            "ripara la stampa e la ricerca; cancella i log",
            "ripara il servizio di stampa, la ricerca e lo spooler",
            "ripara stampa e ricerca,",
            "ripara stampa e ricerca e",
        ] {
            assert!(Topics::parse(text).is_none(), "{text}");
        }
    }

    #[test]
    fn network_status_distinguishes_a_partial_repair_and_does_not_authorize_anything() {
        let topics = Topics::parse("ripara stampa, rete e windows update").expect("topics");
        let mut list = Worklist::new(topics);
        list.observe(Intent::RepairNetwork);
        list.network_observation(Some(Task::LinkPlan(Proxy)));
        list.verified(Task::LinkApply(Ethernet));
        assert!(list.status(3).contains("Resta WinHTTP"));
        assert!(!list.permits(Task::ServicePlan));
        assert!(!list.permits(Task::SearchPlan));
        list.network_observation(None);
        list.verified(Task::LinkApply(Proxy));
        assert!(list.status(3).starts_with("Ethernet e WinHTTP"));
        list.verified(Task::LinkUndo(Proxy));
        list.verified(Task::LinkUndo(Ethernet));
        assert!(list.permits(Task::ServicePlan) && !list.permits(Task::SearchPlan));
    }

    #[test]
    fn only_observed_changes_in_this_session_constrain_backup_order() {
        let mut list = Worklist::new(
            Topics::parse("ripara stampa, ricerca, rete e windows update").expect("all topics"),
        );
        assert!(list.permits(Task::ServiceRecovery) && list.permits(Task::SearchRecovery));
        list.observe(Intent::Search);
        assert!(list.permits(Task::ServiceRecovery));
        for task in [
            Task::ServiceApply,
            Task::SearchApply,
            Task::LinkApply(Ethernet),
            Task::LinkApply(Proxy),
        ] {
            assert!(list.permits(task));
            list.verified(task);
            assert!(!list.permits(task));
        }
        assert!(
            list.reverse()
                .ends_with("3 WinHTTP → 3 Ethernet → 2 Ricerca → 1 Stampa")
        );
        assert!(!list.permits(Task::LinkUndo(Ethernet)));
        assert!(!list.permits(Task::SearchRecovery));
        list.verified(Task::ServiceUndo);
        assert_eq!(list.changes.len(), 4);
        for task in [
            Task::LinkUndo(Proxy),
            Task::LinkUndo(Ethernet),
            Task::SearchUndo,
            Task::ServiceUndo,
        ] {
            assert!(list.permits(task));
            list.verified(task);
        }
        assert!(list.changes.is_empty());
        let services = Worklist::new(Topics::parse("ripara stampa e ricerca").expect("services"));
        assert!(
            !services.permits(Task::LinkPlan(Proxy))
                && !services.permits(Task::LinkRecovery(Ethernet))
        );
    }
}
