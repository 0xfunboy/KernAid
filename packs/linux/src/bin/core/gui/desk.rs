//! Human-operated Windows workspace. Only local input can choose a target,
//! prepare a plan or approve the exact one-shot operation returned for it.
//! Neither chat messages nor report text are parsed as authorizations.
use super::worklist::{Topics, Worklist};
use super::{Action, App, Page, Update, mark, network_job::NetworkJob};
use crate::offline::{Action as Operation, DataScope, Link, Report};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Intent {
    #[default]
    General,
    Worklist(Topics),
    Antivirus,
    Quarantine(bool),
    Inventory(DataScope),
    Integrity,
    Diagnose,
    Repair,
    Restore,
    Service,
    RestoreService,
    Search,
    RestoreSearch,
    ServicesOnly,
    Link(Link),
    RestoreLink(Link),
    InspectLink(Link),
    NetworkOnly,
    RepairNetwork,
    RestoreNetwork,
    Boot,
    RestoreBoot,
    Bcd,
    RestoreBcd,
}

impl Intent {
    // Network symptoms concern installed Windows. Never infer the target
    // from Rescue's own adapter, an update code or the assistant's reply.
    fn link_request(words: &[&str], target: Link) -> Self {
        let has = |word| words.contains(&word);
        let undo = has("rollback")
            || has("undo")
            || has("annulla")
                && words.iter().any(|w| {
                    w.starts_with("ripar")
                        || w.starts_with("modific")
                        || w.starts_with("intervent")
                        || w.starts_with("ripristin")
                })
            || has("ripristina") && (has("backup") || has("precedente") || has("originale"));
        let forbidden = words.iter().any(|w| {
            matches!(
                *w,
                "solo"
                    | "soltanto"
                    | "senza"
                    | "mai"
                    | "evita"
                    | "no"
                    | "nessuna"
                    | "nessun"
                    | "escluso"
                    | "tranne"
                    | "disabilita"
                    | "disabilitare"
                    | "disattiva"
                    | "disattivare"
                    | "spegni"
                    | "arresta"
                    | "ferma"
                    | "lascia"
                    | "mantieni"
                    | "elimina"
                    | "cancella"
                    | "rimuovi"
                    | "imposta"
                    | "configura"
                    | "aggiungi"
                    | "installa"
            )
        });
        let negated = words.iter().enumerate().any(|(i, w)| {
            *w == "non"
                && !matches!(
                    words.get(i + 1).copied(),
                    Some(
                        "va" | "funziona"
                            | "risponde"
                            | "navigo"
                            | "naviga"
                            | "riesco"
                            | "raggiunge"
                    )
                )
                && !matches!(
                    (words.get(i + 1).copied(), words.get(i + 2).copied()),
                    (Some("si"), Some("collega" | "connette" | "attiva"))
                )
        });
        if forbidden || negated || has("annulla") && !undo {
            return Self::InspectLink(target);
        }
        if undo {
            return Self::RestoreLink(target);
        }
        let repair = words.iter().any(|w| {
            w.starts_with("ripar")
                || w.starts_with("aggiust")
                || matches!(
                    *w,
                    "sistema" | "risolvi" | "correggi" | "ripristina" | "sblocca" | "resetta"
                )
        });
        let enable = target == Link::Ethernet
            && words
                .iter()
                .any(|w| matches!(*w, "riattiva" | "riabilita" | "abilita" | "attiva"));
        let fault = has("non")
            || words.iter().any(|w| {
                matches!(
                    *w,
                    "disabilitata"
                        | "disabilitato"
                        | "bloccata"
                        | "bloccato"
                        | "blocca"
                        | "guasta"
                        | "guasto"
                        | "errore"
                )
            });
        if repair || enable || fault {
            Self::Link(target)
        } else {
            Self::InspectLink(target)
        }
    }

    fn request(text: &str) -> Option<Self> {
        let lower = text.to_lowercase();
        let words: Vec<_> = lower
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| !s.is_empty())
            .collect();
        let has = |word| words.contains(&word);
        let windows = has("windows") || has("win10") || has("win11");
        if let Some(scope) = DataScope::request(&words) {
            return Some(Self::Inventory(scope));
        }
        if let Some(topics) = Topics::parse(&lower) {
            return Some(Self::Worklist(topics));
        }
        if has("quarantena") && !has("non") && !has("senza") && !has("evita") {
            if has("ripristina") || has("annulla") || has("recupera") {
                return Some(Self::Quarantine(true));
            }
            if has("isola") || has("metti") || has("sposta") || has("quarantena") && has("esegui") {
                return Some(Self::Quarantine(false));
            }
            return Some(Self::Antivirus);
        }
        if has("sfc")
            || has("dism")
            || has("scannow")
            || has("restorehealth")
            || has("scanhealth")
            || has("checkhealth")
            || (has("integrità") || has("integrita")) && (windows || has("sistema"))
            || words.windows(3).any(|p| p == ["file", "di", "sistema"])
        {
            return Some(Self::Integrity);
        }
        let update = words.windows(2).any(|p| p == ["windows", "update"]);
        let windows_search = words.windows(2).any(|p| p == ["windows", "search"]);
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
                        && !windows_search
                        && (has("parte") || has("avvia") || has("avviarsi"))
                        && !has("programma"))));
        let hosts = has("hosts") || update;
        let spooler = words.iter().any(|word| {
            matches!(
                *word,
                "spooler"
                    | "spoolsv"
                    | "stampa"
                    | "stampante"
                    | "stampanti"
                    | "stampare"
                    | "stampo"
                    | "printer"
            )
        });
        let named = has("servizio") || has("servizi");
        let update_lookup = (has("ricerca") || has("search"))
            && words.iter().any(|w| {
                w.starts_with("aggiornament")
                    || matches!(*w, "update" | "updates" | "patch" | "driver")
            });
        let search = has("wsearch")
            || update_lookup
            || has("indicizzazione")
            || has("search") && (windows || named || spooler)
            || has("ricerca")
                && (named || spooler || windows && !update || has("indice") || has("file"));
        let service = named || spooler || search;
        // The only new service transition is disabled -> automatic. An
        // instruction to stop/delete/disable must never open the inverse plan.
        // Keep symptom descriptions such as "si arresta" and "disabilitato".
        let contrary_request = words.iter().enumerate().any(|(i, word)| {
            let symptom = i > 0 && words[i - 1] == "si";
            !symptom
                && matches!(
                    *word,
                    "stop"
                        | "stoppa"
                        | "stoppare"
                        | "arresta"
                        | "arrestare"
                        | "arresto"
                        | "ferma"
                        | "fermare"
                        | "termina"
                        | "terminare"
                        | "sospendi"
                        | "sospendere"
                        | "disattivazione"
                        | "disabilitazione"
                        | "disattiva"
                        | "disattivare"
                        | "disabilita"
                        | "disabilitare"
                        | "spegni"
                        | "spegnere"
                        | "blocca"
                        | "bloccare"
                        | "rimuovi"
                        | "rimuovere"
                        | "elimina"
                        | "eliminare"
                        | "cancella"
                        | "cancellare"
                        | "disinstalla"
                        | "disinstallare"
                        | "lascia"
                        | "mantieni"
                        | "manuale"
                        | "disable"
                        | "remove"
                        | "delete"
                )
        });
        // A request naming another service, or more than one, can never
        // select the first matching plan. Keep the entire workspace read-only.
        let ambiguous_service = service
            && (spooler == search
                || update_lookup
                || contrary_request
                || has("servizi")
                || has("anche")
                || has("e")
                || has("ed")
                || has("o")
                || has("oppure")
                || has("evita")
                || has("mai")
                || has("nessuna")
                || has("nessun")
                || has("tranne")
                || has("escluso")
                || has("no")
                || has("soltanto")
                || has("eccetto")
                || has("entrambi")
                || has("dns")
                || has("web")
                || has("internet")
                || has("rete")
                || has("network")
                || has("bluetooth")
                || has("dispositivi")
                || has("periferiche")
                || has("browser")
                || words.iter().enumerate().any(|(i, word)| {
                    if *word != "servizio" {
                        return false;
                    }
                    let name = words[i + 1..]
                        .iter()
                        .copied()
                        .find(|w| !matches!(*w, "di" | "del" | "della" | "dello" | "windows"));
                    !matches!(
                        name,
                        Some(
                            "spooler"
                                | "spoolsv"
                                | "stampa"
                                | "stampante"
                                | "stampanti"
                                | "wsearch"
                                | "search"
                                | "ricerca"
                                | "indicizzazione"
                        )
                    )
                }));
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
        let ethernet = has("ethernet")
            || has("lan")
            || words
                .windows(2)
                .any(|p| p == ["rete", "cablata"] || p == ["connessione", "cablata"]);
        let proxy =
            has("proxy") || has("winhttp") || words.windows(2).any(|p| p == ["win", "http"]);
        let network = ethernet || has("rete") || has("internet") || has("connessione");
        let wireless =
            has("wifi") || has("wireless") || words.windows(2).any(|p| p == ["wi", "fi"]);
        if (network || wireless) && (proxy || has("update") || has("aggiornamenti")) {
            if startup
                || service
                || has("hosts")
                || wireless
                || [
                    "wininet",
                    "chrome",
                    "browser",
                    "linux",
                    "driver",
                    "clamav",
                    "antivirus",
                ]
                .iter()
                .any(|w| has(w))
            {
                return None;
            }
            return Some(Self::network_request(&words));
        }
        if ethernet || proxy {
            // A reference to Windows Update often names the effect of a
            // WinHTTP fault. It must not choose hosts or Windows Search.
            if ethernet && (proxy || update)
                || has("hosts")
                || startup
                || spooler
                || has("wsearch")
                || has("indicizzazione")
                || windows_search
                || has("servizi")
                || named && !has("winhttp")
                || words.iter().any(|w| {
                    matches!(
                        *w,
                        "wifi"
                            | "wireless"
                            | "wlan"
                            | "bluetooth"
                            | "browser"
                            | "chrome"
                            | "firefox"
                            | "wininet"
                            | "vpn"
                            | "pac"
                            | "driver"
                            | "rescue"
                            | "linux"
                            | "clamav"
                            | "antivirus"
                            | "virus"
                            | "oppure"
                            | "entrambi"
                    )
                })
                || words.windows(2).any(|p| p == ["wi", "fi"])
            {
                return None;
            }
            let target = if ethernet {
                Link::Ethernet
            } else {
                Link::Proxy
            };
            if target == Link::Proxy
                && !has("winhttp")
                && !has("http")
                && !windows
                && !has("aggiornamenti")
            {
                return None;
            }
            return Some(Self::link_request(&words, target));
        }
        if (startup || hosts || service)
            && (ambiguous_service
                || startup && hosts
                || service && (startup || hosts)
                || has("solo")
                || has("senza")
                || words.windows(2).any(|p| {
                    p[0] == "non"
                        && (p[1].starts_with("ripar")
                            || service
                                && matches!(
                                    p[1],
                                    "voglio"
                                        | "devi"
                                        | "fare"
                                        | "eseguire"
                                        | "serve"
                                        | "provare"
                                        | "intervenire"
                                        | "effettuare"
                                        | "lo"
                                        | "la"
                                        | "il"
                                        | "quello"
                                        | "quella"
                                )
                            || p[1].starts_with("annull")
                            || p[1].starts_with("attiv")
                            || p[1].starts_with("riattiv")
                            || p[1].starts_with("avviare")
                            || p[1].starts_with("aggiust")
                            || p[1].starts_with("disabilit")
                            || p[1].starts_with("ripristin")
                            || p[1].starts_with("abilit")
                            || p[1].starts_with("modific")
                            || p[1].starts_with("ricostru")
                            || p[1].starts_with("riscriv")
                            || p[1].starts_with("cambi")
                            || p[1].starts_with("tocca"))
                }))
        {
            Some(if service {
                Self::ServicesOnly
            } else {
                Self::Diagnose
            })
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
        } else if service {
            if has("rollback")
                || (has("annulla") && (repair || has("modifica")))
                || (has("ripristina") && has("backup"))
            {
                Some(if search {
                    Self::RestoreSearch
                } else {
                    Self::RestoreService
                })
            } else if has("annulla") {
                // Cancelling a print job is not rolling back a service change.
                Some(Self::ServicesOnly)
            } else {
                Some(if search { Self::Search } else { Self::Service })
            }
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
            Self::Worklist(_) => "Più problemi",
            Self::Antivirus => "Antivirus",
            Self::Quarantine(false) => "Quarantena",
            Self::Quarantine(true) => "Recupera file",
            Self::Inventory(s) if s.protect && cfg!(feature = "rescue-windows-offline-lab") => {
                "Backup dati"
            }
            Self::Inventory(_) => "Stima locale",
            Self::Integrity => "Integrità",
            Self::Diagnose => "Diagnosi",
            Self::Repair => "Controlla hosts",
            Self::Service => "Verifica stampa",
            Self::RestoreService => "Backup stampa",
            Self::Search => "Verifica ricerca",
            Self::RestoreSearch => "Backup ricerca",
            Self::ServicesOnly => "Esamina servizi",
            Self::NetworkOnly => "Diagnosi rete",
            Self::RepairNetwork => "Rete e Update",
            Self::RestoreNetwork => "Backup rete",
            Self::Link(Link::Ethernet) | Self::InspectLink(Link::Ethernet) => "Verifica Ethernet",
            Self::Link(Link::Proxy) | Self::InspectLink(Link::Proxy) => "Verifica proxy",
            Self::RestoreLink(_) => "Recupero rete",
            Self::Boot => "Controlla avvio",
            Self::Bcd => "Controlla BCD",
            Self::Restore | Self::RestoreBoot | Self::RestoreBcd => "Recupero",
        }
    }

    fn inspect_on_select(self) -> bool {
        matches!(
            self,
            Self::Boot
                | Self::Bcd
                | Self::Repair
                | Self::Service
                | Self::Search
                | Self::ServicesOnly
                | Self::Link(_)
                | Self::InspectLink(_)
                | Self::NetworkOnly
                | Self::RepairNetwork
                | Self::RestoreNetwork
                | Self::Inventory(_)
                | Self::Quarantine(_)
                | Self::Integrity
                | Self::Diagnose
        )
    }

    pub(super) fn service(self) -> bool {
        matches!(
            self,
            Self::Service
                | Self::RestoreService
                | Self::Search
                | Self::RestoreSearch
                | Self::ServicesOnly
        )
    }

    pub(super) fn search(self) -> bool {
        matches!(self, Self::Search | Self::RestoreSearch)
    }

    pub(super) fn link(self) -> Option<Link> {
        match self {
            Self::Link(kind) | Self::RestoreLink(kind) | Self::InspectLink(kind) => Some(kind),
            _ => None,
        }
    }

    fn permits(self, task: Task) -> bool {
        if matches!(self, Self::Worklist(_)) {
            return false;
        }
        let lab = cfg!(feature = "rescue-windows-offline-lab");
        if let Self::Inventory(scope) = self {
            return task == Task::Inventory
                || lab && scope.protect && matches!(task, Task::ExportPlan | Task::ExportApply);
        }
        if let Self::Quarantine(undo) = self {
            return lab
                && match task {
                    Task::QPlan | Task::QApply => !undo,
                    Task::QRecovery | Task::QUndo => true,
                    _ => false,
                };
        }
        if matches!(
            task,
            Task::QPlan | Task::QApply | Task::QUndo | Task::QRecovery
        ) {
            return lab && self == Self::Antivirus;
        }
        if self == Self::Integrity {
            return task == Task::Inspect;
        }
        match task {
            Task::Inventory | Task::ExportPlan | Task::ExportApply => false,
            Task::Inspect => true,
            Task::LinkPlan(kind) | Task::LinkApply(kind) => self == Self::Link(kind),
            Task::LinkRecovery(kind) | Task::LinkUndo(kind) => {
                self == Self::Link(kind) || self == Self::RestoreLink(kind)
            }
            Task::ServicePlan | Task::ServiceRecovery | Task::ServiceApply | Task::ServiceUndo => {
                matches!(self, Self::Service | Self::RestoreService)
            }
            Task::SearchPlan | Task::SearchRecovery | Task::SearchApply | Task::SearchUndo => {
                self.search()
            }
            _ => !self.network() && !self.service() && self.link().is_none(),
        }
    }

    // P and U are contextual. Only the local request selects the tool family.
    pub(super) fn route(self, task: Task) -> Task {
        match (self, task) {
            (Self::Inventory(scope), Task::Plan) if scope.protect => return Task::ExportPlan,
            (Self::Quarantine(false), Task::Inspect | Task::Plan)
            | (Self::Antivirus, Task::Plan) => return Task::QPlan,
            (Self::Quarantine(true), Task::Inspect)
            | (Self::Quarantine(_), Task::Recovery)
            | (Self::Antivirus, Task::Recovery) => return Task::QRecovery,
            _ => {}
        }
        if matches!(self, Self::Inventory(_)) && task == Task::Inspect {
            return Task::Inventory;
        }
        if let Some(kind) = self.link() {
            return match task {
                Task::Plan => Task::LinkPlan(kind),
                Task::Recovery => Task::LinkRecovery(kind),
                _ => task,
            };
        }
        match task {
            Task::Plan if self.search() => Task::SearchPlan,
            Task::Recovery if self.search() => Task::SearchRecovery,
            Task::Plan if matches!(self, Self::Service | Self::RestoreService) => Task::ServicePlan,
            Task::Recovery if matches!(self, Self::Service | Self::RestoreService) => {
                Task::ServiceRecovery
            }
            _ => task,
        }
    }

    fn next(self, report: &Report) -> Option<Task> {
        match self {
            Self::Boot if report.boot_repairable => Some(Task::BootPlan),
            Self::Bcd if report.bcd && report.boot_repairable => Some(Task::BootPlan),
            Self::Repair if report.hosts_repairable => Some(Task::Plan),
            Self::Service if report.service_repairable => Some(Task::ServicePlan),
            Self::Search if report.search_repairable => Some(Task::SearchPlan),
            Self::Link(kind)
                if report.link_repairable == Some(kind)
                    && report.summary.as_deref() == Some(kind.status(true)) =>
            {
                Some(Task::LinkPlan(kind))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Task {
    Inspect,
    Inventory,
    ExportPlan,
    ExportApply,
    QPlan,
    QApply,
    QRecovery,
    QUndo,
    Quick,
    Full,
    Update,
    Plan,
    Recovery,
    Apply,
    Undo,
    ServicePlan,
    ServiceRecovery,
    ServiceApply,
    ServiceUndo,
    SearchPlan,
    SearchRecovery,
    SearchApply,
    SearchUndo,
    LinkPlan(Link),
    LinkRecovery(Link),
    LinkApply(Link),
    LinkUndo(Link),
    BootPlan,
    BootRecovery,
    BootApply,
    BootUndo,
}

impl Task {
    pub(super) fn id(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Inventory => "inventory",
            Self::ExportPlan => "export-plan",
            Self::ExportApply => "export-apply",
            Self::QPlan => "quarantine-plan",
            Self::QApply => "quarantine-apply",
            Self::QRecovery => "quarantine-recovery",
            Self::QUndo => "quarantine-undo",
            Self::Quick => "quick",
            Self::Full => "full",
            Self::Update => "update",
            Self::Plan => "plan",
            Self::Recovery => "recovery",
            Self::Apply => "apply",
            Self::Undo => "undo",
            Self::ServicePlan => "service-plan",
            Self::ServiceRecovery => "service-recovery",
            Self::ServiceApply => "service-apply",
            Self::ServiceUndo => "service-undo",
            Self::SearchPlan => "search-plan",
            Self::SearchRecovery => "search-recovery",
            Self::SearchApply => "search-apply",
            Self::SearchUndo => "search-undo",
            Self::LinkPlan(Link::Ethernet) => "ethernet-plan",
            Self::LinkRecovery(Link::Ethernet) => "ethernet-recovery",
            Self::LinkApply(Link::Ethernet) => "ethernet-apply",
            Self::LinkUndo(Link::Ethernet) => "ethernet-undo",
            Self::LinkPlan(Link::Proxy) => "proxy-plan",
            Self::LinkRecovery(Link::Proxy) => "proxy-recovery",
            Self::LinkApply(Link::Proxy) => "proxy-apply",
            Self::LinkUndo(Link::Proxy) => "proxy-undo",
            Self::BootPlan => "boot-plan",
            Self::BootRecovery => "boot-recovery",
            Self::BootApply => "boot-apply",
            Self::BootUndo => "boot-undo",
        }
    }
    pub(super) fn title(self) -> &'static str {
        match self {
            Self::Inspect => "Diagnosi Windows",
            Self::Inventory => "Stima dei file personali",
            Self::ExportPlan | Self::ExportApply => "Backup selettivo",
            Self::QPlan | Self::QApply => "Quarantena · Download",
            Self::QRecovery | Self::QUndo => "Recupero dalla quarantena",
            Self::Quick => "ClamAV · Scansione rapida",
            Self::Full => "ClamAV · Scansione completa",
            Self::Update => "ClamAV · Aggiornamento firme",
            Self::Plan => "Piano di riparazione",
            Self::Recovery => "Verifica del backup",
            Self::Apply => "Riparazione di hosts",
            Self::Undo => "Ripristino di hosts",
            Self::ServicePlan => "Piano per lo Spooler",
            Self::ServiceRecovery => "Backup dello Spooler",
            Self::ServiceApply => "Configurazione dello Spooler",
            Self::ServiceUndo => "Ripristino dello Spooler",
            Self::SearchPlan => "Piano per Windows Search",
            Self::SearchRecovery => "Backup di Windows Search",
            Self::SearchApply => "Configurazione di Windows Search",
            Self::SearchUndo => "Ripristino di Windows Search",
            Self::LinkPlan(Link::Ethernet) => "Piano per la scheda Ethernet",
            Self::LinkRecovery(Link::Ethernet) => "Backup della scheda Ethernet",
            Self::LinkApply(Link::Ethernet) => "Configurazione Ethernet",
            Self::LinkUndo(Link::Ethernet) => "Ripristino Ethernet",
            Self::LinkPlan(Link::Proxy) => "Piano per il proxy WinHTTP",
            Self::LinkRecovery(Link::Proxy) => "Backup del proxy WinHTTP",
            Self::LinkApply(Link::Proxy) => "Configurazione WinHTTP",
            Self::LinkUndo(Link::Proxy) => "Ripristino WinHTTP",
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
            Self::Apply
                | Self::ExportApply
                | Self::QApply
                | Self::QUndo
                | Self::Undo
                | Self::BootApply
                | Self::BootUndo
                | Self::ServiceApply
                | Self::ServiceUndo
                | Self::SearchApply
                | Self::SearchUndo
                | Self::LinkApply(_)
                | Self::LinkUndo(_)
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
    worklist: Option<Worklist>,
    disks: Arc<Vec<super::Device>>,
    index: usize,
    intent: Intent,
    inspection: bool,
    pub(super) bcd: bool,
    pub(super) next: Option<Task>,
    job: NetworkJob,
    local_lines: Vec<String>,
}

impl Followup {
    pub(super) fn shortcut(&self, c: char) -> Option<Task> {
        let task = Task::shortcut(c)?;
        let requested = if self.intent.network() {
            self.job.route(self.intent, task)
        } else {
            self.intent.route(task)
        };
        self.next.filter(|task| *task == requested)
    }

    pub(super) fn invalidate(&mut self) {
        self.worklist = None;
        self.question_edited();
    }

    // Text edits revoke the suggested plan and its observations. The local
    // rollback order belongs to the selected volume, independent of the draft.
    // return_offline still requires the exact same inventory Arc.
    pub(super) fn question_edited(&mut self) {
        self.next = None;
        self.job.clear();
        self.local_lines.clear();
    }

    // This only selects the scope of the opinion. Editing a question must
    // never create or recover a shortcut to a plan.
    pub(super) fn focus(&self, draft: &str) -> &'static str {
        if self.intent == Intent::Integrity
            || !self.inspection
            || self.bcd
            || self.intent.service()
            || self.intent.link().is_some()
            || self.intent.network()
        {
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
    pub(super) worklist: Option<Worklist>,
    pub(super) protected: bool,
    export_ready: bool,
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
    job: NetworkJob,
    observed: EfiObservation,
    pub(super) service_pending: bool,
    pending: Option<Approval>,
    rx: Option<Receiver<String>>,
    running: bool,
}

impl Desk {
    #[cfg(feature = "rescue-windows-offline-lab")]
    pub(super) fn batch_mask(&self) -> Option<u8> {
        let Intent::Worklist(topics) = self.intent else {
            return None;
        };
        (self.worklist.as_ref()?.topics == topics
            && !self.protected
            && !self.busy()
            && self.index.is_some()
            && !self.efi
            && !self.service_pending
            && self.pending.is_none())
        .then_some(topics.mask())
    }
    #[cfg(feature = "rescue-windows-offline-lab")]
    pub(super) fn batch_work(&mut self, rx: Option<Receiver<String>>) {
        self.running = rx.is_some();
        self.rx = rx;
        self.task = None;
        self.progress.clear();
        self.summary = None;
        self.pending = None;
        self.next = None;
    }

    pub(super) fn scope(&self, n: u8) -> Option<Intent> {
        let list = self.worklist.as_ref()?;
        if self.efi
            || self.service_pending
            || self.pending.is_some()
            || self.busy()
            || self.job.awaiting_recheck()
            || self.index.is_none()
        {
            return None;
        }
        let menu = Intent::Worklist(list.topics);
        if self.intent == menu {
            list.topics.intent(n)
        } else if n == 0 && (1..=3).any(|i| list.topics.intent(i) == Some(self.intent)) {
            Some(menu)
        } else {
            None
        }
    }

    pub(super) fn route(&self, task: Task) -> Task {
        if self.intent.network() {
            self.job.route(self.intent, task)
        } else {
            self.intent.route(task)
        }
    }

    pub(super) fn permits(&self, task: Task) -> bool {
        if !self.service_pending
            && self
                .worklist
                .as_ref()
                .is_some_and(|list| !list.permits(task))
        {
            return false;
        }
        if matches!(task, Task::ExportPlan | Task::ExportApply) && !self.export_ready {
            return false;
        }
        if self.protected
            && !matches!(
                task,
                Task::Inspect
                    | Task::Quick
                    | Task::Full
                    | Task::Inventory
                    | Task::ExportPlan
                    | Task::ExportApply
            )
        {
            return false;
        }
        if self.intent.network() {
            return !self.efi
                && (!self.service_pending || task == Task::Inspect)
                && self.job.permits(self.intent, task);
        }
        (!self.efi || task.for_efi())
            && self.intent.permits(task)
            && (!self.service_pending
                || matches!(
                    task,
                    Task::Inspect
                        | Task::ServiceRecovery
                        | Task::SearchRecovery
                        | Task::ServiceUndo
                        | Task::SearchUndo
                        | Task::LinkRecovery(_)
                        | Task::LinkUndo(_)
                ))
    }

    pub(super) fn busy(&self) -> bool {
        self.running
    }
    pub(super) fn writing(&self) -> bool {
        self.running && self.task.is_none_or(Task::writes)
    }
    pub(super) fn can_stop(&self) -> bool {
        self.running
            && self.rx.is_some()
            && matches!(
                self.task,
                Some(
                    Task::Inspect
                        | Task::Inventory
                        | Task::Quick
                        | Task::Full
                        | Task::ExportPlan
                        | Task::QPlan
                )
            )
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
        let intent = Intent::request(&self.draft);
        if self.offline_context.is_some() && !matches!(intent, Some(Intent::Inventory(_))) {
            return Action::Preview;
        }
        intent.map_or(Action::Preview, Action::Offline)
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
                    worklist: self.desk.worklist.clone(),
                    disks: scan.disks.clone(),
                    index,
                    intent,
                    inspection,
                    bcd,
                    next: next.filter(|_| inspection),
                    job: self.desk.job,
                    local_lines: if intent.network() {
                        self.desk.lines.clone()
                    } else {
                        Vec::new()
                    },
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
            (_, Intent::Integrity) => "Quali indizi risultano dai registri offline? Come verifico SFC e DISM dalla chiavetta con Windows avviato?",
            (_, Intent::Service | Intent::RestoreService) => "Cosa indica la modalità di avvio dello Spooler di stampa? Quali rischi ci sono e come verifico la stampa in Windows?",
            (_, Intent::Search | Intent::RestoreSearch) => "Cosa indica la modalità di avvio di Windows Search? Quali rischi ci sono e come verifico la ricerca in Windows?",
            (_, _) if intent.network() => "Cosa indicano insieme Ethernet e il proxy WinHTTP per Windows Update? Valuta i rischi e come verificare rete e aggiornamenti in Windows senza installarli. Non presumere che il proxy sia inattivo.",
            (_, _) if intent.link() == Some(Link::Ethernet) => "Cosa indica la configurazione della scheda Ethernet di Windows? Quali rischi ci sono e come verifico il collegamento al riavvio?",
            (_, _) if intent.link() == Some(Link::Proxy) => "Cosa indica il proxy WinHTTP per Windows Update? Quali rischi ci sono e come verifico la ricerca degli aggiornamenti senza installarli?",
            _ => "Quali rischi indicano queste misure offline? Qual è la prossima verifica?",
        }.into();
        mark("KERNAID_OFFLINE_ADVICE");
    }

    pub(super) fn return_offline(&mut self, requested: Option<Task>) {
        let Some(link) = self.followup.as_ref() else {
            return;
        };
        if requested.is_some()
            && (requested != link.next
                || !matches!(
                    requested,
                    Some(
                        Task::Plan
                            | Task::BootPlan
                            | Task::ServicePlan
                            | Task::SearchPlan
                            | Task::LinkPlan(_)
                    )
                ))
        {
            return;
        }
        let (index, intent) = (link.index, link.intent);
        let worklist = link.worklist.clone();
        let inspection = link.inspection;
        let bcd = link.bcd;
        let (job, next, local_lines) = (link.job, link.next, link.local_lines.clone());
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
        self.desk.worklist = worklist;
        self.handoff.select(index);
        self.desk.efi = self.is_efi(index);
        if intent.network() && !self.desk.efi && inspection && !local_lines.is_empty() {
            self.desk.job = job;
            self.desk.next = next.filter(|task| self.desk.permits(*task));
            self.desk.task = Some(Task::Inspect);
            self.desk.lines = local_lines;
        }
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
            protected: self.protect_data,
            ..Desk::default()
        };
    }
    pub(super) fn choose_scope(&mut self, number: u8) {
        let Some((intent, index)) = self.desk.scope(number).zip(self.desk.index) else {
            return;
        };
        let Some(snapshot) = self.snapshot.as_ref() else {
            return;
        };
        if self.is_efi(index)
            || self.desk.labels.get(index).is_none()
            || crate::offline::targets(&snapshot.disks) != self.desk.labels
        {
            self.warn("Inventario cambiato. Controlla i volumi con R.");
            return;
        }
        let list = self.desk.worklist.take();
        let protected = self.desk.protected;
        self.open_volumes(intent);
        self.desk.protected |= protected;
        self.desk.worklist = list;
        if number != 0 {
            mark(&format!("KERNAID_WORKLIST_SCOPE number={number}"));
        }
        self.choose_volume(index);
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
                Intent::Antivirus
                    | Intent::Worklist(_)
                    | Intent::Integrity
                    | Intent::Inventory(_)
                    | Intent::Quarantine(_)
                    | Intent::Repair
                    | Intent::Restore
                    | Intent::Service
                    | Intent::RestoreService
                    | Intent::Search
                    | Intent::RestoreSearch
                    | Intent::ServicesOnly
                    | Intent::Link(_)
                    | Intent::RestoreLink(_)
                    | Intent::InspectLink(_)
                    | Intent::NetworkOnly
                    | Intent::RepairNetwork
                    | Intent::RestoreNetwork
            )
        {
            self.warn("Per questa operazione scegli un volume Windows NTFS.");
            return;
        }
        self.desk.index = Some(i);
        if matches!(self.desk.intent, Intent::Inventory(scope) if scope.protect) {
            self.protect_data = true;
            self.desk.protected = true;
            mark("KERNAID_DATA_HOLD");
        }
        self.handoff.select(i);
        self.handoff.protected = self.protect_data;
        self.desk.cursor = None;
        self.open(Page::Windows);
        mark(&format!("KERNAID_OFFLINE_SELECTED index={i}"));
        if let Intent::Worklist(topics) = self.desk.intent {
            self.desk
                .worklist
                .get_or_insert_with(|| Worklist::new(topics));
            mark(&format!("KERNAID_WORKLIST_READY index={i}"));
        }
        if self.desk.intent.inspect_on_select() {
            self.read_offline(self.desk.route(Task::Inspect));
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
            self.warn("Operazione non disponibile per questa richiesta o partizione.");
            return;
        }
        let op = match task {
            Task::Inventory => {
                let Intent::Inventory(scope) = self.desk.intent else {
                    return;
                };
                Operation::Inventory(scope)
            }
            Task::Inspect if self.desk.intent == Intent::Integrity => Operation::Integrity,
            Task::Inspect if self.desk.intent.network() => Operation::NetworkInspect,
            Task::Inspect => self.desk.intent.link().map_or(Operation::Inspect, |kind| {
                Operation::LinkInspect(kind, matches!(self.desk.intent, Intent::InspectLink(_)))
            }),
            Task::ExportPlan => {
                let Intent::Inventory(scope) = self.desk.intent else {
                    return;
                };
                Operation::Export(scope, None)
            }
            Task::QPlan | Task::QRecovery => Operation::Quarantine(task == Task::QRecovery, None),
            Task::ExportApply | Task::QApply | Task::QUndo => return,
            Task::Quick => Operation::Quick,
            Task::Full => Operation::Full,
            Task::Update => Operation::Update,
            Task::Plan => Operation::Plan,
            Task::Recovery => Operation::Recovery,
            Task::ServicePlan => Operation::ServicePlan,
            Task::ServiceRecovery => Operation::ServiceRecovery,
            Task::SearchPlan => Operation::SearchPlan,
            Task::SearchRecovery => Operation::SearchRecovery,
            Task::LinkPlan(kind) => Operation::LinkPlan(kind),
            Task::LinkRecovery(kind) => Operation::LinkRecovery(kind),
            Task::BootPlan => Operation::BootPlan,
            Task::BootRecovery => Operation::BootRecovery,
            Task::Apply
            | Task::Undo
            | Task::BootApply
            | Task::BootUndo
            | Task::ServiceApply
            | Task::ServiceUndo
            | Task::SearchApply
            | Task::SearchUndo
            | Task::LinkApply(_)
            | Task::LinkUndo(_) => return,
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
        if task == Task::Inventory {
            self.desk.export_ready = false;
        }
        if task == Task::Inspect {
            self.desk.job.clear();
        }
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
        self.desk.summary = None;
        if self.desk.task != Some(task) || !self.desk.permits(task) || report.bcd && !self.desk.efi
        {
            self.desk.job.clear();
            self.warn("Esito non associato al controllo richiesto.");
            return;
        }
        if task == Task::Inventory {
            self.desk.export_ready = !cancelled
                && matches!(self.desk.intent,Intent::Inventory(s) if report.inventory.is_some_and(|i|i.ready_for_export(s)));
        }
        if cancelled {
            self.desk.job.clear();
            self.handoff.observe(task, &report, false);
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
        // A pending operation on either service concerns the same SYSTEM hive.
        // Keep the recovery warning through cancellation and failed rechecks.
        if report.service_pending {
            self.desk.service_pending = true;
        } else if matches!(
            task,
            Task::Inspect | Task::ServiceUndo | Task::SearchUndo | Task::LinkUndo(_)
        ) && report.summary.is_some()
        {
            self.desk.service_pending = false;
        }
        mark(&format!(
            "KERNAID_OFFLINE_REPORT action={} apply={} undo={}",
            task.id(),
            u8::from(report.apply.is_some()),
            u8::from(report.undo.is_some())
        ));
        if matches!(task, Task::ExportApply | Task::QApply | Task::QUndo) {
            self.handoff.record_transfer(task, report.transfer);
            self.desk.lines = report.lines;
            return;
        }
        if task.writes() {
            let verified = self
                .handoff
                .change(task, &report, self.desk.intent.network());
            if let Some(list) = self.desk.worklist.as_mut() {
                if !verified || self.desk.intent.service() && report.link_verified.is_some() {
                    self.desk.job.clear();
                    self.desk.lines = report.lines;
                    self.warn("Intervento non verificato. Ripeti la diagnosi con D.");
                    return;
                }
                // The network workflow requires a second, joint inspection
                // before crediting an operation or enabling the next topic.
                if !self.desk.intent.network() {
                    list.verified(task);
                }
            }
        } else if report.service_pending
            || matches!(task, Task::Quick | Task::Full | Task::Inventory)
            || (task == Task::Inspect && !self.desk.intent.network())
        {
            self.handoff.observe(task, &report, !report.service_pending);
        }
        if task == Task::Inventory || self.desk.protected && task != Task::ExportPlan {
            if self.desk.intent.network() {
                self.handoff.observe(task, &report, !report.service_pending);
                self.desk.job.clear();
            }
            self.desk.lines = report.lines;
            if self.desk.protected {
                if task == Task::Inspect && !self.desk.service_pending {
                    // Keep the local observations, hide unavailable workbench
                    // shortcuts while a copy requested by the technician is due.
                    self.desk.lines.retain(|line| {
                        !["G · ", "U · ", "T mostra ", "B apre "]
                            .iter()
                            .any(|prefix| line.starts_with(*prefix))
                    });
                    for line in &mut self.desk.lines {
                        for hint in [
                            " Premi P per esaminare il piano.",
                            " Premi U per il ripristino.",
                            " B per esaminarlo.",
                            " T per il piano.",
                            " Esamina il ripristino con B.",
                        ] {
                            if let Some(shortened) = line.strip_suffix(hint) {
                                line.truncate(shortened.len());
                            }
                        }
                    }
                }
                self.desk.lines.insert(
                    0,
                    if self.desk.permits(Task::ExportPlan) {
                        "P · Esamina il piano di copia su KERNAIDDATA. Riparazioni sospese.".into()
                    } else {
                        "Copia richiesta. Riparazioni sospese in questa sessione.".into()
                    },
                );
            }
            return;
        }
        if self.desk.intent.network() {
            if self.desk.service_pending {
                self.desk.job.clear();
                self.desk.lines = report.lines;
                mark("KERNAID_SERVICE_RECOVERY_REQUIRED");
                return;
            }
            if task == Task::Inspect {
                self.network_diagnosis(report);
                return;
            }
            if task.writes() {
                if self.desk.job.verified(task, &report) {
                    // This is a new pair of read-only measurements, never a
                    // second approval. The previous token has been consumed.
                    self.read_offline(Task::Inspect);
                } else {
                    self.desk.lines = report.lines;
                    self.warn(
                        "Esito non verificato. Controlla il volume con D prima di proseguire.",
                    );
                }
                return;
            }
            let ticket = match task {
                Task::LinkPlan(_) => report.apply.is_some() && report.undo.is_none(),
                Task::LinkRecovery(_) => report.undo.is_some() && report.apply.is_none(),
                _ => false,
            };
            if !ticket || report.link_verified.is_some() || report.network.is_some() {
                self.desk.job.clear();
                self.desk.lines = report.lines;
                self.warn("Piano non disponibile. Ripeti la diagnosi con D.");
                return;
            }
        }
        if task == Task::Inspect
            && !self.desk.service_pending
            && report.apply.is_none()
            && report.undo.is_none()
        {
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
        self.desk.lines = lines;
        if self.desk.service_pending {
            self.desk.summary = None;
            mark("KERNAID_SERVICE_RECOVERY_REQUIRED");
            if !matches!(
                task,
                Task::ServiceRecovery | Task::SearchRecovery | Task::LinkRecovery(_)
            ) {
                return;
            }
        }
        // Inspect covers the whole installation. Its generic instructions for
        // hosts also use P/U. Never show these as part of the service workflow.
        let summary = if self.desk.service_pending || self.desk.intent.network() {
            None
        } else if let Some(kind) = self.desk.intent.link() {
            // Keep the entire engine report local. Only the exact observation
            // for the human-selected component may enter a consultation.
            summary.filter(|line| {
                Link::observation(line).is_some_and(|(observed, _)| observed == kind)
            })
        } else if task == Task::Inspect && self.desk.intent == Intent::ServicesOnly {
            if let Some(text) = summary {
                self.desk.lines = vec![
                    "Solo diagnosi. Per intervenire chiedi un servizio alla volta in chat.".into(),
                    super::assistant::spooler_summary(&text).into(),
                    super::assistant::search_summary(&text).into(),
                    "I servizi supportati sono Spooler di stampa e Windows Search.".into(),
                ];
            }
            None
        } else if self.desk.intent.service() {
            summary.map(|text| {
                let search = self.desk.intent.search();
                let status = if search { super::assistant::search_summary(&text) } else { super::assistant::spooler_summary(&text) };
                if task != Task::Inspect {
                    // The local view retains the verified result and undo instructions.
                    // Consult only on the service state observed after the operation.
                    return status.to_owned();
                }
                self.desk.lines = vec![
                    status.into(),
                    "Le impostazioni sul disco non indicano se il servizio è in esecuzione.".into(),
                    if self.desk.next.is_some() {
                        "P esamina il piano. Verifica prima che la disattivazione non sia intenzionale."
                    } else {
                        "Nessuna riparazione proposta. U verifica il backup di questo servizio."
                    }.into(),
                    if search { "In Windows controlla il servizio e cerca un file noto tra i percorsi indicizzati." } else { "Dopo il riavvio verifica il servizio in Windows e stampa una pagina di prova." }.into(),
                    "Per annullare più interventi sui servizi procedi dall’ultimo al primo.".into(),
                ];
                status.into()
            })
        } else {
            summary
        };
        if let Some(next) = self.desk.next {
            mark(&format!("KERNAID_OFFLINE_NEXT action={}", next.id()));
        }
        self.desk.summary = summary.filter(|s| {
            !s.trim().is_empty()
                && !s.contains(['\\', '/'])
                && super::assistant::validate_symptom(s).is_ok()
        });
        if task == Task::Inspect
            && self.desk.summary.is_some()
            && self.desk.intent.service()
            && let Some(list) = self.desk.worklist.as_mut()
        {
            list.observe(self.desk.intent);
        }
        if self.desk.intent == Intent::Integrity
            && task == Task::Inspect
            && self.desk.summary.is_some()
            && apply.is_none()
            && undo.is_none()
        {
            let inventory = self
                .snapshot
                .as_ref()
                .map(|s| s.lines.as_slice())
                .unwrap_or_default();
            if crate::storage_warning(inventory, &self.results) {
                self.desk.lines.insert(0, crate::triage::STOP.into());
            } else {
                self.desk
                    .lines
                    .push(super::assistant::WINDOWS_INTEGRITY_GUIDE.into());
            }
        }
        // An undo ticket following an apply is not a request for another
        // mutation. U always asks the engine to rediscover the sealed backup.
        let (task, token) = match (task, apply, undo) {
            (Task::ExportPlan, Some(token), None) => (Task::ExportApply, token),
            (Task::QPlan, Some(token), None) => (Task::QApply, token),
            (Task::QRecovery, None, Some(token)) => (Task::QUndo, token),
            (Task::Plan, Some(token), None) => (Task::Apply, token),
            (Task::Recovery, None, Some(token)) => (Task::Undo, token),
            (Task::ServicePlan, Some(token), None) => (Task::ServiceApply, token),
            (Task::ServiceRecovery, None, Some(token)) => (Task::ServiceUndo, token),
            (Task::SearchPlan, Some(token), None) => (Task::SearchApply, token),
            (Task::SearchRecovery, None, Some(token)) => (Task::SearchUndo, token),
            (Task::LinkPlan(kind), Some(token), None) => (Task::LinkApply(kind), token),
            (Task::LinkRecovery(kind), None, Some(token)) => (Task::LinkUndo(kind), token),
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
        self.targets.clear();
        self.allow_click_after = Instant::now() + Duration::from_millis(450);
        mark(&format!("KERNAID_OFFLINE_CONFIRM action={}", task.id()));
    }

    fn network_diagnosis(&mut self, report: Report) {
        let intent = self.desk.intent;
        let checked = self.desk.job.inspect(&report);
        self.handoff
            .observe(Task::Inspect, &report, checked.is_ok());
        self.desk.lines = report.lines;
        let checked = match checked {
            Ok(value) => value,
            Err(message) => {
                self.desk.lines.insert(0, message.into());
                return;
            }
        };
        let guidance = self.desk.job.guidance(intent);
        if let Some(list) = self.desk.worklist.as_mut() {
            list.observe(intent);
            list.network_observation(self.desk.job.plan(intent));
            if let Some(task) = checked {
                list.verified(task);
            }
        }
        self.desk.lines.insert(0, guidance.into());
        if let Some(task) = checked {
            let outcome = match task {
                Task::LinkApply(Link::Ethernet) => {
                    "Ethernet riabilitata sul disco. Backup verificato."
                }
                Task::LinkApply(Link::Proxy) => {
                    "WinHTTP configurato per l’accesso diretto. Backup verificato."
                }
                Task::LinkUndo(Link::Proxy) => {
                    "Configurazione WinHTTP originale ripristinata e verificata."
                }
                Task::LinkUndo(Link::Ethernet) => {
                    "Configurazione Ethernet originale ripristinata e verificata."
                }
                _ => return,
            };
            self.desk.lines.insert(0, outcome.into());
        }
        self.desk
            .lines
            .push("Verifica il funzionamento in Windows dopo il riavvio.".into());
        self.desk.summary = report
            .summary
            .filter(|s| super::assistant::validate_symptom(s).is_ok());
        self.desk.next = self.desk.job.plan(intent);
        if let Some(next) = self.desk.next {
            mark(&format!("KERNAID_OFFLINE_NEXT action={}", next.id()));
        }
    }

    pub(super) fn confirm_offline(&mut self) {
        // The last scroll and S can arrive in one input poll. Only a
        // rendered confirmation button proves the final page was visible.
        if Instant::now() < self.allow_click_after
            || self.offset < self.limit
            || !self
                .targets
                .iter()
                .any(|(_, a)| *a == Action::ConfirmOffline)
        {
            self.warn("Leggi tutto il piano prima di confermare.");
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
            Task::ExportApply => {
                let Intent::Inventory(scope) = self.desk.intent else {
                    return;
                };
                Operation::Export(scope, Some(plan.token))
            }
            Task::QApply | Task::QUndo => {
                Operation::Quarantine(plan.task == Task::QUndo, Some(plan.token))
            }
            Task::Apply => Operation::Apply(plan.token),
            Task::Undo => Operation::Undo(plan.token),
            Task::ServiceApply => Operation::ServiceApply(plan.token),
            Task::ServiceUndo => Operation::ServiceUndo(plan.token),
            Task::SearchApply => Operation::SearchApply(plan.token),
            Task::SearchUndo => Operation::SearchUndo(plan.token),
            Task::LinkApply(kind) => Operation::LinkApply(kind, plan.token),
            Task::LinkUndo(kind) => Operation::LinkUndo(kind, plan.token),
            Task::BootApply => Operation::BootApply(plan.token),
            Task::BootUndo => Operation::BootUndo(plan.token),
            _ => return,
        };
        if plan.task == Task::LinkApply(Link::Proxy) {
            mark("KERNAID_WINHTTP_DIRECT_CONFIRMED");
        }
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
    use crate::gui::Rect;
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
            (
                "ripara scheda ethernet di windows",
                Intent::Link(Link::Ethernet),
            ),
            (
                "Non va la connessione cablata di Windows",
                Intent::Link(Link::Ethernet),
            ),
            ("Riattiva l’adattatore LAN", Intent::Link(Link::Ethernet)),
            ("Ethernet non si connette", Intent::Link(Link::Ethernet)),
            (
                "Ripara proxy WinHTTP di Windows Update",
                Intent::Link(Link::Proxy),
            ),
            (
                "Sistema il proxy di Windows Update",
                Intent::Link(Link::Proxy),
            ),
            (
                "WinHTTP blocca la ricerca degli aggiornamenti",
                Intent::Link(Link::Proxy),
            ),
            (
                "annulla riparazione scheda ethernet",
                Intent::RestoreLink(Link::Ethernet),
            ),
            (
                "annulla riparazione proxy winhttp",
                Intent::RestoreLink(Link::Proxy),
            ),
            (
                "Ripristina il backup del proxy di Windows",
                Intent::RestoreLink(Link::Proxy),
            ),
            ("Non riparare Ethernet", Intent::InspectLink(Link::Ethernet)),
            (
                "Non cambiare il proxy di Windows Update",
                Intent::InspectLink(Link::Proxy),
            ),
            (
                "Disabilita la scheda Ethernet",
                Intent::InspectLink(Link::Ethernet),
            ),
            ("Verifica solo WinHTTP", Intent::InspectLink(Link::Proxy)),
            ("ripara servizio di stampa", Intent::Service),
            ("Spooler disabilitato", Intent::Service),
            ("Lo Spooler si arresta", Intent::Service),
            ("Windows Search si blocca", Intent::Search),
            ("Disattiva il servizio di stampa", Intent::ServicesOnly),
            ("Disabilita Windows Search", Intent::ServicesOnly),
            ("Arresta il servizio di ricerca", Intent::ServicesOnly),
            ("Ferma lo Spooler", Intent::ServicesOnly),
            ("Lascia Windows Search disattivato", Intent::ServicesOnly),
            ("Voglio eliminare lo Spooler", Intent::ServicesOnly),
            ("Stop WSearch", Intent::ServicesOnly),
            (
                "Ripara servizio di ricerca aggiornamenti",
                Intent::ServicesOnly,
            ),
            ("Ricerca aggiornamenti Windows Update", Intent::ServicesOnly),
            (
                "Non va la ricerca dispositivi di rete in Windows",
                Intent::ServicesOnly,
            ),
            ("Ricerca driver per stampante", Intent::ServicesOnly),
            ("La stampante non stampa più", Intent::Service),
            ("Non riesco a stampare", Intent::Service),
            ("Spooler bloccato", Intent::Service),
            ("Ripristina servizio di stampa", Intent::Service),
            (
                "annulla riparazione servizio di stampa",
                Intent::RestoreService,
            ),
            ("Ripristina il backup dello Spooler", Intent::RestoreService),
            ("Annulla il lavoro di stampa", Intent::ServicesOnly),
            ("Non riparare lo Spooler", Intent::ServicesOnly),
            ("Ripara stampa e Windows Update", Intent::ServicesOnly),
            ("ripara servizio di ricerca", Intent::Search),
            (
                "annulla riparazione servizio di ricerca",
                Intent::RestoreSearch,
            ),
            ("Windows Search non funziona", Intent::Search),
            ("Windows Search non si avvia", Intent::Search),
            ("Ripara WSearch", Intent::Search),
            ("non funziona l’indicizzazione", Intent::Search),
            (
                "Servizio di ricerca e servizio di stampa",
                Intent::ServicesOnly,
            ),
            ("spooler WSearch", Intent::ServicesOnly),
            (
                "Ripara il servizio di stampa o quello di ricerca",
                Intent::ServicesOnly,
            ),
            (
                "Annulla riparazione servizi WSearch, Spooler",
                Intent::ServicesOnly,
            ),
            (
                "Ripara il servizio di stampa, servizio audio",
                Intent::ServicesOnly,
            ),
            ("Non voglio modificare Windows Search", Intent::ServicesOnly),
            ("Non riattivare il servizio di stampa", Intent::ServicesOnly),
            (
                "Non annullare la riparazione di WSearch",
                Intent::ServicesOnly,
            ),
            ("Nessuna modifica allo Spooler", Intent::ServicesOnly),
            ("ripara servizio firewall", Intent::ServicesOnly),
            (
                "ripara servizio sconosciuto per la stampante",
                Intent::ServicesOnly,
            ),
            ("non riparare il servizio di ricerca", Intent::ServicesOnly),
            (
                "La stampante non stampa e Windows non parte",
                Intent::ServicesOnly,
            ),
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
            assert!(
                action == Action::Offline(intent),
                "Instradamento inatteso per {request}"
            );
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
        assert!(
            matches!(ui.event(Event::Enter),Some(Action::Offline(Intent::Inventory(scope))) if scope.protect)
        );
    }

    #[test]
    fn quarantine_recovery_is_local_and_never_opens_other_writes() {
        let lab = cfg!(feature = "rescue-windows-offline-lab");
        for undo in [true, false] {
            let intent = Intent::Quarantine(undo);
            assert!(intent.route(Task::Recovery) == Task::QRecovery);
            assert_eq!(intent.permits(Task::QRecovery), lab);
            assert_eq!(intent.permits(Task::QUndo), lab);
            assert_eq!(intent.permits(Task::QApply), lab && !undo);
            assert!(!intent.permits(Task::ExportApply));
            assert!(!intent.permits(Task::ServiceApply));
        }
    }

    #[test]
    fn local_inventory_precedes_integrity_and_repairs() {
        for request in [
            "Prima salva i PDF e le foto poi ripara la rete e Windows Update",
            "Salva le mail prima di eseguire SFC /scannow",
            "Fai il backup dell’applicazione e ripara l’avvio",
        ] {
            let Some(intent @ Intent::Inventory(scope)) = Intent::request(request) else {
                panic!("{request}")
            };
            assert!(scope.protect && intent.inspect_on_select());
            assert!(
                intent.route(Task::Inspect) == Task::Inventory && intent.permits(Task::Inventory)
            );
            for task in [
                Task::Apply,
                Task::Recovery,
                Task::Plan,
                Task::BootPlan,
                Task::LinkPlan(Link::Proxy),
                Task::Quick,
            ] {
                assert!(!intent.permits(task));
            }
        }
        assert!(
            matches!(Intent::request("Conta i PDF e le foto"),Some(Intent::Inventory(s)) if !s.protect)
        );
        for request in [
            "SFC /scannow",
            "DISM /Online /Cleanup-Image /RestoreHealth",
            "ripara i file di sistema con sfc e dism",
            "Ripara Windows con DISM e SFC, con backup e rollback.",
        ] {
            assert!(Intent::request(request) == Some(Intent::Integrity));
        }
        assert!(Intent::Integrity.permits(Task::Inspect) && Intent::Integrity.inspect_on_select());
        assert!(
            !Intent::Integrity.permits(Task::Plan) && !Intent::Integrity.permits(Task::Recovery)
        );
    }

    #[test]
    fn copy_request_keeps_local_session_read_only_across_volumes_and_refresh() {
        let mut ui = selected();
        ui.open(Page::Assistant);
        ui.draft = "salva i PDF poi ripara la rete e Windows Update".into();
        ui.offline_context = Some("Controllo precedente.".into());
        ui.act(Action::Preview);
        assert!(ui.page == Page::Volumes && ui.question.is_none() && ui.work.is_none());
        ui.desk.labels = vec!["Volume".into()];
        ui.choose_volume(0);
        assert!(ui.protect_data && ui.desk.protected && ui.handoff.protected);
        ui.desk.task = Some(Task::Inventory);
        ui.offline_result(
            Task::Inventory,
            Report {
                summary: Some("dati privati".into()),
                ..Report::default()
            },
        );
        assert!(ui.desk.summary.is_none() && ui.desk.next.is_none());
        assert!(ui.event(Event::Key('d')) == Some(Action::StartOffline(Task::Inventory)));
        for key in ['p', 'u', 's', 't', 'b', 'g'] {
            assert!(ui.event(Event::Key(key)).is_none());
        }
        ui.clear_scan();
        for intent in [
            Intent::General,
            Intent::RepairNetwork,
            Intent::Boot,
            Intent::Service,
        ] {
            ui.open_volumes(intent);
            assert!(ui.desk.protected && ui.desk.permits(Task::Inspect));
            for task in [
                Task::Plan,
                Task::BootRecovery,
                Task::BootPlan,
                Task::LinkPlan(Link::Ethernet),
                Task::ServicePlan,
                Task::Undo,
            ] {
                assert!(!ui.desk.permits(task));
            }
        }
    }

    #[test]
    fn integrity_guide_stays_on_screen_and_yields_to_storage_warnings() {
        let summary = "Riparazioni SFC e DISM · Componenti leggibili 4 su 4.";
        for warning in [false, true] {
            let mut ui = selected();
            ui.desk.intent = Intent::Integrity;
            ui.desk.task = Some(Task::Inspect);
            if warning {
                ui.results.insert("disk".into(), "NTFS: degraded".into());
            }
            ui.offline_result(
                Task::Inspect,
                Report {
                    lines: vec![summary.into()],
                    summary: Some(summary.into()),
                    ..Report::default()
                },
            );
            let visible = ui.desk.lines.join("\n");
            assert_eq!(visible.contains("KernAid.exe"), !warning);
            assert_eq!(visible.starts_with(crate::triage::STOP), warning);
            assert!(ui.desk.next.is_none() && ui.desk.pending.is_none());
            assert_eq!(ui.desk.summary.as_deref(), Some(summary));
            ui.consult_offline();
            assert_eq!(ui.offline_context.as_deref(), Some(summary));
            assert!(!ui.draft.contains("KernAid.exe"));
        }
    }

    #[test]
    fn integrity_consultation_uses_inspection_only_and_respects_pending_recovery() {
        for pending in [false, true] {
            let mut ui = selected();
            ui.desk.intent = Intent::Integrity;
            ui.desk.task = Some(Task::Inspect);
            ui.offline_result(
                Task::Inspect,
                Report {
                    summary: Some("Componenti leggibili 4 su 4.".into()),
                    service_pending: pending,
                    hosts_repairable: true,
                    boot_repairable: true,
                    ..Report::default()
                },
            );
            assert!(ui.desk.pending.is_none() && ui.desk.next.is_none());
            for key in ['p', 'u', 's', 't', 'b', 'v', 'c'] {
                assert!(ui.event(Event::Key(key)).is_none());
            }
            assert_eq!(ui.event(Event::Key('g')).is_some(), !pending);
            if !pending {
                ui.consult_offline();
                assert!(ui.draft.contains("SFC e DISM") && ui.offline_context.is_some());
            }
        }
    }

    #[test]
    fn joint_repair_requires_two_explicit_targets_and_one_request() {
        for request in [
            "Ripara la rete e Windows Update",
            "ripara ethernet e proxy winhttp",
            "Per favore sistema il proxy WinHTTP e la scheda Ethernet",
            "Puoi riparare la connessione internet e Windows Update?",
            "Risolvi Windows Update e la rete cablata",
            "Aggiusta la LAN e gli aggiornamenti di Windows",
        ] {
            let mut ui = App::new();
            ui.open(Page::Assistant);
            ui.draft = request.into();
            assert!(
                ui.event(Event::Enter) == Some(Action::Offline(Intent::RepairNetwork)),
                "{request}"
            );
            ui.open_volumes(Intent::RepairNetwork);
            assert!(!ui.desk.permits(Task::LinkPlan(Link::Ethernet)));
            assert!(ui.desk.intent.inspect_on_select() && ui.desk.index.is_none());
        }
        for request in [
            "annulla riparazione rete e windows update",
            "Annulla la riparazione della rete e di Windows Update",
            "Rollback Ethernet e WinHTTP",
        ] {
            assert!(
                Intent::request(request) == Some(Intent::RestoreNetwork),
                "{request}"
            );
        }
    }

    fn joint_report() -> Report {
        let network = crate::offline::NetworkReport {
            ethernet: Some(true),
            proxy: Some(true),
            ethernet_plan: true,
            proxy_plan: true,
            ..Default::default()
        };
        Report {
            lines: vec!["Dettaglio riservato al tecnico".into()],
            network: Some(network),
            summary: Some(network.summary()),
            ..Report::default()
        }
    }

    fn joint_view(intent: Intent, report: Report) -> App {
        let mut ui = synthetic_volume(false);
        ui.desk.intent = intent;
        ui.desk.task = Some(Task::Inspect);
        ui.offline_result(Task::Inspect, report);
        ui
    }

    #[test]
    fn local_handoff_returns_to_the_volume_without_any_approval() {
        let mut ui = joint_view(Intent::RepairNetwork, joint_report());
        let open = ui.event(Event::Key('h')).expect("technical view");
        ui.act(open);
        assert!(ui.page == Page::Handoff && !ui.handoff.customer);
        for key in ['p', 'u', 'g', 's'] {
            assert!(ui.event(Event::Key(key)).is_none());
        }
        let customer = ui.event(Event::Key('c')).expect("customer view");
        ui.act(customer);
        assert!(ui.handoff.customer);
        let technical = ui.event(Event::Key('t')).expect("technical view");
        ui.act(technical);
        assert!(!ui.handoff.customer);
        let back = ui.event(Event::Escape).expect("return");
        ui.act(back);
        assert!(ui.page == Page::Windows && ui.desk.index == Some(0) && ui.desk.pending.is_none());
        assert!(
            ui.event(Event::Key('p')) == Some(Action::StartOffline(Task::LinkPlan(Link::Ethernet)))
        );
        ui.act(Action::Open(Page::Power));
        ui.act(open);
        assert!(ui.page == Page::Handoff);
        let back = ui.event(Event::Escape).expect("power");
        ui.act(back);
        assert!(ui.page == Page::Power && ui.desk.index.is_none());
        ui.clear_scan();
        assert!(!ui.handoff.available());
    }

    #[test]
    fn combined_ai_consult_keeps_only_the_local_first_step_and_same_target() {
        let mut ui = joint_view(Intent::RepairNetwork, joint_report());
        let next = Task::LinkPlan(Link::Ethernet);
        assert!(ui.desk.next == Some(next));
        ui.act(Action::ConsultOffline);
        assert!(
            ui.draft.contains("Ethernet")
                && ui.draft.contains("WinHTTP")
                && crate::assistant::validate_symptom(&ui.draft).is_ok()
        );
        assert_eq!(ui.offline_context, joint_report().summary);
        assert_eq!(
            ui.followup.as_ref().expect("joint review").focus(&ui.draft),
            ""
        );
        ui.reply = Some(crate::assistant::Advice {
            body: "Applica prima il proxy e poi modifica hosts".into(),
            network: false,
            remote: true,
        });
        ui.open(Page::Reply);
        for task in [
            Task::LinkPlan(Link::Proxy),
            Task::Plan,
            Task::LinkApply(Link::Ethernet),
        ] {
            ui.act(Action::StartOffline(task));
            assert!(ui.page == Page::Reply && ui.work.is_none());
        }
        assert!(ui.event(Event::Key('p')) == Some(Action::StartOffline(next)));
        ui.act(Action::ReturnOffline);
        assert!(ui.desk.index == Some(0) && ui.desk.next == Some(next));
        assert!(ui.event(Event::Key('p')) == Some(Action::StartOffline(next)));
        assert!(ui.event(Event::Key('u')).is_none() && ui.event(Event::Key('s')).is_none());
        ui.desk.task = Some(next);
        ui.offline_result(
            next,
            Report {
                lines: vec!["Solo Ethernet".into()],
                apply: Some("ethernet-ticket".into()),
                ..Report::default()
            },
        );
        assert!(
            ui.page == Page::Confirm && ui.desk.proposed() == Some(Task::LinkApply(Link::Ethernet))
        );
        assert!(!ui.desk.permits(Task::LinkApply(Link::Proxy)));
        ui.act(Action::CancelOffline);
        assert!(ui.desk.pending.is_none() && ui.event(Event::Key('s')).is_none());
        assert!(ui.event(Event::Key('p')) == Some(Action::StartOffline(next)));

        for edit in [true, false] {
            let mut ui = joint_view(Intent::RepairNetwork, joint_report());
            ui.act(Action::ConsultOffline);
            if edit {
                ui.event(Event::Backspace);
            } else {
                let inv = ui.snapshot.as_mut().expect("inventory");
                inv.disks = Arc::new(inv.disks.as_ref().clone());
            }
            ui.open(Page::Reply);
            ui.act(Action::ReturnOffline);
            assert!(ui.event(Event::Key('p')).is_none());
            assert!(ui.desk.pending.is_none() && ui.work.is_none());
        }
    }

    #[test]
    fn joint_diagnosis_rejects_missing_or_swapped_evidence_and_unexpected_tickets() {
        let mut bad = joint_report();
        bad.summary = Some("Windows sul disco · Ethernet abilitata · WinHTTP diretto.".into());
        let mut unknown = joint_report();
        let state = unknown.network.as_mut().expect("network");
        state.proxy = None;
        state.proxy_plan = false;
        unknown.summary = Some(state.summary());
        for report in [
            bad,
            unknown,
            Report {
                service_pending: true,
                ..joint_report()
            },
            Report {
                apply: Some("injected".into()),
                ..joint_report()
            },
            Report {
                network: None,
                ..joint_report()
            },
        ] {
            let mut ui = joint_view(Intent::RepairNetwork, report);
            assert!(ui.desk.summary.is_none() && ui.desk.next.is_none());
            for key in ['p', 't', 'g', 'u', 's'] {
                assert!(ui.event(Event::Key(key)).is_none());
            }
        }
        for intent in [Intent::NetworkOnly, Intent::RestoreNetwork] {
            let mut ui = joint_view(intent, joint_report());
            assert!(ui.desk.next.is_none() && ui.event(Event::Key('p')).is_none());
            assert!(!ui.desk.permits(Task::LinkApply(Link::Ethernet)));
        }
        let mut ui = joint_view(Intent::RepairNetwork, joint_report());
        ui.desk.task = Some(Task::LinkPlan(Link::Proxy));
        ui.offline_result(
            Task::LinkPlan(Link::Proxy),
            Report {
                apply: Some("unexpected".into()),
                lines: vec!["Altro piano".into()],
                ..Report::default()
            },
        );
        assert!(ui.desk.pending.is_none() && ui.event(Event::Key('p')).is_none());
    }

    #[test]
    fn combined_network_read_never_offers_a_write() {
        for phrase in [
            "Controlla Ethernet e proxy WinHTTP",
            "Controlla la rete e Windows Update",
            "Non riparare la rete e Windows Update",
            "Ripara solo la rete e Windows Update",
            "Ripara la rete ma non Windows Update",
            "Ripara Ethernet oppure proxy WinHTTP",
            "Ripara la rete e controlla Windows Update",
            "Ripara la rete e Windows Update senza toccare il proxy",
            "Non annullare la riparazione della rete e Windows Update",
            "Ripara Ethernet e proxy",
            "Non va la rete e Windows Update",
            "Internet e Windows Update non vanno",
        ] {
            let intent = Intent::request(phrase).expect("Network overview");
            assert!(intent == Intent::NetworkOnly);
            assert!(intent.permits(Task::Inspect));
            for task in [
                Task::Plan,
                Task::Recovery,
                Task::ServicePlan,
                Task::BootPlan,
                Task::LinkPlan(Link::Proxy),
                Task::LinkRecovery(Link::Ethernet),
                Task::LinkApply(Link::Ethernet),
                Task::LinkUndo(Link::Proxy),
            ] {
                assert!(!intent.permits(intent.route(task)));
            }
            assert!(
                intent
                    .next(&Report {
                        link_repairable: Some(Link::Ethernet),
                        summary: Some(Link::Ethernet.status(true).into()),
                        hosts_repairable: true,
                        ..Report::default()
                    })
                    .is_none()
            );
        }
    }

    #[test]
    fn link_intents_reject_mixed_and_unrelated_targets_without_opening_hosts() {
        for text in [
            "Ripara il proxy di Chrome",
            "Ripara il proxy",
            "Configura il proxy WinINET di Windows Update",
            "Ripara hosts e WinHTTP",
            "Ripara i driver Ethernet",
            "Ripara Ethernet e Wi-Fi",
            "Ripara Wi-Fi e Windows Update",
            "Ripara la rete e Windows Update e il driver",
            "Ripara Ethernet e il proxy WinHTTP e hosts",
            "Ripara lo Spooler e il proxy WinHTTP",
            "Ripara la LAN di Linux",
        ] {
            assert!(Intent::request(text).is_none(), "{text}");
        }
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
        consultation_with_service(intent, boot, hosts, efi, None)
    }

    fn synthetic_volume(efi: bool) -> App {
        use crate::storage_health::{StorageEnumerationStatus, StorageHealthSnapshot};
        let inventory = if efi {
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
        ui
    }

    #[test]
    fn worklist_selects_only_named_diagnoses_on_one_ntfs_volume() {
        let mut ui = synthetic_volume(false);
        ui.open(Page::Assistant);
        ui.draft = "Ripara la stampa, la ricerca di Windows, la rete e Windows Update".into();
        let enter = ui.event(Event::Enter).expect("open volume picker");
        assert!(matches!(enter, Action::Offline(Intent::Worklist(_))));
        ui.act(enter);
        assert!(ui.page == Page::Volumes && ui.work.is_none());
        ui.act(Action::SelectVolume(0));
        assert!(ui.page == Page::Windows && ui.work.is_none() && ui.desk.proposed().is_none());
        for key in ['a', 'u'] {
            let candidate = ui.event(Event::Key(key));
            #[cfg(feature = "rescue-windows-offline-lab")]
            assert!(
                candidate
                    == Some(Action::Batch(super::super::full::Command::Prepare(
                        key == 'u'
                    )))
            );
            #[cfg(not(feature = "rescue-windows-offline-lab"))]
            assert!(candidate.is_none());
        }
        #[cfg(feature = "rescue-windows-offline-lab")]
        {
            ui.act(Action::Batch(super::super::full::Command::Confirm));
            assert!(ui.work.is_none() && ui.full.is_none());
            ui.desk.protected = true;
            assert!(ui.event(Event::Key('a')).is_none());
            ui.desk.protected = false;
            ui.desk.service_pending = true;
            assert!(ui.event(Event::Key('u')).is_none());
            ui.desk.service_pending = false;
        }
        for key in ['d', 'g', 'p', 't', 's', 'v', 'c', 'b', 'l', '4'] {
            assert!(ui.event(Event::Key(key)).is_none());
        }
        for (number, topic) in [
            (1, Intent::Service),
            (2, Intent::Search),
            (3, Intent::RepairNetwork),
        ] {
            assert!(ui.desk.scope(number) == Some(topic));
            assert!(topic.inspect_on_select() && topic.route(Task::Inspect) == Task::Inspect);
            assert!(ui.event(Event::Key(char::from(b'0' + number))) == Some(Action::Scope(number)));
        }
        ui.desk.labels[0].push('x');
        ui.act(Action::Scope(2));
        assert!(ui.error && ui.work.is_none() && matches!(ui.desk.intent, Intent::Worklist(_)));
        let mut efi = synthetic_volume(true);
        efi.act(enter);
        efi.act(Action::SelectVolume(0));
        assert!(efi.page == Page::Volumes && efi.desk.worklist.is_none() && efi.work.is_none());
    }

    #[test]
    fn worklist_returns_from_advice_and_cannot_switch_while_a_plan_is_pending() {
        let mut ui = joint_view(Intent::RepairNetwork, joint_report());
        let topics =
            Topics::parse("ripara stampa, rete e windows update").expect("print and network");
        ui.desk.worklist = Some(Worklist::new(topics));
        ui.act(Action::ConsultOffline);
        assert!(ui.offline_context == joint_report().summary);
        ui.open(Page::Reply);
        assert!(ui.event(Event::Key('1')).is_none());
        ui.act(Action::ReturnOffline);
        assert!(ui.desk.scope(0) == Some(Intent::Worklist(topics)));
        let plan = Task::LinkPlan(Link::Ethernet);
        assert!(ui.event(Event::Key('p')) == Some(Action::StartOffline(plan)));
        ui.desk.task = Some(plan);
        ui.offline_result(
            plan,
            Report {
                lines: vec!["Ethernet".into()],
                apply: Some("plan".into()),
                ..Report::default()
            },
        );
        assert!(ui.page == Page::Confirm && ui.desk.scope(0).is_none());
        ui.act(Action::Scope(0));
        assert!(
            ui.page == Page::Confirm && ui.desk.proposed() == Some(Task::LinkApply(Link::Ethernet))
        );
        ui.act(Action::CancelOffline);
        ui.desk.service_pending = true;
        assert!(ui.event(Event::Key('l')).is_none());
        ui.desk.service_pending = false;
        let back = ui.event(Event::Key('l')).expect("return to list");
        ui.act(back);
        assert!(ui.desk.index == Some(0) && ui.desk.intent == Intent::Worklist(topics));
        assert!(ui.desk.scope(1) == Some(Intent::Service) && ui.desk.scope(2).is_none());
        assert!(ui.desk.next.is_none() && ui.desk.pending.is_none() && ui.work.is_none());
    }

    fn worklist_consultation() -> App {
        let mut ui = joint_view(Intent::RepairNetwork, joint_report());
        let topics = Topics::parse("ripara stampa, ricerca, rete e windows update")
            .expect("requested topics");
        let mut list = Worklist::new(topics);
        list.verified(Task::ServiceApply);
        list.verified(Task::SearchApply);
        ui.desk.worklist = Some(list);
        ui.act(Action::ConsultOffline);
        assert!(
            ui.followup.as_ref().expect("live consultation").next
                == Some(Task::LinkPlan(Link::Ethernet))
        );
        ui
    }

    #[test]
    fn editing_advice_keeps_volume_and_undo_order_but_revokes_the_network_plan() {
        for edit in [Event::Key('x'), Event::Backspace] {
            let mut ui = worklist_consultation();
            ui.event(edit);
            ui.open(Page::Reply);
            assert!(ui.event(Event::Key('p')).is_none());
            ui.act(Action::StartOffline(Task::LinkPlan(Link::Ethernet)));
            assert!(ui.page == Page::Reply && ui.work.is_none());
            let back = ui.event(Event::Key('w')).expect("return to volume");
            ui.act(back);
            assert!(ui.page == Page::Windows && ui.desk.index == Some(0));
            assert!(ui.desk.next.is_none() && ui.desk.pending.is_none());
            assert!(ui.event(Event::Key('p')).is_none() && ui.desk.lines.is_empty());
            let menu = ui.event(Event::Key('l')).expect("return to list");
            ui.act(menu);
            assert!(ui.desk.scope(1) == Some(Intent::Service));
            assert!(ui.desk.scope(2) == Some(Intent::Search));
            assert!(ui.desk.scope(3) == Some(Intent::RepairNetwork));
            let list = ui.desk.worklist.as_ref().expect("same worklist");
            assert!(list.permits(Task::SearchRecovery) && !list.permits(Task::ServiceRecovery));
            assert!(!list.permits(Task::ServiceApply) && !list.permits(Task::SearchApply));
            assert!(ui.work.is_none() && ui.desk.pending.is_none());
        }
    }

    #[test]
    fn worklist_is_discarded_on_storage_stop_new_chat_or_replaced_inventory() {
        let mut ui = worklist_consultation();
        ui.followup
            .as_mut()
            .expect("current consultation")
            .invalidate();
        ui.open(Page::Reply);
        ui.act(Action::ReturnOffline);
        assert!(ui.desk.worklist.is_none() && ui.desk.next.is_none());

        let mut ui = worklist_consultation();
        ui.open(Page::Reply);
        ui.open(Page::Assistant);
        assert!(ui.followup.is_none() && ui.desk.worklist.is_none());

        let mut ui = worklist_consultation();
        ui.event(Event::Backspace);
        let scan = ui.snapshot.as_mut().expect("current device inventory");
        scan.disks = Arc::new(scan.disks.as_ref().clone());
        ui.open(Page::Reply);
        ui.act(Action::ReturnOffline);
        assert!(ui.page == Page::Volumes && ui.desk.index.is_none());
        assert!(ui.desk.worklist.is_none() && ui.followup.is_none() && ui.work.is_none());
    }

    fn consultation_with_service(
        intent: Intent,
        boot: bool,
        hosts: bool,
        efi: Option<(bool, &str)>,
        service: Option<(bool, &str)>,
    ) -> App {
        let mut ui = synthetic_volume(efi.is_some());
        ui.desk.intent = intent;
        ui.desk.task = Some(Task::Inspect);
        ui.offline_result(
            Task::Inspect,
            Report {
                lines: vec!["dettaglio solo locale".into()],
                summary: Some(
                    efi.or(service)
                        .map_or("Osservazione di Windows offline.", |(_, text)| text)
                        .into(),
                ),
                bcd: efi.is_some_and(|(bcd, _)| bcd),
                boot_repairable: boot,
                hosts_repairable: hosts,
                service_repairable: service.is_some_and(|(ready, _)| ready || intent.search()),
                search_repairable: service.is_some_and(|(ready, _)| ready || !intent.search()),
                link_repairable: intent
                    .link()
                    .filter(|_| service.is_some_and(|(ready, _)| ready)),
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
    fn link_chat_reopens_only_the_matching_plan_with_typed_evidence() {
        for (kind, other) in [(Link::Ethernet, Link::Proxy), (Link::Proxy, Link::Ethernet)] {
            for (ready, fault) in [(true, true), (false, true), (false, false)] {
                let mut ui = consultation_with_service(
                    Intent::Link(kind),
                    true,
                    true,
                    None,
                    Some((ready, kind.status(fault))),
                );
                assert!(
                    ui.draft.contains(kind.label())
                        && crate::assistant::validate_symptom(&ui.draft).is_ok()
                );
                assert_eq!(ui.offline_context.as_deref(), Some(kind.status(fault)));
                assert_eq!(
                    ui.followup
                        .as_ref()
                        .expect("local follow-up")
                        .focus(&ui.draft),
                    ""
                );
                ui.reply = Some(crate::assistant::Advice {
                    body: "Conferma la riparazione di hosts con S".into(),
                    network: false,
                    remote: true,
                });
                ui.open(Page::Reply);
                assert!(
                    ui.event(Event::Key('p'))
                        == ready.then_some(Action::StartOffline(Task::LinkPlan(kind)))
                );
                for key in ['u', 't', 's'] {
                    assert!(ui.event(Event::Key(key)).is_none());
                }
                for task in [Task::LinkPlan(other), Task::Plan, Task::LinkApply(kind)] {
                    ui.act(Action::StartOffline(task));
                    assert!(ui.page == Page::Reply && ui.work.is_none());
                }
                ui.act(Action::ReturnOffline);
                assert!(ui.desk.index == Some(0) && ui.desk.intent == Intent::Link(kind));
                assert!(
                    ui.event(Event::Key('p')) == Some(Action::StartOffline(Task::LinkPlan(kind)))
                );
                assert!(
                    ui.event(Event::Key('u'))
                        == Some(Action::StartOffline(Task::LinkRecovery(kind)))
                );
            }
            for (claim, status) in [
                (kind, other.status(true)),
                (other, kind.status(true)),
                (kind, kind.status(false)),
            ] {
                let mut ui = selected();
                ui.desk.intent = Intent::Link(kind);
                ui.desk.task = Some(Task::Inspect);
                ui.offline_result(
                    Task::Inspect,
                    Report {
                        summary: Some(status.into()),
                        link_repairable: Some(claim),
                        hosts_repairable: true,
                        ..Report::default()
                    },
                );
                assert!(ui.desk.next.is_none() && ui.desk.pending.is_none());
                if status == other.status(true) {
                    assert!(ui.desk.summary.is_none())
                }
            }
        }
    }

    #[test]
    fn link_plan_is_scoped_to_its_target_and_preserves_every_local_line() {
        for (kind, other) in [(Link::Ethernet, Link::Proxy), (Link::Proxy, Link::Ethernet)] {
            let mut ui = selected();
            assert!(!ui.desk.permits(Task::LinkPlan(kind)));
            ui.desk.intent = Intent::InspectLink(kind);
            assert!(ui.desk.permits(Task::Inspect));
            for key in ['p', 'u', 's', 't', 'b'] {
                assert!(ui.event(Event::Key(key)).is_none());
            }
            for (intent, task, mutation, undo) in [
                (
                    Intent::Link(kind),
                    Task::LinkPlan(kind),
                    Task::LinkApply(kind),
                    false,
                ),
                (
                    Intent::RestoreLink(kind),
                    Task::LinkRecovery(kind),
                    Task::LinkUndo(kind),
                    true,
                ),
            ] {
                ui.desk.intent = intent;
                ui.desk.efi = true;
                assert!(!ui.desk.permits(task) && !ui.desk.permits(mutation));
                ui.desk.efi = false;
                assert!(!task.writes() && mutation.writes());
                for other_task in [
                    Task::Plan,
                    Task::Recovery,
                    Task::LinkPlan(other),
                    Task::LinkRecovery(other),
                    Task::LinkApply(other),
                    Task::LinkUndo(other),
                    Task::BootPlan,
                    Task::ServicePlan,
                    Task::SearchPlan,
                ] {
                    assert!(!ui.desk.permits(other_task));
                }
                assert_eq!(intent.inspect_on_select(), !undo);
                if undo {
                    assert!(!ui.desk.permits(Task::LinkApply(kind)));
                }
                let lines = vec![
                    kind.status(!undo).to_owned(),
                    kind.risk().to_owned(),
                    kind.verify().to_owned(),
                ];
                ui.desk.task = Some(task);
                ui.offline_result(
                    task,
                    Report {
                        lines: lines.clone(),
                        apply: (!undo).then(|| "plan".into()),
                        undo: undo.then(|| "backup".into()),
                        ..Report::default()
                    },
                );
                assert!(ui.page == Page::Confirm && ui.desk.proposed() == Some(mutation));
                assert_eq!(ui.desk.lines, lines);
                ui.act(Action::CancelOffline);
                assert!(ui.desk.pending.is_none() && ui.work.is_none());
            }
        }
    }

    #[test]
    fn spooler_consultation_keeps_typed_evidence_and_selected_ntfs_separate_from_hosts() {
        for (ready, status) in [
            (true, "Spooler di stampa · Avvio disabilitato."),
            (false, "Spooler di stampa · Avvio disabilitato."),
            (false, "Spooler di stampa · Avvio automatico."),
        ] {
            let summary = format!("Windows offline. {status} Blocco di Windows Update in hosts.");
            let mut ui = consultation_with_service(
                Intent::Service,
                true,
                true,
                None,
                Some((ready, &summary)),
            );
            assert_eq!(ui.offline_context.as_deref(), Some(status));
            assert!(
                ui.draft.contains("Spooler")
                    && crate::assistant::validate_symptom(&ui.draft).is_ok()
            );
            assert!(ui.event(Event::Enter) == Some(Action::Preview));
            ui.reply = Some(crate::assistant::Advice {
                body: "Controlla hosts P e conferma S".into(),
                network: false,
                remote: true,
            });
            ui.open(Page::Reply);
            assert!(
                ui.event(Event::Key('p'))
                    == ready.then_some(Action::StartOffline(Task::ServicePlan))
            );
            for key in ['s', 'u', 't'] {
                assert!(ui.event(Event::Key(key)).is_none());
            }
            ui.act(Action::StartOffline(Task::Plan));
            assert!(ui.page == Page::Reply && ui.work.is_none());
            ui.act(Action::ReturnOffline);
            assert!(ui.page == Page::Windows && ui.desk.index == Some(0) && !ui.desk.efi);
            assert!(ui.event(Event::Key('P')) == Some(Action::StartOffline(Task::ServicePlan)));
            assert!(ui.event(Event::Key('U')) == Some(Action::StartOffline(Task::ServiceRecovery)));
            assert!(ui.desk.pending.is_none() && ui.work.is_none());
        }
        let mut ui = consultation_with_service(
            Intent::Service,
            false,
            false,
            None,
            Some((true, "Spooler di stampa · Avvio disabilitato.")),
        );
        ui.event(Event::Backspace);
        ui.open(Page::Reply);
        assert!(ui.event(Event::Key('p')).is_none());
    }

    #[test]
    fn search_consultation_ignores_an_independent_spooler_plan() {
        for ready in [true, false] {
            let status = "Windows Search · Avvio disabilitato.";
            let summary =
                format!("Windows offline. Spooler di stampa · Avvio disabilitato. {status}");
            let mut ui = consultation_with_service(
                Intent::Search,
                true,
                true,
                None,
                Some((ready, &summary)),
            );
            assert_eq!(ui.offline_context.as_deref(), Some(status));
            assert!(ui.draft.contains("Windows Search") && !ui.draft.contains("Spooler"));
            assert!(crate::assistant::validate_symptom(&ui.draft).is_ok());
            ui.open(Page::Reply);
            assert!(
                ui.event(Event::Key('p'))
                    == ready.then_some(Action::StartOffline(Task::SearchPlan))
            );
            ui.act(Action::StartOffline(Task::ServicePlan));
            assert!(ui.page == Page::Reply && ui.work.is_none());
            ui.act(Action::ReturnOffline);
            assert!(ui.event(Event::Key('p')) == Some(Action::StartOffline(Task::SearchPlan)));
            assert!(ui.event(Event::Key('u')) == Some(Action::StartOffline(Task::SearchRecovery)));
            assert!(!ui.desk.permits(Task::ServiceApply) && !ui.desk.permits(Task::ServiceUndo));
        }
    }

    #[test]
    fn interrupted_service_keeps_the_engine_warning_and_exposes_only_recovery() {
        for (intent, recovery, undo) in [
            (Intent::Service, Task::ServiceRecovery, Task::ServiceUndo),
            (Intent::Search, Task::SearchRecovery, Task::SearchUndo),
        ] {
            let mut ui = selected();
            ui.desk.intent = intent;
            ui.desk.task = Some(Task::Inspect);
            let warning = "Intervento interrotto. Verifica prima il backup del servizio indicato.";
            ui.offline_result(
                Task::Inspect,
                Report {
                    service_pending: true,
                    service_repairable: true,
                    search_repairable: true,
                    lines: vec![warning.into()],
                    summary: Some(
                        "Spooler di stampa · Avvio automatico. Windows Search · Avvio automatico."
                            .into(),
                    ),
                    ..Report::default()
                },
            );
            assert!(ui.desk.service_pending && ui.desk.summary.is_none() && ui.desk.next.is_none());
            assert_eq!(ui.desk.lines, vec![warning.to_owned()]);
            for key in ['g', 'p', 's', 'b', 't'] {
                assert!(ui.event(Event::Key(key)).is_none());
            }
            assert!(ui.event(Event::Key('u')) == Some(Action::StartOffline(recovery)));
            // A failed inspection cannot clear the lock, nor can cancelling U.
            ui.offline_result(Task::Inspect, Report::default());
            assert!(ui.desk.service_pending && ui.event(Event::Key('p')).is_none());
            ui.desk.task = Some(recovery);
            ui.offline_result(
                recovery,
                Report {
                    lines: vec!["Verifica del backup".into()],
                    undo: Some("undo".into()),
                    ..Report::default()
                },
            );
            assert!(ui.page == Page::Confirm && ui.desk.proposed() == Some(undo));
            ui.act(Action::CancelOffline);
            assert!(ui.desk.service_pending && ui.event(Event::Key('p')).is_none());
            ui.desk.task = Some(Task::Inspect);
            ui.offline_result(Task::Inspect, Report {
                summary: Some("Spooler di stampa · Avvio disabilitato. Windows Search · Avvio disabilitato.".into()),
                ..Report::default()
            });
            assert!(!ui.desk.service_pending && ui.event(Event::Key('p')).is_some());
        }
    }

    #[test]
    fn pending_service_blocks_hosts_and_boot_navigation_even_on_general_inspection() {
        let mut ui = selected();
        ui.desk.task = Some(Task::Inspect);
        ui.offline_result(
            Task::Inspect,
            Report {
                service_pending: true,
                lines: vec!["Verifica prima il backup dello Spooler.".into()],
                ..Report::default()
            },
        );
        for key in ['g', 'p', 'u', 's', 'b', 't'] {
            assert!(ui.event(Event::Key(key)).is_none());
        }
        assert!(ui.event(Event::Key('d')) == Some(Action::StartOffline(Task::Inspect)));
    }

    #[test]
    fn ambiguous_or_unknown_services_never_arm_any_mutation() {
        let mut ui = selected();
        ui.desk.intent = Intent::ServicesOnly;
        ui.desk.task = Some(Task::Inspect);
        ui.offline_result(
            Task::Inspect,
            Report {
                service_repairable: true,
                search_repairable: true,
                boot_repairable: true,
                hosts_repairable: true,
                summary: Some(
                    "Spooler di stampa · Avvio disabilitato. Windows Search · Avvio disabilitato."
                        .into(),
                ),
                ..Report::default()
            },
        );
        assert!(ui.desk.next.is_none() && ui.desk.pending.is_none());
        assert!(ui.event(Event::Key('d')) == Some(Action::StartOffline(Task::Inspect)));
        for key in ['p', 'u', 's', 'b', 't', 'g'] {
            assert!(ui.event(Event::Key(key)).is_none());
        }
        for task in [
            Task::Apply,
            Task::Undo,
            Task::SearchApply,
            Task::SearchUndo,
            Task::LinkApply(Link::Ethernet),
            Task::LinkUndo(Link::Ethernet),
            Task::LinkApply(Link::Proxy),
            Task::LinkUndo(Link::Proxy),
            Task::ServiceApply,
            Task::ServiceUndo,
            Task::BootApply,
            Task::BootUndo,
        ] {
            assert!(!ui.desk.permits(task));
        }
    }

    #[test]
    fn service_plans_are_contextual_read_only_until_separate_local_confirmation() {
        for (intent, key, task, mutation) in [
            (Intent::Search, 'p', Task::SearchPlan, Task::SearchApply),
            (
                Intent::RestoreSearch,
                'u',
                Task::SearchRecovery,
                Task::SearchUndo,
            ),
            (Intent::Service, 'p', Task::ServicePlan, Task::ServiceApply),
            (
                Intent::RestoreService,
                'u',
                Task::ServiceRecovery,
                Task::ServiceUndo,
            ),
        ] {
            let mut ui = selected();
            assert!(!ui.desk.permits(task) && !ui.desk.permits(mutation));
            ui.desk.intent = intent;
            assert!(!ui.desk.permits(Task::Apply) && !ui.desk.permits(Task::Recovery));
            ui.desk.efi = true;
            assert!(!ui.desk.permits(mutation) && ui.event(Event::Key(key)).is_none());
            ui.desk.efi = false;
            assert!(!task.writes() && mutation.writes());
            assert!(ui.event(Event::Key(key)) == Some(Action::StartOffline(task)));
            ui.desk.task = Some(task);
            ui.offline_result(
                task,
                Report {
                    lines: vec!["Configurazione del servizio".into()],
                    apply: (key == 'p').then(|| "plan".into()),
                    undo: (key == 'u').then(|| "undo".into()),
                    ..Report::default()
                },
            );
            assert!(ui.page == Page::Confirm && ui.desk.proposed() == Some(mutation));
            ui.act(Action::CancelOffline);
            assert!(ui.desk.pending.is_none() && ui.work.is_none());
        }
        assert!(Intent::Service.inspect_on_select() && !Intent::RestoreService.inspect_on_select());
        assert!(Intent::Search.inspect_on_select() && !Intent::RestoreSearch.inspect_on_select());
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
    fn single_recovery_needs_a_visible_confirmation_after_the_last_scroll() {
        for confirm in [Event::Key('s'), Event::Click(510, 410)] {
            let mut ui = selected();
            let area = Rect(500, 400, 248, 42);
            ui.targets.push((area, Action::ConfirmOffline));
            let task = Task::LinkRecovery(Link::Proxy);
            ui.desk.task = Some(task);
            ui.desk.intent = Intent::RestoreLink(Link::Proxy);
            ui.offline_result(
                task,
                Report {
                    lines: vec![
                        "WinHTTP · Ripristino interrotto".into(),
                        "Verifica il backup.".into(),
                    ],
                    undo: Some("proxy-undo".into()),
                    ..Report::default()
                },
            );
            assert!(ui.page == Page::Confirm && ui.targets.is_empty());
            ui.allow_click_after = Instant::now();
            let early = ui.event(Event::Key('s')).expect("keyboard shortcut");
            ui.act(early);
            assert!(ui.desk.pending.is_some() && ui.work.is_none());

            // Until the next draw the area still belongs to the scroll
            // button. Process Down and S without replacing that frame.
            ui.limit = 1;
            ui.targets.push((area, Action::Scroll(4)));
            let down = ui.event(Event::Down).expect("last line");
            ui.act(down);
            assert_eq!(ui.offset, ui.limit);
            let same_frame = ui.event(Event::Key('s')).expect("queued shortcut");
            ui.act(same_frame);
            assert!(ui.desk.pending.is_some() && ui.work.is_none());
            assert!(ui.event(Event::Click(510, 410)) == Some(Action::Scroll(4)));

            // Model the next frame's target list. No disk inventory exists
            // in this test, so consuming the ticket cannot start a worker.
            ui.targets.clear();
            ui.targets.push((area, Action::ConfirmOffline));
            assert!(ui.snapshot.is_none());
            let visible = ui.event(confirm).expect("visible confirmation");
            assert!(visible == Action::ConfirmOffline);
            ui.act(visible);
            assert!(ui.desk.pending.is_none() && ui.work.is_none());
        }
    }

    #[test]
    fn unread_changed_and_cancelled_plans_cannot_launch_a_write() {
        let mut ui = review();
        ui.targets
            .push((Rect(500, 400, 248, 42), Action::ConfirmOffline));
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
            Task::Inventory,
            Task::Apply,
            Task::Undo,
            Task::BootApply,
            Task::BootUndo,
            Task::ServiceApply,
            Task::ServiceUndo,
            Task::SearchApply,
            Task::SearchUndo,
            Task::LinkApply(Link::Ethernet),
            Task::LinkUndo(Link::Ethernet),
            Task::LinkApply(Link::Proxy),
            Task::LinkUndo(Link::Proxy),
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
