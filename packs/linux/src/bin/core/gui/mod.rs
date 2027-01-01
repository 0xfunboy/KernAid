//! Graphical frontend. The local offline workspace is isolated from chat.
mod canvas;
mod desk;
mod extended;
#[cfg(feature = "rescue-windows-offline-lab")]
mod full;
pub(crate) mod gpu;
mod handoff;
mod input;
mod network_job;
mod ram;
mod view;
mod wlan;
mod worklist;

use super::{
    Device, Machine, Results, SCAN_LIMIT, Selection, assistant, check_volume, evidence, fs_name,
    inventory, machine, mark, network, rows, scan, storage_health, verdict,
};
use canvas::{Canvas, Rect};
use extended::Probe;
use input::{Event, Input};
use std::{
    fs, io,
    process::ExitCode,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Home,
    Storage,
    Volumes,
    Windows,
    Handoff,
    Confirm,
    Assistant,
    Review,
    Credential,
    Reply,
    Drivers,
    Wlan,
    Hardware,
    Extended(Probe),
    Screen(u8), // 0 is the guide. 1..=7 fill the entire firmware framebuffer.
    SsdChoice,
    SsdResult,
    Power,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    #[cfg(feature = "rescue-windows-offline-lab")]
    Batch(full::Command),
    Open(Page),
    Offline(desk::Intent),
    SelectVolume(usize),
    Scope(u8),
    StartOffline(desk::Task),
    ConfirmOffline,
    CancelOffline,
    StopOffline,
    ConsultOffline,
    ReturnOffline,
    ShowHandoff(bool),
    Refresh,
    Renew,
    Wifi(wlan::Control),
    TestHardware,
    BeginTest(u8),
    CancelTest,
    TestSsd(usize),
    Check(usize),
    Scroll(i32),
    Preview,
    Local,
    Approve,
    SendKey,
    Console,
    Restart,
    Shutdown,
}

struct Snapshot {
    disks: Arc<Vec<Device>>,
    health: storage_health::StorageHealthSnapshot,
    lines: Vec<String>,
    choices: Vec<Selection>,
}

impl Snapshot {
    fn collect() -> Option<Self> {
        let (disks, health) = scan()?;
        let (lines, choices) = rows(&disks, &health);
        Some(Self {
            disks: Arc::new(disks),
            health,
            lines,
            choices,
        })
    }
}

/// Frozen contents of one send. Any navigation away discards approval.
struct Question {
    summary: String,
    confirmed_context: Option<assistant::BatchContext>,
    available: Vec<usize>,
    prior: String,
    symptom: String,
}

impl Question {
    fn local(&self) -> assistant::Advice {
        assistant::local(&self.summary, &self.prior, &self.symptom, &self.available)
    }
}

enum Update {
    #[cfg(feature = "rescue-windows-offline-lab")]
    Batch(Box<full::ResultPage>),
    Scan(Option<Snapshot>),
    Wifi(bool, Result<(), String>),
    Hardware(Vec<String>),
    Tested(Vec<String>),
    Ssd(usize, Vec<String>),
    Offline(desk::Task, crate::offline::Report),
    Check(usize, &'static str, &'static str),
    Changed,
    Answer(
        assistant::Advice,
        Option<&'static str>,
        Option<assistant::BatchReview>,
    ),
}

struct Work {
    thread: JoinHandle<Update>,
    started: Instant,
    deadline: Instant,
    label: &'static str,
}

struct App {
    #[cfg(feature = "rescue-windows-offline-lab")]
    full: Option<full::Session>,
    machine: Machine,
    hardware: Vec<String>,
    extended: extended::State,
    ssd: Option<(usize, Vec<String>)>,
    snapshot: Option<Snapshot>,
    results: Results,
    page: Page,
    offset: usize,
    limit: usize,
    draft: String,
    prior: String,
    question: Option<Question>,
    allow_click_after: Instant,
    key: String,
    reply: Option<assistant::Advice>,
    desk: desk::Desk,
    protect_data: bool,
    handoff: handoff::Session,
    offline_context: Option<String>,
    followup: Option<desk::Followup>,
    net: (&'static str, &'static str),
    net_kind: &'static str,
    wlan: wlan::State,
    work: Option<Work>,
    stuck: Option<JoinHandle<Update>>,
    notice: String,
    error: bool,
    targets: Vec<(Rect, Action)>,
    focus: Option<usize>,
    mouse: Option<(i32, i32)>,
}

impl App {
    fn new() -> Self {
        Self {
            machine: machine(),
            hardware: Vec::new(),
            extended: extended::State::default(),
            ssd: None,
            snapshot: None,
            results: Results::new(),
            page: Page::Home,
            offset: 0,
            limit: 0,
            draft: String::new(),
            prior: String::new(),
            question: None,
            allow_click_after: Instant::now(),
            key: String::new(),
            reply: None,
            desk: desk::Desk::default(),
            protect_data: false,
            handoff: handoff::Session::default(),
            offline_context: None,
            #[cfg(feature = "rescue-windows-offline-lab")]
            full: None,
            followup: None,
            net: network::current(),
            net_kind: network::kind(),
            wlan: wlan::State::default(),
            work: None,
            stuck: None,
            notice: String::new(),
            error: false,
            targets: Vec::new(),
            focus: None,
            mouse: None,
        }
    }

    fn start(
        &mut self,
        label: &'static str,
        limit: Duration,
        job: impl FnOnce() -> Update + Send + 'static,
    ) {
        self.notice.clear();
        self.error = false;
        self.focus = None;
        match thread::Builder::new().spawn(job) {
            Ok(thread) => {
                self.work = Some(Work {
                    thread,
                    started: Instant::now(),
                    deadline: Instant::now() + limit,
                    label,
                })
            }
            Err(_) => self.warn("Impossibile iniziare il controllo. Riprova."),
        }
    }

    fn warn(&mut self, message: &str) {
        self.error = true;
        self.notice = message.to_owned();
    }

    fn showing_batch(&self) -> bool {
        #[cfg(feature = "rescue-windows-offline-lab")]
        {
            self.page == Page::Windows && self.full.is_some()
        }
        #[cfg(not(feature = "rescue-windows-offline-lab"))]
        {
            false
        }
    }

    fn open(&mut self, page: Page) {
        #[cfg(feature = "rescue-windows-offline-lab")]
        if !self.discussing()
            || !matches!(
                (self.page, page),
                (
                    Page::Assistant,
                    Page::Review | Page::Assistant | Page::Reply
                ) | (Page::Review, Page::Assistant | Page::Credential)
                    | (Page::Credential, Page::Assistant)
            )
        {
            self.full = None;
        }

        if self.page == Page::Wlan || page == Page::Wlan {
            self.wlan = wlan::State::default();
            if page == Page::Wlan {
                self.wlan.session = crate::wifi::active();
                self.allow_click_after = Instant::now() + Duration::from_millis(300);
            }
        }
        if matches!(page, Page::Extended(_)) || matches!(self.page, Page::Extended(_)) {
            self.extended = extended::State::default();
        }
        if self.page == Page::Reply
            || !matches!(
                page,
                Page::Assistant | Page::Review | Page::Credential | Page::Reply
            )
        {
            self.followup = None;
        }
        self.focus = None;
        self.page = page;
        self.offset = 0;
        self.limit = 0;
        self.notice.clear();
        self.error = false;
        self.key = String::new();
        if !matches!(page, Page::Assistant | Page::Review | Page::Credential) {
            self.offline_context = None;
        }
        if !matches!(
            page,
            Page::Volumes | Page::Windows | Page::Confirm | Page::Handoff
        ) {
            self.desk = desk::Desk::default();
        }
        if !matches!(page, Page::Review | Page::Credential) {
            self.question = None;
        }
    }

    fn clear_scan(&mut self) {
        #[cfg(feature = "rescue-windows-offline-lab")]
        {
            self.full = None;
        }
        self.hardware.clear();
        self.ssd = None;
        self.handoff = handoff::Session::default();
        self.open(Page::Home);
        self.snapshot = None;
        self.results.clear();
        self.prior.clear();
        self.reply = None;
        self.draft.clear();
    }

    fn refresh(&mut self) {
        let resume = (self.page == Page::Volumes).then_some(self.desk.intent);
        if self.stuck.as_ref().is_some_and(|t| !t.is_finished()) {
            self.warn("Controllo precedente ancora in corso. Riprova tra poco.");
            return;
        }
        self.stuck = None;
        self.clear_scan();
        if let Some(intent) = resume {
            self.open(Page::Volumes);
            self.desk.intent = intent;
        }
        self.start("Rilevamento dischi e lettura SMART…", SCAN_LIMIT, || {
            Update::Scan(Snapshot::collect())
        });
    }

    fn test_hardware(&mut self) {
        self.open(Page::Hardware);
        self.hardware.clear();
        self.ssd = None;
        self.start(
            "Diagnostica hardware locale",
            Duration::from_secs(15),
            || Update::Hardware(crate::bench_hw::probe_on_request()),
        );
    }

    fn test_ssd(&mut self, index: usize) {
        let Some(s) = &self.snapshot else {
            self.warn("Inventario mancante. Ripeti la scansione con F2 e R.");
            return;
        };
        if index >= s.disks.len() {
            self.warn("Disco non disponibile. Ripeti la scansione con F2 e R.");
            return;
        }
        let target = &s.disks[index];
        if s.choices.iter().enumerate().any(|(i, volume)| {
            std::iter::once(target)
                .chain(&target.children)
                .any(|p| p.identity == volume.identity)
                && self
                    .results
                    .get(&(i + 1).to_string())
                    .is_some_and(|r| r.ends_with(": repair-required") || r.ends_with(": degraded"))
        }) {
            self.warn("Verifica del volume incompleta o con errori. Proteggi prima i dati.");
            return;
        }
        let disks = s.disks.clone();
        let health = s.health.clone();
        self.ssd = None;
        self.start(
            "Verifica disco e lettura SSD a campione",
            Duration::from_secs(20),
            move || Update::Ssd(index, crate::disk_probe::probe(&disks, &health, index)),
        );
    }

    fn check(&mut self, n: usize) {
        let Some(s) = self.snapshot.as_ref() else {
            return;
        };
        let Some(choice) = n.checked_sub(1).and_then(|i| s.choices.get(i)).cloned() else {
            return;
        };
        let disks = s.disks.clone();
        let same = move || inventory().as_ref() == Some(disks.as_ref());
        self.start(
            "Verifica del volume in sola lettura…",
            Duration::from_secs(51),
            move || {
                if !same() {
                    return Update::Changed;
                }
                let (code, advice) = verdict(check_volume(&choice));
                if !same() {
                    return Update::Changed;
                }
                Update::Check(n, code, advice)
            },
        );
    }

    fn preview(&mut self) {
        if let Action::Offline(intent @ desk::Intent::Inventory(_)) = self.chat_action() {
            self.open_volumes(intent);
            return;
        }
        if let Err(error) = assistant::validate_symptom(self.draft.trim()) {
            self.warn(error);
            return;
        }
        self.preview_question(None);
    }

    fn preview_question(&mut self, confirmed_context: Option<assistant::BatchContext>) {
        let m = &self.machine;
        let system = format!(
            "CPU {}, RAM {}, boot {}, Secure Boot {}\n",
            m.cpu, m.ram, m.mode, m.secure
        );
        let (summary, available) = match &self.snapshot {
            Some(s) => evidence(&system, &s.lines, &s.choices, &self.results),
            None => evidence(
                &system,
                &["Inventario dei dischi non disponibile.".into()],
                &[],
                &self.results,
            ),
        };
        let summary = if let Some(extra) = &self.offline_context {
            let focus = self
                .followup
                .as_ref()
                .map_or("", |link| link.focus(&self.draft));
            format!("{}{focus}{extra}\n{summary}", assistant::OFFLINE)
        } else {
            summary
        };
        if summary.lines().any(|s| s == crate::triage::STOP) {
            #[cfg(feature = "rescue-windows-offline-lab")]
            {
                self.full = None;
            }
            if let Some(followup) = self.followup.as_mut() {
                followup.invalidate();
            }
            if confirmed_context.is_some() {
                self.warn("Dati a rischio. Ripeti il controllo prima di proseguire.");
                return;
            }
        }
        self.question = Some(Question {
            summary,
            confirmed_context,
            available,
            prior: self.prior.clone(),
            symptom: self.draft.trim().to_owned(),
        });
        if self.net.0 == "ready" && assistant::ready() {
            self.open(Page::Review);
        } else {
            self.local_reply();
        }
    }

    fn local_reply(&mut self) {
        if let Some(q) = self.question.take() {
            self.open(Page::Assistant);
            self.start(
                "Controlli locali in sola lettura…",
                Duration::from_secs(10),
                move || Update::Answer(q.local(), None, None),
            );
        }
    }

    fn send(&mut self) {
        let Some(q) = self.question.take() else {
            return;
        };
        let key = (self.page == Page::Credential).then(|| std::mem::take(&mut self.key));
        let disks = self.snapshot.as_ref().map(|s| s.disks.clone());
        self.open(Page::Assistant);
        self.start(
            "Scelta degli strumenti, misure e verifica AI…",
            Duration::from_secs(175),
            move || {
                // A late or changed disk probe cannot authorize a later send.
                if let Some(disks) = disks {
                    let fresh = super::probes::Probes::default()
                        .run(SCAN_LIMIT, inventory)
                        .flatten();
                    if fresh.as_ref() != Some(disks.as_ref()) {
                        return Update::Changed;
                    }
                }
                match assistant::ask_review_with_context(
                    &q.summary,
                    &q.prior,
                    &q.symptom,
                    &q.available,
                    key.as_deref(),
                    q.confirmed_context,
                ) {
                    Ok((reply, error, review)) => Update::Answer(reply, error, review),
                    Err(error) => Update::Answer(q.local(), Some(error), None),
                }
            },
        );
    }

    fn complete(&mut self) -> bool {
        self.desk.poll();
        let Some(work) = self.work.as_ref() else {
            return false;
        };
        // Never detach an offline worker. Even a cancelled reader may still
        // need to release its private mount before the next operation.
        if !work.thread.is_finished() && (self.desk.busy() || Instant::now() < work.deadline) {
            return false;
        }
        let Some(work) = self.work.take() else {
            return false;
        };
        if !work.thread.is_finished() {
            if self.page == Page::Wlan {
                self.wlan.cancel();
                self.stuck = Some(work.thread);
                self.wlan_finished(
                    false,
                    Err("Connessione scaduta. Attendi prima di riprovare.".into()),
                );
                return true;
            }
            if matches!(self.page, Page::Extended(_)) {
                self.extended.cancel();
                self.stuck = Some(work.thread);
                self.extended.lines = vec![
                    "Tempo scaduto. Nessun verdetto.".into(),
                    "Attendi la fine del controllo prima di riprovare.".into(),
                ];
                return true;
            }
            if self.page == Page::Hardware {
                // The independent probe slots also enforce their own deadlines.
                self.warn("Prova hardware scaduta. R ripete i controlli disponibili.");
                return true;
            }
            self.stuck = Some(work.thread);
            self.clear_scan();
            self.warn("Tempo scaduto. Controlli sospesi. Riprova la scansione con R.");
            return true;
        }
        match work.thread.join() {
            Ok(Update::Wifi(join, result)) => self.wlan_finished(join, result),
            Err(_) if self.page == Page::Wlan => self.wlan_finished(
                false,
                Err("Wi-Fi interrotto. Verifica lo stato della rete.".into()),
            ),
            Ok(Update::Tested(lines)) => self.extended.lines = lines,
            Err(_) if matches!(self.page, Page::Extended(_)) => {
                self.extended.lines = vec!["Controllo interrotto. Nessun verdetto.".into()];
            }
            Ok(Update::Hardware(lines)) => self.hardware = lines,
            Ok(Update::Ssd(index, lines)) => {
                self.ssd = Some((index, lines));
                self.open(Page::SsdResult);
            }
            Ok(Update::Scan(Some(s))) => {
                self.snapshot = Some(s);
                if self.page == Page::Volumes {
                    self.open_volumes(self.desk.intent);
                }
            }
            #[cfg(feature = "rescue-windows-offline-lab")]
            Ok(Update::Batch(update)) => self.finish_batch(*update),
            Ok(Update::Offline(task, report)) => self.offline_result(task, report),
            Err(_) if self.desk.busy() => {
                self.clear_scan();
                self.warn(
                    "Operazione interrotta. Verifica lo stato del volume e del backup con F5.",
                );
            }
            Err(_) if self.page == Page::Hardware => {
                self.warn("Prova hardware interrotta. Esito incerto.");
            }
            Ok(Update::Scan(None)) | Err(_) => {
                self.clear_scan();
                self.warn("Inventario non verificato. Riprova con R.");
            }
            Ok(Update::Changed) => {
                self.clear_scan();
                self.warn("I dischi sono cambiati o non rispondono. Ripeti la scansione con R.");
            }
            Ok(Update::Check(n, code, advice)) => {
                self.open(Page::Home);
                if let Some(sel) = self.snapshot.as_ref().and_then(|s| s.choices.get(n - 1)) {
                    self.results
                        .insert(n.to_string(), format!("[{n}] {}: {code}", sel.fs));
                    self.notice = format!("Volume {n}  ·  {advice}");
                    self.error = code != "healthy";
                    mark(&format!("KERNAID_CORE_CHECK fs={} state={code}", sel.fs));
                }
            }
            Ok(Update::Answer(reply, error, review)) => {
                #[cfg(not(feature = "rescue-windows-offline-lab"))]
                let _ = review;
                let remote = reply.remote;
                self.reply = Some(reply);
                self.open(Page::Reply);
                if let Some(error) = error {
                    self.warn(error);
                    mark("KERNAID_AI_UNAVAILABLE");
                } else if remote {
                    if review.is_some() {
                        // The Windows consultation sends only closed component facts.
                        // A draft excluded from it must not enter later chat history.
                        self.prior.clear();
                        self.draft.clear();
                    } else {
                        self.prior = std::mem::take(&mut self.draft);
                    }
                    mark("KERNAID_AI_ANSWER_OK");
                    #[cfg(feature = "rescue-windows-offline-lab")]
                    if self.accept_review(review) {
                        mark("KERNAID_OFFLINE_CHAT_PLAN action=batch-plan");
                    }
                } else {
                    mark("KERNAID_LOCAL_GUIDE");
                }
                if let Some(next) = self.followup.as_ref().and_then(|f| f.next) {
                    mark(&format!("KERNAID_OFFLINE_CHAT_PLAN action={}", next.id()));
                }
            }
        }
        true
    }

    fn act(&mut self, a: Action) -> Option<u8> {
        if self.wlan_busy() {
            if a == Action::Wifi(wlan::Control::Cancel) {
                self.wlan.cancel();
            }
            return None;
        }
        if self.testing() {
            if a == Action::CancelTest {
                self.extended.cancel();
            }
            return None;
        }
        if self.desk.busy() {
            if a == Action::StopOffline {
                self.desk.stop();
            }
            return None;
        }
        if a == Action::Console {
            return Some(22);
        }
        if self.work.is_some() {
            return None;
        }
        #[cfg(feature = "rescue-windows-offline-lab")]
        {
            if let Action::Batch(cmd) = a {
                self.batch_command(cmd);
                return None;
            }
            if self.page == Page::Windows
                && self.full.is_some()
                && !matches!(
                    a,
                    Action::Open(_) | Action::Scroll(_) | Action::ShowHandoff(_)
                )
            {
                return None;
            }
            if matches!(a, Action::Open(_)) {
                self.full = None;
            }
        }
        match a {
            Action::Open(Page::Wlan) if self.net.0 == "disabled" && !crate::wifi::active() => {
                self.warn("Rete disattivata in emergenza. Riavvia in Diagnosi assistita.");
            }
            Action::Open(page) => self.open(page),
            Action::Offline(intent) => self.open_volumes(intent),
            Action::SelectVolume(i) if self.page == Page::Volumes => self.choose_volume(i),
            Action::Scope(n) if self.page == Page::Windows => self.choose_scope(n),
            Action::StartOffline(task) if self.page == Page::Windows => self.read_offline(task),
            Action::StartOffline(task) if self.page == Page::Reply => {
                self.return_offline(Some(task))
            }
            Action::ReturnOffline if self.page == Page::Reply => self.return_offline(None),
            Action::ShowHandoff(customer)
                if matches!(self.page, Page::Windows | Page::Power | Page::Handoff)
                    && self.handoff.available() =>
            {
                self.handoff.customer = customer;
                self.open(Page::Handoff);
                mark(if customer {
                    "KERNAID_HANDOFF_CUSTOMER"
                } else {
                    "KERNAID_HANDOFF_TECHNICIAN"
                });
            }
            Action::ConsultOffline if self.page == Page::Windows => self.consult_offline(),
            Action::ConfirmOffline if self.page == Page::Confirm => self.confirm_offline(),
            Action::CancelOffline if self.page == Page::Confirm => self.cancel_offline(),
            Action::Refresh => self.refresh(),
            Action::TestHardware => self.test_hardware(),
            Action::Wifi(control) if self.page == Page::Wlan => self.wlan_act(control),
            Action::BeginTest(level) => self.begin_test(level),
            Action::TestSsd(i) if self.page == Page::SsdChoice => self.test_ssd(i),
            Action::Renew => {
                self.notice = network::refresh().into();
                self.error = false;
            }
            Action::Check(n) => self.check(n),
            Action::Scroll(n) => {
                self.offset = self
                    .offset
                    .saturating_add_signed(n as isize)
                    .min(self.limit);
                self.focus = None;
                self.desk.cursor = None;
            }
            Action::Preview if self.page == Page::Assistant => self.preview(),
            Action::Local if self.page == Page::Review => self.local_reply(),
            Action::Approve if self.page == Page::Review => {
                if assistant::has_local_key() {
                    self.send();
                } else {
                    self.open(Page::Credential);
                }
            }
            Action::SendKey if self.page == Page::Credential && !self.key.is_empty() => self.send(),
            Action::Restart if self.page == Page::Power => return Some(21),
            Action::Shutdown if self.page == Page::Power => return Some(20),
            _ => {}
        }
        None
    }

    fn hit(&self, p: (i32, i32)) -> Option<usize> {
        self.targets.iter().position(|(r, _)| r.contains(p))
    }

    fn event(&mut self, event: Event) -> Option<Action> {
        use Action::*;
        use Page::*;
        if self.wlan_busy() {
            return match event {
                Event::Escape => Some(Wifi(wlan::Control::Cancel)),
                Event::Click(x, y) => self
                    .hit((x, y))
                    .map(|i| self.targets[i].1)
                    .filter(|a| *a == Wifi(wlan::Control::Cancel)),
                _ => None,
            };
        }
        if self.testing() {
            return match event {
                Event::Escape => Some(CancelTest),
                Event::Click(x, y) => self
                    .hit((x, y))
                    .map(|i| self.targets[i].1)
                    .filter(|a| *a == CancelTest),
                _ => None,
            };
        }
        if self.desk.busy() {
            return match event {
                Event::Escape if self.desk.can_stop() => Some(StopOffline),
                Event::Click(x, y) if self.desk.can_stop() => self
                    .hit((x, y))
                    .map(|i| self.targets[i].1)
                    .filter(|a| *a == StopOffline),
                _ => None,
            };
        }
        if event == Event::F(10) {
            return Some(Console);
        }
        if self.work.is_some() {
            return None;
        }
        if self.page == Wlan && !matches!(event, Event::Click(..) | Event::F(_)) {
            return self.wlan_key(event);
        }
        if let Screen(n) = self.page {
            // These keys produce one event per press. Arrow keys repeat on
            // evdev, so they must never cycle a full-screen colour test.
            match event {
                Event::Escape => return Some(Open(Hardware)),
                Event::Key(k @ '0'..='7') => return Some(Open(Screen(k as u8 - b'0'))),
                Event::Key(' ') | Event::Enter if self.focus.is_none() => {
                    return Some(Open(Screen(if n < 7 { n + 1 } else { 0 })));
                }
                Event::Click(_, _) if n != 0 => return Some(Open(Screen(0))),
                _ if n != 0 => return None,
                _ => {}
            }
        }
        let typing = matches!(self.page, Assistant | Credential);
        #[cfg(feature = "rescue-windows-offline-lab")]
        {
            if self.page == Reply
                && self.context_selection().is_some()
                && self.focus.is_none()
                && matches!(event, Event::Enter)
            {
                return Some(Batch(full::Command::PreviewContext));
            }
            if let Event::Key(c) = event {
                if let Some(action) = self.batch_key(c) {
                    return Some(action);
                }
                if self.page == Windows && self.full.is_some() && !matches!(c, 'h' | 'H') {
                    return None;
                }
            }
            if self.page == Windows && self.full.is_some() && matches!(event, Event::Escape) {
                return Some(Batch(full::Command::Back));
            }
        }
        match event {
            Event::Click(x, y) => self.hit((x, y)).map(|i| self.targets[i].1).filter(|a| {
                !matches!(
                    a,
                    Approve
                        | Restart
                        | Shutdown
                        | ConfirmOffline
                        | BeginTest(_)
                        | Wifi(wlan::Control::Connect | wlan::Control::Disconnect)
                ) || Instant::now() >= self.allow_click_after
            }),
            Event::Tab if !self.targets.is_empty() => {
                self.desk.cursor = None;
                self.focus = Some(self.focus.map_or(0, |i| (i + 1) % self.targets.len()));
                None
            }
            Event::Enter if self.focus.is_some() => {
                self.focus.and_then(|i| self.targets.get(i)).map(|t| t.1)
            }
            Event::Key('h' | 'H')
                if matches!(self.page, Windows | Power) && self.handoff.available() =>
            {
                Some(ShowHandoff(false))
            }
            Event::Key('c' | 'C') if self.page == Handoff => Some(ShowHandoff(true)),
            Event::Key('t' | 'T') if self.page == Handoff => Some(ShowHandoff(false)),
            Event::Escape if self.page == Handoff => Some(Open(if self.desk.index.is_some() {
                Windows
            } else {
                Power
            })),
            Event::Escape if self.page == Confirm => Some(CancelOffline),
            Event::Escape if self.page == SsdResult => Some(Open(SsdChoice)),
            Event::Escape if matches!(self.page, Extended(_)) => Some(Open(Hardware)),
            Event::Escape if self.page == SsdChoice => Some(Open(Hardware)),
            Event::Escape if self.page == Windows => Some(Offline(self.desk.intent)),
            Event::Escape if self.page == Volumes && self.desk.intent != desk::Intent::General => {
                Some(Open(Assistant))
            }
            Event::Escape | Event::F(1) => Some(Open(Home)),
            Event::F(2) => Some(Open(Storage)),
            Event::F(3) => Some(Open(Assistant)),
            Event::F(4) => Some(Open(Drivers)),
            Event::F(5) => Some(Offline(desk::Intent::General)),
            Event::F(6) => Some(TestHardware),
            Event::F(9) => Some(Open(Power)),
            Event::Key(c) if typing => {
                self.focus = None;
                self.notice.clear();
                if self.page == Credential {
                    if c.is_ascii_graphic() && self.key.len() < 4096 {
                        self.key.push(c);
                    }
                } else if !c.is_control() && self.draft.len() + c.len_utf8() <= 500 {
                    #[cfg(feature = "rescue-windows-offline-lab")]
                    {
                        self.full = None;
                    }
                    if let Some(followup) = self.followup.as_mut() {
                        followup.question_edited();
                    }
                    self.draft.push(c);
                }
                None
            }
            Event::Backspace if typing => {
                if self.page == Credential {
                    self.key.pop();
                } else {
                    #[cfg(feature = "rescue-windows-offline-lab")]
                    {
                        self.full = None;
                    }
                    if let Some(followup) = self.followup.as_mut() {
                        followup.question_edited();
                    }
                    self.draft.pop();
                }
                None
            }
            Event::Enter => match self.page {
                Extended(kind) if self.extended.lines.is_empty() => {
                    Some(BeginTest(kind.default_level()))
                }
                Home | Reply => Some(Open(Assistant)),
                Assistant => Some(self.chat_action()),
                Credential => Some(SendKey),
                Volumes => self.desk.cursor.map(SelectVolume),
                _ => None,
            },
            Event::Down | Event::Up if self.page == Volumes => {
                self.volume_cursor(event == Event::Down);
                None
            }
            Event::Key(c @ '1'..='9') if self.page == Volumes => {
                let i = (c as u8 - b'1') as usize;
                self.targets
                    .iter()
                    .any(|t| t.1 == SelectVolume(i))
                    .then_some(SelectVolume(i))
            }
            Event::Key('r' | 'R') if self.page == Volumes => Some(Refresh),
            Event::Key('r' | 'R') if self.page == Hardware => Some(TestHardware),
            Event::Key('r' | 'R')
                if matches!(self.page, Extended(_)) && !self.extended.lines.is_empty() =>
            {
                Some(Open(self.page))
            }
            Event::Key('m' | 'M') if self.page == Hardware => Some(Open(Extended(Probe::Ram))),
            Event::Key('w' | 'W') if self.page == Hardware => Some(Open(Extended(Probe::Wifi))),
            Event::Key('g' | 'G') if self.page == Hardware => Some(Open(Extended(Probe::Gpu))),
            Event::Key(c @ '1'..='3')
                if self.page == Extended(Probe::Ram) && self.extended.lines.is_empty() =>
            {
                Some(BeginTest(c as u8 - b'0'))
            }
            Event::Key('v' | 'V') if self.page == Hardware => Some(Open(Screen(0))),
            Event::Key('s' | 'S') if matches!(self.page, Hardware | SsdResult) => {
                Some(Open(SsdChoice))
            }
            Event::Key(c @ '1'..='9') if self.page == SsdChoice => {
                let i = (c as u8 - b'1') as usize;
                self.targets
                    .iter()
                    .any(|t| t.1 == TestSsd(i))
                    .then_some(TestSsd(i))
            }
            Event::Key('s' | 'S') if self.page == Confirm => Some(ConfirmOffline),
            Event::Key('g' | 'G') if self.page == Windows && self.desk.summary.is_some() => {
                Some(ConsultOffline)
            }
            Event::Key(c @ ('1'..='3' | 'l' | 'L')) if self.page == Windows => {
                let n = c.to_digit(10).unwrap_or_default() as u8;
                self.desk.scope(n).map(|_| Scope(n))
            }
            Event::Key(c) if self.page == Windows => desk::Task::shortcut(c)
                .map(|task| self.desk.route(task))
                .filter(|&task| self.desk.permits(task))
                .map(StartOffline),
            Event::Key('w' | 'W') if self.page == Reply && self.followup.is_some() => {
                Some(ReturnOffline)
            }
            Event::Key(c @ ('t' | 'T' | 'p' | 'P')) if self.page == Reply => self
                .followup
                .as_ref()
                .and_then(|link| link.shortcut(c))
                .map(StartOffline),
            Event::Up | Event::Left => Some(Scroll(-1)),
            Event::Down | Event::Right => Some(Scroll(1)),
            Event::Scroll(n) => Some(Scroll(n)),
            Event::Key('s' | 'S') if self.page == Review => Some(Approve),
            Event::Key('l' | 'L') if self.page == Review => Some(Local),
            Event::Key('r' | 'R') if matches!(self.page, Home | Storage) => Some(Refresh),
            Event::Key('d' | 'D') => Some(Open(Drivers)),
            Event::Key('c' | 'C') if self.page == Drivers => Some(Renew),
            Event::Key('w' | 'W') if self.page == Drivers => Some(Open(Wlan)),
            Event::Key(c @ '1'..='9') if matches!(self.page, Home | Storage) => {
                Some(Check((c as u8 - b'0') as usize))
            }
            _ => None,
        }
    }

    fn report(&self, c: &Canvas) {
        mark(&format!("KERNAID_NET state={}", self.net.0));
        if self.work.is_some() {
            return;
        }
        match self.page {
            Page::Home => {
                if let Some((Rect(x, y, w, h), _)) = self
                    .targets
                    .iter()
                    .find(|t| t.1 == Action::Open(Page::Drivers))
                {
                    mark(&format!(
                        "KERNAID_GUI_TARGET x={} y={} width={} height={}",
                        c.px(x + w / 2),
                        c.px(y + h / 2),
                        c.width,
                        c.height
                    ));
                }
                if let Some(s) = &self.snapshot {
                    mark(&format!(
                        "KERNAID_GUI_READY mode={} secure={} choices={}",
                        self.machine.mode,
                        self.machine.secure,
                        s.choices.len()
                    ));
                } else {
                    mark("KERNAID_GUI_INVENTORY_UNAVAILABLE");
                }
            }
            Page::Drivers => mark("KERNAID_GUI_DRIVERS"),
            Page::Wlan => self.wlan.report(self.wlan_ready(), self.error),
            Page::Extended(kind) => mark(match (kind, self.extended.lines.is_empty()) {
                (extended::Probe::Ram, true) => "KERNAID_GUI_RAM_READY",
                (extended::Probe::Ram, false) => "KERNAID_GUI_RAM_RESULT",
                (extended::Probe::Wifi, true) => "KERNAID_GUI_WIFI_READY",
                (extended::Probe::Wifi, false) => "KERNAID_GUI_WIFI_RESULT",
                (extended::Probe::Gpu, true) => "KERNAID_GUI_GPU_READY",
                (extended::Probe::Gpu, false) => "KERNAID_GUI_GPU_RESULT",
            }),
            Page::Hardware if !self.hardware.is_empty() => mark(&format!(
                "KERNAID_GUI_HARDWARE_READY rows={}",
                self.hardware.len()
            )),
            Page::Screen(index) => mark(&format!("KERNAID_GUI_SCREEN pattern={index}")),
            Page::SsdChoice => mark(&format!(
                "KERNAID_GUI_SSD_CHOICES count={}",
                self.snapshot.as_ref().map_or(0, |s| s.disks.len())
            )),
            Page::SsdResult => mark("KERNAID_GUI_SSD_RESULT"),
            Page::Assistant => mark("KERNAID_AI_PREVIEW"),
            Page::Review => mark("KERNAID_AI_CONFIRM"),
            Page::Storage => mark("KERNAID_GUI_STORAGE"),
            Page::Volumes => mark(&format!(
                "KERNAID_OFFLINE_TARGETS count={}",
                self.desk.labels.len()
            )),
            _ => {}
        }
    }
}

pub(super) fn run() -> io::Result<ExitCode> {
    let result = run_gui();
    // The local GUI owns the radio. Do not retain it in the emergency console.
    let _ = crate::wifi::disconnect();
    result
}

fn run_gui() -> io::Result<ExitCode> {
    let mut canvas = Canvas::open()?;
    let mut input = Input::new(canvas.width, canvas.height);
    let mut app = App::new();
    app.refresh();
    let mut redraw = true;
    let mut first = true;
    let mut last_tick = Instant::now();
    let mut last_keyboard = Instant::now();
    loop {
        let mut moved = false;
        let mut report = false;
        if app.complete() {
            redraw = true;
            report = true;
        }
        if last_tick.elapsed() >= Duration::from_millis(500) {
            let net = network::current();
            let kind = network::kind();
            if app.net != net || app.net_kind != kind {
                app.net = net;
                app.net_kind = kind;
                redraw = true;
                report = true;
            }
            if app.page == Page::Wlan
                && !app.wlan_busy()
                && app.wlan.session != crate::wifi::active()
            {
                app.open(Page::Wlan);
                if !app.wlan.session {
                    app.warn("Collegamento terminato. Verifica la radio e riprova.");
                }
                redraw = true;
                report = true;
            }
            if app.page == Page::Drivers || app.work.is_some() {
                redraw = true;
            }
            last_tick = Instant::now();
        }
        for event in input.poll() {
            if let Event::Move(x, y) = event {
                let prev = app.mouse.and_then(|p| app.hit(canvas.logical(p.0, p.1)));
                app.mouse = Some((x, y));
                moved = true;
                redraw |= prev != app.hit(canvas.logical(x, y));
                continue;
            }
            let event = if let Event::Click(x, y) = event {
                let (x, y) = canvas.logical(x, y);
                Event::Click(x, y)
            } else {
                event
            };
            let old = app.page;
            if let Some(a) = app.event(event) {
                if let Some(exit) = app.act(a) {
                    return Ok(ExitCode::from(exit));
                }
                report = true;
            }
            redraw = true;
            // Do not replay clicks or keystrokes against newly revealed
            // controls before the operator has seen the confirmation page.
            if app.page != old || app.work.is_some() {
                break;
            }
        }
        if input.has_keyboard() {
            last_keyboard = Instant::now();
        }
        if last_keyboard.elapsed() > Duration::from_secs(10)
            && app.mouse.is_none()
            && !app.desk.busy()
            && !app.testing()
            && !app.wlan_busy()
        {
            return Err(io::ErrorKind::NotFound.into());
        }
        if redraw || moved {
            if redraw {
                view::draw(&mut canvas, &mut app);
            }
            // A cursor could obscure a stuck pixel even after mouse movement.
            let pointer = if matches!(app.page, Page::Screen(1..)) {
                None
            } else {
                app.mouse
            };
            canvas.present(redraw, pointer)?;
            if first {
                fs::write("/run/gui.ready", b"")?;
                first = false;
                report = true;
            }
            if report {
                if matches!(app.page, Page::Review | Page::Power | Page::Extended(_)) {
                    // A second click from the previous page must not be a
                    // send, shutdown, restart or the start of a stress test.
                    app.allow_click_after = Instant::now() + Duration::from_millis(450);
                }
                app.report(&canvas);
            }
            redraw = false;
        }
        thread::sleep(Duration::from_millis(16));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending() -> App {
        let mut a = App::new();
        a.question = Some(Question {
            summary: "CPU".into(),
            confirmed_context: None,
            prior: String::new(),
            symptom: "avvio".into(),
            available: vec![],
        });
        a.open(Page::Review);
        a
    }

    #[test]
    fn leaving_preview_discards_the_question_and_enter_does_not_send() {
        let mut a = pending();
        assert!(a.event(Event::Enter).is_none());
        assert!(a.question.is_some());
        let cancel = a.event(Event::Escape).expect("cancel");
        a.act(cancel);
        assert!(a.page == Page::Home && a.question.is_none());
        a.act(Action::Approve);
        assert!(a.work.is_none());
    }

    #[test]
    fn local_review_never_starts_a_transport_or_promotes_private_context() {
        let mut a = pending();
        a.draft = "La rete non funziona".into();
        let local = a.event(Event::Key('l')).expect("local");
        assert!(local == Action::Local);
        a.act(local);
        assert!(a.question.is_none() && a.work.is_some());
        let start = Instant::now();
        while !a.complete() && start.elapsed() < Duration::from_secs(12) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(a.page == Page::Reply && a.question.is_none() && a.work.is_none());
        assert!(
            a.reply
                .as_ref()
                .is_some_and(|r| !r.remote && r.body.contains("Misure della sessione Rescue"))
        );
        assert!(a.prior.is_empty() && !a.draft.is_empty());
        a.act(Action::Approve);
        assert!(a.work.is_none());
    }

    #[test]
    fn double_click_cannot_approve_a_new_dialog() {
        let mut a = pending();
        a.targets.push((Rect(10, 10, 40, 40), Action::Approve));
        a.allow_click_after = Instant::now() + Duration::from_secs(2);
        assert!(a.event(Event::Click(20, 20)).is_none());
        assert!(a.event(Event::Key('s')) == Some(Action::Approve));
    }

    #[test]
    fn typing_never_activates_shortcuts_or_selects_a_volume() {
        let mut a = App::new();
        a.open(Page::Assistant);
        for ch in "1 disco da controllare".chars() {
            assert!(a.event(Event::Key(ch)).is_none());
        }
        assert_eq!(a.draft, "1 disco da controllare");
        for _ in 0..500 {
            a.event(Event::Key('è'));
        }
        assert!(a.draft.len() <= 500);
        assert!(a.event(Event::Enter) == Some(Action::Preview));
        assert!(a.event(Event::F(10)) == Some(Action::Console));
    }

    #[test]
    fn changed_storage_invalidates_previous_advice_and_checks() {
        let mut a = pending();
        a.results.insert("1".into(), "prior".into());
        a.prior = "avvio".into();
        a.clear_scan();
        assert!(a.prior.is_empty() && a.results.is_empty() && a.question.is_none());
        a.check(1);
        assert!(a.work.is_none());
    }

    #[test]
    fn screen_patterns_are_manual_local_and_return_to_the_same_report() {
        let mut a = pending();
        assert!(a.event(Event::Key('v')).is_none());
        a.open(Page::Hardware);
        a.hardware.push("RAM · prova".into());
        let step = |a: &mut App, key, page| {
            let next = a.event(key).expect("manual navigation");
            assert!(next == Action::Open(page));
            assert!(a.act(next).is_none());
            assert!(a.page == page && a.work.is_none() && a.ssd.is_none());
        };
        step(&mut a, Event::Key('V'), Page::Screen(0));
        for n in 1..=7 {
            step(&mut a, Event::Enter, Page::Screen(n));
            for key in [Event::Left, Event::Right, Event::Scroll(1), Event::Key('s')] {
                assert!(a.event(key).is_none());
            }
        }
        step(&mut a, Event::Key(' '), Page::Screen(0));
        step(&mut a, Event::Key('3'), Page::Screen(3));
        step(&mut a, Event::Click(400, 200), Page::Screen(0));
        step(&mut a, Event::Key('7'), Page::Screen(7));
        step(&mut a, Event::Key('0'), Page::Screen(0));
        step(&mut a, Event::Key(' '), Page::Screen(1));
        step(&mut a, Event::Escape, Page::Hardware);
        assert!(a.hardware == ["RAM · prova"] && a.question.is_none());
    }

    #[test]
    fn hardware_report_is_local_and_navigable_without_launching_disk_reads() {
        let mut a = pending();
        assert!(a.event(Event::F(6)) == Some(Action::TestHardware));
        a.open(Page::Hardware);
        assert!(a.question.is_none());
        a.start("fixture", SCAN_LIMIT, || {
            Update::Hardware(vec!["RAM · test".into()])
        });
        assert!(a.event(Event::Key('s')).is_none());
        let deadline = Instant::now() + Duration::from_secs(2);
        while !a.complete() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(a.work.is_none() && a.hardware == ["RAM · test"] && a.reply.is_none());
        assert!(a.event(Event::Key('r')) == Some(Action::TestHardware));
        let next = a.event(Event::Key('s')).expect("ssd list");
        a.act(next);
        assert!(a.page == Page::SsdChoice && a.work.is_none());
        assert!(a.event(Event::Enter).is_none());
        assert!(a.event(Event::Key('1')).is_none());
        a.targets.push((Rect(10, 10, 40, 40), Action::TestSsd(1)));
        assert!(a.event(Event::Key('1')).is_none());
        assert!(a.event(Event::Key('2')) == Some(Action::TestSsd(1)));
        assert!(a.event(Event::Click(20, 20)) == Some(Action::TestSsd(1)));
        a.event(Event::Tab);
        assert!(a.event(Event::Enter) == Some(Action::TestSsd(1)));
        a.act(Action::TestSsd(1));
        assert!(a.work.is_none() && a.error);
        a.open(Page::SsdResult);
        assert!(a.event(Event::Escape) == Some(Action::Open(Page::SsdChoice)));
        a.open(Page::SsdChoice);
        assert!(a.event(Event::Escape) == Some(Action::Open(Page::Hardware)));
        a.ssd = Some((1, vec!["Risultato precedente".into()]));
        a.clear_scan();
        assert!(a.hardware.is_empty() && a.ssd.is_none());
    }
}
