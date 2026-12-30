//! Explicit, cancellable diagnostics. The assistant has no path to start these.
use super::{App, Page, Update, gpu, ram};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Probe {
    Ram,
    Gpu,
    Wifi,
}

impl Probe {
    pub(super) fn id(self) -> &'static str {
        match self {
            Self::Ram => "RAM",
            Self::Gpu => "GPU",
            Self::Wifi => "WIFI",
        }
    }
    pub(super) fn default_level(self) -> u8 {
        match self {
            Self::Ram => 2,
            Self::Gpu | Self::Wifi => 0,
        }
    }
}

#[derive(Default)]
struct Status {
    cancel: AtomicBool,
    progress: Mutex<(u8, &'static str)>,
}

#[derive(Default)]
pub(super) struct State {
    pub(super) lines: Vec<String>,
    status: Arc<Status>,
}

impl State {
    pub(super) fn cancel(&self) {
        self.status.cancel.store(true, Ordering::Release);
    }

    pub(super) fn progress(&self) -> (u8, &'static str) {
        let (percent, phase) = self
            .status
            .progress
            .try_lock()
            .map(|p| *p)
            .unwrap_or_default();
        let phase = if self.status.cancel.load(Ordering::Acquire) {
            "Interruzione in corso. Attendi il rilascio delle risorse."
        } else if phase.is_empty() {
            "Controllo dei requisiti"
        } else {
            phase
        };
        (percent, phase)
    }
}

impl App {
    pub(super) fn testing(&self) -> bool {
        self.work.is_some() && matches!(self.page, Page::Extended(_))
    }

    pub(super) fn begin_test(&mut self, level: u8) {
        let Page::Extended(kind) = self.page else {
            return;
        };
        if self.work.is_some()
            || !self.extended.lines.is_empty()
            || !matches!(
                (kind, level),
                (Probe::Ram, 1..=3) | (Probe::Gpu | Probe::Wifi, 0)
            )
        {
            return;
        }
        if self.stuck.as_ref().is_some_and(|t| !t.is_finished()) {
            self.warn("Attendi la fine del controllo precedente prima di riprovare.");
            return;
        }
        let status = self.extended.status.clone();
        let disks = self.snapshot.as_ref().map(|s| s.disks.clone());
        let (label, timeout) = match kind {
            Probe::Ram => ("Prova RAM", 490),
            Probe::Gpu => ("Prova GPU", 150),
            Probe::Wifi => ("Misura Wi-Fi", 33),
        };
        self.start(label, Duration::from_secs(timeout), move || {
            crate::mark(&format!("KERNAID_GUI_{}_STARTED", kind.id()));
            let progress = |percent: u8, phase: &'static str| {
                if let Ok(mut p) = status.progress.lock() {
                    *p = (percent.min(100), phase);
                }
            };
            let lines = match kind {
                Probe::Ram => ram::test(level, &status.cancel, progress),
                Probe::Wifi => {
                    progress(0, "Verifico la radio e ascolto il segnale");
                    crate::bench_hw::passive_wifi(&status.cancel)
                }
                Probe::Gpu => {
                    if gpu::render_node_present() && !status.cancel.load(Ordering::Acquire) {
                        progress(0, "Verifica degli strumenti GPU sulla chiavetta");
                        let ready = disks
                            .as_ref()
                            .ok_or_else(|| {
                                "Inventario assente. Premi F2 e R prima di riprovare.".to_owned()
                            })
                            .and_then(|devices| crate::offline::prepare_gpu(devices.as_slice()));
                        if let Err(reason) = ready {
                            crate::mark("KERNAID_GPU_TEST state=unsupported");
                            return Update::Tested(vec!["Prova GPU non avviata".into(), reason]);
                        }
                    }
                    gpu::test(&status.cancel, progress)
                }
            };
            Update::Tested(lines)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Action, Event};
    use super::*;

    #[test]
    fn hardware_shortcuts_open_the_guide_without_starting_a_test() {
        let mut a = App::new();
        a.open(Page::Assistant);
        assert!(a.event(Event::Key('m')).is_none());
        assert!(a.event(Event::Key('g')).is_none());
        assert_eq!(a.draft, "mg");
        for (k, kind, level) in [
            ('m', Probe::Ram, 2),
            ('G', Probe::Gpu, 0),
            ('w', Probe::Wifi, 0),
        ] {
            a.open(Page::Hardware);
            let page = Page::Extended(kind);
            assert!(a.event(Event::Key(k)) == Some(Action::Open(page)));
            a.act(Action::Open(page));
            assert!(a.work.is_none());
            assert!(a.event(Event::Enter) == Some(Action::BeginTest(level)));
            for n in 1..=3 {
                assert!(
                    a.event(Event::Key(char::from(b'0' + n)))
                        == (kind == Probe::Ram).then_some(Action::BeginTest(n))
                );
            }
            a.begin_test(4);
            assert!(a.work.is_none());
            a.extended.lines.push("Risultato".into());
            assert!(a.event(Event::Enter).is_none());
            assert!(a.event(Event::Key('1')).is_none());
            assert!(a.event(Event::Key('r')) == Some(Action::Open(page)));
            assert!(a.event(Event::Escape) == Some(Action::Open(Page::Hardware)));
        }
    }

    #[test]
    fn worker_is_exclusive_and_escape_cancels_only_the_current_run() {
        let mut a = App::new();
        let page = Page::Extended(Probe::Ram);
        a.open(page);
        a.start("Test", Duration::from_secs(2), || {
            Update::Tested(vec!["Esito".into()])
        });
        assert!(a.testing());
        assert!(a.event(Event::F(10)).is_none());
        assert!(a.event(Event::F(6)).is_none());
        assert!(a.act(Action::Console).is_none());
        assert!(a.event(Event::Escape) == Some(Action::CancelTest));
        a.act(Action::CancelTest);
        assert!(a.extended.status.cancel.load(Ordering::Acquire));
        let work = a.work.take().expect("worker");
        assert!(work.thread.join().is_ok());
        a.open(page);
        assert!(!a.extended.status.cancel.load(Ordering::Acquire));
    }
}
