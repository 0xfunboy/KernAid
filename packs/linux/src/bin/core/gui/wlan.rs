//! Dedicated local editor. Neither field is a chat draft, a report nor a preference.
use super::{Action, App, Event, Page, Update, mark, network};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Control {
    Name,
    Password,
    Symbol(char),
    Connect,
    Cancel,
    Disconnect,
}

// One allocation per field, including when moving it to the worker. An
// expanding String would leave old password prefixes in freed allocations.
struct Field<const N: usize> {
    bytes: Box<[u8; N]>,
    len: usize,
}

impl<const N: usize> Default for Field<N> {
    fn default() -> Self {
        Self {
            bytes: Box::new([0; N]),
            len: 0,
        }
    }
}

impl<const N: usize> Field<N> {
    fn text(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).unwrap_or_default()
    }

    fn push(&mut self, c: char) -> bool {
        if c.is_control() || self.len + c.len_utf8() > N {
            return false;
        }
        self.len += c.encode_utf8(&mut self.bytes[self.len..]).len();
        true
    }

    fn pop(&mut self) {
        if let Some(c) = self.text().chars().next_back() {
            let start = self.len - c.len_utf8();
            self.bytes[start..self.len].fill(0);
            self.len = start;
        }
    }
}

impl<const N: usize> Drop for Field<N> {
    fn drop(&mut self) {
        self.bytes.fill(0);
        std::hint::black_box(&self.bytes[..]);
    }
}

#[derive(Default)]
pub(super) struct State {
    name: Field<32>,
    password: Field<63>,
    invalid: bool,
    pub(super) entering_password: bool,
    pub(super) session: bool,
    pub(super) connecting: bool,
    cancel: Arc<AtomicBool>,
}

impl State {
    pub(super) fn name(&self) -> &str {
        self.name.text()
    }
    pub(super) fn password_len(&self) -> usize {
        self.password.len
    }

    pub(super) fn cancel(&self) {
        if self.connecting {
            self.cancel.store(true, Ordering::Release);
        }
    }

    pub(super) fn cancelling(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    pub(super) fn report(&self, ready: bool, error: bool) {
        mark(if error {
            "KERNAID_GUI_WLAN_ERROR"
        } else if self.session && ready {
            "KERNAID_GUI_WLAN_CONNECTED"
        } else if self.session {
            "KERNAID_GUI_WLAN_PENDING"
        } else if self.entering_password {
            "KERNAID_GUI_WLAN_PASSWORD"
        } else {
            "KERNAID_GUI_WLAN_FORM"
        });
    }
}

impl App {
    pub(super) fn wlan_busy(&self) -> bool {
        self.page == Page::Wlan && self.work.is_some()
    }

    pub(super) fn wlan_ready(&self) -> bool {
        self.net_kind == "Wi-Fi" && self.net.0 == "ready"
    }

    pub(super) fn wlan_key(&mut self, event: Event) -> Option<Action> {
        use Control::*;
        // Never feed typed characters through the global shortcuts or chat path.
        match event {
            Event::Escape => Some(Action::Open(Page::Drivers)),
            Event::Key('d' | 'D') if self.wlan.session => Some(Action::Wifi(Disconnect)),
            Event::Enter if self.wlan.session => Some(Action::Open(Page::Assistant)),
            _ if self.wlan.session => None,
            Event::Up => Some(Action::Wifi(Name)),
            Event::Tab if self.wlan.entering_password => Some(Action::Wifi(Name)),
            Event::Enter if self.wlan.entering_password => Some(Action::Wifi(Connect)),
            Event::Tab | Event::Down | Event::Enter => Some(Action::Wifi(Password)),
            Event::Backspace => {
                if self.wlan.invalid {
                    self.wlan.invalid = false;
                } else if self.wlan.entering_password {
                    self.wlan.password.pop();
                } else {
                    self.wlan.name.pop();
                }
                self.notice.clear();
                self.error = false;
                None
            }
            Event::Key(c) => {
                self.wlan_type(c);
                None
            }
            _ => None,
        }
    }

    fn wlan_type(&mut self, c: char) {
        if self.wlan.invalid {
            return;
        }
        self.error = false;
        self.notice.clear();
        if self.wlan.entering_password {
            if !c.is_ascii() || !self.wlan.password.push(c) {
                self.wlan.invalid = true;
                self.warn("Solo ASCII, massimo 63 caratteri. Premi Backspace per continuare.");
            }
        } else if !self.wlan.name.push(c) {
            self.wlan.invalid = true;
            self.warn("Nome non valido o oltre 32 byte. Premi Backspace per continuare.");
        }
    }

    pub(super) fn wlan_act(&mut self, control: Control) {
        use Control::*;
        if self.wlan.invalid {
            return;
        }
        if matches!(control, Connect | Disconnect)
            && self.stuck.as_ref().is_some_and(|job| !job.is_finished())
        {
            self.warn("Operazione precedente ancora in corso. Riprova tra poco.");
            return;
        }
        if self.wlan.session {
            if control == Disconnect {
                self.start("Disconnessione Wi-Fi", Duration::from_secs(15), || {
                    Update::Wifi(false, crate::wifi::disconnect())
                });
            }
            return;
        }
        self.notice.clear();
        self.error = false;
        match control {
            Name => self.wlan.entering_password = false,
            Password => self.wlan.entering_password = true,
            Symbol(c) => self.wlan_type(c),
            Connect if self.wlan.name().is_empty() => {
                self.wlan.entering_password = false;
                self.warn("Inserisci il nome esatto della rete Wi-Fi.");
            }
            Connect if self.wlan.password_len() < 8 => {
                self.wlan.entering_password = true;
                self.warn("La password richiede almeno 8 caratteri ASCII.");
            }
            Connect => {
                let fields = std::mem::take(&mut self.wlan);
                self.wlan.connecting = true;
                let cancel = Arc::clone(&self.wlan.cancel);
                let disks = self
                    .snapshot
                    .as_ref()
                    .map(|s| Arc::clone(&s.disks))
                    .unwrap_or_default();
                self.start("Connessione Wi-Fi", Duration::from_secs(95), move || {
                    mark("KERNAID_GUI_WLAN_START");
                    let result = crate::wifi::connect(
                        &disks,
                        fields.name(),
                        fields.password.text(),
                        &cancel,
                    );
                    drop(fields);
                    if result.is_ok() && cancel.load(Ordering::Acquire) {
                        let _ = crate::wifi::disconnect();
                        return Update::Wifi(true, Err("Connessione annullata.".into()));
                    }
                    Update::Wifi(true, result)
                });
            }
            Cancel | Disconnect => {}
        }
    }

    pub(super) fn wlan_finished(&mut self, join: bool, result: Result<(), String>) {
        let cancelled = self.wlan.cancelling();
        self.open(Page::Wlan);
        self.net = network::current();
        self.net_kind = network::kind();
        match result {
            Err(message) => self.warn(&message),
            Ok(()) if join && cancelled && self.wlan.session => self.wlan_act(Control::Disconnect),
            Ok(()) if join && !self.wlan.session => {
                self.warn("Collegamento terminato. Controlla la rete.")
            }
            Ok(()) if join => {}
            Ok(()) if self.wlan.session => self.warn("Disconnessione non confermata. Riprova."),
            Ok(()) => {
                mark("KERNAID_GUI_WLAN_DISCONNECTED");
                self.notice = "Wi-Fi disconnesso. Puoi scegliere un’altra rete.".into();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::Probe;

    fn press(app: &mut App, event: Event) {
        if let Some(action) = app.event(event) {
            assert!(app.act(action).is_none());
        }
    }

    fn editor() -> App {
        let mut app = App::new();
        press(&mut app, Event::F(4));
        press(&mut app, Event::Key('W'));
        assert!(app.page == Page::Wlan);
        app
    }

    #[test]
    fn local_credentials_are_not_shortcuts_or_chat_and_leave_no_draft() {
        let mut app = editor();
        app.draft = "Windows non si avvia".into();
        let network = " dCw é ";
        for c in network.chars() {
            press(&mut app, Event::Key(c));
        }
        press(&mut app, Event::Enter);
        assert!(app.wlan.entering_password);
        for c in "dCwS! ".chars() {
            press(&mut app, Event::Key(c));
        }
        app.act(Action::Wifi(Control::Symbol('#')));
        assert_eq!(app.wlan.password_len(), 7);
        press(&mut app, Event::Enter);
        assert!(app.error && app.work.is_none());
        press(&mut app, Event::Tab);
        assert_eq!(app.wlan.name(), network);
        press(&mut app, Event::Backspace);
        press(&mut app, Event::Backspace);
        assert_eq!(app.wlan.name(), " dCw ");
        press(&mut app, Event::F(3));
        assert!(app.page == Page::Assistant && app.question.is_none());
        assert_eq!(app.draft, "Windows non si avvia");
        assert!(app.prior.is_empty() && app.key.is_empty() && app.notice.is_empty());
        assert!(app.wlan.name().is_empty() && app.wlan.password_len() == 0);
    }

    #[test]
    fn input_is_never_silently_truncated_or_sent_after_rejection() {
        let mut app = editor();
        for _ in 0..16 {
            press(&mut app, Event::Key('è'));
        }
        assert_eq!(app.wlan.name().len(), 32);
        press(&mut app, Event::Key('x'));
        press(&mut app, Event::Enter);
        assert!(app.error && !app.wlan.entering_password);
        press(&mut app, Event::Backspace);
        press(&mut app, Event::Tab);
        press(&mut app, Event::Key('é'));
        assert!(app.error && app.wlan.password_len() == 0);
        press(&mut app, Event::Backspace);
        for _ in 0..64 {
            press(&mut app, Event::Key('@'));
        }
        assert_eq!(app.wlan.password_len(), 63);
        press(&mut app, Event::Enter);
        assert!(app.error && app.work.is_none());
        press(&mut app, Event::Escape);
        assert!(
            app.page == Page::Drivers && app.wlan.name().is_empty() && app.wlan.password_len() == 0
        );
    }

    #[test]
    fn emergency_mode_does_not_prompt_for_wifi_credentials() {
        let mut app = App::new();
        app.net = ("disabled", "Rete disattivata");
        press(&mut app, Event::F(4));
        press(&mut app, Event::Key('w'));
        assert!(app.page == Page::Drivers && app.error && app.work.is_none());
    }

    #[test]
    fn passive_test_is_distinct_from_join_and_ethernet_dhcp_does_not_confirm_wifi() {
        let mut app = editor();
        app.open(Page::Hardware);
        assert!(app.event(Event::Key('w')) == Some(Action::Open(Page::Extended(Probe::Wifi))));
        app.open(Page::Wlan);
        app.wlan.session = true;
        app.net = ("ready", "DHCP attivo");
        app.net_kind = "Ethernet";
        assert!(!app.wlan_ready());
        app.net_kind = "Wi-Fi";
        assert!(app.wlan_ready());
        app.net = ("no-lease", "DHCP non riuscito");
        assert!(!app.wlan_ready());
        assert!(app.event(Event::Key('d')) == Some(Action::Wifi(Control::Disconnect)));
    }

    #[test]
    fn cancellation_blocks_navigation_and_removes_credentials() {
        let mut app = editor();
        app.wlan.connecting = true;
        app.start("Test", Duration::from_secs(2), || {
            Update::Wifi(true, Err("Annullato".into()))
        });
        assert!(app.wlan_busy());
        assert!(app.event(Event::F(10)).is_none());
        assert!(app.event(Event::F(3)).is_none());
        press(&mut app, Event::Escape);
        assert!(app.wlan.cancelling());
        while !app.complete() {
            std::thread::yield_now();
        }
        assert!(app.error && app.page == Page::Wlan && !app.wlan_busy());
        assert!(app.wlan.name().is_empty() && app.wlan.password_len() == 0);
    }
}
