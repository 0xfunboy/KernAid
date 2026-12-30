//! Local Wi-Fi page, reachable independently of the read-only radio test.
use super::super::wlan::Control;
use super::*;

fn field(c: &mut Canvas, app: &mut App, r: Rect, password: bool) {
    let Rect(x, y, w, h) = r;
    let control = if password {
        Control::Password
    } else {
        Control::Name
    };
    let hot = target(c, app, r, Action::Wifi(control));
    let focused = app.wlan.entering_password == password;
    let (label, hint) = if password {
        ("Password", "8–63 caratteri ASCII")
    } else {
        ("Nome della rete (SSID)", "Maiuscole e spazi contano")
    };
    c.text(x, y - 22, 14, true, if focused { TEAL } else { INK }, label);
    let hint_w = c.measure(hint, 13, false);
    c.text(x + w - hint_w, y - 22, 13, false, MUTED, hint);
    c.rect(r, 8, if focused || hot { TEAL } else { EDGE });
    c.rect(
        r.inset(if focused { 2 } else { 1 }),
        7,
        if focused { WHITE } else { BG },
    );
    let cursor = if password {
        let n = app.wlan.password_len() as i32;
        for i in 0..n {
            c.dot(x + 16 + 8 * i, y + h / 2, 3, INK);
        }
        x + 13 + n * 8
    } else {
        let ssid = app.wlan.name();
        let size = if c.measure(ssid, 16, false) <= w - 30 {
            16
        } else {
            14
        };
        c.text(x + 12, y + (h - size) / 2, size, false, INK, ssid);
        x + 13 + c.measure(ssid, size, false)
    };
    if focused {
        c.rect(Rect(cursor, y + 11, 2, h - 22), 1, TEAL);
    }
}

pub(super) fn draw(c: &mut Canvas, app: &mut App, Rect(x, y, w, _): Rect) {
    let left = x + 24;
    let right = x + w - 24;
    let busy = app.wlan_busy();
    let status = busy || app.wlan.session;
    panel(c, Rect(x, y, w, if status { 244 } else { 410 }));
    icon(c, left, y + 23, Icon::Net, TEAL);
    let heading = if busy {
        if app.wlan.cancelling() {
            "Annullamento in corso"
        } else if app.wlan.connecting {
            "Connessione in corso"
        } else {
            "Disconnessione in corso"
        }
    } else if app.wlan.session {
        if app.wlan_ready() {
            "Wi-Fi connesso"
        } else {
            "Wi-Fi senza indirizzo confermato"
        }
    } else {
        "Collegati a una rete protetta"
    };
    c.text(left + 32, y + 23, 19, true, INK, heading);
    if status {
        let (info, next) = if busy {
            if app.wlan.connecting && !app.wlan.cancelling() {
                (
                    "Verifico la scheda, la password e l’assegnazione dell’indirizzo.",
                    "Puoi annullare la connessione con Esc.",
                )
            } else {
                (
                    "Sto chiudendo la sessione Wi-Fi.",
                    "Attendi il rilascio della scheda di rete.",
                )
            }
        } else if app.wlan_ready() {
            (
                "Indirizzo assegnato. La connessione a GemRouter si verifica all’invio.",
                "Puoi uscire con Esc senza disconnetterti.",
            )
        } else {
            (
                "Non posso confermare il collegamento. Verifica segnale e DHCP.",
                "Per riprovare, disconnettiti e inserisci di nuovo i dati.",
            )
        };
        c.text(left, y + 70, 14, false, INK, info);
        c.text(left, y + 102, 14, false, MUTED, next);
        c.rect(Rect(left, y + 148, w - 48, 1), 0, EDGE);
        if !busy {
            button(
                c,
                app,
                Rect(left, y + 176, 172, 42),
                Action::Wifi(Control::Disconnect),
                "Disconnetti   D",
                false,
            );
            button(
                c,
                app,
                Rect(right - 202, y + 176, 202, 42),
                Action::Open(Page::Assistant),
                "Assistente AI   F3",
                true,
            );
        } else if app.wlan.connecting && !app.wlan.cancelling() {
            button(
                c,
                app,
                Rect(left, y + 176, 172, 42),
                Action::Wifi(Control::Cancel),
                "Annulla   Esc",
                false,
            );
        }
        return;
    }
    c.text(
        left,
        y + 57,
        14,
        false,
        MUTED,
        "WPA2 o WPA3 Personal · I dati restano in RAM, fuori dalla chat.",
    );
    field(c, app, Rect(left, y + 116, w - 48, 46), false);
    field(c, app, Rect(left, y + 204, w - 48, 46), true);
    c.text(
        left,
        y + 267,
        13,
        false,
        MUTED,
        "Tastiera italiana · AltGr + ò per @, AltGr + à per #. Oppure fai clic su un simbolo.",
    );
    let symbols = "@#[]{}~`\\|<>^";
    let step = ((w - 44) / symbols.len() as i32).min(48);
    for (i, ch) in symbols.chars().enumerate() {
        button(
            c,
            app,
            Rect(left + step * i as i32, y + 292, step - 4, 33),
            Action::Wifi(Control::Symbol(ch)),
            &ch.to_string(),
            false,
        );
    }
    button(
        c,
        app,
        Rect(left, y + 348, 148, 40),
        Action::Open(Page::Drivers),
        "Annulla   Esc",
        false,
    );
    button(
        c,
        app,
        Rect(right - 172, y + 348, 172, 40),
        Action::Wifi(Control::Connect),
        "Connetti",
        true,
    );
}
