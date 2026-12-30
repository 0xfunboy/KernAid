//! Local report and explicit disk selection. No report text is a command.
use super::{
    Action, App, BG, Canvas, EDGE, INK, Icon, MUTED, Page, Probe, Rect, StorageHealthState, TEAL,
    WARN, arrows, button, capacity, icon, mix, panel, target,
};

// Shared by the clickable previews and the unobstructed full-screen display.
// No timer, animation, GPU submission, modesetting or automatic verdict.
pub(super) fn pattern(c: &mut Canvas, r: Rect, index: u8) {
    let Rect(x, y, w, h) = r;
    match index {
        1 => {
            c.rect(r, 0, 0xffffff);
            c.rect(r.inset(2), 0, 0x121212);
            let step = (h / 10).max(10);
            let (cx, cy) = (w / 2, h / 2);
            for dx in (cx % step..w).step_by(step as usize) {
                c.rect(Rect(x + dx, y, 1, h), 0, 0xffffff);
            }
            for dy in (cy % step..h).step_by(step as usize) {
                c.rect(Rect(x, y + dy, w, 1), 0, 0xffffff);
            }
        }
        2 => {
            // Each ramp contains all 256 levels at full framebuffer width.
            for (row, color) in [(0, 0xffffff), (1, 0xff0000), (2, 0x00ff00), (3, 0x0000ff)] {
                let top = row * h / 4;
                let height = (row + 1) * h / 4 - top;
                for i in 0..256 {
                    let left = i * w / 256;
                    let width = (i + 1) * w / 256 - left;
                    c.rect(
                        Rect(x + left, y + top, width, height),
                        0,
                        mix(0, color, i as u32),
                    );
                }
            }
        }
        3 => c.rect(r, 0, 0xff0000),
        4 => c.rect(r, 0, 0x00ff00),
        5 => c.rect(r, 0, 0x0000ff),
        6 => c.rect(r, 0, 0xffffff),
        _ => c.rect(r, 0, 0),
    }
}

pub(super) fn screen(c: &mut Canvas, app: &mut App, area: Rect) {
    let Rect(x, y, w, h) = area;
    panel(c, area);
    let title = format!("Controllo visivo   ·   {} × {} px", c.width, c.height);
    c.text(x + 20, y + 20, 18, true, INK, &title);
    c.text(
        x + 20,
        y + 54,
        14,
        false,
        MUTED,
        "Scegli una figura. Cerca bordi tagliati, bande o punti fissi.",
    );
    c.text(
        x + 20,
        y + 77,
        14,
        false,
        MUTED,
        "L’esito spetta a te. La prova non misura il 3D o la memoria video.",
    );
    let slot = (h - 226) / 2;
    let names = [
        "Griglia",
        "Gradienti",
        "Rosso",
        "Verde",
        "Blu",
        "Bianco",
        "Nero",
    ];
    for (i, label) in names.into_iter().enumerate() {
        let index = i as u8 + 1;
        let (row, col, columns) = if i < 2 {
            (0, i as i32, 2)
        } else {
            (1, i as i32 - 2, 5)
        };
        let width = (w - 40 - 8 * (columns - 1)) / columns;
        let left = x + 20 + col * (width + 8);
        let top = y + 110 + row * slot;
        let rect = Rect(left, top, width, slot - 10);
        let hot = target(c, app, rect, Action::Open(Page::Screen(index)));
        c.rect(rect, 8, if hot { TEAL } else { EDGE });
        c.rect(rect.inset(2), 6, BG);
        let preview = Rect(left + 7, top + 7, width - 14, slot - 48);
        c.rect(preview, 0, EDGE);
        pattern(c, preview.inset(1), index);
        let text = format!("{index}   {label}");
        let pad = (width - c.measure(&text, 13, true)) / 2;
        c.text(left + pad, top + slot - 32, 13, true, INK, &text);
    }
    c.text(
        x + 20,
        y + h - 104,
        14,
        true,
        TEAL,
        "Invio o Spazio   Avanti      ·      Clic o 0   Istruzioni      ·      Esc   Esci",
    );
    c.rect(Rect(x + 20, y + h - 64, w - 40, 1), 0, EDGE);
    button(
        c,
        app,
        Rect(x + 18, y + h - 50, 166, 36),
        Action::Open(Page::Hardware),
        "Hardware   Esc",
        false,
    );
    button(
        c,
        app,
        Rect(x + w - 202, y + h - 50, 184, 36),
        Action::Open(Page::Screen(1)),
        "Inizia   Invio",
        true,
    );
}

pub(super) fn extended(c: &mut Canvas, app: &mut App, area: Rect, kind: Probe) {
    if !app.extended.lines.is_empty() {
        report(c, app, area);
        return;
    }
    let Rect(x, y, w, h) = area;
    let ram = kind == Probe::Ram;
    let (title, method, scope) = if ram {
        (
            "Verifica la memoria libera",
            "12 cicli di scrittura e confronto. Durata massima 8 minuti. KernAid riserva almeno 384 MiB alla partenza e si ferma se la memoria scarseggia.",
            "La prova esclude le pagine occupate da Linux. Un esito positivo riguarda solo il campione scelto.",
        )
    } else if kind == Probe::Wifi {
        (
            "Misura il segnale Wi-Fi senza collegarti",
            "Serve una sola scheda Wi-Fi inattiva. KernAid attiva la radio per misurare il segnale più forte. L’ascolto può durare fino a 20 secondi.",
            "La prova non richiede password. I nomi e gli indirizzi delle reti non vengono salvati. Al termine verifica lo stato della radio.",
        )
    } else {
        (
            "Verifica il calcolo e la memoria video (VRAM)",
            "KernAid usa Vulkan per elaborare dati sulla GPU e controllare il risultato. Lascia collegata la chiavetta con gli strumenti.",
            "La prova copre solo un campione. Una GPU integrata può usare la RAM del PC. Una prova dello schermo è disponibile a parte con F6 e V.",
        )
    };
    panel(c, area);
    c.text(x + 20, y + 20, 17, true, INK, title);
    c.rect(Rect(x + 20, y + 54, w - 40, 1), 0, EDGE);
    let mut top = y + 72;
    for (text, color) in [(method, INK), (scope, MUTED)] {
        for line in c.wrap(text, 14, w - 40) {
            c.text(x + 20, top, 14, false, color, &line);
            top += 21;
        }
        top += 10;
    }
    let footer = y + h - 64;
    c.rect(Rect(x + 20, footer, w - 40, 1), 0, EDGE);
    if app.testing() {
        let (percent, phase) = app.extended.progress();
        let top = (top + 20).max(y + h / 2);
        c.text(x + 20, top, 16, true, TEAL, &format!("{percent}%"));
        let label = c.fit(phase, 14, false, w - 100);
        c.text(x + 78, top, 14, false, INK, &label);
        c.rect(Rect(x + 20, top + 34, w - 40, 12), 6, EDGE);
        if percent > 0 {
            c.rect(
                Rect(x + 20, top + 34, (w - 40) * i32::from(percent) / 100, 12),
                6,
                TEAL,
            );
        }
        button(
            c,
            app,
            Rect(x + w - 208, footer + 14, 190, 36),
            Action::CancelTest,
            "Interrompi   Esc",
            true,
        );
        return;
    }
    if ram {
        let top = ((y + h - 158 + top) / 2).max(top).min(footer - 150);
        for (i, label) in [
            "1     Ridotta   ·   64 MiB",
            "2     Standard   ·   fino al 50% della RAM libera, massimo 4 GiB",
            "3     Estesa   ·   fino al 75% della RAM libera, massimo 16 GiB",
        ]
        .iter()
        .enumerate()
        {
            let level = i as u8 + 1;
            button(
                c,
                app,
                Rect(x + 20, top + i as i32 * 50, w - 40, 40),
                Action::BeginTest(level),
                label,
                level == kind.default_level(),
            );
        }
    } else {
        button(
            c,
            app,
            Rect(x + w - 260, footer + 14, 242, 36),
            Action::BeginTest(kind.default_level()),
            if kind == Probe::Wifi {
                "Misura segnale   Invio"
            } else {
                "Avvia prova GPU   Invio"
            },
            true,
        );
    }
    button(
        c,
        app,
        Rect(x + 18, footer + 14, 165, 36),
        Action::Open(Page::Hardware),
        "Hardware   Esc",
        false,
    );
}

pub(super) fn report(c: &mut Canvas, app: &mut App, area: Rect) {
    let Rect(x, y, w, h) = area;
    panel(c, area);
    let ssd = app.page == Page::SsdResult;
    let tested = matches!(app.page, Page::Extended(_));
    let (title, lines): (String, &[String]) = if tested {
        let Some((title, data)) = app.extended.lines.split_first() else {
            return;
        };
        (title.clone(), data)
    } else if let Some((index, data)) = app.ssd.as_ref().filter(|_| ssd) {
        let name = app
            .snapshot
            .as_ref()
            .and_then(|s| s.disks.get(*index))
            .map_or("n.d.", |d| d.name.as_str());
        (format!("Campionamento · {name}"), data)
    } else {
        ("Prove rapide · solo su questo PC".into(), &app.hardware)
    };
    let title = c.fit(&title, 17, true, w - 192);
    c.text(x + 20, y + 20, 17, true, INK, &title);
    c.rect(Rect(x + 20, y + 54, w - 40, 1), 0, EDGE);
    let font = if w < 700 { 13 } else { 14 };
    let step = if h < 510 { 21 } else { 25 };
    let indent = if w < 700 { 108 } else { 128 };
    let mut rows = Vec::new();
    for line in lines {
        let (tag, text) = line
            .split_once(" · ")
            .filter(|(name, _)| c.measure(name, font, true) < indent - 8)
            .unwrap_or(("", line.as_str()));
        let pad = if tag.is_empty() { 0 } else { indent };
        for (i, body) in c.wrap(text, font, w - 44 - pad).into_iter().enumerate() {
            rows.push((if i == 0 { tag } else { "" }, pad, body));
        }
    }
    if rows.is_empty() {
        c.text(
            x + 20,
            y + 79,
            14,
            false,
            MUTED,
            if app.work.is_some() {
                "Controllo CPU, RAM, video, sensori, rete e firmware…"
            } else {
                "Dati assenti. Ripeti la prova con F6."
            },
        );
    }
    let visible = ((h - 136) / step).max(1) as usize;
    app.limit = rows.len().saturating_sub(visible);
    app.offset = app.offset.min(app.limit);
    for (i, (tag, pad, body)) in rows.iter().skip(app.offset).take(visible).enumerate() {
        let top = y + 65 + i as i32 * step;
        if (i + app.offset).is_multiple_of(2) {
            c.rect(Rect(x + 9, top, w - 18, step), 4, BG);
        }
        c.text(x + 20, top + (step - font) / 2, font, true, TEAL, tag);
        c.text(
            x + 20 + *pad,
            top + (step - font) / 2,
            font,
            false,
            INK,
            body,
        );
    }
    if app.limit > 0 {
        arrows(c, app, x + w - 20, y + 13, visible as i32);
    }
    c.rect(Rect(x + 20, y + h - 64, w - 40, 1), 0, EDGE);
    if !ssd && !tested {
        let step = (w - 28) / 6;
        for (i, (action, label)) in [
            (Action::TestHardware, "Ripeti   R"),
            (Action::Open(Page::Extended(Probe::Ram)), "RAM   M"),
            (Action::Open(Page::Extended(Probe::Gpu)), "GPU   G"),
            (Action::Open(Page::Extended(Probe::Wifi)), "Wi-Fi   W"),
            (
                Action::Open(Page::Screen(0)),
                if w < 700 { "Video V" } else { "Schermo   V" },
            ),
            (Action::Open(Page::SsdChoice), "SSD   S"),
        ]
        .into_iter()
        .enumerate()
        {
            button(
                c,
                app,
                Rect(x + 18 + i as i32 * step, y + h - 50, step - 8, 36),
                action,
                label,
                matches!(action, Action::Open(Page::Extended(_))),
            );
        }
        return;
    }
    let (action, label) = if ssd {
        (Action::Open(Page::SsdChoice), "Cambia disco   S")
    } else {
        (Action::Open(app.page), "Nuova prova   R")
    };
    button(
        c,
        app,
        Rect(x + 18, y + h - 50, 174, 36),
        Action::Open(Page::Hardware),
        "Risultati hardware",
        false,
    );
    button(
        c,
        app,
        Rect(x + w - 194, y + h - 50, 176, 36),
        action,
        label,
        true,
    );
}

pub(super) fn choices(c: &mut Canvas, app: &mut App, area: Rect) {
    let Rect(x, y, w, h) = area;
    panel(c, area);
    c.text(x + 20, y + 20, 18, true, INK, "Scegli un disco fisico");
    c.text(
        x + 20,
        y + 56,
        13,
        false,
        MUTED,
        "Solo SSD fissi, liberi, protetti e con SMART verificato. Nessuna scrittura.",
    );
    c.text(
        x + 20,
        y + 78,
        13,
        false,
        MUTED,
        "64 letture distribuite da 64 KiB. Non è una scansione completa.",
    );
    let items = app
        .snapshot
        .as_ref()
        .map(|s| {
            s.disks
                .iter()
                .enumerate()
                .map(|(i, d)| {
                    let state = s
                        .health
                        .disks
                        .get(i)
                        .filter(|v| {
                            s.disks.len() == s.health.disks.len()
                                && v.disk_ref == format!("disk-{}", i + 1)
                        })
                        .map(|v| v.state);
                    let (smart, color) = match state {
                        Some(StorageHealthState::Healthy) => ("SMART OK", TEAL),
                        Some(StorageHealthState::Degraded | StorageHealthState::Failing) => {
                            ("SMART a rischio", WARN)
                        }
                        _ => ("SMART n.d.", MUTED),
                    };
                    (d.name.clone(), capacity(d.size), smart, color)
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let visible = ((h - 172) / 50).max(1) as usize;
    app.limit = items.len().saturating_sub(visible);
    app.offset = app.offset.min(app.limit);
    if app.limit > 0 {
        arrows(c, app, x + w - 20, y + 13, visible as i32);
    }
    if items.is_empty() {
        c.text(
            x + 20,
            y + 136,
            14,
            false,
            INK,
            "Nessun disco disponibile. Premi F2 e poi R per aggiornare.",
        );
    }
    for (i, (name, size, smart, color)) in items.iter().enumerate().skip(app.offset).take(visible) {
        let top = y + 104 + (i - app.offset) as i32 * 50;
        c.rect(Rect(x + 20, top, w - 40, 1), 0, EDGE);
        icon(c, x + 18, top + 15, Icon::Disk, MUTED);
        let label = c.fit(name, 14, true, w / 4 - 56);
        c.text(x + 49, top + 18, 14, true, INK, &label);
        c.text(x + w / 4, top + 18, 14, false, INK, size);
        c.text(x + w * 45 / 100, top + 18, 14, true, *color, smart);
        let test = if i < 9 {
            format!("Verifica   {}", i + 1)
        } else {
            "Verifica".into()
        };
        button(
            c,
            app,
            Rect(x + w - 145, top + 8, 126, 34),
            Action::TestSsd(i),
            &test,
            false,
        );
    }
    button(
        c,
        app,
        Rect(x + 18, y + h - 50, 178, 36),
        Action::Open(Page::Hardware),
        "Hardware   Esc",
        false,
    );
    button(
        c,
        app,
        Rect(x + w - 190, y + h - 50, 172, 36),
        Action::Open(Page::Storage),
        "Dischi   F2",
        false,
    );
}
