//! Fixed local controls only. All displayed text is rendered as pixels and
//! never interpreted as markup, terminal escapes, commands or input events.
use super::super::drivers::driver_status;
use super::super::storage_health::StorageHealthState;
use super::{
    Action, App, Canvas, Page, Probe, Rect, assistant,
    canvas::{Color, mix},
    desk::{Intent, Task},
    fs_name,
};
#[path = "hardware.rs"]
mod bench;
#[path = "windows.rs"]
mod windows;
#[path = "wireless.rs"]
mod wireless;

const BG: Color = 0xf2f5f8;
const WHITE: Color = 0xffffff;
const INK: Color = 0x14283b;
const MUTED: Color = 0x556a7d;
const EDGE: Color = 0xdce5eb;
const SIDE: Color = 0x102437;
const MINT: Color = 0x61eed5;
const TEAL: Color = 0x00766b;
const PALE: Color = 0xe0f6f1;
const WARN: Color = 0xa23d21;
const AMBER: Color = 0xffeddc;

#[derive(Clone, Copy)]
enum Icon {
    Home,
    Disk,
    Chat,
    Net,
    Terminal,
    Power,
    Cpu,
    Memory,
    Shield,
    Scan,
    Arrow,
}

fn icon(c: &mut Canvas, x: i32, y: i32, kind: Icon, col: Color) {
    let path = |c: &mut Canvas, points: &[(i32, i32)]| {
        for p in points.windows(2) {
            c.line((x + p[0].0, y + p[0].1), (x + p[1].0, y + p[1].1), 1.8, col);
        }
    };
    let outline = |c: &mut Canvas, a, b, w, h| {
        path(c, &[(a, b), (a + w, b), (a + w, b + h), (a, b + h), (a, b)])
    };
    match kind {
        Icon::Home => {
            for a in [1, 12] {
                for b in [1, 12] {
                    outline(c, a, b, 7, 7);
                }
            }
        }
        Icon::Disk => {
            path(
                c,
                &[
                    (1, 12),
                    (5, 3),
                    (15, 3),
                    (19, 12),
                    (19, 17),
                    (1, 17),
                    (1, 12),
                    (19, 12),
                ],
            );
            c.dot(x + 15, y + 15, 1, col);
        }
        Icon::Chat => {
            path(
                c,
                &[
                    (2, 3),
                    (18, 3),
                    (18, 15),
                    (9, 15),
                    (4, 19),
                    (4, 15),
                    (2, 15),
                    (2, 3),
                ],
            );
            path(c, &[(6, 8), (14, 8)]);
            path(c, &[(6, 11), (10, 11)]);
        }
        Icon::Net => {
            outline(c, 7, 1, 6, 5);
            outline(c, 1, 14, 6, 5);
            outline(c, 13, 14, 6, 5);
            path(c, &[(4, 14), (4, 10), (16, 10), (16, 14)]);
            path(c, &[(10, 6), (10, 10)]);
        }
        Icon::Terminal => {
            path(c, &[(2, 4), (8, 10), (2, 16)]);
            path(c, &[(10, 16), (18, 16)]);
        }
        Icon::Power => {
            path(
                c,
                &[
                    (5, 4),
                    (2, 8),
                    (2, 13),
                    (5, 17),
                    (10, 19),
                    (15, 17),
                    (18, 13),
                    (18, 8),
                    (15, 4),
                ],
            );
            path(c, &[(10, 1), (10, 10)]);
        }
        Icon::Cpu => {
            outline(c, 3, 3, 14, 14);
            outline(c, 7, 7, 6, 6);
            for k in [6, 10, 14] {
                for (a, b) in [(0, 3), (17, 20)] {
                    path(c, &[(k, a), (k, b)]);
                    path(c, &[(a, k), (b, k)]);
                }
            }
        }
        Icon::Memory => {
            outline(c, 0, 4, 20, 11);
            for k in [4, 8, 12, 16] {
                path(c, &[(k, 8), (k, 11)]);
                path(c, &[(k, 15), (k, 18)]);
            }
        }
        Icon::Shield => {
            path(
                c,
                &[
                    (10, 1),
                    (18, 4),
                    (17, 12),
                    (14, 16),
                    (10, 19),
                    (6, 16),
                    (3, 12),
                    (2, 4),
                    (10, 1),
                ],
            );
            path(c, &[(7, 10), (9, 12), (13, 8)]);
        }
        Icon::Scan => {
            path(c, &[(18, 9), (16, 5), (12, 2), (7, 2), (3, 5), (1, 8)]);
            path(c, &[(18, 3), (18, 9), (12, 9)]);
            path(
                c,
                &[(2, 12), (4, 16), (8, 19), (13, 19), (17, 16), (19, 13)],
            );
            path(c, &[(2, 18), (2, 12), (8, 12)]);
        }
        Icon::Arrow => path(c, &[(5, 10), (17, 10), (12, 5), (17, 10), (12, 15)]),
    }
}

fn panel(c: &mut Canvas, r: Rect) {
    c.rect(r, 12, EDGE);
    c.rect(r.inset(1), 11, WHITE);
}

fn target(c: &Canvas, app: &mut App, r: Rect, a: Action) -> bool {
    let active_control = if app.desk.busy() {
        Action::StopOffline
    } else if app.wlan_busy() {
        Action::Wifi(super::wlan::Control::Cancel)
    } else if app.testing() {
        Action::CancelTest
    } else {
        Action::Console
    };
    if app.work.is_some() && a != active_control {
        return false;
    }
    let active = app.focus == Some(app.targets.len())
        || app.mouse.is_some_and(|(x, y)| r.contains(c.logical(x, y)));
    app.targets.push((r, a));
    active
}

fn button(c: &mut Canvas, app: &mut App, r: Rect, a: Action, s: &str, strong: bool) {
    let hot = target(c, app, r, a);
    let bg = match (strong, hot) {
        (true, true) => 0x00594f,
        (true, false) => TEAL,
        (false, true) => 0xccefe8,
        (false, false) => PALE,
    };
    c.rect(r, 8, bg);
    let width = c.measure(s, 14, true);
    c.text(
        r.0 + (r.2 - width) / 2,
        r.1 + (r.3 - 14) / 2,
        14,
        true,
        if strong { WHITE } else { TEAL },
        s,
    );
}

fn sidebar(c: &mut Canvas, app: &mut App, w: i32) {
    c.rect(Rect(0, 0, w, c.h), 0, SIDE);
    let compact = w < 188;
    let left = if compact { 14 } else { 22 };
    c.rect(Rect(left, 24, 34, 34), 10, MINT);
    c.path(
        &[
            (left + 5, 41),
            (left + 11, 41),
            (left + 15, 32),
            (left + 20, 50),
            (left + 24, 41),
            (left + 29, 41),
        ],
        2.3,
        SIDE,
    );
    c.text(
        left + 44,
        24,
        if compact { 21 } else { 24 },
        true,
        WHITE,
        "KernAid",
    );
    c.text(left + 45, 51, 11, true, 0x93afc3, "RESCUE   /   RC23");
    let muted = 0xabc0d0;
    c.rect(Rect(left, 84, w - 2 * left, 1), 0, 0x293f52);
    let page = match app.page {
        Page::Review | Page::Credential | Page::Reply => Page::Assistant,
        Page::Wlan => Page::Drivers,
        p => p,
    };
    let actions = [
        (Icon::Home, "Panoramica", "F1", Action::Open(Page::Home)),
        (Icon::Disk, "Dischi", "F2", Action::Open(Page::Storage)),
        (
            Icon::Chat,
            "Assistente AI",
            "F3",
            Action::Open(Page::Assistant),
        ),
        (
            Icon::Net,
            "Rete e driver",
            "F4",
            Action::Open(Page::Drivers),
        ),
        (
            Icon::Shield,
            "Windows",
            "F5",
            Action::Offline(Intent::General),
        ),
        (Icon::Cpu, "Hardware", "F6", Action::TestHardware),
        (Icon::Terminal, "Console", "F10", Action::Console),
        (Icon::Power, "Sistema", "F9", Action::Open(Page::Power)),
    ];
    for (i, (ic, name, key, a)) in actions.into_iter().enumerate() {
        let step = ((c.h - 292) / 6).clamp(40, 52);
        let y = if i < 6 {
            96 + step * i as i32
        } else {
            c.h - 121 + 49 * (i - 6) as i32
        };
        let r = Rect(10, y, w - 20, step.min(44));
        let hot = target(c, app, r, a);
        let selected = a == Action::Open(page)
            || (a == Action::TestHardware
                && matches!(
                    page,
                    Page::Hardware
                        | Page::Extended(_)
                        | Page::Screen(_)
                        | Page::SsdChoice
                        | Page::SsdResult
                ))
            || (matches!(a, Action::Offline(_))
                && matches!(
                    page,
                    Page::Volumes | Page::Windows | Page::Confirm | Page::Handoff
                ));
        let col = if selected {
            MINT
        } else if hot {
            WHITE
        } else {
            muted
        };
        if selected || hot {
            c.rect(r, 9, if selected { 0x15454d } else { 0x203b50 });
        }
        icon(c, left + 1, y + 12, ic, col);
        let font = if compact { 13 } else { 15 };
        c.text(left + 32, y + (44 - font) / 2, font, true, col, name);
        let key_width = c.measure(key, 11, true);
        c.text(
            w - left - key_width,
            y + 17,
            11,
            true,
            if selected { MINT } else { 0x8faabe },
            key,
        );
    }
    c.rect(Rect(left, c.h - 139, w - 2 * left, 1), 0, 0x293f52);
    let writing = app.desk.writing();
    icon(
        c,
        left,
        c.h - 181,
        Icon::Shield,
        if writing { 0xffc28f } else { MINT },
    );
    c.text(
        left + 28,
        c.h - 178,
        14,
        true,
        WHITE,
        if writing {
            "Intervento"
        } else if page == Page::Confirm {
            "In attesa"
        } else {
            "Sola lettura"
        },
    );
}

fn header(c: &mut Canvas, app: &mut App, x: i32, w: i32) {
    let title = match app.page {
        Page::Home => "Panoramica",
        Page::Storage => "Dischi e volumi",
        Page::Volumes | Page::Windows => "Windows offline",
        Page::Handoff => "Rapporto",
        Page::Confirm => "Conferma locale",
        Page::Drivers => "Rete e driver",
        Page::Wlan => "Connessione Wi-Fi",
        Page::Hardware => "Diagnostica hardware",
        Page::Extended(Probe::Ram) => "RAM · prova estesa",
        Page::Extended(Probe::Gpu) => "GPU e memoria video",
        Page::Extended(Probe::Wifi) => "Segnale Wi-Fi",
        Page::Screen(_) => "Prova schermo",
        Page::SsdChoice | Page::SsdResult => "Lettura SSD",
        Page::Assistant => "Assistente AI",
        Page::Review => "Conferma invio",
        Page::Credential => "Accesso AI",
        Page::Reply => "Piano di diagnosi",
        Page::Power => "Sistema",
    };
    let small = c.h < 660;
    c.text(
        x,
        if small { 19 } else { 27 },
        if small { 25 } else { 29 },
        true,
        INK,
        title,
    );
    let net = format!("{} · {}", app.net_kind, app.net.1);
    let width = c.measure(&net, 13, true) + 43;
    let r = Rect(x + w - width, if small { 15 } else { 24 }, width, 34);
    let (col, bg) = if app.net.0 == "ready" {
        (TEAL, 0xdaf4ea)
    } else {
        (0x93531b, AMBER)
    };
    let hot = target(c, app, r, Action::Open(Page::Drivers));
    c.rect(r, 17, if hot { mix(bg, col, 28) } else { bg });
    c.dot(r.0 + 17, r.1 + 17, 4, col);
    c.text(r.0 + 29, r.1 + 10, 13, true, col, &net);
}

// Draw the decorative signal entirely from geometry. No telemetry is implied.
fn banner(c: &mut Canvas, app: &mut App, r: Rect) {
    let Rect(x, y, w, h) = r;
    let small = h < 128;
    let bg = 0x12374a;
    c.rect(r, 14, bg);
    let start = x + w * 55 / 100;
    let end = x + w - 18;
    let mid = y + h / 2;
    for i in (start..end).step_by(12) {
        for j in (y + 12..y + h - 8).step_by(12) {
            c.dot(i, j, 1, 0x275468);
        }
    }
    // A fan of turquoise waves fades into the surface on both sides.
    for band in -9i32..=9 {
        let mut last = None;
        for i in (start..end).step_by(3) {
            let t = (i - start) as f32 / (end - start) as f32;
            let f = band as f32 / 9.;
            let wave = (t * std::f32::consts::PI).sin();
            let a = (t * 10. + f * 1.35).sin() * 0.32 * wave + f * 0.095;
            let p = (i, mid + (a * h as f32) as i32);
            let col = mix(bg, MINT, (wave * (210. - f.abs() * 100.)) as u32);
            if let Some(prev) = last {
                c.line(prev, p, if band == 0 { 2.4 } else { 1.1 }, col);
            }
            last = Some(p);
        }
    }
    let left = x + if small { 18 } else { 24 };
    c.text(
        left,
        y + if small { 14 } else { 21 },
        if small { 20 } else { 24 },
        true,
        WHITE,
        "Cosa non funziona?",
    );
    c.text(
        left,
        y + if small { 40 } else { 55 },
        if small { 13 } else { 15 },
        false,
        0xc3dce4,
        if w < 680 {
            "Scrivi il guasto e segui le verifiche."
        } else {
            "Descrivi i sintomi. Eseguo le verifiche in sola lettura."
        },
    );
    let action = Rect(
        left,
        y + h - if small { 44 } else { 57 },
        183,
        if small { 32 } else { 38 },
    );
    let hot = target(c, app, action, Action::Open(Page::Assistant));
    c.rect(action, 8, if hot { 0xb3fff0 } else { MINT });
    c.text(
        left + 14,
        action.1 + (action.3 - 14) / 2,
        14,
        true,
        SIDE,
        "Scrivi il problema",
    );
    icon(
        c,
        left + 146,
        action.1 + (action.3 - 20) / 2,
        Icon::Arrow,
        SIDE,
    );
}

fn hardware(c: &mut Canvas, app: &App, r: Rect) {
    let Rect(x, y, w, h) = r;
    let m = &app.machine;
    let cpu = m
        .cpu
        .replace("(R)", "")
        .replace("(TM)", "")
        .replace(" CPU", "")
        .replace(" @ ", " · ");
    let ram = m
        .ram
        .trim_end_matches(" MiB")
        .parse::<f32>()
        .ok()
        .filter(|n| *n >= 1024.)
        .map(|n| format!("{:.1} GiB", n / 1024.))
        .unwrap_or_else(|| m.ram.clone());
    let secure = match m.secure {
        "1" => "attivo",
        "0" => "disattivato",
        "n/a" => "n.d.",
        _ => "ignoto",
    };
    let boot = if m.mode == "bios" {
        "BIOS Legacy".to_owned()
    } else if w < 700 {
        format!("{} · SB {secure}", m.mode.to_uppercase())
    } else {
        format!("{}  ·  Secure Boot {secure}", m.mode.to_uppercase())
    };
    let at = [x, x + w * 44 / 100, x + w * 67 / 100, x + w];
    for (i, (ic, title, value)) in [
        (Icon::Cpu, "Processore", cpu),
        (Icon::Memory, "Memoria", ram),
        (Icon::Shield, "Avvio", boot),
    ]
    .into_iter()
    .enumerate()
    {
        let a = at[i] + if i == 0 { 0 } else { 5 };
        let width = at[i + 1] - a - if i == 2 { 0 } else { 5 };
        panel(c, Rect(a, y, width, h));
        let compact = h < 80;
        let l = a + if compact { 12 } else { 16 };
        if compact {
            c.text(l, y + 12, 12, true, MUTED, title);
        } else {
            icon(c, l, y + 15, ic, TEAL);
            c.text(l + 28, y + 19, 13, true, MUTED, title);
        }
        let sz = if compact || (i == 2 && width < 265) {
            14
        } else {
            16
        };
        let s = c.fit(&value, sz, true, width - 2 * (l - a));
        c.text(l, y + h - if compact { 27 } else { 34 }, sz, true, INK, &s);
    }
}

fn capacity(size: u64) -> String {
    if size < 1 << 30 {
        format!("{:.0} MiB", size as f64 / 1048576.)
    } else {
        format!("{:.1} GiB", size as f64 / 1073741824.)
    }
}

struct DiskLine {
    name: String,
    size: String,
    kind: String,
    detail: String,
    warning: bool,
    choice: Option<usize>,
    disk: bool,
}

fn disk_lines(app: &App) -> Vec<DiskLine> {
    let Some(s) = &app.snapshot else {
        return vec![];
    };
    let mut list = Vec::new();
    for (i, d) in s.disks.iter().enumerate() {
        if fs_name(d) == "ISO" || d.children.iter().any(|v| fs_name(v) == "ISO") {
            continue;
        }
        let sample = s.health.disks.get(i).filter(|v| {
            s.health.disks.len() == s.disks.len() && v.disk_ref == format!("disk-{}", i + 1)
        });
        let (smart, warning) = match sample.map(|v| v.state) {
            Some(StorageHealthState::Healthy) => ("SMART OK", false),
            Some(StorageHealthState::Degraded) => ("SMART degradato", true),
            Some(StorageHealthState::Failing) => ("SMART critico", true),
            _ => ("SMART n.d.", false),
        };
        let temp = sample
            .and_then(|v| v.temperature_celsius)
            .map(|t| format!("   ·   {t} °C"))
            .unwrap_or_default();
        let scheme = match d.pttype.as_deref() {
            Some("gpt") => "GPT",
            Some("dos") => "MBR",
            _ => "Disco",
        };
        list.push(DiskLine {
            name: d.name.clone(),
            size: capacity(d.size),
            kind: scheme.into(),
            detail: format!("{smart}{temp}"),
            warning,
            choice: None,
            disk: true,
        });
        let volumes = if d.children.is_empty() {
            std::slice::from_ref(d)
        } else {
            &d.children
        };
        for v in volumes {
            let choice = s
                .choices
                .iter()
                .position(|t| t.identity == v.identity)
                .map(|n| n + 1);
            let kind = fs_name(v);
            let detail = if warning {
                "Salva prima i dati"
            } else if super::super::is_esp(v) {
                "Sistema EFI"
            } else {
                match kind {
                    "BitLocker" | "LUKS" => "Cifrato",
                    _ => "Nessun test",
                }
            };
            let result = choice.and_then(|n| app.results.get(&n.to_string()));
            let outcome = match result.and_then(|s| s.split_once(": ")) {
                Some((_, "healthy")) => "Nessun errore",
                Some((_, "repair-required")) => "Errori rilevati",
                Some((_, "degraded")) => "Esito parziale",
                Some(_) => "Inconcludente",
                None => {
                    if choice.is_some() {
                        "Da verificare"
                    } else {
                        detail
                    }
                }
            };
            list.push(DiskLine {
                name: v.name.clone(),
                size: capacity(v.size),
                kind: kind.to_uppercase(),
                detail: outcome.into(),
                warning: warning || result.is_some_and(|r| !r.ends_with(": healthy")),
                choice,
                disk: false,
            });
        }
    }
    list
}

fn arrows(c: &mut Canvas, app: &mut App, x: i32, y: i32, count: i32) {
    let progress = format!("{} / {}", app.offset + 1, app.limit + 1);
    let w = c.measure(&progress, 12, true);
    c.text(x - w - 82, y + 9, 12, true, MUTED, &progress);
    for (i, d) in [-1, 1].into_iter().enumerate() {
        let r = Rect(x - 70 + i as i32 * 38, y, 32, 31);
        let disabled = if d < 0 {
            app.offset == 0
        } else {
            app.offset == app.limit
        };
        let hot = !disabled && target(c, app, r, Action::Scroll(count * d));
        c.rect(r, 7, if hot { 0xb4e4dc } else { BG });
        let a = r.0 + 16;
        c.path(
            &[
                (a - 5, y + 15 - 2 * d),
                (a, y + 15 + 3 * d),
                (a + 5, y + 15 - 2 * d),
            ],
            1.9,
            if disabled { 0xb6c4ce } else { INK },
        );
    }
}

fn storage(c: &mut Canvas, app: &mut App, r: Rect) {
    let Rect(x, y, w, h) = r;
    let list = disk_lines(app);
    let compact = c.h < 660;
    let bar = if compact { 47 } else { 58 };
    let step = if compact { 39 } else { 44 };
    let legend = if h >= 300 { 40 } else { 0 };
    let visible = ((h - bar - legend - 7) / step).max(1) as usize;
    app.limit = list.len().saturating_sub(visible);
    app.offset = app.offset.min(app.limit);
    panel(c, r);
    c.text(
        x + 18,
        y + (bar - 18) / 2,
        18,
        true,
        INK,
        if app.page == Page::Storage {
            "Inventario"
        } else {
            "Dischi e volumi"
        },
    );
    if app.limit > 0 {
        arrows(c, app, x + w - 166, y + (bar - 31) / 2, 1);
    }
    let scan = Rect(x + w - 148, y + (bar - 32) / 2, 132, 32);
    let hot = target(c, app, scan, Action::Refresh);
    c.rect(scan, 7, if hot { 0xccefe8 } else { BG });
    icon(c, scan.0 + 10, scan.1 + 6, Icon::Scan, TEAL);
    c.text(scan.0 + 39, scan.1 + 10, 13, true, TEAL, "Aggiorna   R");
    if legend > 0 && !list.is_empty() {
        let note = if list.iter().any(|d| d.disk && d.warning) {
            "SMART segnala un rischio. Salva i dati prima di altri controlli."
        } else {
            "SMART n.d. indica dati non disponibili. La verifica NTFS è limitata."
        };
        c.rect(Rect(x + 20, y + h - legend, w - 40, 1), 0, EDGE);
        c.text(x + 20, y + h - 26, 13, false, MUTED, note);
    }
    if list.is_empty() {
        let msg = if app.work.is_some() {
            "Scansione in corso…"
        } else if app.snapshot.is_none() {
            "Controlli sospesi. Ripeti la scansione."
        } else {
            "Nessun disco da verificare. Controlla il collegamento e premi R."
        };
        c.text(x + 18, y + bar + 12, 14, false, MUTED, msg);
    }
    for (i, row) in list.iter().skip(app.offset).take(visible).enumerate() {
        let top = y + bar + i as i32 * step;
        let col = if row.warning { WARN } else { INK };
        if row.disk {
            c.rect(Rect(x + 1, top, w - 2, step), 0, 0xf2f7fa);
            icon(c, x + 18, top + step / 2 - 10, Icon::Disk, col);
        } else {
            c.rect(Rect(x + 18, top, w - 36, 1), 0, 0xedf1f5);
        }
        let mid = top + (step - 14) / 2;
        let a = x + w * 26 / 100;
        let b = x + w * 44 / 100;
        let d = x + w * 60 / 100;
        let name = c.fit(&row.name, 14, true, a - x - 54);
        c.text(x + 46, mid, 14, true, col, &name);
        c.text(a, mid, 14, row.disk, col, &row.size);
        c.text(
            b,
            mid,
            14,
            row.disk,
            if row.disk { INK } else { MUTED },
            &row.kind,
        );
        let details = if row.choice.is_some() && w < 680 {
            ""
        } else {
            &row.detail
        };
        let detail = c.fit(
            details,
            13,
            row.disk,
            x + w - d - if row.choice.is_some() { 143 } else { 20 },
        );
        c.text(
            d,
            mid + 1,
            13,
            row.disk,
            if row.warning { WARN } else { MUTED },
            &detail,
        );
        if let Some(n) = row.choice {
            let label = if n < 10 {
                format!("Verifica   {n}")
            } else {
                "Verifica".into()
            };
            button(
                c,
                app,
                Rect(x + w - 130, top + (step - 30) / 2, 112, 30),
                Action::Check(n),
                &label,
                false,
            );
        }
    }
}

fn drivers(c: &mut Canvas, app: &mut App, r: Rect) {
    let Rect(x, y, w, h) = r;
    let gap = if h < 520 { 13 } else { 22 };
    let bh = if h < 520 { 125 } else { 163 };
    panel(c, Rect(x, y, w, bh));
    icon(c, x + 22, y + 21, Icon::Net, TEAL);
    c.text(x + 54, y + 21, 19, true, INK, app.net_kind);
    button(
        c,
        app,
        Rect(x + w - 342, y + 15, 136, 38),
        Action::Open(Page::Wlan),
        "Wi-Fi   W",
        true,
    );
    button(
        c,
        app,
        Rect(x + w - 194, y + 15, 174, 38),
        Action::Renew,
        "Rinnova DHCP   C",
        false,
    );
    let status = app.net.1;
    c.text(
        x + 22,
        y + 62,
        17,
        true,
        if app.net.0 == "ready" { TEAL } else { WARN },
        status,
    );
    let hint = match app.net.0 {
        "ready" => "Indirizzo assegnato. La connessione all’AI verrà verificata solo all’invio.",
        "disabled" => "Rete disattivata in emergenza. Riavvia in Diagnosi assistita.",
        "no-link" | "no-device" => "Senza cavo? Premi W per collegarti al Wi-Fi e usare GemRouter.",
        _ => "Premi W per gestire il Wi-Fi. Puoi continuare con i controlli locali.",
    };
    let msg = c.fit(hint, 14, false, w - 44);
    c.text(x + 22, y + 95, 14, false, MUTED, &msg);
    if bh > 140 {
        c.text(
            x + 22,
            y + 124,
            14,
            false,
            MUTED,
            "Wi-Fi WPA2 e WPA3 Personal · Le credenziali restano nella sessione.",
        );
    }
    let y = y + bh + gap;
    let row = if h < 520 { 44 } else { 59 };
    panel(c, Rect(x, y, w, 106 + 3 * row));
    c.text(x + 22, y + 22, 19, true, INK, "Driver di avvio");
    for (i, (group, label)) in [
        ("input", "Tastiera, mouse e USB"),
        ("storage", "Archiviazione"),
        ("net", "Schede di rete"),
    ]
    .into_iter()
    .enumerate()
    {
        let top = y + 57 + row * i as i32;
        c.rect(Rect(x + 20, top, w - 40, 1), 0, EDGE);
        c.text(x + 22, top + row / 2 - 7, 14, true, INK, label);
        let s = c.fit(&driver_status(group), 14, false, w / 2 - 22);
        c.text(x + w / 2, top + row / 2 - 7, 14, false, MUTED, &s);
    }
    let note = c.fit(
        "Una scansione terminata non garantisce il supporto di ogni periferica.",
        13,
        false,
        w - 44,
    );
    c.text(x + 22, y + 3 * row + 68, 13, false, MUTED, &note);
}

fn compose(c: &mut Canvas, app: &mut App, r: Rect) {
    let Rect(x, y, w, h) = r;
    let key = app.page == Page::Credential;
    let m = assistant::model().unwrap_or_else(|_| "Profilo non disponibile".into());
    let left = x + 24;
    let height = h.min(if key { 280 } else { 467 });
    panel(c, Rect(x, y, w, height));
    c.rect(Rect(left, y + 23, 42, 42), 10, PALE);
    icon(c, left + 11, y + 34, Icon::Chat, TEAL);
    let online = key || app.net.0 == "ready";
    c.text(
        left + 56,
        y + 24,
        18,
        true,
        INK,
        if online { "GemRouter" } else { "Guida locale" },
    );
    c.text(
        left + 56,
        y + 50,
        13,
        false,
        MUTED,
        if online {
            &m
        } else {
            "Nessun invio · F4 per la rete"
        },
    );
    if !online && app.net.0 != "disabled" && app.offline_context.is_none() {
        button(
            c,
            app,
            Rect(x + w - 188, y + 24, 164, 40),
            Action::Open(Page::Wlan),
            "Connetti Wi-Fi",
            false,
        );
    }
    c.text(
        left,
        y + 94,
        20,
        true,
        INK,
        if key {
            "Inserisci la chiave Gemrouter"
        } else {
            "Cosa succede al computer?"
        },
    );
    if !key {
        c.text(
            left,
            y + 124,
            13,
            false,
            MUTED,
            if app.offline_context.is_some() && !online {
                "Riepilogo Windows in locale. Per GemRouter usa il cavo o il Wi-Fi (F4, W)."
            } else if app.offline_context.is_some() {
                "Riepilogo Windows allegato. Controlla l’anteprima prima dell’invio."
            } else {
                "Evita dati personali e password."
            },
        );
    }
    let field = Rect(left, y + 148, w - 48, height - 230);
    c.rect(field, 9, TEAL);
    c.rect(field.inset(2), 7, WHITE);
    let mut content = if key {
        "•".repeat(app.key.len().min(38))
    } else {
        app.draft.clone()
    };
    let empty = content.is_empty();
    if empty && !key {
        content =
            "Es. Ripara la rete e Windows Update. Oppure descrivi il problema di avvio.".into();
    }
    let wrapped = c.wrap(&content, 16, field.2 - 38);
    let visible = ((field.3 - 20) / 24).max(1) as usize;
    for (i, line) in wrapped
        .iter()
        .skip(wrapped.len().saturating_sub(visible))
        .enumerate()
    {
        let top = field.1 + 16 + i as i32 * 24;
        c.text(
            left + 15,
            top,
            16,
            false,
            if empty { MUTED } else { INK },
            line,
        );
        if (empty && i == 0) || (!empty && i + 1 == visible.min(wrapped.len())) {
            let at = if empty { 0 } else { c.measure(line, 16, false) };
            c.rect(Rect(left + 14 + at, top - 2, 2, 21), 0, TEAL);
        }
    }
    let bottom = y + height - 60;
    if key {
        c.text(
            left,
            bottom + 10,
            13,
            false,
            MUTED,
            "Chiave nascosta, solo per questa richiesta.",
        );
        button(
            c,
            app,
            Rect(x + w - 188, bottom, 164, 39),
            Action::SendKey,
            "Invia all’AI",
            true,
        );
    } else {
        let next = app.chat_action();
        let (other, label, next_label) = if matches!(next, Action::Offline(Intent::Inventory(_))) {
            (
                Action::Open(Page::Home),
                "Indietro",
                "Stima locale   ·   Invio".to_owned(),
            )
        } else if let Action::Offline(intent) = next {
            (
                Action::Preview,
                if online {
                    "Chiedi all’AI"
                } else {
                    "Guida locale"
                },
                format!("{}   ·   Invio", intent.button()),
            )
        } else {
            (
                Action::Offline(Intent::General),
                "Windows offline   F5",
                if online {
                    "Anteprima   ·   Invio"
                } else {
                    "Analizza in locale"
                }
                .to_owned(),
            )
        };
        button(c, app, Rect(left, bottom, 185, 39), other, label, false);
        button(
            c,
            app,
            Rect(x + w - 229, bottom, 205, 39),
            next,
            &next_label,
            true,
        );
    }
    if h - height > 68 {
        c.text(
            left,
            y + height + 23,
            14,
            false,
            MUTED,
            if key {
                "Esc annulla l’invio."
            } else if matches!(app.chat_action(), Action::Offline(Intent::Inventory(_))) {
                "Stima sui profili locali per categoria. Nessuna copia. Nessun invio."
            } else if matches!(app.chat_action(), Action::Offline(Intent::RepairNetwork)) {
                "Ethernet e WinHTTP sul volume scelto. Ogni piano ha la propria conferma."
            } else if matches!(app.chat_action(), Action::Offline(_)) {
                "Scegli il volume Windows. La richiesta rimane sul PC."
            } else if online {
                "Conferma prima di inviare la domanda, il riepilogo e le misure."
            } else {
                "Le verifiche funzionano anche senza Internet."
            },
        );
        if !key && app.reply.is_some() && h - height > 110 {
            button(
                c,
                app,
                Rect(left, y + height + 57, 200, 38),
                Action::Open(Page::Reply),
                "Rileggi ultimo parere",
                false,
            );
        }
    }
}

#[cfg(feature = "rescue-windows-offline-lab")]
fn clarify(c: &mut Canvas, app: &mut App, r: Rect, mask: u8, bits: u8) {
    use super::full::Command::*;
    let Rect(x, y, w, h) = r;
    panel(c, r);
    c.text(x + 22, y + 21, 18, true, INK, "Quali impostazioni servono?");
    let Some(rows) = assistant::batch_context(mask) else {
        return;
    };
    let mut lines = Vec::new();
    let mut facts = rows
        .into_iter()
        .map(|(bit, fact)| {
            (
                bit,
                bit.trailing_zeros() + 1,
                bits & bit != 0,
                fact.to_owned(),
            )
        })
        .collect::<Vec<_>>();
    for (bit, label) in [(4, 5), (8, 6)] {
        if mask & bit != 0
            && let Some(measured) = assistant::previous_observation(bit)
        {
            facts.push((
                bit,
                label,
                app.network_observations() & bit != 0,
                format!("Facoltativo · {measured}"),
            ));
        }
    }
    for (bit, label, selected, fact) in facts {
        for (i, line) in c.wrap(&fact, 15, w - 122).into_iter().enumerate() {
            lines.push((bit, label, selected, i, line));
        }
        lines.push((bit, label, selected, usize::MAX, String::new()));
    }
    let visible = ((h - 158) / 22).max(1) as usize;
    app.limit = lines.len().saturating_sub(visible);
    app.offset = app.offset.min(app.limit);
    if app.limit > 0 {
        arrows(c, app, x + w - 22, y + 14, visible as i32);
    }
    c.rect(Rect(x + 22, y + 57, w - 44, 1), 0, EDGE);
    for (n, (bit, label, selected, i, line)) in
        lines.iter().skip(app.offset).take(visible).enumerate()
    {
        let top = y + 74 + n as i32 * 22;
        if *i == usize::MAX {
            continue;
        }
        if *i == 0 {
            button(
                c,
                app,
                Rect(x + 20, top - 5, 60, 30),
                Action::Batch(if *label > 4 {
                    ToggleEvidence(*bit)
                } else {
                    ToggleContext(*bit)
                }),
                &format!("{label}  {}", if *selected { "Sì" } else { "–" }),
                *selected,
            );
        }
        c.text(
            x + 91,
            top,
            15,
            false,
            if *selected { TEAL } else { INK },
            line,
        );
    }
    let top = y + h - 62;
    c.rect(Rect(x + 22, top - 17, w - 44, 1), 0, EDGE);
    button(
        c,
        app,
        Rect(x + 22, top, 130, 40),
        Action::Batch(Back),
        "Elenco   L",
        false,
    );
    if bits == mask && app.offset == app.limit {
        button(
            c,
            app,
            Rect(x + w - 216, top, 194, 40),
            Action::Batch(PreviewContext),
            "Anteprima   Invio",
            true,
        );
    } else {
        let status = if bits == mask {
            "Scorri fino alla fine.".into()
        } else {
            format!(
                "Conferma solo i fatti certi   ·   {} di {}",
                bits.count_ones(),
                mask.count_ones()
            )
        };
        let line = c.fit(&status, 13, true, w - 192);
        c.text(x + 166, top + 13, 13, true, MUTED, &line);
    }
}

fn document(c: &mut Canvas, app: &mut App, r: Rect) {
    #[cfg(feature = "rescue-windows-offline-lab")]
    if let Some((mask, bits)) = app.context_selection() {
        return clarify(c, app, r, mask, bits);
    }
    let Rect(x, y, w, h) = r;
    panel(c, r);
    let review = app.page == Page::Review;
    let title = if review {
        "Dati da inviare a Gemrouter"
    } else if app.reply.as_ref().is_some_and(|a| a.remote) {
        "Misure e analisi GemRouter"
    } else {
        "Controlli locali · Sola lettura"
    };
    c.text(x + 22, y + 22, 19, true, INK, title);
    let text = if let Some(q) = app.question.as_ref().filter(|_| review) {
        let preview = match q.confirmed_context {
            Some(mask) => assistant::batch_preview_with_context(&q.summary, Some(mask)),
            None => assistant::batch_preview(&q.summary),
        };
        if let Some(disclosure) = preview {
            format!(
                "gemr.airewardrop.xyz  ·  {}\n\n{disclosure}",
                assistant::model().unwrap_or_default()
            )
        } else {
            let mut s = format!(
                "gemr.airewardrop.xyz  ·  {}\n{}\n\n{}",
                assistant::model().unwrap_or_default(),
                super::super::tools::DISCLOSURE,
                q.summary
            );
            if !q.prior.is_empty() {
                s.push_str(&format!("\nDomanda precedente\n{}\n", q.prior));
            }
            if !q.symptom.is_empty() {
                s.push_str(&format!("\nDomanda\n{}", q.symptom));
            }
            s
        }
    } else if let Some(a) = &app.reply {
        a.body.clone()
    } else {
        String::new()
    };
    c.rect(Rect(x + 22, y + 58, w - 44, 1), 0, EDGE);
    let rows = c.wrap(&text, 15, w - 56);
    let visible = ((h - 159) / 22).max(1) as usize;
    app.limit = rows.len().saturating_sub(visible);
    app.offset = app.offset.min(app.limit);
    if app.limit > 0 {
        arrows(c, app, x + w - 22, y + 14, visible as i32);
    }
    for (i, line) in rows.iter().skip(app.offset).take(visible).enumerate() {
        let heading = matches!(
            line.as_str(),
            "Controllo Windows offline"
                | "Misure della sessione Rescue"
                | "Interpretazione di GemRouter"
                | "Proteggi prima i dati"
                | "Ricerca su Microsoft Learn"
                | "Ipotesi da verificare"
                | "Prossimo passo"
                | "Prossimi passi"
                | "Come verificare"
                | "Rilievi citati"
                | "Prossime verifiche"
                | "Rilievi di Rescue"
                | "Domanda"
                | "Domanda precedente"
        );
        c.text(
            x + 24,
            y + 75 + i as i32 * 22,
            15,
            heading,
            if heading { TEAL } else { INK },
            line,
        );
    }
    let top = y + h - 62;
    c.rect(Rect(x + 22, top - 17, w - 44, 1), 0, EDGE);
    if review {
        button(
            c,
            app,
            Rect(x + 22, top, 105, 40),
            Action::Open(Page::Assistant),
            "Modifica",
            false,
        );
        button(
            c,
            app,
            Rect(x + 137, top, 143, 40),
            Action::Local,
            "Solo locale   L",
            false,
        );
        button(
            c,
            app,
            Rect(x + w - 230, top, 208, 40),
            Action::Approve,
            "Conferma e invia   S",
            true,
        );
    } else if let Some(link) = app.followup.as_ref() {
        let next = link.next;
        let bcd = link.bcd;
        let label = c.fit(&link.label(), 13, true, w - 338);
        c.text(x + 22, top + 13, 13, true, MUTED, &label);
        button(
            c,
            app,
            Rect(x + w - 304, top, 128, 40),
            Action::ReturnOffline,
            "Windows   W",
            false,
        );
        let (action, text) = match next {
            Some(Task::BootPlan) if bcd => (Action::StartOffline(Task::BootPlan), "Piano BCD   T"),
            Some(Task::BootPlan) => (Action::StartOffline(Task::BootPlan), "Piano avvio   T"),
            Some(Task::Plan) => (Action::StartOffline(Task::Plan), "Piano hosts   P"),
            Some(Task::ServicePlan) => {
                (Action::StartOffline(Task::ServicePlan), "Piano stampa   P")
            }
            Some(Task::LinkPlan(link)) => (
                Action::StartOffline(Task::LinkPlan(link)),
                match link {
                    crate::offline::Link::Ethernet => "Piano Ethernet   P",
                    crate::offline::Link::Proxy => "Piano WinHTTP   P",
                },
            ),
            Some(Task::SearchPlan) => (Action::StartOffline(Task::SearchPlan), "Piano ricerca   P"),
            _ => (Action::Open(Page::Assistant), "Nuova domanda"),
        };
        button(c, app, Rect(x + w - 166, top, 144, 40), action, text, true);
    } else {
        #[cfg(feature = "rescue-windows-offline-lab")]
        if app.discussing() {
            let ready = app.ready_for_recheck();
            let clarify = app.can_clarify();
            let manual = app.technical_review_available();
            let label = c.fit(
                if ready {
                    "Prima della conferma ricontrollo il disco."
                } else if clarify {
                    "Servono informazioni dal tecnico."
                } else if manual {
                    "Automazione sospesa. Verifica i dubbi."
                } else {
                    "Riesame richiesto. Nessuna modifica."
                },
                13,
                true,
                w - 272,
            );
            c.text(x + 22, top + 13, 13, true, MUTED, &label);
            button(
                c,
                app,
                Rect(x + w - 224, top, 202, 40),
                Action::Batch(if ready {
                    super::full::Command::Review
                } else if clarify {
                    super::full::Command::Clarify
                } else if manual {
                    super::full::Command::TechnicalReview
                } else {
                    super::full::Command::Back
                }),
                if ready {
                    "Verifica il piano   P"
                } else if clarify {
                    "Chiarisci   C"
                } else if manual {
                    "Esame manuale   M"
                } else {
                    "Torna all’elenco   L"
                },
                true,
            );
            return;
        }
        let network = app.reply.as_ref().is_some_and(|a| a.network);
        button(
            c,
            app,
            Rect(x + 22, top, 180, 40),
            Action::Open(if network {
                Page::Drivers
            } else {
                Page::Storage
            }),
            if network {
                "Rete e driver"
            } else {
                "Vedi i volumi"
            },
            false,
        );
        button(
            c,
            app,
            Rect(x + w - 238, top, 216, 40),
            Action::Open(Page::Assistant),
            "Nuova domanda",
            true,
        );
    }
}

pub(super) fn draw(c: &mut Canvas, app: &mut App) {
    app.targets.clear();
    if let Page::Screen(index @ 1..) = app.page {
        let area = Rect(0, 0, c.w, c.h);
        bench::pattern(c, area, index);
        return;
    }
    let small = c.h < 660;
    let side = if c.w < 960 { 176 } else { 212 };
    let pad = if c.w < 960 { 18 } else { 28 };
    let x = side + pad;
    let y = if small { 62 } else { 83 };
    let w = c.w - x - pad;
    let h = c.h - y - if small { 48 } else { 55 };
    c.rect(Rect(0, 0, c.w, c.h), 0, BG);
    sidebar(c, app, side);
    header(c, app, x, w);
    let rect = Rect(x, y, w, h);
    match app.page {
        Page::Home => {
            let gap = if small { 10 } else { 16 };
            let bh = if small { 108 } else { 150 };
            let system_h = if small { 65 } else { 87 };
            banner(c, app, Rect(x, y, w, bh));
            hardware(c, app, Rect(x, y + bh + gap, w, system_h));
            let dy = bh + system_h + 2 * gap;
            storage(c, app, Rect(x, y + dy, w, h - dy));
        }
        Page::Storage => storage(c, app, rect),
        Page::Volumes => windows::volumes(c, app, rect),
        Page::Windows => windows::workbench(c, app, rect),
        Page::Handoff => windows::handoff(c, app, rect),
        Page::Confirm => windows::confirmation(c, app, rect),
        Page::Drivers => drivers(c, app, rect),
        Page::Wlan => wireless::draw(c, app, rect),
        Page::Hardware | Page::SsdResult => bench::report(c, app, rect),
        Page::Extended(kind) => bench::extended(c, app, rect, kind),
        Page::Screen(_) => bench::screen(c, app, rect),
        Page::SsdChoice => bench::choices(c, app, rect),
        Page::Assistant | Page::Credential => compose(c, app, rect),
        Page::Review | Page::Reply => document(c, app, rect),
        Page::Power => {
            panel(c, Rect(x, y, w, 214));
            if app.handoff.available() {
                button(
                    c,
                    app,
                    Rect(x + w - 188, y + 20, 164, 37),
                    Action::ShowHandoff(false),
                    "Rapporto   H",
                    true,
                );
            }
            c.text(x + 24, y + 28, 21, true, INK, "Termina la sessione");
            c.text(
                x + 24,
                y + 78,
                15,
                false,
                MUTED,
                "I risultati in RAM e le domande di questa sessione andranno persi.",
            );
            button(
                c,
                app,
                Rect(x + 24, y + 136, 120, 40),
                Action::Open(Page::Home),
                "Annulla",
                false,
            );
            button(
                c,
                app,
                Rect(x + w - 316, y + 136, 132, 40),
                Action::Restart,
                "Riavvia",
                false,
            );
            button(
                c,
                app,
                Rect(x + w - 170, y + 136, 146, 40),
                Action::Shutdown,
                "Spegni",
                true,
            );
        }
    }
    if let Some((r, _)) = app.focus.and_then(|n| app.targets.get(n)) {
        let Rect(x, y, w, h) = *r;
        c.rect(Rect(x + 6, y + h - 4, w - 12, 3), 1, 0xf2ab4a);
    }
    let progress;
    let (msg, col) = if app.desk.busy() {
        if app.desk.writing() {
            (
                "Intervento in corso. Non spegnere il PC e non scollegare i dischi.",
                WARN,
            )
        } else if app.desk.can_stop() {
            (
                "Esc   Ferma il controllo e attendi il rilascio del volume.",
                TEAL,
            )
        } else {
            (
                "Attendi il completamento prima di scollegare i dischi.",
                TEAL,
            )
        }
    } else if let Some(work) = &app.work {
        progress = format!(
            "{}   {} s    ·    {}",
            work.label,
            work.started.elapsed().as_secs(),
            if app.wlan_busy() {
                if app.wlan.connecting && !app.wlan.cancelling() {
                    "Esc   Annulla"
                } else {
                    "Attendi il rilascio della rete"
                }
            } else if app.testing() {
                "Esc   Interrompi"
            } else {
                "F10   Console"
            }
        );
        (&*progress, TEAL)
    } else if !app.notice.is_empty() {
        (&*app.notice, if app.error { WARN } else { TEAL })
    } else {
        (
            match app.page {
                Page::Home => {
                    "Invio   Assistente AI      ·      Tab   Seleziona      ·      F10   Console testuale"
                }
                Page::Storage => "Verifica NTFS limitata. In caso di guasto, lavora su una copia.",
                Page::Drivers => "W   Gestisci Wi-Fi   ·   C   Rinnova DHCP   ·   Esc   Panoramica",
                Page::Wlan if app.wlan.session => {
                    "F3   Assistente AI   ·   D   Disconnetti   ·   Esc   Rete e driver"
                }
                Page::Wlan => {
                    "Tab   Cambia campo   ·   Invio   Avanti o connetti   ·   Esc   Esci e svuota"
                }
                Page::Hardware => {
                    "M  RAM   ·   G  GPU   ·   W  Wi-Fi   ·   V  Schermo   ·   S  SSD   ·   R  Ripeti   ·   Esc  Esci"
                }
                Page::Extended(_) if !app.extended.lines.is_empty() => {
                    "R   Nuova prova   ·   Frecce   Scorri   ·   Esc   Hardware"
                }
                Page::Extended(Probe::Ram) => {
                    "Invio   Prova standard   ·   1–3   Avvia una prova   ·   Esc   Hardware"
                }
                Page::Extended(Probe::Gpu | Probe::Wifi) => {
                    "Invio   Avvia la prova   ·   Esc   Hardware"
                }
                Page::Screen(_) => {
                    "1–7   Scegli   ·   Invio   Avanti   ·   0   Istruzioni   ·   Esc   Hardware"
                }
                Page::SsdChoice => {
                    "Numero o clic sul disco   ·   Tab e Invio per selezionare   ·   Esc   Indietro"
                }
                Page::SsdResult => "Esc   Cambia disco   ·   F2 e R   Aggiorna inventario e SMART",
                Page::Volumes => {
                    "Scegli con il numero o con le frecce e Invio. R aggiorna l’elenco."
                }
                Page::Windows if app.showing_batch() => {
                    "L o Esc   Torna all’elenco   ·   Frecce o rotella per leggere"
                }
                Page::Windows if app.desk.protected => {
                    "Originali in sola lettura · Riparazioni sospese per questa sessione."
                }
                Page::Windows if app.desk.scope(0).is_some() => {
                    "L   Torna ai problemi   ·   Esc   Cambia volume   ·   Frecce o rotella per leggere"
                }
                Page::Windows => {
                    "Esc   Cambia volume    ·    Frecce o rotella per leggere i risultati"
                }
                Page::Handoff => {
                    "Esc   Indietro    ·    In memoria fino al cambio di volume, alla nuova scansione o al riavvio"
                }
                Page::Confirm => {
                    "Esc   Annulla senza modifiche   ·   Frecce o rotella per scorrere"
                }
                Page::Review => "Esc   Annulla senza inviare   ·   Frecce o rotella per scorrere",
                Page::Assistant if matches!(app.chat_action(), Action::Offline(_)) => {
                    "Invio   Scegli il volume in locale    ·    Esc   Panoramica"
                }
                Page::Assistant if app.net.0 != "ready" => {
                    "Invio   Guida locale    ·    F4   Rete e driver    ·    Esc   Panoramica"
                }
                Page::Assistant => {
                    "Tastiera italiana    ·    Invio   Anteprima    ·    Esc   Panoramica"
                }
                #[cfg(feature = "rescue-windows-offline-lab")]
                Page::Reply if app.context_selection().is_some() => {
                    "Numeri per selezionare   ·   Invio per l’anteprima   ·   Nessuna modifica al disco."
                }
                #[cfg(feature = "rescue-windows-offline-lab")]
                Page::Reply if app.can_clarify() => {
                    "C   Aggiungi i fatti verificati   ·   L   Torna all’elenco"
                }
                #[cfg(feature = "rescue-windows-offline-lab")]
                Page::Reply if app.ready_for_recheck() => {
                    "P   Ricontrolla il piano   ·   L   Torna all’elenco   ·   Per scrivere serve la conferma locale."
                }
                #[cfg(feature = "rescue-windows-offline-lab")]
                Page::Reply if app.technical_review_available() => {
                    "M   Esamina il piano in modalità assistita   ·   L   Torna all’elenco senza modifiche"
                }
                #[cfg(feature = "rescue-windows-offline-lab")]
                Page::Reply if app.discussing() => {
                    "L   Torna all’elenco   ·   Riesamina i singoli componenti prima di proseguire."
                }
                Page::Reply if app.followup.is_some() => {
                    "W   Torna al volume   ·   Il piano locale richiede una conferma separata."
                }
                Page::Reply => "I suggerimenti non eseguono azioni sul computer.",
                _ => {
                    "Esc   Panoramica      ·      Tab   Seleziona      ·      F10   Console testuale"
                }
            },
            MUTED,
        )
    };
    let line = c.fit(msg, 13, true, w);
    c.text(x, c.h - if small { 30 } else { 34 }, 13, true, col, &line);
}
