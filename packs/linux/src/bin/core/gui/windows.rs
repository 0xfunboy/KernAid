//! Offline operations on one human-selected NTFS or EFI target. Keep the device label
//! fixed above the scroll region, including on the local approval page.
use super::*;
use crate::offline::Link;

pub(super) fn volumes(c: &mut Canvas, app: &mut App, r: Rect) {
    let Rect(x, y, w, h) = r;
    let left = x + 21;
    panel(c, r);
    c.text(left, y + 23, 19, true, INK, "Scegli il volume");
    button(
        c,
        app,
        Rect(x + w - 159, y + 15, 140, 35),
        Action::Refresh,
        "Aggiorna   R",
        false,
    );
    let scope_text;
    let text = match app.desk.intent {
        Intent::Integrity => {
            "NTFS per la diagnosi. Per SFC e DISM apri KernAid.exe dalla USB in Windows."
        }
        Intent::Inventory(scope) => {
            scope_text = if scope.protect && cfg!(feature = "rescue-windows-offline-lab") {
                format!(
                    "Sorgente NTFS · {} · Destinazione separata KERNAIDDATA",
                    scope.description()
                )
            } else {
                format!("NTFS · Solo stima, nessuna copia · {}", scope.description())
            };
            scope_text.as_str()
        }
        Intent::General => "NTFS per Windows e ClamAV. EFI per Boot Manager e BCD.",
        Intent::Worklist(_) => {
            "Scegli una sola volta il volume NTFS per tutti i problemi indicati."
        }
        Intent::Quarantine(false) => {
            "Scansiono le cartelle Download. Ogni isolamento richiede un piano verificato."
        }
        Intent::Quarantine(true) => "Seleziona il volume sul quale è stato isolato il file.",
        Intent::Antivirus => "Antivirus · Scegli la partizione NTFS da controllare con ClamAV.",
        Intent::Diagnose => "Scelto il volume, avvio la diagnosi in sola lettura.",
        Intent::Repair => "Controllo Windows Update e hosts sul volume NTFS che scegli.",
        Intent::Restore => "Recupero · Scegli il volume NTFS con il backup di hosts.",
        Intent::Service => "Scegli il volume NTFS di Windows per controllare lo Spooler di stampa.",
        Intent::RestoreService => "Scegli il volume NTFS con il backup dello Spooler di stampa.",
        Intent::Search => "Scegli il volume Windows NTFS per controllare Windows Search.",
        Intent::RestoreSearch => "Scegli il volume NTFS con il backup di Windows Search.",
        Intent::NetworkOnly => "Ethernet e WinHTTP · Solo diagnosi sul volume Windows NTFS.",
        Intent::RepairNetwork => "Windows NTFS · Ethernet e WinHTTP, un piano alla volta.",
        Intent::RestoreNetwork => "Windows NTFS · Verifica i backup di WinHTTP ed Ethernet.",
        Intent::ServicesOnly => "Servizi · Solo diagnosi sul volume Windows NTFS.",
        Intent::Link(Link::Ethernet) => {
            "Scegli il volume NTFS di Windows per controllare la scheda Ethernet."
        }
        Intent::Link(Link::Proxy) => {
            "Scegli il volume NTFS di Windows per controllare il proxy WinHTTP."
        }
        Intent::RestoreLink(Link::Ethernet) => {
            "Scegli il volume NTFS con il backup della scheda Ethernet."
        }
        Intent::RestoreLink(Link::Proxy) => {
            "Scegli il volume NTFS con il backup del proxy WinHTTP."
        }
        Intent::InspectLink(Link::Ethernet) => "Ethernet · Solo diagnosi sul volume Windows NTFS.",
        Intent::InspectLink(Link::Proxy) => "WinHTTP · Solo diagnosi sul volume Windows NTFS.",
        Intent::Boot => "EFI per Boot Manager e BCD. NTFS per winload.efi.",
        Intent::Bcd => {
            "Scegli la partizione EFI di Windows per controllare il BCD in sola lettura."
        }
        Intent::RestoreBcd => "Scegli la partizione EFI su cui hai ricostruito il BCD.",
        Intent::RestoreBoot => {
            "Recupero · Scegli la partizione su cui è stato eseguito l’intervento."
        }
    };
    let text = c.fit(text, 15, false, w - 44);
    c.text(left, y + 64, 15, false, MUTED, &text);
    let pitch = 54;
    let visible = ((h - 158) / pitch).max(1) as usize;
    let total = app.desk.labels.len();
    app.limit = total.saturating_sub(visible);
    app.offset = app.offset.min(app.limit);
    if app.limit > 0 {
        arrows(c, app, x + w - 176, y + 17, visible as i32);
    }
    if total == 0 {
        let top = y + (h - 107) / 2;
        c.rect(Rect(left, top, w - 42, 105), 10, BG);
        icon(c, left + 19, top + 19, Icon::Disk, MUTED);
        c.text(
            left + 50,
            top + 21,
            16,
            true,
            INK,
            if app.work.is_some() {
                "Ricerca dei volumi…"
            } else {
                "Nessuna partizione NTFS o EFI disponibile"
            },
        );
        if app.work.is_none() {
            c.text(
                left + 20,
                top + 61,
                14,
                false,
                MUTED,
                "Controlla i dischi e premi R. I volumi BitLocker bloccati restano cifrati.",
            );
        }
    }
    for i in app.offset..(app.offset + visible).min(total) {
        let box_y = y + 102 + pitch * (i - app.offset) as i32;
        let area = Rect(left, box_y, w - 42, pitch - 7);
        let hot = target(c, app, area, Action::SelectVolume(i));
        let cursor = app.desk.cursor == Some(i);
        c.rect(area, 8, if hot || cursor { PALE } else { BG });
        if cursor {
            c.rect(Rect(left, box_y + 7, 4, pitch - 21), 2, TEAL);
        }
        if i < 9 {
            c.rect(Rect(left + 11, box_y + 9, 29, 29), 7, WHITE);
            c.text(left + 20, box_y + 16, 14, true, TEAL, &(i + 1).to_string());
        } else {
            icon(c, left + 15, box_y + 13, Icon::Disk, TEAL);
        }
        let label = c.fit(&app.desk.labels[i], 15, true, w - 216);
        c.text(left + 54, box_y + 16, 15, true, INK, &label);
        c.text(x + w - 119, box_y + 17, 14, true, TEAL, "Scegli");
        icon(c, x + w - 62, box_y + 13, Icon::Arrow, TEAL);
    }
    c.rect(Rect(left, y + h - 54, w - 42, 1), 0, EDGE);
    c.text(
        left,
        y + h - 35,
        13,
        false,
        MUTED,
        "Nessun dato inviato. Scegliere un volume non lo modifica.",
    );
}

fn volume(c: &mut Canvas, app: &mut App, r: Rect) {
    let Rect(x, y, w, h) = r;
    c.rect(r, 11, SIDE);
    icon(c, x + 18, y + h / 2 - 10, Icon::Disk, MINT);
    let report = app.page == Page::Windows && !app.desk.busy() && app.handoff.available();
    let label = c.fit(
        app.desk.label(),
        16,
        true,
        w - if report { 380 } else { 250 },
    );
    c.text(x + 54, y + h / 2 - 8, 16, true, WHITE, &label);
    if app.desk.busy() {
        let seconds = app
            .work
            .as_ref()
            .map(|work| work.started.elapsed().as_secs())
            .unwrap_or_default();
        let clock = format!(
            "{:02}:{:02}:{:02}",
            seconds / 3600,
            (seconds / 60) % 60,
            seconds % 60
        );
        let len = c.measure(&clock, 15, true);
        c.text(x + w - 20 - len, y + h / 2 - 7, 15, true, MINT, &clock);
    } else if app.page == Page::Confirm || app.showing_batch() {
        c.text(
            x + w - 154,
            y + h / 2 - 6,
            13,
            true,
            0xffd5a4,
            "Solo laboratorio",
        );
    } else {
        if report {
            button(
                c,
                app,
                Rect(x + w - 312, y + (h - 34) / 2, 124, 34),
                Action::ShowHandoff(false),
                "Rapporto   H",
                false,
            );
        }
        let list = app.desk.scope(0).is_some();
        button(
            c,
            app,
            Rect(x + w - 179, y + (h - 34) / 2, 164, 34),
            if list {
                Action::Scope(0)
            } else {
                Action::Offline(app.desk.intent)
            },
            if list {
                "Altri problemi   L"
            } else {
                "Cambia volume"
            },
            false,
        );
    }
}

pub(super) fn handoff(c: &mut Canvas, app: &mut App, r: Rect) {
    let Rect(x, y, w, h) = r;
    panel(c, r);
    let customer = app.handoff.customer;
    let back = if app.desk.index.is_some() {
        Page::Windows
    } else {
        Page::Power
    };
    button(
        c,
        app,
        Rect(x + 19, y + 15, 118, 36),
        Action::ShowHandoff(false),
        "Tecnico   T",
        !customer,
    );
    button(
        c,
        app,
        Rect(x + 145, y + 15, 118, 36),
        Action::ShowHandoff(true),
        "Cliente   C",
        customer,
    );
    button(
        c,
        app,
        Rect(x + w - 153, y + 15, 134, 36),
        Action::Open(back),
        "Indietro   Esc",
        false,
    );
    c.rect(Rect(x + 20, y + 65, w - 40, 1), 0, EDGE);
    let visible = ((h - 100) / 24).max(1) as usize;
    let mut rows = Vec::new();
    for (heading, text) in app.handoff.rows() {
        if heading {
            rows.push((true, text));
        } else {
            rows.extend(c.wrap(&text, 15, w - 48).into_iter().map(|s| (false, s)));
        }
    }
    app.limit = rows.len().saturating_sub(visible);
    app.offset = app.offset.min(app.limit);
    if app.limit > 0 {
        arrows(c, app, x + w - 164, y + 16, visible as i32);
    }
    for (i, (heading, row)) in rows.iter().skip(app.offset).take(visible).enumerate() {
        let line = y + 82 + i as i32 * 24;
        if *heading {
            c.text(x + 20, line, 16, true, TEAL, row);
        } else {
            c.text(x + 20, line, 15, false, INK, row);
        }
    }
}

// Never fit or elide approval text. Keep the controls at the bottom, away
// from report content even at the 800×540 minimum framebuffer resolution.
fn lines(c: &mut Canvas, app: &mut App, r: Rect, title: &str, content: &str, review: bool) {
    let Rect(x, y, w, h) = r;
    panel(c, r);
    c.text(
        x + 20,
        y + 18,
        18,
        true,
        if review { WARN } else { INK },
        title,
    );
    c.rect(Rect(x + 20, y + 51, w - 40, 1), 0, EDGE);
    let rows = c.wrap(content, 15, w - 47);
    let visible = ((h - 72) / 22).max(1) as usize;
    app.limit = rows.len().saturating_sub(visible);
    app.offset = app.offset.min(app.limit);
    let consult = !review && app.desk.summary.is_some();
    if consult {
        button(
            c,
            app,
            Rect(x + w - 158, y + 9, 138, 34),
            Action::ConsultOffline,
            if app.net.0 == "ready" {
                "Chiedi all’AI   G"
            } else {
                "Prepara chat   G"
            },
            false,
        );
    }
    if app.limit > 0 {
        arrows(
            c,
            app,
            x + w - if consult { 169 } else { 20 },
            y + 10,
            visible as i32,
        );
    }
    for (i, line) in rows.iter().skip(app.offset).take(visible).enumerate() {
        c.text(x + 21, y + 65 + i as i32 * 22, 15, false, INK, line);
    }
}

fn running(c: &mut Canvas, app: &mut App, r: Rect, task: Task) {
    let Rect(x, y, w, h) = r;
    panel(c, r);
    c.text(x + 21, y + 23, 18, true, INK, task.title());
    let width = w - 42;
    let left = x + 21;
    let p = app
        .work
        .as_ref()
        .map(|work| work.started.elapsed().as_millis())
        .unwrap_or_default();
    let at = (p / 6 % (2 * width as u128)) as i32;
    let at = if at > width { 2 * width - at } else { at };
    c.rect(Rect(left, y + 65, width, 6), 3, PALE);
    c.rect(Rect(left + at * 3 / 4, y + 65, width / 4, 6), 3, TEAL);
    for (i, line) in c
        .wrap(&app.desk.progress, 15, width)
        .iter()
        .take(3)
        .enumerate()
    {
        c.text(left, y + 96 + i as i32 * 22, 15, false, MUTED, line);
    }
    if app.desk.can_stop() {
        button(
            c,
            app,
            Rect(left, y + h - 60, 174, 38),
            Action::StopOffline,
            "Ferma   Esc",
            false,
        );
    }
}

fn worklist(c: &mut Canvas, app: &mut App, r: Rect) {
    let Some(list) = app.desk.worklist.clone() else {
        return;
    };
    let Rect(x, y, w, h) = r;
    let left = x + 20;
    panel(c, r);
    c.text(
        left,
        y + 20,
        19,
        true,
        INK,
        "Quale problema vuoi controllare?",
    );
    c.text(
        left,
        y + 51,
        14,
        false,
        MUTED,
        "Ogni scelta avvia una diagnosi. Torna qui con L dopo il controllo.",
    );
    let pitch = ((h - 187) / 3).clamp(39, 62);
    let mut row = y + 80;
    for (number, name) in [
        (1, "1   Stampa"),
        (2, "2   Ricerca Windows"),
        (3, "3   Rete e Windows Update"),
    ] {
        if app.desk.scope(number).is_none() {
            continue;
        }
        button(
            c,
            app,
            Rect(left, row, 239, pitch - 7),
            Action::Scope(number),
            name,
            false,
        );
        c.text(
            left + 259,
            row + (pitch - 21) / 2,
            14,
            true,
            INK,
            list.status(number),
        );
        row += pitch;
    }
    let reverse = list.reverse();
    #[cfg(feature = "rescue-windows-offline-lab")]
    if app.desk.batch_mask().is_some() {
        let summary = c.fit(&reverse, 14, true, w - 48);
        c.text(left, row + 4, 14, true, TEAL, &summary);
        let yb = y + h - 55;
        if row + 48 < yb {
            c.text(
                left,
                row + 27,
                14,
                false,
                MUTED,
                "Full Auto prepara un solo piano per tutte le voci richieste.",
            );
        }
        button(
            c,
            app,
            Rect(left, yb, 200, 40),
            Action::Batch(crate::gui::full::Command::Prepare(false)),
            "Full Auto   A",
            true,
        );
        button(
            c,
            app,
            Rect(left + 213, yb, 211, 40),
            Action::Batch(crate::gui::full::Command::Prepare(true)),
            "Verifica ripristino   U",
            false,
        );
        return;
    }
    for (s, bold) in [
        (reverse.as_str(), true),
        (
            "Prima del riavvio, scegli il numero, premi U e verifica il backup prima di confermare.",
            false,
        ),
        (
            "Ogni modifica richiede il suo piano. Verifica le funzioni in Windows dopo il riavvio.",
            false,
        ),
    ] {
        for line in c.wrap(s, 14, w - 48) {
            c.text(
                left,
                row + 6,
                14,
                bold,
                if bold { TEAL } else { MUTED },
                &line,
            );
            row += 20;
        }
    }
}

#[cfg(feature = "rescue-windows-offline-lab")]
fn batch_panel(c: &mut Canvas, app: &mut App, r: Rect) {
    use crate::gui::full::{Command, Phase};
    let Rect(x, y, w, h) = r;
    let Some(s) = app.full.as_ref() else {
        return;
    };
    let (phase, undo, direct) = (s.phase, s.undo, !s.undo && s.mask & 8 != 0);
    let title = match phase {
        Phase::Reading => "Controllo dei componenti",
        Phase::Ready => "Full Auto   /   Piano proposto",
        Phase::Confirm if undo => "Conferma il ripristino dai backup",
        Phase::Confirm => "Conferma il piano completo",
        Phase::Writing => "Operazione in corso   ·   Mantieni il PC acceso",
        Phase::Complete if undo => "Ripristino verificato",
        Phase::Complete => "Interventi verificati sul disco",
        Phase::Failed => "Piano interrotto",
        Phase::Discussing => return,
    };
    let running = matches!(phase, Phase::Reading | Phase::Writing);
    let content = if running {
        if app.desk.progress.is_empty() {
            "Attendo la verifica del volume…".to_string()
        } else {
            app.desk.progress.clone()
        }
    } else {
        s.text.clone()
    };
    lines(
        c,
        app,
        Rect(x, y, w, h - 54),
        title,
        &content,
        phase == Phase::Confirm,
    );
    if running {
        return;
    }
    let top = y + h - 42;
    button(
        c,
        app,
        Rect(x, top, 133, 40),
        Action::Batch(Command::Back),
        "Elenco   L",
        false,
    );
    if phase == Phase::Ready {
        button(
            c,
            app,
            Rect(x + w - 368, top, 168, 40),
            Action::Batch(Command::Discuss),
            "Chiedi all’AI   G",
            false,
        );
        button(
            c,
            app,
            Rect(x + w - 190, top, 190, 40),
            Action::Batch(Command::Review),
            "Esamina piano   P",
            true,
        );
    } else if phase == Phase::Confirm {
        if app.offset < app.limit {
            button(
                c,
                app,
                Rect(x + w - 218, top, 218, 40),
                Action::Scroll(1),
                "Leggi il resto del piano",
                true,
            );
        } else {
            let label = if undo {
                "Ripristina i passaggi indicati   S"
            } else if direct {
                "Confermo piano e accesso diretto   S"
            } else {
                "Confermo il piano   S"
            };
            button(
                c,
                app,
                Rect(x + w - 330, top, 330, 40),
                Action::Batch(Command::Confirm),
                label,
                true,
            );
        }
    } else if app.handoff.available() {
        button(
            c,
            app,
            Rect(x + w - 206, top, 206, 40),
            Action::ShowHandoff(false),
            "Rapporto   H",
            true,
        );
    }
}

pub(super) fn workbench(c: &mut Canvas, app: &mut App, r: Rect) {
    let Rect(x, y, w, h) = r;
    let compact = h < 520;
    let bar = if compact { 57 } else { 70 };
    volume(c, app, Rect(x, y, w, bar));
    #[cfg(feature = "rescue-windows-offline-lab")]
    if app.full.is_some() {
        batch_panel(c, app, Rect(x, y + bar + 11, w, h - bar - 11));
        return;
    }
    if let Some(task) = app.desk.task.filter(|_| app.desk.busy()) {
        running(c, app, Rect(x, y + bar + 14, w, h - bar - 14), task);
        return;
    }
    let bh = if compact { 37 } else { 45 };
    let top = y + bar + 11;
    if matches!(app.desk.intent, Intent::Worklist(_)) {
        worklist(c, app, Rect(x, top, w, y + h - top));
        return;
    }
    let efi = app.desk.efi;
    let columns = if efi
        || app.desk.intent.service()
        || app.desk.intent.link().is_some()
        || app.desk.intent.network()
    {
        3
    } else {
        4
    };
    let col = (w + 8) / columns - 8;
    let first = match app.desk.intent {
        Intent::Antivirus => Task::Quick,
        Intent::Restore => Task::Recovery,
        Intent::RestoreService => Task::ServiceRecovery,
        Intent::RestoreSearch => Task::SearchRecovery,
        Intent::RestoreLink(kind) => Task::LinkRecovery(kind),
        Intent::RestoreBoot | Intent::RestoreBcd => Task::BootRecovery,
        _ => Task::Inspect,
    };
    let intent = app.desk.intent;
    let actions = [
        (Task::Inspect, "Diagnosi   D"),
        (Task::Quick, "AV rapido   V"),
        (Task::Full, "AV completo   C"),
        (Task::Update, "Firme online   A"),
        (Task::BootPlan, "Piano avvio   T"),
        (Task::BootRecovery, "Backup avvio   B"),
        (Task::Plan, "Piano hosts   P"),
        (Task::Recovery, "Backup hosts   U"),
    ]
    .into_iter()
    .filter(|(task, _)| !matches!(intent, Intent::Quarantine(_)) || *task != Task::Inspect)
    .map(|(task, text)| {
        let task = app.desk.route(task);
        let label = match task {
            Task::Inventory => "Riconta   D",
            Task::ExportPlan => "Piano copia   P",
            Task::QPlan => "Quarantena   P",
            Task::QRecovery => "Ripristina   U",
            Task::ServicePlan => "Piano stampa   P",
            Task::ServiceRecovery => "Backup stampa   U",
            Task::SearchPlan => "Piano ricerca   P",
            Task::SearchRecovery => "Backup ricerca   U",
            Task::LinkPlan(Link::Ethernet) => "Piano Ethernet   P",
            Task::LinkPlan(Link::Proxy) => "Piano WinHTTP   P",
            Task::LinkRecovery(Link::Ethernet) => "Backup Ethernet   U",
            Task::LinkRecovery(Link::Proxy) => "Backup WinHTTP   U",
            _ => text,
        };
        (task, label)
    })
    .filter(|(task, _)| app.desk.permits(*task))
    .collect::<Vec<_>>();
    for (i, (task, text)) in actions.into_iter().enumerate() {
        let area = Rect(
            x + (col + 8) * (i as i32 % columns),
            top + (bh + 8) * (i as i32 / columns),
            col,
            bh,
        );
        let highlight = app.desk.next.or(app.desk.task).unwrap_or(first) == task;
        button(c, app, area, Action::StartOffline(task), text, highlight);
    }
    let body = if app.desk.efi
        || intent.service()
        || intent.link().is_some()
        || intent.network()
        || matches!(intent, Intent::Integrity | Intent::Inventory(_))
        || app.desk.protected
    {
        top + bh + 13
    } else {
        top + bh * 2 + 21
    };
    let rect = Rect(x, body, w, y + h - body);
    if let Some(task) = app.desk.task {
        let text = app.desk.lines.join("\n");
        let title = if task == Task::Inspect && intent == Intent::Integrity {
            "Integrità di Windows · SFC e DISM"
        } else if task == Task::Inspect && intent.network() {
            "Rete e Windows Update"
        } else {
            task.title()
        };
        lines(
            c,
            app,
            rect,
            title,
            if text.trim().is_empty() {
                "Nessun risultato verificabile. Ripeti la diagnosi."
            } else {
                &text
            },
            false,
        );
    } else {
        let top = body;
        panel(c, rect);
        let left = x + 20;
        let pitch = if compact { 65 } else { 79 };
        let instructions = if app.desk.protected || matches!(intent, Intent::Inventory(_)) {
            [
                (
                    "Solo lettura",
                    "D ripete il controllo sul volume selezionato. Nessun file viene copiato.",
                ),
                (
                    "Dati da proteggere",
                    "Prima di intervenire, usa un altro supporto e verifica i contenuti della copia.",
                ),
                (
                    "Limiti",
                    "App e dati cloud richiedono una verifica dedicata.",
                ),
            ]
        } else if intent == Intent::Integrity {
            [
                (
                    "Diagnosi in sola lettura",
                    "D legge i registri. Premi G per il parere sui risultati.",
                ),
                (
                    "SFC e DISM richiedono Windows avviato",
                    "Apri KernAid.exe dalla stessa chiavetta in Windows.",
                ),
                (
                    "P97 · Controllo e riparazione",
                    "Scrivi «Controlla SFC e DISM». Per riparare serve un disco separato.",
                ),
            ]
        } else if app.desk.service_pending {
            [
                (
                    "Recupero in sospeso",
                    "Premi D per identificare il componente interessato.",
                ),
                (
                    "Ripristino prima del riavvio",
                    "Nella scheda del componente indicato usa U per verificare il backup.",
                ),
                (
                    "Controllo finale",
                    "Ripeti la diagnosi prima di qualsiasi altro intervento.",
                ),
            ]
        } else if app.desk.efi {
            [
                (
                    "Windows Boot Manager e archivio BCD",
                    "D controlla il gestore e la configurazione di avvio sulla partizione EFI.",
                ),
                (
                    "Piano di riparazione",
                    "T prepara il piano. B cerca il backup sulla stessa partizione.",
                ),
                (
                    "Volume Windows protetto",
                    "L’accesso alla partizione EFI non sblocca i dati cifrati da BitLocker.",
                ),
            ]
        } else if let Some(kind) = intent.link() {
            [
                (
                    kind.label(),
                    "D legge la configurazione sul volume Windows selezionato.",
                ),
                match intent {
                    Intent::InspectLink(_) => (
                        "Solo diagnosi",
                        "In questa vista non sono disponibili interventi.",
                    ),
                    Intent::RestoreLink(_) => (
                        "Ripristino",
                        "U verifica il backup prima di annullare la modifica.",
                    ),
                    _ => (
                        "Piano e backup",
                        "P esamina il piano. U verifica il backup dello stesso componente.",
                    ),
                },
                ("Verifica in Windows", kind.verify()),
            ]
        } else if intent.network() {
            [
                (
                    "Ethernet e Windows Update",
                    "D rilegge la configurazione sul volume selezionato.",
                ),
                match intent {
                    Intent::RepairNetwork => (
                        "Un componente alla volta",
                        "Ogni intervento richiede un piano e una conferma separata.",
                    ),
                    Intent::RestoreNetwork => (
                        "Un backup alla volta",
                        "Controlla i backup nella sequenza indicata.",
                    ),
                    _ => (
                        "Solo diagnosi",
                        "In questa vista non sono disponibili interventi.",
                    ),
                },
                (
                    "Dopo il riavvio",
                    "Verifica la connessione e prova una ricerca con Windows Update.",
                ),
            ]
        } else if intent == Intent::ServicesOnly {
            [
                (
                    "Solo diagnosi",
                    "D controlla le modalità di avvio salvate sul disco.",
                ),
                (
                    "Un servizio alla volta",
                    "In chat indica Spooler di stampa oppure Windows Search.",
                ),
                (
                    "Altri servizi",
                    "Per verificare gli altri servizi usa Windows.",
                ),
            ]
        } else if intent.service() {
            [
                (
                    if intent.search() {
                        "Windows Search"
                    } else {
                        "Spooler di stampa"
                    },
                    "D controlla la modalità di avvio salvata in Windows.",
                ),
                (
                    "Configurazione e backup",
                    "P prepara il piano. U verifica il backup di questo servizio.",
                ),
                (
                    "Annullamento di più interventi",
                    "Annulla le modifiche ai servizi dall’ultima alla prima.",
                ),
            ]
        } else {
            [
                (
                    "Avvio di Windows",
                    "D verifica il sistema. T esamina winload.efi e B cerca il suo backup.",
                ),
                (
                    "ClamAV · Scansione locale",
                    "A aggiorna le firme in RAM. Scegli V per il controllo rapido o C per il volume.",
                ),
                (
                    "Laboratorio · Windows Update",
                    "P esamina i blocchi in hosts. U controlla il backup prima del ripristino.",
                ),
            ]
        };
        for (i, (title, note)) in instructions.into_iter().enumerate() {
            let line = top + 16 + pitch * i as i32;
            c.text(left, line, 16, true, INK, title);
            c.text(left, line + 25, 14, false, MUTED, note);
        }
    }
}

pub(super) fn confirmation(c: &mut Canvas, app: &mut App, r: Rect) {
    let Rect(x, y, w, h) = r;
    volume(c, app, Rect(x, y, w, 58));
    let undo = matches!(
        app.desk.proposed(),
        Some(
            Task::Undo | Task::BootUndo | Task::ServiceUndo | Task::SearchUndo | Task::LinkUndo(_)
        )
    );
    let title = match app.desk.proposed() {
        Some(Task::ExportApply) => "Copiare le categorie selezionate?",
        Some(Task::QApply) => "Isolare il file segnalato?",
        Some(Task::QUndo) => "Ripristinare un file potenzialmente pericoloso?",
        Some(Task::Undo) => "Ripristinare il file hosts dal backup?",
        Some(Task::Apply) => "Applicare la modifica a hosts?",
        Some(Task::ServiceApply) => "Impostare lo Spooler su avvio automatico?",
        Some(Task::ServiceUndo) => "Ripristinare le impostazioni dello Spooler?",
        Some(Task::SearchApply) => "Windows Search su avvio automatico?",
        Some(Task::SearchUndo) => "Ripristinare Windows Search dal backup?",
        Some(Task::LinkApply(Link::Ethernet)) => "Riabilitare la scheda Ethernet di Windows?",
        Some(Task::LinkUndo(Link::Ethernet)) => "Ripristinare il backup Ethernet?",
        Some(Task::LinkApply(Link::Proxy)) => "Impostare l’accesso diretto WinHTTP?",
        Some(Task::LinkUndo(Link::Proxy)) => "Ripristinare il proxy WinHTTP dal backup?",
        Some(Task::BootApply) if app.desk.bcd => "Ricostruire l’archivio BCD?",
        Some(Task::BootUndo) if app.desk.bcd => "Annullare la ricostruzione del BCD?",
        Some(Task::BootApply) if app.desk.efi => "Riparare Windows Boot Manager?",
        Some(Task::BootApply) => "Riparare winload.efi?",
        Some(Task::BootUndo) if app.desk.efi => "Annullare la riparazione di Boot Manager?",
        Some(Task::BootUndo) => "Annullare la riparazione di winload.efi?",
        _ => "Nessun piano verificato",
    };
    let direct = app.desk.proposed() == Some(Task::LinkApply(Link::Proxy));
    let mut content = app.desk.lines.join("\n");
    if direct {
        content.push_str("\nIl controllo offline non indica se il proxy locale è attivo. Conferma solo se i criteri del PC prevedono l’accesso diretto senza proxy.");
    }
    lines(c, app, Rect(x, y + 70, w, h - 137), title, &content, true);
    let bottom = y + h - 48;
    button(
        c,
        app,
        Rect(x, bottom, 167, 42),
        Action::CancelOffline,
        "Annulla   Esc",
        false,
    );
    if app.offset < app.limit {
        button(
            c,
            app,
            Rect(x + w - 234, bottom, 234, 42),
            Action::Scroll(4),
            "Leggi il resto del piano",
            false,
        );
    } else {
        let area = Rect(x + w - 248, bottom, 248, 42);
        let hot = target(c, app, area, Action::ConfirmOffline);
        c.rect(area, 8, if hot { 0x792710 } else { WARN });
        let label = if app.desk.proposed() == Some(Task::ExportApply) {
            "Copia e verifica   S"
        } else if app.desk.proposed() == Some(Task::QApply) {
            "Isola il file   S"
        } else if app.desk.proposed() == Some(Task::QUndo) {
            "Ripristina il file   S"
        } else if direct {
            "Sì, voglio accesso diretto   S"
        } else if app.desk.proposed() == Some(Task::BootUndo) {
            "Confermo l’annullamento   S"
        } else if undo {
            "Confermo il ripristino   S"
        } else {
            "Confermo la riparazione   S"
        };
        let width = c.measure(label, 14, true);
        c.text(
            area.0 + (area.2 - width) / 2,
            bottom + 14,
            14,
            true,
            WHITE,
            label,
        );
    }
}
