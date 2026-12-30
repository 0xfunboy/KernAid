//! Read only the manager's local snapshots. The console never queries NICs.
use super::{assistant, mark};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    fs,
    io::{self, Write},
    path::Path,
};

fn status(token: &str, leased: bool) -> (&'static str, &'static str) {
    if token == "disabled" {
        return ("disabled", "disattivata in emergenza");
    }
    if leased {
        return ("ready", "DHCP attivo");
    }
    match token {
        "no-device" => ("no-device", "nessuna scheda"),
        "no-link" => ("no-link", "nessun collegamento"),
        "dhcp" => ("dhcp", "richiesta DHCP"),
        "no-lease" => ("no-lease", "DHCP non riuscito"),
        "timeout" => ("timeout", "scheda lenta, riprovo"),
        _ => ("scanning", "ricerca in corso"),
    }
}

pub(super) fn kind() -> &'static str {
    if fs::read_to_string("/run/net-ready").map_or_else(
        |_| Path::new("/run/wifi-selected").is_file(),
        |s| s.starts_with("wlan"),
    ) {
        "Wi-Fi"
    } else {
        "Ethernet"
    }
}

pub(super) fn current() -> (&'static str, &'static str) {
    let token = fs::read_to_string("/run/net-state").unwrap_or_default();
    status(token.trim(), assistant::ready())
}

pub(super) fn refresh() -> &'static str {
    if Path::new("/run/net-disabled").exists() {
        "Rete disattivata. Riavvia con Diagnosi assistita per usare l'AI."
    } else if fs::write("/run/net-refresh", b"").is_ok() {
        "Nuova richiesta DHCP. Se disponibile, provo la porta successiva."
    } else {
        "Impossibile rinnovare la rete."
    }
}

pub(super) fn show(state: (&str, &str)) {
    print!(
        "  \x1b[1;36m[Invio] Diagnosi AI\x1b[0m   Gemrouter   |   {} {}",
        kind(),
        state.1
    );
    mark(&format!("KERNAID_NET state={}", state.0));
}

// Linux virtual console, canonical input. Refresh a single row in place,
// preserving the cursor and any partially typed command. No stdin reader
// remains active when the consent dialog or hidden credential prompt opens.
pub(super) fn read_choice(mut state: (&str, &str)) -> String {
    let stdin = io::stdin();
    let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
    let interval = Timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    print!("\n> ");
    let _ = io::stdout().flush();
    while matches!(poll(&mut fds, Some(&interval)), Ok(0)) {
        let new = current();
        if state != new {
            print!("\x1b7\x1b[3;1H\x1b[2K");
            show(new);
            print!("\x1b8");
            let _ = io::stdout().flush();
            state = new;
        }
    }
    super::input_line()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_trust_a_stale_or_arbitrary_status() {
        assert_eq!(status("ready", false).0, "scanning");
        assert_eq!(status("invalid\x1b[2J", false).0, "scanning");
        assert_eq!(status("dhcp", true).0, "ready");
        assert_eq!(status("disabled", true).0, "disabled");
        assert_eq!(status("no-link", false).0, "no-link");
    }
}
