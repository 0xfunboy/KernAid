//! Single local, session-only personal Wi-Fi connection. No provider or shell
//! tool can reach this module. The network manager owns DHCP, route and DNS.
use super::{
    Device,
    bench_hw::{self, Radio},
    mark,
};
use rustix::process::{self, Signal};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, PipeReader, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt},
        net::UnixDatagram,
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command, ExitCode, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const CONTROL: &str = "/run/ka-wpa";
const SELECTED: &str = "/run/wifi-selected";
const READY: &str = "/run/net-ready";
const REFRESH: &str = "/run/net-refresh";
const TICK: Duration = Duration::from_millis(100);
const BUSY: &str = "Wi-Fi occupato. Attendi o disconnetti la sessione corrente.";
const CANCELLED: &str = "Connessione Wi-Fi annullata.";
const START_FAILED: &str = "Impossibile avviare il client Wi-Fi dalla chiavetta.";
const CLEANUP_FAILED: &str = "Chiusura Wi-Fi non verificata. Riavvia Rescue prima di riprovare.";
const RADIO: &str = "Serve una sola scheda Wi-Fi compatibile e inattiva. Controlla F6.";
const DISABLED: &str = "La rete è disattivata in modalità di emergenza.";
const LOST: &str = "Scheda Wi-Fi cambiata o collegamento perso. Controlla F6.";
type Outcome = Result<(), &'static str>;

struct Worker {
    cancel: Arc<AtomicBool>,
    join: JoinHandle<Outcome>,
}
static WORKER: Mutex<Option<Worker>> = Mutex::new(None);

// A complete profile fits even the smallest Linux pipe. Start disabled:
// wpa_supplicant's file parser can treat '#' after a quote as a comment,
// so the password goes directly to its private control socket instead.
fn profile(mut output: impl Write, ssid: &str) -> io::Result<()> {
    writeln!(
        output,
        "ctrl_interface={CONTROL}\nupdate_config=0\np2p_disabled=1\nsae_pwe=2"
    )?;
    write!(output, "network={{\nssid=")?;
    for byte in ssid.bytes() {
        write!(output, "{byte:02x}")?;
    }
    write!(
        output,
        "\nproto=RSN\nkey_mgmt=SAE WPA-PSK\nieee80211w=1\nmem_only_psk=1\ndisabled=1\n}}\n"
    )
}

// A single datagram, not a command line. The SET_NETWORK parser takes all
// bytes between the first and last double quote literally, including spaces.
struct Key(Vec<u8>);

impl Drop for Key {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

fn credentials(ssid: &str, password: &str) -> Result<(PipeReader, Key), &'static str> {
    if ssid.is_empty() || ssid.len() > 32 || ssid.chars().any(char::is_control) {
        return Err("Nome Wi-Fi non valido. Usa da 1 a 32 byte senza caratteri di controllo.");
    }
    if !(8..=63).contains(&password.len()) || !password.bytes().all(|b| (32..=126).contains(&b)) {
        return Err("Usa una password WPA2 o WPA3 Personal da 8 a 63 caratteri ASCII stampabili.");
    }
    let (reader, writer) = io::pipe().map_err(|_| START_FAILED)?;
    profile(writer, ssid).map_err(|_| START_FAILED)?;
    let prefix = b"SET_NETWORK 0 psk \"";
    let mut key = Vec::with_capacity(prefix.len() + password.len() + 1);
    key.extend_from_slice(prefix);
    key.extend_from_slice(password.as_bytes());
    key.push(b'"');
    Ok((reader, Key(key)))
}

// An exec shim lets the kernel tie the supplicant to its owning UI worker
// without an unsafe pre_exec hook. The worker stays alive for the entire link.
pub(crate) fn client(nic: &str) -> ExitCode {
    let Some(parent) = process::getppid() else {
        return ExitCode::FAILURE;
    };
    let pid = parent.as_raw_pid();
    if pid <= 1
        || process::set_parent_process_death_signal(Some(Signal::KILL)).is_err()
        || process::getppid() != Some(parent)
        || fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .is_none_or(|p| fs::read_link("/proc/self/exe").ok() != Some(p))
        || !fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|s| s.ends_with(b"\0--gui\0"))
        || !fs::metadata("/proc/self/fd/0").is_ok_and(|m| m.file_type().is_fifo())
        || bench_hw::net_disabled()
        || Radio::for_connection().is_none_or(|r| r.name != nic || r.state() != Some(false))
    {
        return ExitCode::FAILURE;
    }
    let _ = Command::new("/run/kernaid-wifi/lib/ld-linux-x86-64.so.2")
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .args([
            "--library-path",
            "/run/kernaid-wifi/lib",
            "--inhibit-cache",
            "/run/kernaid-wifi/bin/wpa_supplicant",
            "-Dnl80211",
            "-i",
            nic,
            "-c/proc/self/fd/0",
            "-qq",
        ])
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .exec();
    ExitCode::FAILURE
}

// Never infer successful authentication from carrier. Read fixed fields
// from the supplicant serving this one, non-updatable network block.
fn authenticated(data: &[u8]) -> bool {
    if data.last() != Some(&b'\n') || data.len() >= 4096 {
        return false;
    }
    let field = |key: &[u8]| {
        let mut found = data
            .split(|b| *b == b'\n')
            .filter_map(|row| row.strip_prefix(key));
        let value = found.next()?;
        found.next().is_none().then_some(value)
    };
    field(b"wpa_state=") == Some(b"COMPLETED")
        && field(b"id=") == Some(b"0")
        && matches!(
            field(b"key_mgmt="),
            Some(b"WPA2-PSK" | b"SAE" | b"WPA2-PSK-SHA256")
        )
}

// Only locally generated, short interface names ever appear in these files.
fn lease(name: &str) -> bool {
    fs::read_to_string(READY).is_ok_and(|v| v.trim_end() == name)
}

fn signal_selection(name: &str) -> Outcome {
    let mut file = OpenOptions::new()
        .mode(0o600)
        .create_new(true)
        .write(true)
        .open(SELECTED)
        .map_err(|_| BUSY)?;
    if writeln!(file, "{name}").is_err() || fs::write(REFRESH, b"").is_err() {
        let _ = fs::remove_file(SELECTED);
        return Err(START_FAILED);
    }
    Ok(())
}

fn enable_network(socket: &UnixDatagram, key: &Key, cancel: &AtomicBool) -> bool {
    let acknowledged = |request: &[u8]| {
        let mut reply = [0; 16];
        !cancel.load(Ordering::Acquire)
            && socket.send(request).is_ok_and(|n| n == request.len())
            && socket
                .recv(&mut reply)
                .is_ok_and(|n| &reply[..n] == b"OK\n")
    };
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .is_ok()
        && socket.set_write_timeout(Some(TICK)).is_ok()
        && acknowledged(&key.0)
        && acknowledged(b"ENABLE_NETWORK 0")
}

struct Session {
    child: Child,
    radio: Radio,
    selected: bool,
}

impl Session {
    fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn probe<T>(&self, request: impl FnOnce(&UnixDatagram) -> T) -> Option<T> {
        let src = Path::new(CONTROL).join(".probe");
        let socket = UnixDatagram::bind(&src).ok()?;
        let result = socket
            .connect(Path::new(CONTROL).join(&self.radio.name))
            .ok()
            .map(|()| request(&socket));
        let _ = fs::remove_file(src);
        result
    }

    fn authorized(&self) -> bool {
        self.probe(|socket| {
            let mut buf = [0; 4096];
            socket.set_read_timeout(Some(TICK)).is_ok()
                && socket.set_write_timeout(Some(TICK)).is_ok()
                && socket.send(b"STATUS").is_ok()
                && socket
                    .recv(&mut buf)
                    .is_ok_and(|n| authenticated(&buf[..n]))
        }) == Some(true)
    }

    fn establish(&mut self, key: Key, cancel: &AtomicBool) -> Outcome {
        let mut pending = Some(key);
        let mut deadline = Instant::now() + Duration::from_secs(35);
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(CANCELLED);
            }
            if !self.alive() {
                return Err("Client Wi-Fi arrestato. Verifica driver e blocco radio in F6.");
            }
            if bench_hw::net_disabled() || Radio::for_connection().as_ref() != Some(&self.radio) {
                return Err(LOST);
            }
            if let Some(key) = pending.as_ref() {
                match self.probe(|socket| enable_network(socket, key, cancel)) {
                    Some(true) => pending = None,
                    Some(false) => return Err(START_FAILED),
                    None if Instant::now() >= deadline => return Err(START_FAILED),
                    None => (),
                }
            } else if !self.selected {
                if self.authorized() {
                    mark("KERNAID_WIFI_ASSOCIATED");
                    signal_selection(&self.radio.name)?;
                    self.selected = true;
                    deadline = Instant::now() + Duration::from_secs(25);
                } else if Instant::now() >= deadline {
                    return Err(
                        "Associazione non riuscita. Controlla nome, password, segnale e protezione WPA2/WPA3 Personal.",
                    );
                }
            } else if lease(&self.radio.name) && self.authorized() {
                mark("KERNAID_WIFI_DHCP_OK");
                return Ok(());
            } else if Instant::now() >= deadline {
                return Err("Wi-Fi associato, ma manca un indirizzo DHCP. Verifica il router.");
            }
            thread::sleep(TICK);
        }
    }

    fn maintain(&mut self, cancel: &AtomicBool) {
        let mut last_ready = Instant::now();
        while !cancel.load(Ordering::Acquire) && self.alive() && !bench_hw::net_disabled() {
            if Radio::for_connection().as_ref() != Some(&self.radio)
                || !fs::read_to_string(SELECTED).is_ok_and(|s| s.trim_end() == self.radio.name)
            {
                break;
            }
            if lease(&self.radio.name) && self.authorized() {
                last_ready = Instant::now();
            }
            if last_ready.elapsed() > Duration::from_secs(30) {
                break;
            }
            thread::sleep(Duration::from_millis(500));
        }
    }

    fn close(mut self) -> Outcome {
        let name = &self.radio.name;
        if self.selected && fs::read_to_string(SELECTED).is_ok_and(|s| s.trim_end() == *name) {
            let _ = fs::remove_file(SELECTED);
            let _ = fs::write(REFRESH, b"");
        }
        // Keep ownership of the child until reaped. No lookup by process name.
        if self.alive() {
            if let Some(pid) = process::Pid::from_raw(self.child.id() as i32) {
                let _ = process::kill_process(pid, Signal::TERM);
            }
            let start = Instant::now();
            while self.alive() && start.elapsed() < Duration::from_secs(2) {
                thread::sleep(TICK);
            }
            if self.alive() {
                let _ = self.child.kill();
            }
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while (self.alive() || (self.selected && lease(&self.radio.name)))
            && Instant::now() < deadline
        {
            thread::sleep(TICK);
        }
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            return Err(CLEANUP_FAILED);
        }
        // Never operate on a replacement adapter. Only lower the original
        // interface if unassociated, with no master or carrier.
        if self.radio.state() == Some(true) {
            self.radio.set_up(false);
        }
        let _ = fs::remove_file(Path::new(CONTROL).join(&self.radio.name));
        // A graceful supplicant shutdown may already have removed both.
        if fs::remove_dir(CONTROL).is_err_and(|e| e.kind() != io::ErrorKind::NotFound)
            || self.radio.state() != Some(false)
            || (self.selected && (lease(&self.radio.name) || Path::new(SELECTED).exists()))
        {
            return Err(CLEANUP_FAILED);
        }
        mark("KERNAID_WIFI_STOPPED");
        Ok(())
    }
}

fn supervise(
    radio: Radio,
    pipe: PipeReader,
    key: Key,
    cancel: &AtomicBool,
    notify: &mpsc::Sender<Outcome>,
) -> Outcome {
    let _guard = bench_hw::RADIO_OPERATION.try_lock().map_err(|_| BUSY)?;
    if cancel.load(Ordering::Acquire) {
        return Err(CANCELLED);
    }
    if !radio.managed_and_idle(cancel) || lease(&radio.name) || Path::new(SELECTED).exists() {
        return Err(RADIO);
    }
    DirBuilder::new()
        .mode(0o700)
        .create(CONTROL)
        .map_err(|_| START_FAILED)?;
    let result = Command::new("/proc/self/exe")
        .env_clear()
        .current_dir("/")
        .args(["--wifi-client", &radio.name])
        .stdin(pipe)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(child) = result else {
        let _ = fs::remove_dir(CONTROL);
        return Err(START_FAILED);
    };
    let mut session = Session {
        child,
        radio,
        selected: false,
    };
    let connected = session.establish(key, cancel);
    if connected.is_ok() && notify.send(Ok(())).is_ok() {
        session.maintain(cancel);
    }
    session.close()?;
    connected
}

pub(crate) fn active() -> bool {
    WORKER.try_lock().map_or(true, |state| {
        state.as_ref().is_some_and(|job| !job.join.is_finished())
    })
}

pub(crate) fn disconnect() -> Result<(), String> {
    let mut state = WORKER.try_lock().map_err(|_| BUSY)?;
    let Some(job) = state.as_ref() else {
        return Ok(());
    };
    job.cancel.store(true, Ordering::Release);
    let deadline = Instant::now() + Duration::from_secs(9);
    while !job.join.is_finished() && Instant::now() < deadline {
        thread::sleep(TICK);
    }
    if !job.join.is_finished() {
        return Err(CLEANUP_FAILED.into());
    }
    let job = state.take().ok_or(CLEANUP_FAILED)?;
    match job.join.join() {
        Ok(Err(CLEANUP_FAILED)) | Err(_) => Err(CLEANUP_FAILED.into()),
        _ => Ok(()),
    }
}

pub(crate) fn connect(
    disks: &[Device],
    ssid: &str,
    password: &str,
    cancel: &AtomicBool,
) -> Result<(), String> {
    if bench_hw::net_disabled() {
        return Err(DISABLED.into());
    }
    if cancel.load(Ordering::Acquire) {
        return Err(CANCELLED.into());
    }
    let (pipe, key) = credentials(ssid, password)?;
    let mut state = WORKER.try_lock().map_err(|_| BUSY)?;
    if state.as_ref().is_some_and(|job| !job.join.is_finished()) {
        return Err(BUSY.into());
    }
    let _ = bench_hw::load_wifi();
    let start = Instant::now();
    let radio = loop {
        if cancel.load(Ordering::Acquire) {
            return Err(CANCELLED.into());
        }
        if let Some(radio) = Radio::for_connection() {
            break radio;
        }
        if start.elapsed() > Duration::from_secs(3) {
            return Err(RADIO.into());
        }
        thread::sleep(TICK);
    };
    crate::offline::prepare_wifi(disks)?;
    if cancel.load(Ordering::Acquire) {
        return Err(CANCELLED.into());
    }
    let (notify, receive) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let join = thread::Builder::new()
        .spawn(move || {
            let result = supervise(radio, pipe, key, &flag, &notify);
            if result.is_err() {
                let _ = notify.send(result);
            }
            result
        })
        .map_err(|_| START_FAILED)?;
    *state = Some(Worker { cancel: stop, join });
    drop(state);
    let start = Instant::now();
    loop {
        if cancel.load(Ordering::Acquire) || start.elapsed() > Duration::from_secs(73) {
            disconnect()?;
            return Err(CANCELLED.into());
        }
        match receive.recv_timeout(TICK) {
            Ok(Ok(())) if cancel.load(Ordering::Acquire) => {
                disconnect()?;
                return Err(CANCELLED.into());
            }
            Ok(result) => return result.map_err(String::from),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(START_FAILED.into()),
            Err(mpsc::RecvTimeoutError::Timeout) => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn profile_starts_disabled_and_key_is_one_literal_datagram() {
        let pipe = credentials(" #é\"", " a\"#b=\\ ");
        assert!(pipe.is_ok());
        let Ok((mut pipe, key)) = pipe else {
            return;
        };
        let mut text = String::new();
        assert!(pipe.read_to_string(&mut text).is_ok());
        assert_eq!(
            text.lines()
                .filter(|row| row.starts_with("network="))
                .count(),
            1
        );
        assert!(text.contains("\nssid=2023c3a922\n"));
        assert!(text.contains("\ndisabled=1\n"));
        assert!(!text.contains("\npsk="));
        assert!(key.0 == b"SET_NETWORK 0 psk \" a\"#b=\\ \"");
        assert!(text.contains("\nproto=RSN\nkey_mgmt=SAE WPA-PSK\n"));
        assert!(text.contains("update_config=0"));
        assert!(!text.contains("NONE"));
    }

    #[test]
    fn no_enable_without_exact_key_acknowledgment() -> Result<(), Box<dyn std::error::Error>> {
        let (_, key) = credentials("lab", " a\"#b=\\ ")?;
        let (client, server) = UnixDatagram::pair()?;
        server.set_nonblocking(true)?;
        let cancel = AtomicBool::new(true);
        let mut packet = [0u8; 128];
        assert!(!enable_network(&client, &key, &cancel));
        assert!(server.recv(&mut packet).is_err());
        cancel.store(false, Ordering::Release);
        for reply in [b"FAIL\n".as_slice(), b"OK\nextra", b"OK\n"] {
            server.send(reply)?;
            let accepted = reply == b"OK\n";
            if accepted {
                server.send(b"OK\n")?;
            }
            assert_eq!(enable_network(&client, &key, &cancel), accepted);
            let n = server.recv(&mut packet)?;
            assert!(packet[..n] == key.0);
            if accepted {
                let n = server.recv(&mut packet)?;
                assert!(&packet[..n] == b"ENABLE_NETWORK 0");
            }
            assert!(server.recv(&mut packet).is_err());
        }
        Ok(())
    }

    #[test]
    fn malformed_fields_are_rejected_before_hardware_access() {
        for ssid in ["", "\0", "\n", "a\rb", &"é".repeat(17)] {
            assert!(credentials(ssid, &"x".repeat(10)).is_err());
        }
        for password in [
            "",
            "abcd\n123",
            "1234567",
            "Aé#23tNx",
            "a\tb12345",
            &"x".repeat(64),
        ] {
            assert!(credentials("a", password).is_err());
        }
        assert!(credentials(&"s".repeat(32), &"x".repeat(63)).is_ok());
    }

    #[test]
    fn association_requires_completed_personal_network_zero() {
        for key in ["WPA2-PSK", "SAE", "WPA2-PSK-SHA256"] {
            let valid = format!("bssid=omitted\nid=0\nkey_mgmt={key}\nwpa_state=COMPLETED\n");
            assert!(authenticated(valid.as_bytes()));
            for invalid in [
                valid.replace(key, "NONE"),
                valid.replace("id=0", "id=1"),
                valid.replace("COMPLETED", "ASSOCIATED"),
                valid.replace("wpa_state=", "ssid=wpa_state="),
                valid.clone() + "id=0\n",
                valid.trim_end().into(),
            ] {
                assert!(!authenticated(invalid.as_bytes()));
            }
        }
        assert!(!authenticated(&[0; 4096]));
    }
}
