//! Linux x86-64 evdev input. No device controls, grabs, subprocesses or
//! persistent input history. The caller owns tty1 and disables its echo.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Event {
    Move(i32, i32),
    Click(i32, i32),
    Scroll(i32), // positive scrolls down
    Key(char),
    Enter,
    Escape,
    Tab,
    Backspace,
    Up,
    Down,
    Left,
    Right,
    F(u8),
}

const BTN_LEFT: u16 = 0x110;
const BTN_TOOL_FINGER: u16 = 0x145;
const BTN_TOUCH: u16 = 0x14a;
const RECORD: usize = 24; // timeval (16), type, code, signed value
const MAX_DEVICES: usize = 64;

struct Device {
    index: u16,
    file: File,
    decoder: Decoder,
}

struct Pointer {
    pos: [i32; 2],
    max: [i32; 2],
}

pub(super) struct Input {
    pointer: Pointer,
    devices: Vec<Device>,
    request: SyncSender<Vec<u16>>,
    found: Receiver<Device>,
    next_scan: Instant,
    tty: Option<File>,
}

fn open_nonblocking(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW)
        .open(path)
}

// Kernel sysfs prints native words most significant first, omitting high zeros.
fn bit(words: &str, n: u16) -> bool {
    words
        .split_ascii_whitespace()
        .rev()
        .nth(usize::from(n / 64))
        .and_then(|word| u64::from_str_radix(word, 16).ok())
        .is_some_and(|word| word & (1 << (n % 64)) != 0)
}

fn discover(known: &[u16], found: &SyncSender<Device>) {
    let Ok(entries) = fs::read_dir("/dev/input") else {
        return;
    };
    for entry in entries.flatten().take(256) {
        let Some(index) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix("event"))
            .and_then(|n| n.parse::<u16>().ok())
        else {
            continue;
        };
        if known.contains(&index) {
            continue;
        }
        let base = format!("/sys/class/input/event{index}/device/capabilities");
        let Ok(keys) = fs::read_to_string(format!("{base}/key")) else {
            continue;
        };
        let keyboard = bit(&keys, 28) && bit(&keys, 30); // Enter and A
        if !keyboard && !bit(&keys, BTN_LEFT) && !bit(&keys, BTN_TOUCH) {
            continue;
        }
        let Ok(file) = open_nonblocking(&format!("/dev/input/event{index}")) else {
            continue;
        };
        let decoder = Decoder {
            keyboard,
            // Finger devices have no fixed absolute coordinate range.
            // Keep them relative to avoid clicks at guessed coordinates.
            touchpad: bit(&keys, BTN_TOOL_FINGER) || bit(&keys, BTN_TOUCH),
            ..Default::default()
        };
        if found
            .try_send(Device {
                index,
                file,
                decoder,
            })
            .is_err()
        {
            break;
        }
    }
}

impl Input {
    pub(super) fn new(width: i32, height: i32) -> Self {
        let (request, scans) = mpsc::sync_channel::<Vec<u16>>(1);
        let (send, found) = mpsc::sync_channel(MAX_DEVICES);
        // A driver can sleep in open() despite O_NONBLOCK. A stalled scan
        // cannot hold up the UI, existing input devices or console fallback.
        let _ = thread::Builder::new().spawn(move || {
            while let Ok(known) = scans.recv() {
                discover(&known, &send);
            }
        });
        let _ = request.try_send(vec![]);
        let size = [width.max(1), height.max(1)];
        Self {
            pointer: Pointer {
                pos: size.map(|n| n / 2),
                max: size.map(|n| n - 1),
            },
            devices: Vec::new(),
            request,
            found,
            next_scan: Instant::now() + Duration::from_millis(500),
            tty: open_nonblocking("/dev/tty1").ok(),
        }
    }

    pub(super) fn has_keyboard(&self) -> bool {
        self.devices.iter().any(|d| d.decoder.keyboard)
    }

    fn drain_tty(&mut self) {
        // A second copy of the input reaches the VT. Prevent it from
        // replaying as console commands if the operator switches modes.
        if let Some(tty) = &mut self.tty {
            let _ = tty.read(&mut [0; 4096]);
        }
    }

    pub(super) fn poll(&mut self) -> Vec<Event> {
        self.drain_tty();
        for device in self.found.try_iter().take(MAX_DEVICES) {
            if self.devices.len() < MAX_DEVICES
                && !self.devices.iter().any(|d| d.index == device.index)
            {
                self.devices.push(device);
            }
        }
        let mut events = Vec::new();
        let mut buf = [0; RECORD * 64];
        self.devices
            .retain_mut(|device| match device.file.read(&mut buf) {
                Ok(0) => false,
                Ok(n) => {
                    device
                        .decoder
                        .decode(&buf[..n], &mut self.pointer, &mut events);
                    true
                }
                Err(error) => matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ),
            });
        if Instant::now() >= self.next_scan {
            let _ = self
                .request
                .try_send(self.devices.iter().map(|d| d.index).collect());
            self.next_scan = Instant::now() + Duration::from_millis(500);
        }
        events
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        self.drain_tty();
    }
}

#[derive(Default)]
struct Decoder {
    keyboard: bool,
    touchpad: bool,
    dropped: bool,
    shift: [bool; 2],
    caps: bool,
    altgr: bool,
    modifiers: [bool; 5],
    last_abs: [Option<i32>; 2],
    moved: bool,
    click: bool,
    tap: Option<(Instant, [i32; 2])>,
}

impl Decoder {
    fn decode(&mut self, data: &[u8], pointer: &mut Pointer, events: &mut Vec<Event>) {
        for raw in data.chunks_exact(RECORD) {
            let ty = u16::from_le_bytes([raw[16], raw[17]]);
            let code = u16::from_le_bytes([raw[18], raw[19]]);
            let value = i32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
            match (ty, code) {
                (0, 3) => {
                    // SYN_DROPPED. Discard partial clicks and stale modifiers.
                    *self = Self {
                        dropped: true,
                        keyboard: self.keyboard,
                        touchpad: self.touchpad,
                        ..Default::default()
                    };
                }
                (0, 0) => {
                    self.dropped = false;
                    let [x, y] = pointer.pos;
                    if std::mem::take(&mut self.moved) {
                        if matches!(events.last(), Some(Event::Move(..))) {
                            events.pop();
                        }
                        events.push(Event::Move(x, y));
                    }
                    if std::mem::take(&mut self.click) {
                        events.push(Event::Click(x, y));
                    }
                }
                _ if self.dropped => (),
                (1, BTN_LEFT) if value == 1 => {
                    self.tap = None;
                    self.click = true;
                }
                (1, BTN_TOUCH) if self.touchpad => {
                    self.last_abs = [None; 2];
                    if value == 1 {
                        self.tap = Some((Instant::now(), pointer.pos));
                    } else if let Some((start, _)) = self.tap.take() {
                        self.click |= start.elapsed() < Duration::from_millis(250);
                    }
                }
                (1, _) if self.keyboard => {
                    if let Some(key) = self.key(code, value) {
                        events.push(key);
                    }
                }
                (2, 8) => events.push(Event::Scroll(-value.clamp(-12, 12))),
                (2 | 3, 0 | 1) => {
                    let axis = usize::from(code);
                    let max = pointer.max[axis];
                    let pos = &mut pointer.pos[axis];
                    *pos = if ty == 2 {
                        pos.saturating_add(value)
                    } else if self.touchpad {
                        // Touchpads report device-specific units. Treat them as
                        // relative movement and reset the origin on finger lift.
                        let last = self.last_abs[axis].replace(value).unwrap_or(value);
                        pos.saturating_add(value.saturating_sub(last))
                    } else {
                        // Standard USB tablet absolute range, including QEMU.
                        ((i64::from(value.clamp(0, 32767)) * i64::from(max) + 16383) / 32767) as i32
                    }
                    .clamp(0, max);
                    if self
                        .tap
                        .is_some_and(|(_, start)| start[axis].abs_diff(*pos) > 8)
                    {
                        self.tap = None;
                    }
                    self.moved = true;
                }
                _ => (),
            }
        }
    }

    fn key(&mut self, code: u16, value: i32) -> Option<Event> {
        if let Some(i) = [29, 97, 56, 125, 126].iter().position(|&n| n == code) {
            self.modifiers[i] = value != 0;
            return None;
        }
        match code {
            42 => self.shift[0] = value != 0,
            54 => self.shift[1] = value != 0,
            58 if value == 1 => self.caps = !self.caps,
            100 => self.altgr = value != 0,
            _ => (),
        }
        // Never repeat actions, especially Enter or consent shortcuts.
        let repeats = matches!(code, 14 | 103 | 105 | 106 | 108);
        if self.modifiers.contains(&true) || !(value == 1 || (value == 2 && repeats)) {
            return None;
        }
        Some(match code {
            1 => Event::Escape,
            14 => Event::Backspace,
            15 => Event::Tab,
            28 | 96 => Event::Enter,
            59..=68 => Event::F((code - 58) as u8),
            87 | 88 => Event::F((code - 76) as u8),
            103 => Event::Up,
            104 => Event::Scroll(-5),
            105 => Event::Left,
            106 => Event::Right,
            108 => Event::Down,
            109 => Event::Scroll(5),
            _ => Event::Key(self.italian(code)?),
        })
    }

    fn italian(&self, code: u16) -> Option<char> {
        let shift = self.shift.contains(&true);
        if self.altgr {
            return match code {
                12 => Some('`'),
                13 => Some('~'),
                18 => Some('€'),
                26 => Some(if shift { '{' } else { '[' }),
                27 => Some(if shift { '}' } else { ']' }),
                39 => Some('@'),
                40 => Some('#'),
                _ => None,
            };
        }
        let (start, plain, upper) = match code {
            2..=13 => (2, "1234567890'ì", "!\"£$%&/()=?^"),
            16..=27 => (16, "qwertyuiopè+", "QWERTYUIOPé*"),
            30..=41 => (30, "asdfghjklòà\\", "ASDFGHJKLç°|"),
            43..=53 => (43, "ùzxcvbnm,.-", "§ZXCVBNM;:_"),
            55 => return Some('*'),
            57 => return Some(' '),
            71..=83 => (71, "789-456+1230.", "789-456+1230."),
            86 => (86, "<", ">"),
            98 => return Some('/'),
            _ => return None,
        };
        let i = usize::from(code - start);
        let ch = plain.chars().nth(i)?;
        if shift ^ (self.caps && ch.is_ascii_alphabetic()) {
            upper.chars().nth(i)
        } else {
            Some(ch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(
        decoder: &mut Decoder,
        pointer: &mut Pointer,
        records: &[(u16, u16, i32)],
    ) -> Vec<Event> {
        let mut events = Vec::new();
        for &(ty, code, value) in records {
            let mut raw = [0; RECORD];
            raw[16..18].copy_from_slice(&ty.to_le_bytes());
            raw[18..20].copy_from_slice(&code.to_le_bytes());
            raw[20..24].copy_from_slice(&value.to_le_bytes());
            decoder.decode(&raw, pointer, &mut events);
        }
        events
    }

    fn pointer() -> Pointer {
        Pointer {
            pos: [512, 384],
            max: [1023, 767],
        }
    }

    #[test]
    fn italian_keyboard_covers_every_printable_ascii_character_for_wifi() {
        let mut available = [false; 128];
        for altgr in [false, true] {
            for shift in [false, true] {
                let keys = Decoder {
                    altgr,
                    shift: [shift, false],
                    ..Default::default()
                };
                for code in 2..=86 {
                    if let Some(ch) = keys.italian(code).filter(char::is_ascii) {
                        available[ch as usize] = true;
                    }
                }
            }
        }
        for code in b' '..=b'~' {
            assert!(available[usize::from(code)], "missing key {code}");
        }
    }

    #[test]
    fn keyboard_modifiers_and_one_shot_actions() {
        let mut keys = Decoder {
            keyboard: true,
            ..Default::default()
        };
        assert!(bit("800 0 50000000\n", 28));
        assert!(bit("10000 0 0 0 0\n", BTN_LEFT));
        assert!(!bit("10000 0 0 0\n", BTN_LEFT));
        let actual = feed(
            &mut keys,
            &mut pointer(),
            &[
                (1, 42, 1),
                (1, 30, 1),
                (1, 42, 0),
                (1, 30, 1),
                (1, 100, 1),
                (1, 39, 1),
                (1, 100, 0),
                (1, 39, 1),
                (1, 29, 1),
                (1, 31, 1),
                (1, 29, 0),
                (1, 64, 1),
                (1, 64, 2),
                (1, 64, 0),
                (1, 88, 1),
                (1, 28, 1),
                (1, 28, 2),
                (1, 28, 0),
                (1, 14, 2),
            ],
        );
        assert_eq!(
            actual,
            [
                Event::Key('A'),
                Event::Key('a'),
                Event::Key('@'),
                Event::Key('ò'),
                Event::F(6),
                Event::F(12),
                Event::Enter,
                Event::Backspace
            ]
        );
    }

    #[test]
    fn tablet_uses_final_coordinates_and_mouse_stays_on_screen() {
        let mut mouse = Decoder::default();
        let actual = feed(
            &mut mouse,
            &mut pointer(),
            &[
                (1, BTN_LEFT, 1),
                (3, 0, 32767),
                (3, 1, 0),
                (0, 0, 0),
                (1, BTN_LEFT, 0),
                (2, 0, i32::MIN),
                (2, 1, i32::MAX),
                (0, 0, 0),
                (2, 8, 1),
            ],
        );
        assert_eq!(
            actual,
            [
                Event::Move(1023, 0),
                Event::Click(1023, 0),
                Event::Move(0, 767),
                Event::Scroll(-1)
            ]
        );
    }

    #[test]
    fn partial_click_is_lost_on_sync_drop() {
        let mut mouse = Decoder::default();
        let actual = feed(
            &mut mouse,
            &mut pointer(),
            &[(1, BTN_LEFT, 1), (0, 3, 0), (1, BTN_LEFT, 1), (0, 0, 0)],
        );
        assert!(actual.is_empty());
    }

    #[test]
    fn touchpad_lift_after_motion_is_not_a_click() {
        let mut pad = Decoder {
            touchpad: true,
            ..Default::default()
        };
        let actual = feed(
            &mut pad,
            &mut pointer(),
            &[
                (1, BTN_TOUCH, 1),
                (3, 0, 2000),
                (0, 0, 0),
                (3, 0, 2080),
                (0, 0, 0),
                (1, BTN_TOUCH, 0),
                (0, 0, 0),
                (1, BTN_TOUCH, 1),
                (3, 0, 10),
                (0, 0, 0),
                (1, BTN_LEFT, 1),
                (0, 0, 0),
                (1, BTN_LEFT, 0),
                (1, BTN_TOUCH, 0),
                (0, 0, 0),
            ],
        );
        assert_eq!(actual, [Event::Move(592, 384), Event::Click(592, 384)]);
    }
}
