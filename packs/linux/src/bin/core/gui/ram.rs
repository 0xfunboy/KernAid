//! Single-worker memory exercise on anonymous, owned pages. No raw device
//! access, swap activation, privileged helper or claim of physical coverage.
use std::{
    fs::File,
    hint::black_box,
    io::Read,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const BLOCK: usize = (1 << 20) / size_of::<u64>();
const MIN_MIB: usize = 64;
const RESERVE_MIB: usize = 384;
const EMERGENCY_MIB: usize = 256;
const RECHECK_MIB: usize = 32;
const MAX_MIB: usize = 16384;
const WINDOW: Duration = Duration::from_secs(8 * 60);
const PASSES: usize = 12;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Memory {
    total: usize,
    free: usize,
}

impl Memory {
    fn parse(raw: &str) -> Option<Self> {
        let read = |key| {
            let mut rows = raw.lines().filter_map(|line| line.strip_prefix(key));
            let mut row = rows.next()?.split_ascii_whitespace();
            let kb: usize = row.next()?.parse().ok()?;
            (rows.next().is_none() && row.next()? == "kB" && row.next().is_none()).then_some(kb)
        };
        let total = read("MemTotal:")?;
        let available = read("MemAvailable:")?;
        let free = read("MemFree:")?;
        if total == 0 || available > total || free > total || read("SwapTotal:")? != 0 {
            return None;
        }
        // Do not assume Linux can immediately reclaim its file cache.
        Some(Self {
            total: total / 1024,
            free: available.min(free) / 1024,
        })
    }

    fn budget(self, mode: u8) -> Option<usize> {
        let size = match mode {
            1 => MIN_MIB,
            2 => (self.free / 2).min(4096),
            3 => (self.free / 4 * 3).min(MAX_MIB),
            _ => return None,
        };
        let allowed = size.min(self.free.checked_sub(RESERVE_MIB)?) / 16 * 16;
        (allowed >= MIN_MIB).then_some(allowed)
    }

    fn check_live(self, live: Option<Self>, mib: usize, done: usize) -> Result<(), Error> {
        let live = live.ok_or(Error::Pressure)?;
        // Pages are first committed in the first writing phase. Keep room
        // for the next chunk even if the free count dropped since setup.
        let pending = mib.saturating_sub(done).min(RECHECK_MIB);
        if live.total != self.total || live.free < EMERGENCY_MIB + pending {
            return Err(Error::Pressure);
        }
        Ok(())
    }
}

fn memory() -> Option<Memory> {
    let mut raw = String::new();
    File::open("/proc/meminfo")
        .ok()?
        .take(16385)
        .read_to_string(&mut raw)
        .ok()?;
    if raw.len() > 16384 {
        return None;
    }
    Memory::parse(&raw)
}

// The address-dependent values use the global offset across blocks. A
// repeated mapping between two MiB-sized regions must not go unnoticed.
fn word(pass: usize, index: usize) -> u64 {
    let i = index as u64;
    let base = match pass / 2 {
        0 => 0,
        1 => 0x5555_5555_5555_5555,
        2 => i,
        3 => 1 << (i % 64),
        4 => {
            if i.is_multiple_of(2) {
                u64::MAX
            } else {
                0
            }
        }
        _ => (i ^ (i >> 7)).wrapping_mul(0x9e37_79b9_7f4a_7c15),
    };
    if pass.is_multiple_of(2) { base } else { !base }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Error {
    Pressure,
    Timeout,
    Cancelled,
    Mismatch { offset: usize, bits: u32 },
}

fn verify(block: &[u64], start: usize, pass: usize) -> Result<(), Error> {
    for (i, &got) in block.iter().enumerate().rev() {
        let expected = word(pass, start + i);
        if expected != got {
            return Err(Error::Mismatch {
                offset: (start + i) * size_of::<u64>(),
                bits: (expected ^ got).count_ones(),
            });
        }
    }
    Ok(())
}

fn exercise(
    mib: usize,
    mut checkpoint: impl FnMut(usize, bool) -> Result<(), Error>,
    completed: &mut usize,
) -> Result<(), Error> {
    let mut buffer = Vec::new();
    if mib == 0 || mib > MAX_MIB {
        return Err(Error::Pressure);
    }
    buffer
        .try_reserve_exact(mib * BLOCK)
        .map_err(|_| Error::Pressure)?;
    let mut done = 0;
    for pass in 0..PASSES {
        for region in 0..mib {
            checkpoint(done, true)?;
            let start = region * BLOCK;
            if pass == 0 {
                // Commit progressively. A large resize before checking free
                // space could exhaust memory on a machine under pressure.
                buffer.resize(start + BLOCK, 0u64);
            }
            for (i, w) in buffer[start..start + BLOCK].iter_mut().enumerate() {
                *w = word(pass, start + i);
            }
            done += 1;
        }
        // All pages must be filled before any are read back. Force the
        // allocation to escape optimization, then walk it backwards.
        let filled = black_box(buffer.as_slice());
        for region in (0..mib).rev() {
            checkpoint(done, false)?;
            let start = region * BLOCK;
            verify(&filled[start..start + BLOCK], start, pass)?;
            done += 1;
        }
        *completed += 1;
    }
    checkpoint(done, false)
}

fn guard(cancel: &AtomicBool, elapsed: Duration) -> Result<(), Error> {
    if cancel.load(Ordering::Acquire) {
        Err(Error::Cancelled)
    } else if elapsed >= WINDOW {
        Err(Error::Timeout)
    } else {
        Ok(())
    }
}

pub(super) fn test(
    mode: u8,
    cancel: &AtomicBool,
    progress: impl Fn(u8, &'static str),
) -> Vec<String> {
    let start = Instant::now();
    let Some((mem, mib)) = memory().and_then(|m| m.budget(mode).map(|size| (m, size))) else {
        crate::mark("KERNAID_RAM_TEST state=unavailable");
        return vec![
            "Prova non avviata".into(),
            "Risorse · servono almeno 448 MiB liberi e swap disattivata.".into(),
            "Controllo · riprova dopo aver riavviato Rescue.".into(),
        ];
    };
    let mut completed = 0;
    let mut last_read = start;
    let mut result = exercise(
        mib,
        |done, writing| {
            guard(cancel, start.elapsed())?;
            if done.is_multiple_of(RECHECK_MIB) || last_read.elapsed() >= Duration::from_millis(250)
            {
                mem.check_live(memory(), mib, done)?;
                last_read = Instant::now();
            }
            let percent = (done * 100 / (mib * PASSES * 2)) as u8;
            progress(
                percent,
                if writing {
                    "Scrittura del campione in RAM"
                } else {
                    "Rilettura e confronto"
                },
            );
            Ok(())
        },
        &mut completed,
    );
    if result.is_ok() {
        result = guard(cancel, start.elapsed());
    }
    let (state, title, action) = match result {
        Ok(()) => ("pass", "Nessun errore nel campione",
            "Le pagine usate da Linux restano escluse. Se il difetto ricompare, verifica i moduli separatamente.".to_owned()),
        Err(Error::Mismatch { offset, bits }) => ("failed", "Errore durante il confronto",
            format!("Scarto di {bits} bit alla posizione {offset} del campione. Sospendi le riparazioni e verifica i moduli prima di proseguire.")),
        Err(Error::Pressure) => ("pressure", "Interruzione per memoria insufficiente",
            "Riprova con il campione ridotto. Nessun verdetto sulla RAM.".into()),
        Err(Error::Cancelled) => ("cancelled", "Prova interrotta",
            "Campione rilasciato. La prova incompleta non dà un verdetto.".into()),
        Err(Error::Timeout) => ("timeout", "Raggiunto il limite di tempo",
            "Nessun verdetto. Riprova scegliendo un campione più piccolo.".into()),
    };
    crate::mark(&format!(
        "KERNAID_RAM_TEST state={state} mib={mib} passes={completed}"
    ));
    vec![
        title.into(),
        format!(
            "Obiettivo · {mib} MiB su {} MiB visibili a Linux.",
            mem.total
        ),
        format!("Completati · {completed} di {PASSES} cicli di scrittura e confronto."),
        format!("Durata · {} ms.", start.elapsed().as_millis()),
        "Metodo · bit fissi, alternati e mobili, indici, sequenze miste e valori inversi.".into(),
        format!("Esito · {action}"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    const INFO: &str =
        "MemTotal: 8388608 kB\nMemFree: 2097152 kB\nMemAvailable: 3145728 kB\nSwapTotal: 0 kB\n";

    #[test]
    fn amounts_exclude_cache_swap_and_rescue_headroom() {
        let mem = Memory::parse(INFO).expect("meminfo");
        assert_eq!(mem.budget(1), Some(64));
        assert_eq!(mem.budget(2), Some(1024));
        assert_eq!(mem.budget(3), Some(1536));
        assert_eq!(mem.budget(4), None);
        let low = Memory {
            total: 1024,
            free: 447,
        };
        assert_eq!(low.budget(1), None);
        assert_eq!(Memory { free: 448, ..low }.budget(3), Some(64));
        let high = Memory {
            total: 65536,
            free: 60000,
        };
        assert_eq!(high.budget(2), Some(4096));
        assert_eq!(high.budget(3), Some(16384));
        assert!(Memory::parse(&INFO.replace("SwapTotal: 0", "SwapTotal: 1")).is_none());
        assert!(Memory::parse(&INFO.repeat(2)).is_none());
        assert!(Memory::parse(&INFO.replace("MemFree:", "Free:")).is_none());
        assert!(Memory::parse(&INFO.replace("kB", "MB")).is_none());
        assert!(Memory::parse(&INFO.replace("8388608", "1024")).is_none());
    }

    #[test]
    fn pressure_is_rechecked_when_committing_pages_and_after_filling_the_sample() {
        let mem = Memory::parse(INFO).expect("meminfo");
        let low = Some(Memory { free: 270, ..mem });
        assert_eq!(mem.check_live(low, 512, 0), Err(Error::Pressure));
        assert!(mem.check_live(low, 512, 512).is_ok());
        assert_eq!(mem.check_live(None, 512, 512), Err(Error::Pressure));
        let changed = Some(Memory { total: 4096, ..mem });
        assert_eq!(mem.check_live(changed, 512, 512), Err(Error::Pressure));
        let scarce = Some(Memory { free: 255, ..mem });
        assert_eq!(mem.check_live(scarce, 512, 1024), Err(Error::Pressure));
        let mut completed = 0;
        assert_eq!(
            exercise(MAX_MIB + 1, |_, _| Ok(()), &mut completed),
            Err(Error::Pressure)
        );
        assert_eq!(completed, 0);
    }

    #[test]
    fn every_pattern_rejects_an_injected_bit_flip_and_index_patterns_reject_aliases() {
        for pass in 0..PASSES {
            let mut data: Vec<u64> = (0..128).map(|i| word(pass, i)).collect();
            assert!(verify(&data, 0, pass).is_ok());
            if matches!(pass, 4 | 5 | 10 | 11) {
                assert!(verify(&data, BLOCK, pass).is_err());
            }
            data[7] ^= 0x101;
            assert_eq!(
                verify(&data, 0, pass),
                Err(Error::Mismatch {
                    offset: 56,
                    bits: 2
                })
            );
            assert_eq!(word(pass, 53), !word(pass ^ 1, 53));
        }
    }

    #[test]
    fn cancellation_and_timeouts_are_never_passes() {
        let flag = AtomicBool::new(false);
        assert_eq!(guard(&flag, WINDOW), Err(Error::Timeout));
        flag.store(true, Ordering::Release);
        assert_eq!(guard(&flag, Duration::ZERO), Err(Error::Cancelled));
        let mut completed = 0;
        assert_eq!(
            exercise(
                1,
                |n, _| if n == 3 {
                    Err(Error::Cancelled)
                } else {
                    Ok(())
                },
                &mut completed
            ),
            Err(Error::Cancelled)
        );
        assert_eq!(completed, 1);
        completed = 0;
        let mut checkpoints = 0;
        exercise(
            1,
            |_, _| {
                checkpoints += 1;
                Ok(())
            },
            &mut completed,
        )
        .expect("memory");
        assert_eq!(completed, PASSES);
        assert_eq!(checkpoints, PASSES * 2 + 1);
    }
}
