//! Validate committed Windows HvLE log chains against the *original* hive.
//! No replay, recovery, log editing or disk access. See the REGF specification:
//! https://github.com/msuhanov/regf/blob/master/Windows%20registry%20file%20format%20specification.md#log-entry
use super::{PAGE, check, checksum, u32_at};

const SECTOR: usize = 512;
const LIMIT: usize = 32 << 20;

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..)?.get(..8)?.try_into().ok()?,
    ))
}

// File-format integrity only. HvLE stores both Marvin words, not their xor.
// Both regions checked here always contain a whole number of 32-bit words.
fn marvin(bytes: &[u8]) -> u64 {
    // HvLE seed is the numeric constant 0x82ef4d887a4e55c5.
    let (mut lo, mut hi) = (0x7a4e_55c5u32, 0x82ef_4d88u32);
    let words = bytes
        .chunks_exact(4)
        .map(|p| u32::from_le_bytes([p[0], p[1], p[2], p[3]]));
    for n in words.chain([0x80, 0]) {
        lo = lo.wrapping_add(n);
        hi ^= lo;
        lo = lo.rotate_left(20).wrapping_add(hi);
        hi = hi.rotate_left(9) ^ lo;
        lo = lo.rotate_left(27).wrapping_add(hi);
        hi = hi.rotate_left(19);
    }
    u64::from(lo) | (u64::from(hi) << 32)
}

struct Entry<'a> {
    bytes: &'a [u8],
    sequence: u32,
    bins: usize,
    count: usize,
}
impl<'a> Entry<'a> {
    fn parse(tail: &'a [u8], maximum: usize) -> Option<Self> {
        check(tail.starts_with(b"HvLE"))?;
        let size = u32_at(tail, 4)? as usize;
        let bytes = tail.get(..size)?;
        check(size >= SECTOR && size % SECTOR == 0 && u32_at(bytes, 8)? <= 1)?;
        let sequence = u32_at(bytes, 12)?;
        let bins = u32_at(bytes, 16)? as usize;
        let count = u32_at(bytes, 20)? as usize;
        check(
            sequence > 0
                && bins >= PAGE
                && bins % PAGE == 0
                && bins <= maximum
                && count > 0
                && count <= size / (SECTOR + 8)
                && marvin(&bytes[..32]) == u64_at(bytes, 32)?
                && marvin(&bytes[40..]) == u64_at(bytes, 24)?,
        )?;
        Some(Self {
            bytes,
            sequence,
            bins,
            count,
        })
    }

    fn pages(&self, mut visit: impl FnMut(usize, &[u8]) -> Option<()>) -> Option<()> {
        let mut data = 40 + 8 * self.count;
        let mut previous_end = 0;
        for i in 0..self.count {
            let at = u32_at(self.bytes, 40 + 8 * i)? as usize;
            let len = u32_at(self.bytes, 44 + 8 * i)? as usize;
            check(
                at >= previous_end
                    && at % SECTOR == 0
                    && at < self.bins
                    && len >= SECTOR
                    && len % SECTOR == 0
                    && len <= self.bins - at,
            )?;
            let chunk = self.bytes.get(data..data + len)?;
            visit(at, chunk)?;
            previous_end = at + len;
            data += len;
        }
        // Windows also pads out to the end of the current 4 KiB page.
        check(self.bytes.len() - data < PAGE && self.bytes[data..].iter().all(|b| *b == 0))
    }
}

// Aligned words can occur in an old payload. A broken signature alone,
// a truncated record or a larger historical hive is insufficient. Require
// independent contradictions plus the caller's verified older records,
// matching active generation and full comparison of the committed pages.
fn non_entry(sector: &[u8], remaining: usize, maximum: usize) -> Option<bool> {
    let size = u32_at(sector, 4)? as usize;
    let bins = u32_at(sector, 16)? as usize;
    let offset = u32_at(sector, 40)? as usize;
    let length = u32_at(sector, 44)? as usize;
    let invalid_range = offset % SECTOR != 0
        || length < SECTOR
        || length % SECTOR != 0
        || offset.checked_add(length).is_none_or(|end| end > bins);
    Some(
        size > remaining
            && size > LIMIT
            && bins > maximum
            && invalid_range
            && sector[..4].iter().zip(b"HvLE").all(|(a, b)| a != b)
            && marvin(&sector[..32]) != u64_at(sector, 32)?,
    )
}

// A rotating log is overwritten from the beginning. An older generation can
// remain after the active chain, beginning in the middle of an old payload.
// The gap is not a record. Accept it only if followed by verifiably older
// records. No unreadable, current or newer HvLE may be hidden in that tail.
fn history(mut tail: &[u8], first: u32, maximum: usize, rotated: bool) -> Option<u32> {
    let mut previous: Option<u32> = None;
    let mut generation = first;
    let mut ceiling = first;
    let mut last_closed = 0;
    let mut closed = false;
    let mut padding = false;
    let mut gap = false;
    while !tail.is_empty() {
        if tail.starts_with(b"HvLE") {
            let entry = Entry::parse(tail, maximum)?;
            check(entry.sequence < ceiling && first - entry.sequence < 0x80000000)?;
            if let Some(seq) = previous {
                if rotated && padding {
                    // A second overwrite may leave several disjoint runs.
                    // Accept only strictly older, independently closed runs.
                    check(closed && entry.sequence < generation)?;
                    ceiling = generation;
                    generation = entry.sequence;
                } else {
                    check(entry.sequence == seq + 1)?;
                }
            } else {
                generation = entry.sequence;
            }
            entry.pages(|_, _| Some(()))?;
            previous = Some(entry.sequence);
            closed = u32_at(entry.bytes, 8)? == 0;
            if closed {
                last_closed = last_closed.max(entry.sequence)
            }
            tail = tail.get(entry.bytes.len()..)?;
            gap = false;
            padding = false;
        } else {
            let sector = tail.get(..SECTOR)?;
            padding = true;
            if sector.iter().any(|b| *b != 0) {
                check(previous.is_none() || (rotated && closed))?;
                // A plausible damaged header is not ordinary old page data.
                let size = u32_at(sector, 4)? as usize;
                let bins = u32_at(sector, 16)? as usize;
                let count = u32_at(sector, 20)? as usize;
                let impossible =
                    bins < PAGE || bins % PAGE != 0 || count == 0 || count > size / (SECTOR + 8);
                if rotated {
                    check(
                        sector[..4]
                            .iter()
                            .zip(b"HvLE")
                            .filter(|(a, b)| a == b)
                            .count()
                            < 3,
                    )?;
                }
                check(
                    size < SECTOR
                        || size % SECTOR != 0
                        || u32_at(sector, 8)? > 1
                        || (!rotated && u32_at(sector, 12)? < first)
                        || (rotated && (impossible || non_entry(sector, tail.len(), maximum)?)),
                )?;
                gap = true;
            }
            tail = &tail[SECTOR..];
        }
    }
    check(!gap && (!rotated || previous.is_none() || closed))?;
    Some(last_closed)
}

// The base block checksum covers only its first 508 bytes. Bind each file to
// this hive's path, format, root, transaction identifiers and reorganization.
fn chain<'a>(hive: &[u8], log: &'a [u8], rotated: bool) -> Option<(Vec<Entry<'a>>, u32)> {
    if log.is_empty() {
        return Some((Vec::new(), 0));
    }
    check((2 * SECTOR..=LIMIT).contains(&log.len()) && log.len() % SECTOR == 0)?;
    let base = &log[..SECTOR];
    let newest = u32_at(hive, 4)?;
    let maximum = u32_at(hive, 40)? as usize;
    let mut next = u32_at(base, 4)?;
    let mut bins = u32_at(base, 40)? as usize;
    check(
        base.starts_with(b"regf")
            && u32_at(base, 28)? == 6
            && u32_at(base, 508)? == checksum(base)
            && next == u32_at(base, 8)?
            && next > 0
            && next < newest
            && newest - next < 0x80000000
            && bins >= PAGE
            && bins % PAGE == 0
            && bins <= maximum
            && base[20..28] == hive[20..28]
            && base[32..40] == hive[32..40]
            && base[44..144] == hive[44..144]
            && base[148..176] == hive[148..176]
            && u32_at(base, 144)? <= 1
            && &base[164..168] == b"rmtm"
            && base[112..128] != [0; 16]
            && base[128..144] != [0; 16]
            && base[148..164] != [0; 16]
            && u64_at(base, 12)? <= u64_at(hive, 12)?,
    )?;
    let mut entries = Vec::new();
    let mut tail = &log[SECTOR..];
    let first = next;
    while tail.starts_with(b"HvLE") {
        if u32_at(tail, 12)? < first {
            break;
        }
        let entry = Entry::parse(tail, maximum)?;
        check(entry.sequence == next && next < newest && entry.bins >= bins)?;
        if entries.is_empty() {
            check(entry.bins == bins && u32_at(entry.bytes, 8)? == u32_at(base, 144)?)?;
        }
        bins = entry.bins;
        next = next.checked_add(1)?;
        tail = tail.get(entry.bytes.len()..)?;
        entries.push(entry);
    }
    check(!entries.is_empty())?;
    let prior = history(tail, first, maximum, rotated)?;
    Some((entries, prior))
}

pub(super) fn verified(hive: &[u8], log1: &[u8], log2: &[u8]) -> Option<()> {
    verify(hive, log1, log2, false)
}

pub(super) fn network(hive: &[u8], log1: &[u8], log2: &[u8]) -> Option<()> {
    verify(hive, log1, log2, true)
}

fn verify(hive: &[u8], log1: &[u8], log2: &[u8], rotated: bool) -> Option<()> {
    if log1.is_empty() && log2.is_empty() {
        return Some(());
    }
    let (mut a, mut prior_a) = chain(hive, log1, rotated)?;
    let (mut b, mut prior_b) = chain(hive, log2, rotated)?;
    if a.first()
        .zip(b.first())
        .is_some_and(|(x, y)| x.sequence > y.sequence)
    {
        std::mem::swap(&mut a, &mut b);
        std::mem::swap(&mut prior_a, &mut prior_b);
    }
    if let (Some(x), Some(y)) = (a.last(), b.first()) {
        check(x.bins <= y.bins)?;
        if x.sequence.checked_add(1) != Some(y.sequence) {
            // LOG2 can be left from a previous shutdown. It is superseded
            // only when the newer file also contains a verified, closed
            // generation strictly between the two runs, after the overwrite.
            check(
                rotated && x.sequence < prior_b && prior_b < y.sequence && u32_at(x.bytes, 8)? == 0,
            )?;
            for entry in &a {
                entry.pages(|_, _| Some(()))?;
            }
            a.clear();
        }
    }
    let newest = b.last().or_else(|| a.last())?;
    // The clean primary is one write newer than its last committed HvLE.
    // A same-sequence or newer record is ambiguous. Never apply it here.
    check(
        newest.sequence.checked_add(1) == Some(u32_at(hive, 4)?)
            && u32_at(newest.bytes, 8)? == 0
            && newest.bins == u32_at(hive, 40)? as usize,
    )?;
    // Read newest first. For each sector compare the most recent committed
    // contents against the hive. Do not materialize or apply a recovered hive.
    let mut seen = vec![false; newest.bins / SECTOR];
    for entry in a.iter().chain(&b).rev() {
        entry.pages(|at, bytes| {
            for (i, page) in bytes.chunks_exact(SECTOR).enumerate() {
                let slot = at / SECTOR + i;
                if !seen[slot] {
                    let pos = PAGE + slot * SECTOR;
                    check(hive.get(pos..pos + SECTOR)? == page)?;
                    seen[slot] = true;
                }
            }
            Some(())
        })?;
    }
    Some(())
}

// One closed log entry over the entire synthetic bin, so each projection
// diverges from a page that must match the earliest committed image.
#[cfg(test)]
pub(in super::super) fn fixture_log(hive: &[u8]) -> Vec<u8> {
    let put = |b: &mut [u8], at: usize, n: u32| b[at..at + 4].copy_from_slice(&n.to_le_bytes());
    let bins = &hive[PAGE..];
    let seq = u32_at(hive, 4).expect("fixture hive header") - 1;
    let mut log = hive[..SECTOR].to_vec();
    put(&mut log, 4, seq);
    put(&mut log, 8, seq);
    put(&mut log, 28, 6);
    let sum = checksum(&log);
    put(&mut log, 508, sum);
    log.resize(SECTOR * 2 + bins.len(), 0);
    let entry = &mut log[SECTOR..];
    entry[..4].copy_from_slice(b"HvLE");
    for (pos, value) in [
        (4, entry.len() as u32),
        (12, seq),
        (16, bins.len() as u32),
        (20, 1),
        (44, bins.len() as u32),
    ] {
        put(entry, pos, value);
    }
    entry[48..48 + bins.len()].copy_from_slice(bins);
    let payload = marvin(&entry[40..]);
    entry[24..32].copy_from_slice(&payload.to_le_bytes());
    let header = marvin(&entry[..32]);
    entry[32..40].copy_from_slice(&header.to_le_bytes());
    log
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn seal(bytes: &mut [u8]) {
        let sum = checksum(bytes);
        put(bytes, 508, sum);
    }

    #[test]
    fn hvle_checksum_uses_numeric_seed_and_preserves_both_words() {
        assert_eq!(marvin(&(0..32).collect::<Vec<u8>>()), 0xc64f_eee4_25c2_e24c);
        assert_eq!(marvin(&[0; 472]), 0xb161_22d0_c063_9acc);
    }

    // Test the log parser separately. Hive::open is an additional gate.
    fn base() -> Vec<u8> {
        let mut bytes = vec![0; 2 * PAGE];
        bytes[..4].copy_from_slice(b"regf");
        for (pos, value) in [
            (4, 11),
            (8, 11),
            (12, 42),
            (20, 1),
            (24, 5),
            (32, 1),
            (36, 32),
            (40, PAGE as u32),
            (44, 1),
        ] {
            put(&mut bytes, pos, value);
        }
        bytes[112..144].fill(1);
        bytes[148..164].fill(2);
        bytes[164..168].copy_from_slice(b"rmtm");
        bytes[PAGE..].fill(13);
        seal(&mut bytes);
        bytes
    }
    fn journal(hive: &[u8], seq: u32, at: u32, fill: u8) -> Vec<u8> {
        let mut bytes = hive[..SECTOR].to_vec();
        for (p, n) in [(4, seq), (8, seq), (28, 6)] {
            put(&mut bytes, p, n)
        }
        seal(&mut bytes);
        bytes.resize(3 * SECTOR, 0);
        let entry = &mut bytes[SECTOR..];
        entry[..4].copy_from_slice(b"HvLE");
        for (p, n) in [
            (4, 1024),
            (12, seq),
            (16, PAGE as u32),
            (20, 1),
            (40, at),
            (44, 512),
        ] {
            put(entry, p, n)
        }
        entry[48..48 + SECTOR].fill(fill);
        let payload = marvin(&entry[40..]);
        entry[24..32].copy_from_slice(&payload.to_le_bytes());
        let header = marvin(&entry[..32]);
        entry[32..40].copy_from_slice(&header.to_le_bytes());
        bytes
    }
    #[test]
    fn newest_sector_wins_and_two_logs_can_rotate() {
        let hive = base();
        let first = journal(&hive, 9, 512, 7);
        let last = journal(&hive, 10, 512, 13);
        assert!(verified(&hive, &first, &last).is_some());
        assert!(verified(&hive, &last, &first).is_some());
        assert!(verified(&hive, &last, &[]).is_some());
        assert!(verified(&hive, &[], &[]).is_some());
        assert!(verified(&hive, &first, &journal(&hive, 10, 0, 13)).is_none());
    }

    #[test]
    fn rotation_requires_authenticated_intermediate_history_and_matching_current_pages() {
        let hive = base();
        let stale = journal(&hive, 4, 512, 7);
        let mut current = journal(&hive, 10, 0, 13);
        assert!(network(&hive, &stale, &current).is_none());
        current.extend([0x42; SECTOR]);
        assert!(network(&hive, &stale, &current).is_none());
        let start = current.len();
        current.extend_from_slice(&journal(&hive, 7, 512, 5)[SECTOR..]);
        assert!(network(&hive, &stale, &current).is_some());
        assert!(network(&hive, &current, &stale).is_some());
        assert!(verified(&hive, &current, &stale).is_none());
        assert!(network(&hive, &journal(&hive, 7, 512, 5), &current).is_none());
        for i in [SECTOR + 48, start + 24, start + 32, start + 48, start] {
            let mut corrupted = current.clone();
            corrupted[i] ^= 1;
            assert!(network(&hive, &stale, &corrupted).is_none());
        }
        let mut divergent = hive.clone();
        divergent[PAGE] ^= 1;
        assert!(network(&divergent, &stale, &current).is_none());
        let mut unclosed = stale.clone();
        put(&mut unclosed, 144, 1);
        seal(&mut unclosed);
        put(&mut unclosed, SECTOR + 8, 1);
        let header = marvin(&unclosed[SECTOR..SECTOR + 32]);
        unclosed[SECTOR + 32..SECTOR + 40].copy_from_slice(&header.to_le_bytes());
        assert!(network(&hive, &unclosed, &current).is_none());
        current.extend([0x33; SECTOR]);
        assert!(network(&hive, &stale, &current).is_none());
        for seq in [7, 8, 10, 11] {
            let mut bad = current.clone();
            bad.extend_from_slice(&journal(&hive, seq, 512, 9)[SECTOR..]);
            assert!(network(&hive, &stale, &bad).is_none());
        }
        let mut overlap = current.clone();
        for seq in [6, 7] {
            overlap.extend_from_slice(&journal(&hive, seq, 512, 9)[SECTOR..]);
        }
        assert!(network(&hive, &stale, &overlap).is_none());
        current.extend_from_slice(&journal(&hive, 2, 512, 9)[SECTOR..]);
        assert!(network(&hive, &stale, &current).is_some());
        assert!(verified(&hive, &current, &[]).is_none());
        assert!(!super::super::network_logs_clean(&hive, &stale, &current));
    }

    #[test]
    fn aligned_payload_needs_independent_exclusions_and_verified_history() {
        let hive = base();
        let mut current = journal(&hive, 10, 0, 13);
        let at = current.len();
        let mut payload = [0; SECTOR];
        put(&mut payload, 4, (LIMIT + PAGE) as u32);
        put(&mut payload, 12, 100);
        put(&mut payload, 16, (PAGE * 2) as u32);
        put(&mut payload, 20, 2);
        current.extend_from_slice(&payload);
        assert!(network(&hive, &current, &[]).is_none());
        let next = current.len();
        current.extend_from_slice(&journal(&hive, 7, 512, 5)[SECTOR..]);
        assert!(network(&hive, &current, &[]).is_some());
        assert!(verified(&hive, &current, &[]).is_none());
        for (off, value) in [(4, PAGE as u32), (16, PAGE as u32), (44, SECTOR as u32)] {
            let mut possible = current.clone();
            put(&mut possible, at + off, value);
            assert!(network(&hive, &possible, &[]).is_none());
        }
        let mut signed = current.clone();
        let checksum = marvin(&signed[at..at + 32]);
        signed[at + 32..at + 40].copy_from_slice(&checksum.to_le_bytes());
        assert!(network(&hive, &signed, &[]).is_none());
        for i in [next + 24, next + 48, SECTOR + 48] {
            let mut damaged = current.clone();
            damaged[i] ^= 1;
            assert!(network(&hive, &damaged, &[]).is_none());
        }
        for n in 1..=4 {
            let mut possible = current.clone();
            possible[at..at + n].copy_from_slice(&b"HvLE"[..n]);
            assert!(network(&hive, &possible, &[]).is_none());
        }
    }

    #[test]
    fn history_must_end_in_verified_older_records_or_zero_space() {
        let hive = base();
        let mut current = journal(&hive, 10, 0, 13);
        current.extend([0x42; SECTOR]);
        assert!(verified(&hive, &current, &[]).is_none());
        let mut old = current.clone();
        old.extend_from_slice(&journal(&hive, 1, 512, 1)[SECTOR..]);
        old.extend_from_slice(&journal(&hive, 2, 512, 2)[SECTOR..]);
        old.extend([0; SECTOR]);
        assert!(verified(&hive, &old, &[]).is_some());
        old[current.len() + 40] ^= 1;
        assert!(verified(&hive, &old, &[]).is_none());
        for seq in [10, 11, 12] {
            let mut active = current.clone();
            active.extend_from_slice(&journal(&hive, seq, 0, 13)[SECTOR..]);
            assert!(verified(&hive, &active, &[]).is_none());
        }
    }
    #[test]
    fn newer_corrupt_foreign_gapped_or_mismatched_logs_block() {
        let hive = base();
        let last = journal(&hive, 10, 0, 13);
        for (seq, at, value) in [
            (11, 0, 13),
            (10, 0, 12),
            (10, 1, 13),
            (10, 4096, 13),
            (9, 0, 13),
        ] {
            assert!(verified(&hive, &journal(&hive, seq, at, value), &[]).is_none());
        }
        assert!(verified(&hive, &last, &last).is_none());
        assert!(verified(&hive, &journal(&hive, 8, 0, 13), &last).is_none());
        for pos in [
            8, 12, 28, 112, 144, 148, 508, 512, 516, 524, 532, 536, 544, 560,
        ] {
            let mut bad = last.clone();
            bad[pos] ^= 1;
            if pos < 508 {
                seal(&mut bad)
            }
            assert!(verified(&hive, &bad, &[]).is_none(), "changed {pos}");
        }
        for n in [1, 511, 512, 1024, last.len() - 1] {
            assert!(verified(&hive, &last[..n], &[]).is_none());
        }
        assert!(!super::super::logs_clean(&hive, &last, &[]));
    }
}
