//! Read the two GPTs from the selected, pinned parent. No disk discovery
//! or device names from the model. Only ordinary Windows UEFI layouts.
use super::{Result, STALE, Selected, require};
use sha2::{Digest, Sha256};
use std::os::unix::fs::FileExt;
type Guid = [u8; 16];
const LAYOUT: &str = "Partizioni ambigue o tabella GPT incoerente. Nessun piano BCD.";
const ESP: Guid = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
const BASIC: Guid = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];
const MSR: Guid = [
    0x16, 0xe3, 0xc9, 0xe3, 0x5c, 0x0b, 0xb8, 0x4d, 0x81, 0x7d, 0xf9, 0x2d, 0xf0, 0x02, 0x15, 0xae,
];
const RECOVERY: Guid = [
    0xa4, 0xbb, 0x94, 0xde, 0xd1, 0x06, 0x40, 0x4d, 0xa1, 0x6a, 0xbf, 0xd5, 0x01, 0x79, 0xd6, 0xac,
];
#[derive(Clone, Debug)]
pub(super) struct Layout {
    pub disk: Guid,
    pub esp: Guid,
    pub windows: Option<Guid>,
    pub bind: String,
    pub encrypted: bool,
    pub recovery: bool,
    pub number: usize,
}
fn field<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N]> {
    data.get(offset..)
        .and_then(|b| b.first_chunk::<N>())
        .copied()
        .ok_or_else(|| LAYOUT.into())
}
fn u64le(b: &[u8], i: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(field(b, i)?))
}
fn u32le(b: &[u8], i: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(field(b, i)?))
}
fn guid(b: &[u8], i: usize) -> Result<Guid> {
    field(b, i)
}
fn crc(bytes: &[u8]) -> u32 {
    let mut x = !0u32;
    for b in bytes {
        x ^= *b as u32;
        for _ in 0..8 {
            x = (x >> 1) ^ (0xedb88320 & (0u32.wrapping_sub(x & 1)));
        }
    }
    !x
}
fn validate(h: &[u8], me: u64, other: u64, table: u64) -> Result<()> {
    require(
        h.len() >= 92
            && &h[..8] == b"EFI PART"
            && u32le(h, 8)? == 0x10000
            && u32le(h, 12)? == 92
            && u32le(h, 20)? == 0
            && u64le(h, 24)? == me
            && u64le(h, 32)? == other
            && u64le(h, 72)? == table
            && u32le(h, 80)? == 128
            && u32le(h, 84)? == 128,
        LAYOUT,
    )?;
    let mut b = h[..92].to_vec();
    b[16..20].fill(0);
    require(crc(&b) == u32le(h, 16)?, LAYOUT)
}
struct Geometry {
    size: u64,
    bs: u64,
    first: u64,
    bytes: u64,
}
fn parse(h: &[u8], tail: &[u8], entries: &[u8], copy: &[u8], geometry: Geometry) -> Result<Layout> {
    let Geometry {
        size,
        bs,
        first,
        bytes,
    } = geometry;
    require(
        matches!(bs, 512 | 4096)
            && size >= 32 << 20
            && size % bs == 0
            && entries.len() == 16384
            && copy == entries,
        LAYOUT,
    )?;
    let end = size / bs - 1;
    let n = 16384 / bs;
    validate(h, 1, end, 2)?;
    validate(tail, end, 1, end - n)?;
    let id = guid(h, 56)?;
    require(
        h[40..72] == tail[40..72]
            && id != [0; 16]
            && u32le(h, 88)? == crc(entries)
            && h[88..92] == tail[88..92]
            && u64le(h, 40)? >= 2 + n
            && u64le(h, 48)? < end - n,
        LAYOUT,
    )?;
    let mut esp = None;
    let mut win = None;
    let mut number = 0;
    let mut ids = vec![id];
    let mut ranges = vec![];
    let mut reserved = false;
    let mut recovery = false;
    for (i, p) in entries.chunks_exact(128).enumerate() {
        let kind = guid(p, 0)?;
        if kind == [0; 16] {
            require(p.iter().all(|&b| b == 0), LAYOUT)?;
            continue;
        }
        let pid = guid(p, 16)?;
        let a = u64le(p, 32)?;
        let b = u64le(p, 40)?;
        require(
            pid != [0; 16]
                && !ids.contains(&pid)
                && a >= u64le(h, 40)?
                && a <= b
                && b <= u64le(h, 48)?
                && !ranges.iter().any(|&(s, e)| a <= e && b >= s),
            LAYOUT,
        )?;
        ids.push(pid);
        ranges.push((a, b));
        match kind {
            ESP if esp.is_none() && a * bs == first && (b - a + 1) * bs == bytes => esp = Some(pid),
            BASIC if win.is_none() && (b - a + 1) * bs >= 8 << 30 && u64le(p, 48)? == 0 => {
                win = Some(pid);
                number = i + 1;
            }
            MSR if !reserved => reserved = true,
            RECOVERY if !recovery => recovery = true,
            _ => return Err(LAYOUT.into()),
        }
    }
    require(
        if win.is_some() {
            reserved
        } else {
            ranges.len() == 1
        },
        LAYOUT,
    )?;
    let mut digest = Sha256::new();
    digest.update(h);
    digest.update(entries);
    digest.update(tail);
    Ok(Layout {
        disk: id,
        esp: esp.ok_or(LAYOUT)?,
        windows: win,
        number,
        encrypted: false,
        recovery,
        bind: format!("{:x}", digest.finalize()),
    })
}
pub(super) fn read(t: &Selected) -> Result<Layout> {
    t.current()?;
    let sys = |name: &str, attr: &str| -> Result<u64> {
        std::fs::read_to_string(format!("/sys/class/block/{name}/{attr}"))
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .ok_or(STALE.into())
    };
    let bs = sys(&t.disk.name, "queue/logical_block_size")?;
    let size = t.disk.size;
    require(
        matches!(bs, 512 | 4096) && size >= 32 << 20 && size % bs == 0,
        LAYOUT,
    )?;
    let read_at = |at: u64, n: usize| -> Result<Vec<u8>> {
        let mut b = vec![0; n];
        t._disk_pin.read_exact_at(&mut b, at).map_err(|_| LAYOUT)?;
        Ok(b)
    };
    let h = read_at(bs, bs as usize)?;
    let tail = read_at(size - bs, bs as usize)?;
    let entries = read_at(2 * bs, 16384)?;
    let copy = read_at(size - bs - 16384, 16384)?;
    let first = sys(&t.part.name, "start")?.checked_mul(512).ok_or(STALE)?;
    let mut l = parse(
        &h,
        &tail,
        &entries,
        &copy,
        Geometry {
            size,
            bs,
            first,
            bytes: t.part.size,
        },
    )?;
    if l.windows.is_some() {
        let mut count = 0;
        for child in &t.disk.children {
            if child.kind != "part" || sys(&child.name, "partition")? != l.number as u64 {
                continue;
            }
            let i = (l.number - 1) * 128;
            require(
                child.ro
                    && sys(&child.name, "start")?.checked_mul(512).ok_or(STALE)?
                        == u64le(&entries, i + 32)? * bs
                    && child.size == (u64le(&entries, i + 40)? - u64le(&entries, i + 32)? + 1) * bs,
                LAYOUT,
            )?;
            let fd = super::verify_device(child)?;
            let mut first = [0u8; 512];
            fd.read_exact_at(&mut first, 0).map_err(|_| STALE)?;
            l.encrypted = matches!(child.fstype.as_deref(), Some("BitLocker" | "bitlocker"))
                && &first[3..11] == b"-FVE-FS-";
            require(
                first[510..] == [85, 170]
                    && (l.encrypted
                        || (child.fstype.as_deref() == Some("ntfs")
                            && &first[3..11] == b"NTFS    ")),
                LAYOUT,
            )?;
            l.bind.push_str(&format!("{:x}", Sha256::digest(first)));
            count += 1;
        }
        require(count == 1, LAYOUT)?;
    }
    t.current()?;
    Ok(l)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn truncated_and_out_of_range_gpt_fields_do_not_panic() {
        for n in 0..92 {
            assert!(validate(&vec![0; n], 1, 65535, 2).is_err());
        }
        let b = [1; 16];
        assert!(u32le(&b, 13).is_err());
        assert!(u64le(&b, 9).is_err());
        assert!(guid(&b, 1).is_err());
        assert!(guid(&b, usize::MAX).is_err());
        assert!(u64le(&b, usize::MAX).is_err());
        assert!(u32le(&b, usize::MAX).is_err());
        assert_eq!(guid(&b, 0).ok(), Some(b));
    }
    #[test]
    fn checks_both_gpts_and_rejects_an_extra_candidate() {
        let size = 128u64 << 30;
        let end = size / 512 - 1;
        let mut e = vec![0; 16384];
        let part = |e: &mut [u8], n: usize, k: Guid, a: u64, b: u64| {
            let p = &mut e[n * 128..];
            p[..16].copy_from_slice(&k);
            p[16] = n as u8 + 1;
            p[32..40].copy_from_slice(&a.to_le_bytes());
            p[40..48].copy_from_slice(&b.to_le_bytes());
        };
        part(&mut e, 0, ESP, 2048, 657407);
        part(&mut e, 1, MSR, 657408, 690175);
        part(&mut e, 2, BASIC, 690176, 70000000);
        let header = |m: u64, o: u64, a: u64, e: &[u8]| {
            let mut h = vec![0; 512];
            h[..8].copy_from_slice(b"EFI PART");
            h[10] = 1;
            h[12] = 92;
            h[56] = 9;
            h[80] = 128;
            h[84] = 128;
            for (i, v) in [(24, m), (32, o), (40, 34), (48, end - 33), (72, a)] {
                h[i..i + 8].copy_from_slice(&v.to_le_bytes());
            }
            h[88..92].copy_from_slice(&crc(e).to_le_bytes());
            let sum = crc(&h[..92]);
            h[16..20].copy_from_slice(&sum.to_le_bytes());
            h
        };
        let check = |e: &[u8], copy: &[u8]| {
            parse(
                &header(1, end, 2, e),
                &header(end, 1, end - 32, e),
                e,
                copy,
                Geometry {
                    size,
                    bs: 512,
                    first: 1 << 20,
                    bytes: 320 << 20,
                },
            )
        };
        assert!(check(&e, &e).is_ok());
        let before = e.clone();
        part(&mut e, 3, BASIC, 70000001, 120000000);
        assert!(check(&e, &e).is_err());
        assert!(check(&before, &e).is_err());
    }
}
