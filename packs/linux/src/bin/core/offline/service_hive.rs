//! Offline SYSTEM and SOFTWARE validation and bounded in-memory projections.
//!
//! The caller owns offline volume identity, journal acquisition, authorization,
//! independent backup, persistence and rollback. This module has no I/O.
//! An automatic start configuration does not prove that the service runs.
use std::collections::BTreeMap;

#[path = "service_logs.rs"]
mod logs;
#[cfg(test)]
pub(super) use logs::fixture_log;
#[path = "service_network.rs"]
mod network;

const PAGE: usize = 4096;
const MAX_SIZE: usize = 128 << 20;
const NIL: u32 = u32::MAX;
const SEGMENT: usize = 16_344;

fn check(ok: bool) -> Option<()> {
    ok.then_some(())
}
fn u16_at(b: &[u8], off: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(off..)?.get(..2)?.try_into().ok()?) as usize)
}
fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..)?.get(..4)?.try_into().ok()?))
}
fn checksum(header: &[u8]) -> u32 {
    let n = header[..508].chunks_exact(4).fold(0, |acc, b| {
        acc ^ u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    });
    match n {
        0 => 1,
        NIL => NIL - 1,
        _ => n,
    }
}

// Every allocated cell must be reachable exactly once except shared security
// descriptors. This prevents a second key, value, class or data segment from
// referring to the Start cell (including through an unrelated subtree).
struct Hive<'a> {
    bins: &'a [u8],
    unused: Vec<bool>,
    remaining: usize,
    security: BTreeMap<u32, u32>,
}

impl<'a> Hive<'a> {
    fn open(data: &'a [u8]) -> Option<(Self, u32)> {
        check(
            (2 * PAGE..=MAX_SIZE).contains(&data.len())
                && data.len() % PAGE == 0
                && data.starts_with(b"regf")
                && u32_at(data, 4)? != 0
                && u32_at(data, 4)? == u32_at(data, 8)?
                && u32_at(data, 20)? == 1
                && (5..=6).contains(&u32_at(data, 24)?)
                && u32_at(data, 28)? == 0
                && u32_at(data, 32)? == 1
                && u32_at(data, 44)? == 1
                && u32_at(data, 144)? == 0
                && checksum(data) == u32_at(data, 508)?,
        )?;
        let size = u32_at(data, 40)? as usize;
        let body = &data[PAGE..];
        let bins = body.get(..size)?;
        // Factory hives can have preallocated trailing zero pages.
        check(size >= PAGE && size % PAGE == 0 && body[size..].iter().all(|&b| b == 0))?;
        let mut hive = Self {
            bins,
            unused: vec![false; size / 8],
            remaining: 0,
            security: BTreeMap::new(),
        };
        let mut off = 0;
        while off < size {
            let bin = bins.get(off..)?;
            let len = u32_at(bin, 8)? as usize;
            check(
                bin.starts_with(b"hbin")
                    && u32_at(bin, 4)? as usize == off
                    && len >= PAGE
                    && len % PAGE == 0
                    && len <= bin.len(),
            )?;
            let end = off + len;
            off += 32;
            while off < end {
                let n = u32_at(bins, off)? as i32;
                let bytes = n.unsigned_abs() as usize;
                check(bytes >= 8 && bytes % 8 == 0 && bytes <= end - off)?;
                if n < 0 {
                    hive.unused[off / 8] = true;
                    hive.remaining += 1;
                    check(hive.remaining <= 2_000_000)?;
                }
                off += bytes;
            }
        }
        let root = u32_at(data, 36)?;
        hive.walk(root, None, 0)?;
        hive.check_security()?;
        check(hive.remaining == 0)?;
        Some((hive, root))
    }

    fn cell(&self, id: u32) -> Option<&'a [u8]> {
        let start = id as usize;
        let block = self.bins.get(start..)?;
        let n = u32_at(block, 0)? as i32;
        check(start % 8 == 0 && n < 0)?;
        block.get(4..n.unsigned_abs() as usize)
    }
    fn claim(&mut self, id: u32) -> Option<&'a [u8]> {
        let slot = self.unused.get_mut(id as usize / 8)?;
        check(*slot)?;
        *slot = false;
        self.remaining = self.remaining.checked_sub(1)?;
        self.cell(id)
    }
    fn check_security(&mut self) -> Option<()> {
        let refs = std::mem::take(&mut self.security);
        let (&first, _) = refs.first_key_value()?;
        let mut id = first;
        for _ in 0..refs.len() {
            let sk = self.claim(id)?;
            check(sk.starts_with(b"sk") && u32_at(sk, 12)? == *refs.get(&id)?)?;
            let sd = sk.get(20..)?.get(..u32_at(sk, 16)? as usize)?;
            check(sd.len() >= 20 && sd[0] == 1 && u16_at(sd, 2)? & 0x8004 == 0x8004)?;
            for off in [4, 8, 12, 16] {
                let pos = u32_at(sd, off)? as usize;
                if pos == 0 {
                    check(off == 12)?;
                    continue;
                }
                let field = sd.get(pos..)?;
                check(pos >= 20 && pos % 4 == 0 && field.len() >= 8)?;
                if off <= 8 {
                    check(
                        field[0] == 1
                            && field[1] <= 15
                            && field.len() >= 8 + 4 * usize::from(field[1]),
                    )?;
                } else {
                    let acl = field.get(..u16_at(field, 2)?)?;
                    check(acl.len() >= 8 && matches!(acl[0], 2 | 4))?;
                    let mut pos = 8;
                    for _ in 0..u16_at(acl, 4)? {
                        let size = u16_at(acl, pos + 2)?;
                        check(size >= 4 && size % 4 == 0 && pos + size <= acl.len())?;
                        pos += size;
                    }
                }
            }
            let next = u32_at(sk, 4)?;
            check(u32_at(self.cell(next)?, 8)? == id)?;
            id = next;
        }
        check(id == first)
    }
    fn data(&mut self, vk: &[u8]) -> Option<()> {
        let encoded = u32_at(vk, 4)?;
        let len = (encoded & 0x7fff_ffff) as usize;
        if encoded >> 31 == 1 {
            return check(len <= 4);
        }
        let ptr = u32_at(vk, 8)?;
        if len == 0 {
            return check(ptr == NIL);
        }
        check(len <= self.bins.len())?;
        let block = self.claim(ptr)?;
        if len <= SEGMENT {
            return check(block.len() >= len);
        }
        let segments = u16_at(block, 2)?;
        check(block.starts_with(b"db") && segments == len.div_ceil(SEGMENT))?;
        let list = self.claim(u32_at(block, 4)?)?;
        for i in 0..segments {
            let chunk = self.claim(u32_at(list, i * 4)?)?;
            check(chunk.len() >= (len - i * SEGMENT).min(SEGMENT))?;
        }
        Some(())
    }
    fn walk(&mut self, id: u32, parent: Option<u32>, depth: usize) -> Option<()> {
        check(depth <= 64)?;
        let nk = self.claim(id)?;
        check(nk.starts_with(b"nk") && nk.len() >= 76)?;
        let flags = u16_at(nk, 2)?;
        let n = u16_at(nk, 72)?;
        check(n > 0 && n <= nk.len() - 76 && (flags & 0x20 != 0 || n % 2 == 0))?;
        if let Some(p) = parent {
            check(u32_at(nk, 16)? == p && flags & 7 == 0)?;
        } else {
            check(flags == 0x2c)?;
        }
        // A running Windows creates volatile subkeys at several levels.
        // The high bit denotes the separate (non-persistent) address space.
        // Never follow these pointers or count them as children on disk.
        let volatile = u32_at(nk, 24)?;
        let index = u32_at(nk, 32)?;
        check(
            (volatile == 0 && index == NIL)
                || ((1..=65535).contains(&volatile) && index & 0x80000007 == 0x80000000),
        )?;
        let security = u32_at(nk, 44)?;
        *self.security.entry(security).or_default() += 1;
        check(self.security.len() <= 65_536)?;
        let class = u16_at(nk, 74)?;
        let ptr = u32_at(nk, 48)?;
        if class > 0 {
            check(self.claim(ptr)?.len() >= class)?
        } else {
            check(ptr == NIL)?
        }
        let nvals = u32_at(nk, 36)? as usize;
        let values = u32_at(nk, 40)?;
        if nvals == 0 {
            check(values == NIL)?
        } else {
            let list = self.claim(values)?;
            check(nvals <= 65_535 && nvals <= list.len() / 4)?;
            for i in 0..nvals {
                let vk = self.claim(u32_at(list, 4 * i)?)?;
                check(vk.starts_with(b"vk") && vk.len() >= 20)?;
                let flags = u16_at(vk, 16)?;
                let size = u16_at(vk, 2)?;
                check(flags <= 1 && size <= vk.len() - 20 && (flags == 1 || size % 2 == 0))?;
                self.data(vk)?;
            }
        }
        for child in self.children(nk, true)? {
            self.walk(child, Some(id), depth + 1)?;
        }
        Some(())
    }

    // Only the Windows 10/11 hashed leaves and at most one root index.
    fn children(&mut self, nk: &[u8], claim: bool) -> Option<Vec<u32>> {
        let n = u32_at(nk, 20)? as usize;
        let ptr = u32_at(nk, 28)?;
        if n == 0 {
            check(ptr == NIL)?;
            return Some(Vec::new());
        }
        check(n <= 65_535)?;
        let index = if claim {
            self.claim(ptr)?
        } else {
            self.cell(ptr)?
        };
        let split = index.starts_with(b"ri");
        let leaves = if split { u16_at(index, 2)? } else { 1 };
        check(leaves > 0 && leaves <= n)?;
        let mut out = Vec::new();
        let mut previous: Option<&[u8]> = None;
        for j in 0..leaves {
            let leaf = if split {
                let leaf_id = u32_at(index, 4 + j * 4)?;
                if claim {
                    self.claim(leaf_id)?
                } else {
                    self.cell(leaf_id)?
                }
            } else {
                index
            };
            let count = u16_at(leaf, 2)?;
            check(leaf.starts_with(b"lh") && count > 0 && count <= n - out.len())?;
            for i in 0..count {
                let child = u32_at(leaf, 4 + 8 * i)?;
                let key = self.cell(child)?;
                let len = u16_at(key, 72)?;
                check((1..=512).contains(&len))?;
                let new = key.get(76..)?.get(..len)?;
                if u16_at(key, 2)? & 0x20 != 0 && new.is_ascii() {
                    let hash = new.iter().fold(0u32, |h, c| {
                        h.wrapping_mul(37)
                            .wrapping_add(c.to_ascii_uppercase() as u32)
                    });
                    check(hash == u32_at(leaf, 8 + 8 * i)?)?;
                    if let Some(prev) = previous {
                        check(
                            prev.iter()
                                .map(u8::to_ascii_uppercase)
                                .cmp(new.iter().map(u8::to_ascii_uppercase))
                                .is_lt(),
                        )?;
                    }
                    previous = Some(new);
                } else {
                    // Unknown names cannot shadow a key on a selected path.
                    check(claim)?;
                    previous = None;
                }
                out.push(child);
            }
        }
        check(out.len() == n)?;
        Some(out)
    }

    fn subkeys(&mut self, id: u32) -> Option<BTreeMap<String, u32>> {
        let nk = self.cell(id)?;
        check(matches!(u16_at(nk, 2)?, 0x20 | 0x2c))?;
        let mut keys = BTreeMap::new();
        for child in self.children(nk, false)? {
            let item = self.cell(child)?;
            let name = ascii_name(item.get(76..)?, u16_at(item, 72)?)?;
            check(keys.insert(name, child).is_none())?;
        }
        Some(keys)
    }
    fn values(&self, id: u32) -> Option<BTreeMap<String, Value<'a>>> {
        let nk = self.cell(id)?;
        check(u16_at(nk, 2)? == 0x20)?;
        let n = u32_at(nk, 36)? as usize;
        let mut out = BTreeMap::new();
        if n == 0 {
            return Some(out);
        }
        check(n <= 256)?;
        let list = self.cell(u32_at(nk, 40)?)?;
        for i in 0..n {
            let id = u32_at(list, i * 4)?;
            let vk = self.cell(id)?;
            check(u16_at(vk, 16)? == 1)?;
            let key = ascii_name(vk.get(20..)?, u16_at(vk, 2)?)?;
            let packed = u32_at(vk, 4)?;
            let len = (packed & 0x7fff_ffff) as usize;
            check((1..=SEGMENT).contains(&len))?;
            let (bytes, offset) = if packed >> 31 == 1 {
                (vk.get(8..12)?.get(..len)?, Some(PAGE + id as usize + 12))
            } else {
                (self.cell(u32_at(vk, 8)?)?.get(..len)?, None)
            };
            check(
                out.insert(
                    key,
                    Value {
                        kind: u32_at(vk, 12)?,
                        bytes,
                        offset,
                    },
                )
                .is_none(),
            )?;
        }
        Some(out)
    }
    fn active_set(&mut self, root: u32, service: &str) -> Option<u32> {
        let keys = self.subkeys(root)?;
        check(!keys.contains_key("currentcontrolset"))?;
        let select_id = *keys.get("select")?;
        check(u32_at(self.cell(select_id)?, 24)? == 0)?;
        let select = self.values(select_id)?;
        let number = select.get("current")?.dword()?;
        check(
            (1..=999).contains(&number)
                && select.len() == 4
                && select.get("default")?.dword()? == number
                && select.get("failed")?.dword()? == 0
                && select.get("lastknowngood")?.dword()? == number,
        )?;
        let active = *keys.get(&format!("controlset{number:03}"))?;
        let active_keys = self.subkeys(active)?;
        if let Some(state) = active_keys.get("servicestate") {
            check(
                !self
                    .subkeys(*state)?
                    .contains_key(&service.to_ascii_lowercase()),
            )?;
        }
        if let Some(policies) = active_keys.get("policies") {
            let entries = self.subkeys(*policies)?;
            check(
                !entries.contains_key("services")
                    && !entries.contains_key(&service.to_ascii_lowercase()),
            )?;
        }
        if let Some(control) = active_keys.get("control") {
            let entries = self.subkeys(*control)?;
            if let Some(safe) = entries.get("safeboot") {
                check(!self.subkeys(*safe)?.contains_key("option"))?;
            }
        }
        if let Some(setup) = keys.get("setup") {
            let properties = self.values(*setup)?;
            for flag in ["restartsetup", "upgradeinprogress"] {
                if let Some(v) = properties.get(flag) {
                    check(v.dword()? == 0)?
                }
            }
        }
        check(u32_at(self.cell(active)?, 24)? == 0)?;
        Some(active)
    }

    fn select(&mut self, root: u32, service: &str) -> Option<(usize, u32)> {
        let active = self.active_set(root, service)?;
        let services = *self.subkeys(active)?.get("services")?;
        let target = *self.subkeys(services)?.get(&service.to_ascii_lowercase())?;
        for id in [services, target] {
            check(u32_at(self.cell(id)?, 24)? == 0)?;
        }
        for (name, id) in self.subkeys(target)? {
            check(
                (name == "security" || (name == "performance" && service == "Spooler"))
                    && self.subkeys(id)?.is_empty(),
            )?;
        }
        profile(self.values(target)?, service)
    }
}

fn ascii_name(b: &[u8], len: usize) -> Option<String> {
    let name = b.get(..len)?;
    check(
        (1..=512).contains(&len) && name.is_ascii() && !name.contains(&0) && !name.contains(&b'\\'),
    )?;
    Some(std::str::from_utf8(name).ok()?.to_ascii_lowercase())
}

struct Value<'a> {
    kind: u32,
    bytes: &'a [u8],
    offset: Option<usize>,
}
impl Value<'_> {
    fn dword(&self) -> Option<u32> {
        check(self.kind == 4 && self.bytes.len() == 4 && self.offset.is_some())?;
        u32_at(self.bytes, 0)
    }
    fn text(&self, ty: u32, expected: &str) -> Option<()> {
        check(
            self.kind == ty
                && self.bytes.len() == 2 * (expected.len() + 1)
                && self
                    .bytes
                    .chunks_exact(2)
                    .zip(expected.bytes().chain([0]))
                    .all(|(p, c)| p[1] == 0 && p[0].eq_ignore_ascii_case(&c)),
        )
    }
    fn failures(&self) -> Option<()> {
        let b = self.bytes;
        let count = u32_at(b, 12)? as usize;
        // Restart or no action only. No command, reboot or external string.
        check(
            self.kind == 3
                && (1..=16).contains(&count)
                && b.len() == 20 + 8 * count
                && u32_at(b, 4)? == 0
                && u32_at(b, 8)? == 0
                && u32_at(b, 16)? == 20,
        )?;
        for i in 0..count {
            check(u32_at(b, 20 + 8 * i)? <= 1)?
        }
        Some(())
    }
}

fn profile(mut fields: BTreeMap<String, Value<'_>>, service: &str) -> Option<(usize, u32)> {
    let (binary, kind, deps, privileges) = match service {
        "Spooler" => (
            r"%SystemRoot%\System32\spoolsv.exe",
            0x110,
            "RPCSS\0http\0",
            "SeTcbPrivilege\0SeImpersonatePrivilege\0SeAuditPrivilege\0SeChangeNotifyPrivilege\0SeAssignPrimaryTokenPrivilege\0SeLoadDriverPrivilege\0",
        ),
        "WSearch" => (
            r"%SystemRoot%\System32\SearchIndexer.exe /Embedding",
            0x10,
            "RPCSS\0BrokerInfrastructure\0",
            "SeChangeNotifyPrivilege\0SeManageVolumePrivilege\0SeImpersonatePrivilege\0SeAssignPrimaryTokenPrivilege\0SeIncreaseQuotaPrivilege\0SeTcbPrivilege\0",
        ),
        _ => return None,
    };
    let start = fields.remove("start")?;
    let value = start.dword()?;
    check(
        matches!(value, 2 | 4)
            && fields.remove("type")?.dword()? == kind
            && fields.remove("errorcontrol")?.dword()? == 1
            && fields.remove("servicesidtype")?.dword()? == 1,
    )?;
    fields.remove("imagepath")?.text(2, binary)?;
    fields.remove("objectname")?.text(1, "LocalSystem")?;
    fields.remove("dependonservice")?.text(7, deps)?;
    fields.remove("requiredprivileges")?.text(7, privileges)?;
    if service == "WSearch" {
        check(fields.remove("delayedautostart")?.dword()? == 1)?;
    } else {
        fields.remove("group")?.text(1, "SpoolerGroup")?;
        if let Some(delay) = fields.remove("delayedautostart") {
            check(delay.dword()? == 0)?
        }
    }
    if let Some(actions) = fields.remove("failureactions") {
        actions.failures()?
    }
    if let Some(flag) = fields.remove("failureactionsonnoncrashfailures") {
        check(flag.dword()? <= 1)?;
    }
    // Reject unknown flags or redirects instead of assuming they are benign.
    for (name, value) in fields {
        check(
            matches!(name.as_str(), "description" | "displayname")
                && value.kind == 1
                && value.bytes.len() % 2 == 0
                && value.bytes.ends_with(&[0, 0]),
        )?;
    }
    Some((start.offset?, value))
}

/// Check the exact original pre-intervention bytes and both modern log files.
/// The caller must separately exclude SYSTEM.LOG and hold the validated files.
pub(super) fn logs_clean(hive: &[u8], log1: &[u8], log2: &[u8]) -> bool {
    Hive::open(hive).is_some() && logs::verified(hive, log1, log2).is_some()
}

/// Isolated lab network targets can have multiple prior log generations.
/// The service transaction keeps the original single-generation policy.
pub(super) fn network_logs_clean(hive: &[u8], log1: &[u8], log2: &[u8]) -> bool {
    Hive::open(hive).is_some() && logs::network(hive, log1, log2).is_some()
}

/// Read-only inventory of registrations. No write offset or authorization.
pub(super) fn adapter_overview(system: &[u8]) -> Option<Vec<String>> {
    network::adapter_overview(system)
}

/// Read-only WinHTTP summary. Proxy endpoints never leave the parser.
pub(super) fn proxy_overview(software: &[u8]) -> Option<Vec<String>> {
    network::proxy_overview(software)
}

/// One Microsoft Hyper-V network device in the lab profile. The returned
/// flag is offline configuration, not confirmation of presence or link state.
pub(super) fn inspect_adapter(system: &[u8]) -> Option<(usize, u32)> {
    network::adapter(system)
}

/// Absolute byte offset and WinHTTP flags. A loopback configuration (3)
/// does not establish a fault. DIRECT (1) does not establish connectivity.
pub(super) fn inspect_proxy(software: &[u8]) -> Option<(usize, u32)> {
    network::proxy(software)
}

/// Private RAM only. Revalidate before and after the canonical projection.
/// A successful projection is not permission to change the offline registry.
/// Persist only after the explicit local choice of DIRECT on the exact plan.
pub(super) fn apply_projection(software: &mut [u8]) -> Option<usize> {
    network::project(software)
}

/// Absolute byte offset and inline REG_DWORD. A value of 2 is already
/// automatic, a value of 4 is disabled. None is never a request to write.
pub(super) fn inspect(data: &[u8], service: &str) -> Option<(usize, u32)> {
    check(matches!(service, "Spooler" | "WSearch"))?;
    let (mut hive, root) = Hive::open(data)?;
    hive.select(root, service)
}

/// The caller must pass a private buffer, not a writable disk mapping.
#[cfg(test)]
pub(super) fn enable(data: &mut [u8], service: &str) -> Option<usize> {
    let (off, value) = inspect(data, service)?;
    check(value == 4)?;
    data.get_mut(off..off + 4)?
        .copy_from_slice(&2u32.to_le_bytes());
    if inspect(data, service) == Some((off, 2)) {
        Some(off)
    } else {
        data[off..off + 4].copy_from_slice(&4u32.to_le_bytes());
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    #[test]
    fn only_a_disabled_inline_dword_is_repairable() {
        let binary = wide(r"%SystemRoot%\System32\spoolsv.exe");
        let account = wide("LocalSystem");
        let deps = wide("RPCSS\0http\0");
        let privileges = wide(
            "SeTcbPrivilege\0SeImpersonatePrivilege\0SeAuditPrivilege\0SeChangeNotifyPrivilege\0SeAssignPrimaryTokenPrivilege\0SeLoadDriverPrivilege\0",
        );
        let group = wide("SpoolerGroup");
        let fields = || {
            let mut out = BTreeMap::new();
            for (name, bytes) in [
                ("start", &[4, 0, 0, 0]),
                ("type", &[16, 1, 0, 0]),
                ("errorcontrol", &[1, 0, 0, 0]),
                ("servicesidtype", &[1, 0, 0, 0]),
            ] {
                out.insert(
                    name.to_string(),
                    Value {
                        kind: 4,
                        bytes,
                        offset: Some(128),
                    },
                );
            }
            for (name, kind, bytes) in [
                ("imagepath", 2, &binary),
                ("objectname", 1, &account),
                ("group", 1, &group),
                ("dependonservice", 7, &deps),
                ("requiredprivileges", 7, &privileges),
            ] {
                out.insert(
                    name.to_string(),
                    Value {
                        kind,
                        bytes,
                        offset: None,
                    },
                );
            }
            out
        };
        assert_eq!(profile(fields(), "Spooler"), Some((128, 4)));
        for service in ["spooler", "Spooler ", "WSearch", "other"] {
            assert!(profile(fields(), service).is_none());
        }
        for (field, kind, bytes, offset) in [
            ("start", 4, &[4, 0, 0, 0], None),
            ("start", 3, &[4, 0, 0, 0], Some(128)),
            ("start", 4, &[3, 0, 0, 0], Some(128)),
            ("type", 4, &[16, 0, 0, 0], Some(128)),
            ("startoverride", 4, &[4, 0, 0, 0], Some(128)),
            ("launchprotected", 4, &[1, 0, 0, 0], Some(128)),
        ] {
            let mut changed = fields();
            changed.insert(
                field.to_string(),
                Value {
                    kind,
                    bytes,
                    offset,
                },
            );
            assert!(profile(changed, "Spooler").is_none());
        }
        for (name, kind, variant) in [
            ("imagepath", 2, r"%SystemRoot%\System32\spoolsv.exe /extra"),
            ("objectname", 1, "LocalSystem\0other"),
            ("dependonservice", 7, "RPCSS\0http\0other\0"),
        ] {
            let mut changed = fields();
            let bytes = wide(variant);
            changed.insert(
                name.to_string(),
                Value {
                    kind,
                    bytes: &bytes,
                    offset: None,
                },
            );
            assert!(profile(changed, "Spooler").is_none());
        }
    }

    #[test]
    fn no_command_or_reboot_failure_actions() {
        let mut bytes = [0u8; 28];
        bytes[12] = 1;
        bytes[16] = 20;
        for action in 0..=4 {
            bytes[20] = action;
            let value = Value {
                kind: 3,
                bytes: &bytes,
                offset: None,
            };
            assert_eq!(value.failures().is_some(), action <= 1);
        }
        bytes[20] = 1;
        bytes[8] = 16;
        assert!(
            Value {
                kind: 3,
                bytes: &bytes,
                offset: None
            }
            .failures()
            .is_none()
        );
    }

    #[test]
    fn truncated_and_dirty_input_never_changes() {
        for len in [0, 1, PAGE, 2 * PAGE] {
            let mut raw = vec![0; len];
            if len >= PAGE {
                raw[..4].copy_from_slice(b"regf");
                raw[4] = 1;
                let sum = checksum(&raw);
                raw[508..512].copy_from_slice(&sum.to_le_bytes());
            }
            let before = raw.clone();
            for service in ["Spooler", "WSearch", "other"] {
                assert!(enable(&mut raw, service).is_none());
                assert_eq!(before, raw);
            }
        }
    }
}
