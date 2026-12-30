//! Narrow, in-memory REGF codec for installed Windows on single-disk UEFI/GPT.
//! No firmware access, arbitrary registry editing or interpretation of commands.
use std::collections::{BTreeMap, BTreeSet};

type Guid = [u8; 16];
const MANAGER: &str = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";
const LOADER: &str = "{fa926493-6f1c-4193-a414-58f0b2456d1e}";
const BOOT: &str = r"\EFI\Microsoft\Boot\bootmgfw.efi";
const WINLOAD: &str = r"\Windows\system32\winload.efi";
const MAX_SIZE: usize = 4 * 1024 * 1024;
const PAGE: usize = 4096;
const NIL: u32 = u32::MAX;
// A fixed FILETIME (2000-01-01 UTC) makes the approved bytes reproducible.
const STAMP: [u8; 8] = 125_911_584_000_000_000u64.to_le_bytes();

fn identities(disk: Guid, esp: Guid, windows: Guid) -> bool {
    [disk, esp, windows]
        .iter()
        .all(|id| *id != [0; 16] && *id != [255; 16])
        && disk != esp
        && disk != windows
        && esp != windows
}

fn checksum(bytes: &[u8]) -> u32 {
    let n = bytes[..508].chunks_exact(4).fold(0, |acc, b| {
        acc ^ u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    });
    match n {
        0 => 1,
        NIL => NIL - 1,
        _ => n,
    }
}
fn wide(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}
fn device(disk: Guid, part: Guid) -> Vec<u8> {
    // Qualified hard disk partition, GPT. GUIDs are already in wire order.
    let mut blob = vec![0; 88];
    blob[16] = 6;
    blob[24] = 72;
    blob[32..48].copy_from_slice(&part);
    blob[56..72].copy_from_slice(&disk);
    blob
}
// A locked volume cannot be inspected. For a *missing* archive we require
// independent evidence from the ESP's previous registry transaction log.
// The log is corroboration only, never a source of policy or file contents.
pub(super) fn log_points_here(log: &[u8], disk: Guid, esp: Guid, os: Guid) -> bool {
    if log.len() < 4096
        || &log[..4] != b"regf"
        || log[28..32] != 6u32.to_le_bytes()
        || log[508..512] != checksum(log).to_le_bytes()
    {
        return false;
    }
    let contains = |needle: &[u8]| {
        log[512..]
            .windows(needle.len())
            .step_by(4)
            .any(|s| s == needle)
    };
    let path = wide(WINLOAD);
    contains(&device(disk, esp))
        && contains(&device(disk, os))
        && log[512..]
            .windows(path.len())
            .step_by(2)
            .any(|s| s.eq_ignore_ascii_case(&path))
}

type Entry = (&'static str, u32, Vec<u8>);
struct Key {
    name: &'static str,
    children: Vec<Key>,
    values: Vec<Entry>,
}
fn branch(name: &'static str, children: Vec<Key>) -> Key {
    Key {
        name,
        children,
        values: vec![],
    }
}
fn leaf(name: &'static str, values: Vec<Entry>) -> Key {
    Key {
        name,
        children: vec![],
        values,
    }
}
fn object(id: &'static str, kind: u32, elements: Vec<Entry>) -> Key {
    let children = elements
        .into_iter()
        .map(|(name, ty, bytes)| leaf(name, vec![("Element", ty, bytes)]))
        .collect();
    branch(
        id,
        vec![
            leaf(
                "Description",
                vec![("Type", 4, kind.to_le_bytes().to_vec())],
            ),
            branch("Elements", children),
        ],
    )
}

fn put(out: &mut [u8], offset: usize, word: u32) {
    out[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
}
fn short(out: &mut [u8], offset: usize, word: usize) {
    out[offset..offset + 2].copy_from_slice(&(word as u16).to_le_bytes());
}

// This encoder is private, only the fixed tree below can allocate cells.
struct Bin(Vec<u8>);
impl Bin {
    fn alloc(&mut self, len: usize) -> u32 {
        let start = self.0.len();
        let size = (len + 4).next_multiple_of(8);
        self.0.resize(start + size, 0);
        put(&mut self.0, start, 0u32.wrapping_sub(size as u32));
        start as u32
    }
    fn body(&mut self, id: u32) -> &mut [u8] {
        &mut self.0[id as usize + 4..]
    }
    fn security(&mut self, admin_access: u32) -> u32 {
        const ADMINS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let id = self.alloc(20 + 100);
        let sk = self.body(id);
        sk[..2].copy_from_slice(b"sk");
        put(sk, 16, 100);
        let sd = &mut sk[20..];
        sd[..4].copy_from_slice(&[1, 0, 4, 0x80]); // self-relative, DACL present
        put(sd, 4, 72);
        put(sd, 8, 88);
        put(sd, 16, 20);
        sd[20..28].copy_from_slice(&[2, 0, 52, 0, 2, 0, 0, 0]);
        for (off, sid, mask) in [(28, &ADMINS[..], admin_access), (52, &SYSTEM[..], 0xf003f)] {
            short(sd, off + 2, 8 + sid.len());
            put(sd, off + 4, mask);
            sd[off + 8..off + 8 + sid.len()].copy_from_slice(sid);
        }
        sd[72..88].copy_from_slice(&ADMINS);
        sd[88..100].copy_from_slice(&SYSTEM);
        id
    }
    fn value(&mut self, (name, ty, bytes): &Entry) -> u32 {
        let id = self.alloc(20 + name.len());
        let offset = if bytes.len() > 4 {
            let at = self.alloc(bytes.len());
            self.body(at)[..bytes.len()].copy_from_slice(bytes);
            Some(at)
        } else {
            None
        };
        let vk = self.body(id);
        vk[..2].copy_from_slice(b"vk");
        short(vk, 2, name.len());
        if let Some(at) = offset {
            put(vk, 4, bytes.len() as u32);
            put(vk, 8, at);
        } else {
            put(vk, 4, 0x80000000 | bytes.len() as u32);
            vk[8..8 + bytes.len()].copy_from_slice(bytes);
        }
        put(vk, 12, *ty);
        short(vk, 16, 1);
        vk[20..20 + name.len()].copy_from_slice(name.as_bytes());
        id
    }
    fn key(&mut self, k: &Key, parent: u32, security: [u32; 2], refs: &mut [u32; 2]) -> u32 {
        let id = self.alloc(76 + k.name.len());
        let sk = usize::from(k.values.iter().any(|e| e.0 == "KeyName"));
        refs[sk] += 1;
        let mut list = NIL;
        // The fixed children are supplied in case-insensitive ordinal order.
        if !k.children.is_empty() {
            list = self.alloc(4 + 8 * k.children.len());
            self.body(list)[..2].copy_from_slice(b"lf");
            short(self.body(list), 2, k.children.len());
            for (i, c) in k.children.iter().enumerate() {
                let child = self.key(c, id, security, refs);
                put(self.body(list), 4 + 8 * i, child);
                let n = c.name.len().min(4);
                self.body(list)[8 + 8 * i..8 + 8 * i + n].copy_from_slice(&c.name.as_bytes()[..n]);
            }
        }
        let mut values = NIL;
        if !k.values.is_empty() {
            values = self.alloc(4 * k.values.len());
            for (i, v) in k.values.iter().enumerate() {
                let at = self.value(v);
                put(self.body(values), 4 * i, at);
            }
        }
        let nk = self.body(id);
        nk[..2].copy_from_slice(b"nk");
        short(nk, 2, if parent == NIL { 0x2c } else { 0x20 });
        nk[4..12].copy_from_slice(&STAMP);
        put(nk, 16, parent);
        put(nk, 20, k.children.len() as u32);
        put(nk, 28, list);
        put(nk, 32, NIL);
        put(nk, 36, k.values.len() as u32);
        put(nk, 40, values);
        put(nk, 44, security[sk]);
        put(nk, 48, NIL);
        put(
            nk,
            52,
            k.children
                .iter()
                .map(|c| 2 * c.name.len())
                .max()
                .unwrap_or(0) as u32,
        );
        put(
            nk,
            60,
            k.values.iter().map(|v| 2 * v.0.len()).max().unwrap_or(0) as u32,
        );
        put(
            nk,
            64,
            k.values.iter().map(|v| v.2.len()).max().unwrap_or(0) as u32,
        );
        short(nk, 72, k.name.len());
        nk[76..76 + k.name.len()].copy_from_slice(k.name.as_bytes());
        id
    }
    fn encode(root: &Key) -> Vec<u8> {
        let mut bin = Self(vec![0; 32]);
        let security = [bin.security(0x60019), bin.security(0xf003f)];
        let mut refs = [0, 0];
        let root_id = bin.key(root, NIL, security, &mut refs);
        for i in 0..2 {
            let sk = bin.body(security[i]);
            put(sk, 4, security[1 - i]);
            put(sk, 8, security[1 - i]);
            put(sk, 12, refs[i]);
        }
        let used = bin.0.len();
        let size = used.next_multiple_of(PAGE);
        bin.0.resize(size, 0);
        if used < size {
            put(&mut bin.0, used, (size - used) as u32)
        }
        bin.0[..4].copy_from_slice(b"hbin");
        put(&mut bin.0, 8, size as u32);
        bin.0[20..28].copy_from_slice(&STAMP);
        let mut out = vec![0; PAGE];
        out[..4].copy_from_slice(b"regf");
        out[12..20].copy_from_slice(&STAMP);
        for (at, value) in [
            (4, 1),
            (8, 1),
            (20, 1),
            (24, 3),
            (32, 1),
            (36, root_id),
            (40, size as u32),
            (44, 1),
        ] {
            put(&mut out, at, value);
        }
        let path = wide(r"\EFI\Microsoft\Boot\BCD");
        out[48..48 + path.len()].copy_from_slice(&path);
        let sum = checksum(&out);
        put(&mut out, 508, sum);
        out.extend(bin.0);
        out
    }
}

pub(super) fn build(disk: Guid, esp: Guid, windows: Guid) -> Option<Vec<u8>> {
    if !identities(disk, esp, windows) {
        return None;
    }
    let description = leaf(
        "Description",
        vec![
            ("KeyName", 1, wide("BCD00000000")),
            ("System", 4, 1u32.to_le_bytes().to_vec()),
            ("TreatAsSystem", 4, 1u32.to_le_bytes().to_vec()),
        ],
    );
    let manager = object(
        MANAGER,
        0x10100002,
        vec![
            ("11000001", 3, device(disk, esp)),
            ("12000002", 1, wide(BOOT)),
            ("12000004", 1, wide("Windows Boot Manager")),
            ("23000003", 1, wide(LOADER)),
            ("24000001", 7, wide(&format!("{LOADER}\0"))),
        ],
    );
    let loader = object(
        LOADER,
        0x10200003,
        vec![
            ("11000001", 3, device(disk, windows)),
            ("12000002", 1, wide(WINLOAD)),
            ("12000004", 1, wide("Windows")),
            ("21000001", 3, device(disk, windows)),
            ("22000002", 1, wide(r"\Windows")),
        ],
    );
    let out = Bin::encode(&branch(
        "NewStoreRoot",
        vec![description, branch("Objects", vec![manager, loader])],
    ));
    matches(&out, disk, esp, windows).then_some(out)
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..)?.get(..4)?.try_into().ok()?,
    ))
}
fn half(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(bytes.get(at..)?.get(..2)?.try_into().ok()?) as usize)
}
fn require(ok: bool) -> Option<()> {
    ok.then_some(())
}

type Cells<'a> = BTreeMap<u32, &'a [u8]>;
fn cells(data: &[u8]) -> Option<Cells<'_>> {
    require(
        (PAGE * 2..=MAX_SIZE).contains(&data.len())
            && data.len() % PAGE == 0
            && data.starts_with(b"regf")
            && word(data, 4)? != 0
            && word(data, 4)? == word(data, 8)?
            && word(data, 20)? == 1
            && (3..=6).contains(&word(data, 24)?)
            && word(data, 28)? == 0
            && word(data, 32)? == 1
            && word(data, 44)? == 1
            && word(data, 40)? as usize == data.len() - PAGE
            && checksum(data) == word(data, 508)?,
    )?;
    let bins = &data[PAGE..];
    let mut at = 0;
    let mut map = Cells::new();
    while at < bins.len() {
        let header = bins.get(at..)?;
        let len = word(header, 8)? as usize;
        require(
            header.starts_with(b"hbin")
                && word(header, 4)? as usize == at
                && len >= PAGE
                && len % PAGE == 0
                && len <= header.len(),
        )?;
        let end = at + len;
        at += 32;
        while at < end {
            let signed = word(bins, at)? as i32;
            let size = signed.unsigned_abs() as usize;
            require(size >= 8 && size % 8 == 0 && size <= end - at)?;
            if signed < 0 {
                require(map.len() < 16384)?;
                map.insert(at as u32, &bins[at + 4..at + size]);
            }
            at += size;
        }
    }
    Some(map)
}

fn sid_size(sid: &[u8]) -> Option<usize> {
    let count = usize::from(*sid.get(1)?);
    let size = 8 + 4 * count;
    require(sid.first() == Some(&1) && (1..=15).contains(&count) && size <= sid.len())?;
    Some(size)
}

fn security_descriptor(sk: &[u8]) -> Option<()> {
    require(sk.starts_with(b"sk"))?;
    let sd = sk.get(20..)?.get(..word(sk, 16)? as usize)?;
    require(sd.starts_with(&[1, 0]) && half(sd, 2)? & 0x8014 == 0x8004 && word(sd, 12)? == 0)?;
    for off in [4, 8] {
        let start = word(sd, off)? as usize;
        require(start >= 20 && start % 4 == 0)?;
        sid_size(sd.get(start..)?)?;
    }
    let off = word(sd, 16)? as usize;
    require(off >= 20 && off % 4 == 0)?;
    let acl = sd.get(off..)?;
    let acl = acl.get(..half(acl, 2)?)?;
    let count = half(acl, 4)?;
    require([2, 4].contains(acl.first()?) && (1..=64).contains(&count))?;
    let mut pos = 8;
    for _ in 0..count {
        let size = half(acl, pos + 2)?;
        let ace = acl.get(pos..)?.get(..size)?;
        // Standard allow and deny ACEs only. Leave other ACLs untouched.
        require(*ace.first()? <= 1 && sid_size(ace.get(8..)?)? + 8 == size)?;
        pos += size;
    }
    Some(())
}

#[derive(Default)]
struct Node<'a> {
    children: BTreeMap<String, Node<'a>>,
    values: BTreeMap<String, (u32, &'a [u8])>,
}
impl<'a> Node<'a> {
    fn child(&self, name: &str) -> Option<&Self> {
        self.children.get(name)
    }
    fn value(&self, name: &str, ty: u32) -> Option<&'a [u8]> {
        let (actual, b) = self.values.get(name)?;
        (*actual == ty).then_some(*b)
    }
    fn element(&self, name: &str, ty: u32) -> Option<&'a [u8]> {
        self.child(name)?.value("element", ty)
    }
    fn elements(&self, id: &str, ty: u32) -> Option<&Self> {
        let object = self.child(id)?;
        require(object.child("description")?.value("type", 4)? == ty.to_le_bytes())?;
        object.child("elements")
    }
}

// Consume every ordinary cell once. Reject aliases, cycles, interior pointers,
// orphan cells and duplicate names. Only security descriptors can be shared.
struct Reader<'a> {
    left: Cells<'a>,
    security: BTreeMap<u32, u32>,
}
fn ascii(bytes: &[u8], count: usize) -> Option<String> {
    require((1..=128).contains(&count))?;
    let bytes = bytes.get(..count)?;
    require(bytes.iter().all(|c| c.is_ascii_graphic() && *c != b'\\'))?;
    Some(std::str::from_utf8(bytes).ok()?.to_ascii_lowercase())
}
impl<'a> Reader<'a> {
    fn node(&mut self, id: u32, parent: Option<u32>, depth: usize) -> Option<(String, Node<'a>)> {
        require(depth <= 8)?;
        let nk = self.left.remove(&id)?;
        let flags = half(nk, 2)?;
        require(
            nk.starts_with(b"nk")
                && word(nk, 32)? == NIL
                && word(nk, 48)? == NIL
                && word(nk, 24)? == 0
                && half(nk, 74)? == 0,
        )?;
        if let Some(p) = parent {
            require(flags == 0x20 && word(nk, 16)? == p)?;
        } else {
            require(flags == 0x2c)?;
        }
        let name = ascii(nk.get(76..)?, half(nk, 72)?)?;
        *self.security.entry(word(nk, 44)?).or_default() += 1;
        let mut out = Node::default();
        let n = word(nk, 36)? as usize;
        require(n > 0 || word(nk, 40)? == NIL)?;
        if n > 0 {
            require(n <= 128)?;
            let list = self.left.remove(&word(nk, 40)?)?;
            for i in 0..n {
                let vk = self.left.remove(&word(list, 4 * i)?)?;
                require(vk.starts_with(b"vk") && half(vk, 16)? == 1)?;
                let key = ascii(vk.get(20..)?, half(vk, 2)?)?;
                let size = word(vk, 4)?;
                let count = (size & 0x7fff_ffff) as usize;
                require(count <= 16344)?;
                let value = if size >> 31 == 1 {
                    vk.get(8..12)?.get(..count)?
                } else {
                    self.left.remove(&word(vk, 8)?)?.get(..count)?
                };
                let ty = word(vk, 12)?;
                require(match ty {
                    1 => count % 2 == 0 && value.ends_with(&[0; 2]),
                    3 => true,
                    4 => count == 4,
                    7 => count % 2 == 0 && value.ends_with(&[0; 4]),
                    _ => false,
                })?;
                require(out.values.insert(key, (ty, value)).is_none())?;
            }
        }
        let count = word(nk, 20)? as usize;
        require(count > 0 || word(nk, 28)? == NIL)?;
        if count > 0 {
            let list = self.left.remove(&word(nk, 28)?)?;
            let kind = list.get(..2)?;
            require(
                count <= 2048 && count == half(list, 2)? && matches!(kind, b"li" | b"lh" | b"lf"),
            )?;
            let stride = if kind == b"li" { 4 } else { 8 };
            for i in 0..count {
                let start = 4 + stride * i;
                let (child, node) = self.node(word(list, start)?, Some(id), depth + 1)?;
                if let Some((prev, _)) = out.children.last_key_value() {
                    require(prev < &child)?;
                }
                if kind == b"lf" {
                    let mut hint = [0; 4];
                    let n = child.len().min(4);
                    hint[..n].copy_from_slice(&child.as_bytes()[..n]);
                    require(hint.eq_ignore_ascii_case(list.get(start + 4..start + 8)?))?;
                } else if kind == b"lh" {
                    let hash = child.bytes().fold(0u32, |h, c| {
                        h.wrapping_mul(37)
                            .wrapping_add(c.to_ascii_uppercase() as u32)
                    });
                    require(hash == word(list, start + 4)?)?;
                }
                out.children.insert(child, node);
            }
        }
        Some((name, out))
    }
    fn finish(&self) -> Option<()> {
        require(!self.security.is_empty() && self.security.len() == self.left.len())?;
        let (&first, _) = self.security.first_key_value()?;
        let mut current = first;
        for i in 0..self.security.len() {
            require(i == 0 || current != first)?;
            current = word(self.left.get(&current)?, 4)?;
        }
        require(current == first)?;
        for (id, count) in &self.security {
            let sk = self.left.get(id)?;
            require(
                word(sk, 12)? == *count
                    && word(self.left.get(&word(sk, 4)?)?, 8)? == *id
                    && word(self.left.get(&word(sk, 8)?)?, 4)? == *id,
            )?;
            security_descriptor(sk)?;
        }
        Some(())
    }
}

fn string(value: &[u8]) -> Option<String> {
    require(value.len() <= 4096 && value.len() % 2 == 0 && value.ends_with(&[0, 0]))?;
    let chars = value
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect::<Vec<_>>();
    Some(
        String::from_utf16(&chars)
            .ok()?
            .trim_end_matches('\0')
            .to_ascii_lowercase(),
    )
}
fn guid(s: &str) -> bool {
    s.len() == 38
        && s != "{00000000-0000-0000-0000-000000000000}"
        && s.bytes().enumerate().all(|(i, c)| match i {
            0 => c == b'{',
            37 => c == b'}',
            9 | 14 | 19 | 24 => c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}
fn object_shape(objects: &Node<'_>) -> Option<()> {
    for (id, object) in &objects.children {
        require(guid(id) && object.children.len() == 2 && object.values.is_empty())?;
        let description = object.child("description")?;
        require(description.children.is_empty() && word(description.value("type", 4)?, 0)? != 0)?;
        let elements = object.child("elements")?;
        require(elements.values.is_empty())?;
        for (code, entry) in &elements.children {
            require(
                code.len() == 8
                    && code.bytes().all(|b| b.is_ascii_hexdigit())
                    && entry.children.is_empty()
                    && entry.values.len() == 1,
            )?;
            let (ty, data) = entry.values.get("element")?;
            require(match (code.as_bytes()[1], *ty) {
                (b'1', 3) => data.len() >= 32,
                (b'2', 1) => !string(data)?.contains('\0'),
                (b'3', 1) => guid(&string(data)?),
                (b'4', 7) => string(data)?.split('\0').all(guid),
                (b'5', 3) => data.len() == 8,
                (b'6', 3) => matches!(*data, [0] | [1]),
                (b'7', 3) => !data.is_empty() && data.len() % 8 == 0,
                (b'8', 3) => !data.is_empty(),
                _ => false,
            })?;
        }
    }
    Some(())
}
fn devices(data: &[u8]) -> Option<(Guid, Guid, Guid)> {
    let mut reader = Reader {
        left: cells(data)?,
        security: BTreeMap::new(),
    };
    let (_, root) = reader.node(word(data, 36)?, None, 0)?;
    reader.finish()?;
    require(root.children.len() == 2 && root.values.is_empty())?;
    let description = root.child("description")?;
    require(
        string(description.value("keyname", 1)?)? == "bcd00000000"
            && description.children.is_empty()
            && description.value("system", 4)? == 1u32.to_le_bytes(),
    )?;
    let objects = root.child("objects")?;
    object_shape(objects)?;
    let manager = objects.elements(MANAGER, 0x10100002)?;
    let default = string(manager.element("23000003", 1)?)?;
    let order = string(manager.element("24000001", 7)?)?;
    let mut displayed = BTreeSet::new();
    for id in order.split('\0') {
        require(id != MANAGER && objects.children.contains_key(id) && displayed.insert(id))?;
    }
    require(displayed.contains(default.as_str()))?;
    let loader = objects.elements(&default, 0x10200003)?;
    require(
        string(manager.element("12000002", 1)?)?.eq_ignore_ascii_case(BOOT)
            && string(loader.element("12000002", 1)?)?.eq_ignore_ascii_case(WINLOAD)
            && string(loader.element("22000002", 1)?)? == r"\windows",
    )?;
    let boot = manager.element("11000001", 3)?;
    let os = loader.element("11000001", 3)?;
    let disk = boot.get(56..72)?.try_into().ok()?;
    let esp = boot.get(32..48)?.try_into().ok()?;
    let windows = os.get(32..48)?.try_into().ok()?;
    require(
        identities(disk, esp, windows)
            && boot == device(disk, esp)
            && os == device(disk, windows)
            && loader.element("21000001", 3)? == os,
    )?;
    Some((disk, esp, windows))
}

/// True only for a structurally consistent store with a supported default.
/// This cannot authenticate the file or tell whether Windows will start.
pub(super) fn valid(data: &[u8]) -> bool {
    devices(data).is_some()
}
pub(super) fn matches(data: &[u8], disk: Guid, esp: Guid, windows: Guid) -> bool {
    devices(data) == Some((disk, esp, windows))
}

/// Only replace the file magic if the existing header checksum already
/// matches the corrected bytes. Never recompute it on a damaged store.
pub(super) fn repair(data: &[u8]) -> Option<Vec<u8>> {
    require((2 * PAGE..=MAX_SIZE).contains(&data.len()) && !data.starts_with(b"regf"))?;
    let mut fixed = data.to_vec();
    fixed[..4].copy_from_slice(b"regf");
    valid(&fixed).then_some(fixed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISK: Guid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    const ESP: Guid = [0x22; 16];
    const WINDOWS: Guid = [0x33; 16];

    fn example() -> Vec<u8> {
        build(DISK, ESP, WINDOWS).expect("fixed identifiers")
    }

    fn locate(data: &[u8], needle: &[u8]) -> usize {
        data.windows(needle.len())
            .position(|v| v == needle)
            .expect("test field")
    }

    #[test]
    fn deterministic_and_bound_to_gpt_byte_order() {
        let bcd = example();
        assert_eq!(bcd, example());
        assert!(matches(&bcd, DISK, ESP, WINDOWS));
        assert!(!matches(&bcd, DISK, WINDOWS, ESP));
        assert!(!matches(&bcd, [0x66; 16], ESP, WINDOWS));
        let pos = locate(&bcd, &ESP);
        assert_eq!(&bcd[pos + 24..pos + 40], &DISK);
        assert_eq!(bcd.windows(16).filter(|b| *b == WINDOWS).count(), 2);
        assert!(build([0; 16], ESP, WINDOWS).is_none());
        assert!(build(DISK, ESP, ESP).is_none());
        assert!(build(DISK, [255; 16], WINDOWS).is_none());
    }

    #[test]
    fn repairs_only_the_magic_with_preserved_checksum() {
        let original = example();
        assert!(repair(&original).is_none());
        let mut bad = original.clone();
        bad[..4].fill(0);
        assert!(!valid(&bad));
        assert_eq!(repair(&bad).as_deref(), Some(original.as_slice()));
        bad[508] ^= 0x80;
        assert!(repair(&bad).is_none());
        bad[..4].copy_from_slice(b"regf");
        assert!(repair(&bad).is_none());
        put(&mut bad, 8, 2);
        let sum = checksum(&bad);
        put(&mut bad, 508, sum);
        assert!(!valid(&bad));
        bad[..4].fill(0);
        assert!(repair(&bad).is_none());
    }

    #[test]
    fn locked_volume_needs_correlated_log_evidence() {
        let (disk, esp, os) = ([1; 16], [2; 16], [3; 16]);
        let mut bytes = vec![0; 4096];
        bytes[..4].copy_from_slice(b"regf");
        bytes[28] = 6;
        let sum = checksum(&bytes).to_le_bytes();
        bytes[508..512].copy_from_slice(&sum);
        assert!(!log_points_here(&bytes, disk, esp, os));
        bytes[520..608].copy_from_slice(&device(disk, esp));
        bytes[620..708].copy_from_slice(&device(disk, os));
        assert!(!log_points_here(&bytes, disk, esp, os));
        let path = wide(&WINLOAD.to_ascii_uppercase());
        bytes[710..710 + path.len()].copy_from_slice(&path);
        assert!(log_points_here(&bytes, disk, esp, os));
        assert!(!log_points_here(&bytes, [9; 16], esp, os));
        assert!(!log_points_here(&bytes, disk, esp, [7; 16]));
        bytes[70] ^= 1;
        assert!(!log_points_here(&bytes, disk, esp, os));
    }
    #[test]
    fn rejects_damaged_paths_devices_and_default() {
        let bcd = example();
        let display = wide(&format!("{LOADER}\0"));
        let order = bcd
            .windows(display.len())
            .rposition(|v| v == display)
            .expect("displayorder");
        for at in [
            locate(&bcd, &wide(BOOT)),
            locate(&bcd, &wide(WINLOAD)),
            locate(&bcd, &wide(LOADER)) + 2,
            order + 2,
            locate(&bcd, &WINDOWS),
            locate(&bcd, &DISK),
            locate(&bcd, b"21000001"),
        ] {
            let mut bad = bcd.clone();
            bad[at] ^= 1;
            assert!(!valid(&bad));
            bad[..4].fill(0);
            assert!(repair(&bad).is_none());
        }
    }

    #[test]
    fn refuses_bad_lengths_aliases_security_and_cycles() {
        let bcd = example();
        let root = word(&bcd, 36).expect("root");
        let nk = PAGE + 4 + root as usize;
        let index = PAGE + 4 + word(&bcd, nk + 28).expect("index") as usize;
        let sk = PAGE + 4 + word(&bcd, nk + 44).expect("security") as usize;
        for (off, value) in [
            (PAGE + 8, NIL),
            (PAGE + 32, 0x80000000),
            (PAGE + 32, 0),
            (nk + 20, NIL),
            (nk + 28, root),
            (index + 4, root),
            (index + 4, root + 8),
            (index + 12, word(&bcd, index + 4).expect("first child")),
            (sk + 12, NIL),
            (sk + 16, NIL),
            (sk + 4, root),
            (sk + 20 + 16, NIL),
        ] {
            let mut bad = bcd.clone();
            put(&mut bad, off, value);
            assert!(!valid(&bad), "field {off}");
            bad[..4].fill(0);
            assert!(repair(&bad).is_none());
        }
        for n in [0, 1, 3, 4, 507, PAGE, bcd.len() - 1] {
            assert!(!valid(&bcd[..n]));
            assert!(repair(&bcd[..n]).is_none());
        }
        assert!(!valid(&vec![0; MAX_SIZE + PAGE]));
    }
}
