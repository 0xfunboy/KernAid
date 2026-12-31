//! Read-only projection for one technician-selected set of registry repairs.
//! A plan retains only digests, typed operations and fixed text. Its cursor
//! advances after a verified read-only remount, never on a model response.
//! All mutations remain in the existing one-component Transaction.
use super::*;
use std::cell::Cell;
use std::collections::BTreeMap;

const PROXY: Kind = Kind::Link(Link::Proxy);
const NIC: Kind = Kind::Link(Link::Ethernet);
const UNAVAILABLE: &str =
    "Uno dei componenti non è idoneo. Ripeti la diagnosi e scegli solo le operazioni necessarie.";
const ORDER: &str =
    "La sequenza dei backup non coincide. Annulla prima l’ultima modifica verificata.";
const INTERRUPTED: &str = "Registro operazioni incompleto. Verifica prima il singolo backup.";

fn require_settled(root: &Path, identity: &str) -> Result<()> {
    let Some(pending) = pending_service(root)? else {
        return Ok(());
    };
    let name = match pending {
        Kind::Spooler => "lo spooler di stampa",
        Kind::Search => "Windows Search",
        Kind::Link(link) => return Err(pending_link_notice(root, identity, link).join("\n")),
        _ => return Err(INTERRUPTED.into()),
    };
    Err(format!(
        "Operazione interrotta. Ripristina prima {name}, poi riapri il piano per gli altri componenti."
    ))
}

fn bit(kind: Kind) -> u8 {
    match kind {
        Kind::Spooler => 1,
        Kind::Search => 2,
        NIC => 4,
        PROXY => 8,
        Kind::Hosts => 0,
    }
}

fn selected(mask: u8, undo: bool) -> Result<Vec<Kind>> {
    require(mask > 0 && mask & !15 == 0, UNAVAILABLE)?;
    let mut steps = REGISTRY
        .into_iter()
        .filter(|k| bit(*k) & mask != 0)
        .collect::<Vec<_>>();
    if undo {
        steps.reverse();
    }
    Ok(steps)
}

struct Receipt {
    kind: Kind,
    before: Vec<u8>,
    seal: Vec<u8>,
    history: Vec<u8>,
}

impl Receipt {
    fn active(&self) -> bool {
        self.history.last() == Some(&b'V')
    }
}

struct Image {
    target: Target,
    bytes: Vec<u8>,
    logs_present: [bool; 3],
    records: BTreeMap<u8, Receipt>,
}

impl Image {
    fn read(root: &Path, identity: &str, representative: Kind) -> Result<Self> {
        let target = Target::open(root, identity, false, representative)?;
        let bytes = target.current()?;
        let mut records = BTreeMap::new();
        for kind in REGISTRY
            .into_iter()
            .filter(|k| k.file() == representative.file())
        {
            if !exists(&target.etc, kind.dir())? {
                continue;
            }
            let store = directory(&target.etc, kind.dir())?;
            let history = data(&store, LOG, MAX_PHASES)?;
            require(
                !history.is_empty() && matches!(phase(&history)?, b'V' | b'R'),
                INTERRUPTED,
            )?;
            let seal = data(&store, SEAL, 1024)?;
            let before = data(&store, kind.backup(), kind.limit())?;
            require(!seal.is_empty() && before.len() == bytes.len(), STALE)?;
            records.insert(
                bit(kind),
                Receipt {
                    kind,
                    before,
                    seal,
                    history,
                },
            );
        }
        let mut logs_present = [false; 3];
        for (i, suffix) in [".LOG", ".LOG1", ".LOG2"].iter().enumerate() {
            logs_present[i] = exists(&target.etc, &format!("{}{suffix}", representative.file()))?;
        }
        Ok(Self {
            target,
            bytes,
            logs_present,
            records,
        })
    }

    fn digest(&self) -> String {
        // Frame variable-length material with its own fixed-width digest.
        let mut h = Sha256::new();
        h.update(b"KernAid.registry.frame.v1");
        h.update(Sha256::digest(self.target.id.as_bytes()));
        h.update(Sha256::digest(&self.bytes));
        h.update(self.logs_present.map(u8::from));
        for log in &self.target.logs {
            h.update(Sha256::digest(log));
        }
        for r in self.records.values() {
            h.update([bit(r.kind)]);
            h.update(Sha256::digest(&r.before));
            h.update(Sha256::digest(&r.seal));
            h.update(Sha256::digest(&r.history));
        }
        format!("{:x}", h.finalize())
    }

    // Existing receipts must describe one ordered sequence on this hive.
    // Active receipts are a prefix, restored receipts are the suffix. This
    // permits a fresh boot to resume the inverse order or reapply exactly
    // the same changes while preserving all immutable before-images.
    fn validate(&self, mask: u8) -> Result<()> {
        let base = self
            .records
            .values()
            .next()
            .map_or(&self.bytes, |r| &r.before);
        let logs = &self.target.logs;
        let scope = self.records.keys().fold(mask, |all, k| all | *k);
        if self.target.kind != PROXY && scope & 3 != 0 {
            require(
                super::super::service_hive::logs_clean(base, &logs[0], &logs[1]),
                "Registro SYSTEM e log dei servizi non verificabili. Conserva i file e i backup.",
            )?;
        }
        if self.target.kind == PROXY || scope & 4 != 0 {
            require(
                super::super::service_hive::network_logs_clean(base, &logs[0], &logs[1]),
                if self.target.kind == PROXY {
                    "Registro SOFTWARE e log di WinHTTP non verificabili. Conserva i file e i backup."
                } else {
                    "Registro SYSTEM e log di rete non verificabili. Conserva i file e i backup."
                },
            )?;
        }
        let mut previous: Option<Vec<u8>> = None;
        let mut restored = false;
        for r in self.records.values() {
            if let Some(after) = previous.take() {
                require(after == r.before, ORDER)?;
            }
            let projected = self.project(r.kind, &r.before)?;
            require(projected.manifest.as_bytes() == r.seal, STALE)?;
            if r.active() {
                require(!restored, ORDER)?;
            } else if !restored {
                require(self.bytes == r.before, ORDER)?;
                restored = true;
            }
            previous = Some(projected.after);
        }
        if !restored && let Some(after) = previous {
            require(self.bytes == after, STALE)?;
        }
        Ok(())
    }

    fn project(&self, kind: Kind, before: &[u8]) -> Result<Projection> {
        let p = Projection::derive(&self.target, kind, before)?;
        require(!p.changes.is_empty(), UNAVAILABLE)?;
        if matches!(kind, Kind::Spooler | Kind::Search) {
            require(
                super::super::service_hive::inspect(&p.after, kind.service()?)
                    == Some((p.changes[0].offset, 2)),
                STALE,
            )?;
        }
        Ok(p)
    }

    fn advance(&mut self, kind: Kind, undo: bool) -> Result<Expectation> {
        let slot = bit(kind);
        let record = self.records.get(&slot);
        let ready = record.is_some();
        let original = record.map_or(&self.bytes, |r| &r.before);
        let mut history = record.map_or_else(Vec::new, |r| r.history.clone());
        require(record.is_some_and(Receipt::active) == undo, UNAVAILABLE)?;
        // Do not insert a new modification before or after a restored
        // earlier layer if it would strand any immutable backup.
        require(
            self.records.values().all(|r| {
                let other = bit(r.kind);
                other == slot
                    || if other < slot {
                        r.active()
                    } else {
                        ready && !r.active()
                    }
            }),
            ORDER,
        )?;
        let p = self.project(kind, original)?;
        if let Some(r) = record {
            require(r.seal == p.manifest.as_bytes(), STALE)?;
        }
        if undo {
            require(
                self.bytes == p.after && history.len() <= MAX_PHASES - 2,
                ORDER,
            )?;
        } else {
            require(
                &self.bytes == original && history.len() <= MAX_PHASES - 4,
                ORDER,
            )?;
        }
        // Bind earlier active service receipts newest first, as in the
        // single-component transaction. Never include the current step.
        let dependencies = self
            .records
            .values()
            .rev()
            .filter(|r| {
                r.kind != kind && matches!(r.kind, Kind::Spooler | Kind::Search) && r.active()
            })
            .map(|r| (r.seal.as_slice(), r.history.as_slice()));
        let token = operation_token(
            &p.manifest,
            ready,
            if undo { p.changes.len() } else { 0 },
            &history,
            dependencies,
            undo,
        );
        let reference = hash(p.manifest.as_bytes())[..12].to_ascii_uppercase();
        history.extend_from_slice(if undo { b"UR" } else { b"AV" });
        require(phase(&history)? == if undo { b'R' } else { b'V' }, STALE)?;
        let next = if undo { original.clone() } else { p.after };
        let prior_bytes = std::mem::replace(&mut self.bytes, next);
        if let Some(prior) = self.records.get_mut(&slot) {
            prior.history = history;
        } else {
            self.records.insert(
                slot,
                Receipt {
                    kind,
                    before: prior_bytes,
                    seal: p.manifest.into_bytes(),
                    history,
                },
            );
        }
        Ok(Expectation { token, reference })
    }
}

struct Expectation {
    token: String,
    reference: String,
}

pub(in super::super) struct BatchPlan {
    pub(in super::super) token: String,
    pub(in super::super) steps: Vec<Kind>,
    pub(in super::super) lines: Vec<String>,
    pub(in super::super) mask: u8,
    pub(in super::super) undo: bool,
    frames: Vec<[String; 2]>,
    expected: Vec<Expectation>,
    next: Cell<usize>,
    issued: Cell<bool>,
}

fn describe(steps: &[Kind], undo: bool) -> Result<Vec<String>> {
    let mut lines=vec![
        "Windows spento · Un piano per il solo volume selezionato.".into(),
        "Backup e registro su questo volume in Windows/System32/config. Nessuna protezione da un guasto del disco.".into(),
    ];
    for (i, &kind) in steps.iter().enumerate() {
        let action = match (kind, undo) {
            (Kind::Spooler, false) => "Spooler di stampa · da disabilitato ad automatico",
            (Kind::Spooler, true) => "Spooler di stampa · ripristina disabilitato",
            (Kind::Search, false) => "Windows Search · da disabilitato ad automatico",
            (Kind::Search, true) => "Windows Search · ripristina disabilitato",
            (NIC, false) => "Ethernet Hyper-V · riattiva la scheda disabilitata",
            (NIC, true) => "Ethernet Hyper-V · ripristina la scheda disabilitata",
            (PROXY, false) => "WinHTTP · dal proxy locale ad accesso diretto a 32 e 64 bit",
            (PROXY, true) => "WinHTTP · ripristina il proxy locale a 32 e 64 bit",
            _ => return Err(UNAVAILABLE.into()),
        };
        lines.push(format!(
            "{}. {action} · {}/{}",
            i + 1,
            kind.dir(),
            kind.backup()
        ));
    }
    if undo {
        lines.push(
            "Il ripristino riporta anche i guasti iniziali. Controlla ogni backup indicato.".into(),
        );
    } else {
        if steps
            .iter()
            .any(|k| matches!(k, Kind::Spooler | Kind::Search))
        {
            lines.push("I servizi potrebbero essere disabilitati per scelta aziendale.".into());
        }
        for kind in steps {
            if let Kind::Link(k) = kind {
                lines.push(k.risk().into());
            }
        }
    }
    lines
        .push("Verifica su disco dopo ogni passaggio. In caso di errore il piano si ferma.".into());
    lines.push(
        "Prima di avviare Windows puoi annullare gli interventi verificati in ordine inverso."
            .into(),
    );
    Ok(lines)
}

// SYSTEM is inspected as its outermost transaction. Selecting a service
// would (correctly) require Ethernet to have been undone before reading
// the entire chain. Individual writes still check their own operation.
const HIVES: [(Kind, u8); 2] = [(NIC, 7), (PROXY, 8)];

impl BatchPlan {
    fn digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"KernAid.windows.registry.batch.v1");
        h.update([self.mask, u8::from(self.undo)]);
        for (kind, op) in self.steps.iter().zip(&self.expected) {
            h.update([bit(*kind)]);
            h.update(op.token.as_bytes());
            h.update(op.reference.as_bytes());
        }
        for frame in &self.frames {
            for binding in frame {
                h.update(Sha256::digest(binding.as_bytes()));
            }
        }
        for line in &self.lines {
            h.update(Sha256::digest(line.as_bytes()));
        }
        format!("{:x}", h.finalize())
    }

    fn validate(&self, root: &Path, identity: &str, index: usize, after: bool) -> Result<Kind> {
        // Any failed revalidation consumes this local plan. A successful
        // preflight can be repeated after remounting read-write.
        let current = self.next.replace(usize::MAX);
        let requested = selected(self.mask, self.undo)?;
        require(
            current == index
                && (!after || self.issued.get())
                && !self.steps.is_empty()
                && (self.steps == requested || self.undo && requested.ends_with(&self.steps))
                && self.token == self.digest(),
            STALE,
        )?;
        let kind = *self.steps.get(index).ok_or(STALE)?;
        let boundary = index + usize::from(after);
        let expected = self.frames.get(boundary).ok_or(STALE)?;
        require_settled(root, identity)?;
        for (slot, (representative, bits)) in HIVES.into_iter().enumerate() {
            if self.mask & bits == 0 {
                continue;
            }
            // Partial recovery also pins the skipped SOFTWARE hive at
            // every boundary. Full plans check it first, last and at WinHTTP.
            if representative == PROXY
                && kind != PROXY
                && self.steps.len() == requested.len()
                && boundary != 0
                && boundary != self.steps.len()
            {
                continue;
            }
            let live = Image::read(root, identity, representative)?;
            require(live.digest() == expected[slot], STALE)?;
        }
        Ok(kind)
    }
}

// The dry run is separate from checking the pinned executables so tests
// can exercise projections on synthetic data without fake executable pins.
fn project(root: &Path, identity: &str, mask: u8, undo: bool) -> Result<BatchPlan> {
    let mut steps = selected(mask, undo)?;
    require_settled(root, identity)?;
    let mut frames = vec![[String::new(), String::new()]; steps.len() + 1];
    let mut expected = Vec::with_capacity(steps.len());
    // At most one hive is retained. The proxy uses SOFTWARE and is always
    // either the first or the last step, independently of the SYSTEM chain.
    for (slot, (representative, bits)) in HIVES.into_iter().enumerate() {
        if mask & bits == 0 {
            continue;
        }
        let mut image = Image::read(root, identity, representative)?;
        image.validate(mask)?;
        let mut stamp = image.digest();
        frames[0][slot] = stamp.clone();
        for (i, &kind) in steps.iter().enumerate() {
            if bit(kind) & bits != 0 {
                if undo && !image.records.get(&bit(kind)).is_some_and(Receipt::active) {
                    // Image::read and validate accepted only R or no record.
                    // Also require the actual fault, not a third state or
                    // a change whose receipt has disappeared.
                    image.project(kind, &image.bytes)?;
                } else {
                    expected.push((i, image.advance(kind, undo)?));
                    stamp = image.digest();
                }
            }
            frames[i + 1][slot] = stamp.clone();
        }
    }
    expected.sort_by_key(|(i, _)| *i);
    // Only a contiguous verified prefix of the forward plan is reversible.
    // In reverse order the untouched/restored suffix is at the front. Drop
    // its duplicate frames but keep both hives and the entire requested mask
    // in the fresh local authorization.
    let total = steps.len();
    let skipped = total.checked_sub(expected.len()).ok_or(STALE)?;
    require(
        !expected.is_empty(),
        "Nessuna modifica verificata da ripristinare.",
    )?;
    require(
        (undo || skipped == 0) && expected.iter().map(|(i, _)| *i).eq(skipped..total),
        ORDER,
    )?;
    steps.drain(..skipped);
    frames.drain(..skipped);
    let mut lines = describe(&steps, undo)?;
    if skipped > 0 {
        lines.insert(0, format!(
            "Ripristino parziale · {} di {total}. Solo i passaggi elencati hanno modifiche ancora attive.",
            steps.len()
        ));
    }
    let mut plan = BatchPlan {
        token: String::new(),
        steps,
        lines,
        mask,
        undo,
        frames,
        expected: expected.into_iter().map(|(_, op)| op).collect(),
        next: Cell::new(0),
        issued: Cell::new(false),
    };
    plan.token = plan.digest();
    Ok(plan)
}

pub(in super::super) fn batch(
    root: &Path,
    identity: &str,
    mask: u8,
    undo: bool,
) -> Result<BatchPlan> {
    if !undo {
        for kind in selected(mask, false)? {
            service_binary(root, kind)?;
        }
    }
    project(root, identity, mask, undo)
}

pub(in super::super) fn step_token(
    root: &Path,
    identity: &str,
    plan: &BatchPlan,
    index: usize,
) -> Result<String> {
    let kind = plan.validate(root, identity, index, false)?;
    let live = inspect_kind(root, identity, kind)?;
    let token = if plan.undo { live.undo } else { live.apply }.ok_or(UNAVAILABLE)?;
    require(token == plan.expected.get(index).ok_or(STALE)?.token, STALE)?;
    plan.issued.set(true);
    plan.next.set(index);
    Ok(token)
}

pub(in super::super) fn check_step(
    root: &Path,
    identity: &str,
    plan: &BatchPlan,
    index: usize,
) -> Result<Plan> {
    let kind = plan.validate(root, identity, index, true)?;
    let verified = reopened(root, identity, kind, plan.undo)?;
    let expected = plan.expected.get(index).ok_or(STALE)?;
    require(
        verified.journal_ref.as_deref() == Some(expected.reference.as_str())
            && verified
                .lines
                .first()
                .is_some_and(|s| s == kind.status(plan.undo))
            && verified.undo.is_some() != plan.undo,
        STALE,
    )?;
    plan.issued.set(false);
    plan.next.set(index + 1);
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::super::chain_tests::{add_proxy_fixture, setup, stage};
    use super::*;
    use std::fs as disk;

    const ID: &str = "synthetic-volume";

    // Validate the dry run against independently loaded ordinary states.
    // No activation call can pass the executable gate on this test image.
    fn stage_plan(root: &Path, config: &Path, mask: u8) -> Result<String> {
        let projected = project(root, ID, mask, false)?;
        assert!(batch(root, ID, mask, false).is_err());
        for (i, &kind) in projected.steps.iter().enumerate() {
            let live = State::load(&Target::open(root, ID, false, kind)?)?;
            assert_eq!(
                live.plan()?.apply.as_ref(),
                Some(&projected.expected[i].token)
            );
            stage(root, config, kind)?;
            for (slot, (representative, bits)) in HIVES.into_iter().enumerate() {
                if mask & bits != 0 {
                    let image = Image::read(root, ID, representative)?;
                    assert_eq!(image.digest(), projected.frames[i + 1][slot]);
                }
            }
        }
        Ok(projected.token)
    }

    fn restore(root: &Path, mask: u8) -> Result<()> {
        restore_prefix(root, mask, mask)
    }

    fn restore_prefix(root: &Path, requested: u8, active: u8) -> Result<()> {
        let plan = batch(root, ID, requested, true)?;
        assert_eq!(plan.mask, requested);
        assert_eq!(plan.steps.len(), active.count_ones() as usize);
        assert_eq!(
            plan.lines[0].starts_with("Ripristino parziale"),
            requested != active
        );
        let mut order = REGISTRY.into_iter().filter(|k| bit(*k) & active != 0).rev();
        for (i, &kind) in plan.steps.iter().enumerate() {
            assert_eq!(order.next(), Some(kind));
            let token = step_token(root, ID, &plan, i)?;
            assert_eq!(step_token(root, ID, &plan, i)?, token);
            change_kind(root, ID, &token, true, kind)?;
            let verified = check_step(root, ID, &plan, i)?;
            assert!(verified.undo.is_none() && verified.journal_ref.is_some());
        }
        assert!(order.next().is_none());
        assert!(step_token(root, ID, &plan, 0).is_err());
        Ok(())
    }

    #[test]
    fn two_hives_restore_after_each_selected_projection_and_reapply() -> Result<()> {
        for mask in 1..=15 {
            let (temp, config, system) = setup()?;
            let root = temp.path();
            let software = add_proxy_fixture(&config)?;
            let first = stage_plan(root, &config, mask)?;
            assert!(project(root, ID, mask, false).is_err());
            restore(root, mask)?;
            assert_eq!(disk::read(config.join("SYSTEM")).map_err(|_| IO)?, system);
            assert_eq!(
                disk::read(config.join("SOFTWARE")).map_err(|_| IO)?,
                software
            );
            let second = stage_plan(root, &config, mask)?;
            assert_ne!(first, second);
            restore(root, mask)?;
            for kind in REGISTRY {
                let store = config.join(kind.dir());
                if bit(kind) & mask == 0 {
                    assert!(!store.exists());
                } else {
                    assert_eq!(disk::read(store.join(LOG)).map_err(|_| IO)?, b"AVURAVUR");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn stale_receipts_changed_selection_or_wrong_order_invalidate_authority() -> Result<()> {
        let (temp, config, _) = setup()?;
        let root = temp.path();
        add_proxy_fixture(&config)?;
        for mask in [0, 16, 31, 255] {
            assert!(project(root, ID, mask, false).is_err());
        }
        stage_plan(root, &config, 15)?;
        assert!(batch(root, ID, 3, true).is_err());
        let pre = batch(root, ID, 15, true)?;
        assert!(step_token(root, ID, &pre, 1).is_err());
        assert!(step_token(root, ID, &pre, 0).is_err());
        let copy = batch(root, ID, 15, true)?;
        assert!(step_token(root, "other-volume", &copy, 0).is_err());
        let mut edited = batch(root, ID, 15, true)?;
        edited.lines.clear();
        assert!(step_token(root, ID, &edited, 0).is_err());
        let mut reordered = batch(root, ID, 15, true)?;
        reordered.steps.swap(1, 2);
        assert!(step_token(root, ID, &reordered, 0).is_err());
        let unissued = batch(root, ID, 15, true)?;
        assert!(check_step(root, ID, &unissued, 0).is_err());
        let first = batch(root, ID, 15, true)?;
        let path = config.join(Kind::Spooler.dir()).join(LOG);
        disk::write(&path, b"AVURAV").map_err(|_| IO)?;
        assert!(step_token(root, ID, &first, 0).is_err());
        disk::write(&path, b"AVU").map_err(|_| IO)?;
        assert!(batch(root, ID, 15, true).is_err());
        disk::write(&path, b"AV").map_err(|_| IO)?;
        for file in [
            config.join(Kind::Search.dir()).join(SEAL),
            config
                .join(Kind::Spooler.dir())
                .join(Kind::Spooler.backup()),
            config.join("SYSTEM.LOG1"),
            config.join("SOFTWARE.LOG1"),
            config.join("SYSTEM"),
            config.join("SOFTWARE"),
        ] {
            let plan = batch(root, ID, 15, true)?;
            step_token(root, ID, &plan, 0)?;
            let saved = disk::read(&file).map_err(|_| IO)?;
            let mut changed = saved.clone();
            *changed.last_mut().ok_or(STALE)? ^= 1;
            disk::write(&file, changed).map_err(|_| IO)?;
            assert!(step_token(root, ID, &plan, 0).is_err());
            disk::write(&file, saved).map_err(|_| IO)?;
            assert!(step_token(root, ID, &plan, 0).is_err());
        }
        restore(root, 15)
    }

    #[test]
    fn all_interrupted_forward_prefixes_undo_only_verified_steps() -> Result<()> {
        for requested in [3, 13, 14, 15] {
            let mut active = 0;
            for kind in selected(requested, false)? {
                active |= bit(kind);
                if active == requested {
                    break;
                }
                let (temp, config, system) = setup()?;
                let root = temp.path();
                let software = add_proxy_fixture(&config)?;
                assert!(batch(root, ID, requested, true).is_err());
                stage_plan(root, &config, active)?;
                let partial = batch(root, ID, requested, true)?;
                let narrow = batch(root, ID, active, true)?;
                assert_ne!(partial.token, narrow.token);
                restore_prefix(root, requested, active)?;
                assert!(step_token(root, ID, &partial, 0).is_err());
                assert!(batch(root, ID, requested, true).is_err());
                assert_eq!(disk::read(config.join("SYSTEM")).map_err(|_| IO)?, system);
                assert_eq!(
                    disk::read(config.join("SOFTWARE")).map_err(|_| IO)?,
                    software
                );
                for k in REGISTRY {
                    let store = config.join(k.dir());
                    if bit(k) & active == 0 {
                        assert!(!store.exists());
                    } else {
                        assert_eq!(disk::read(store.join(LOG)).map_err(|_| IO)?, b"AVUR");
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn recovery_rejects_gaps_pending_third_states_and_drift_on_skipped_hive() -> Result<()> {
        let (temp, config, _) = setup()?;
        let root = temp.path();
        add_proxy_fixture(&config)?;
        stage_plan(root, &config, 5)?;
        assert!(batch(root, ID, 15, true).is_err());
        let pending = config.join(NIC.dir()).join(LOG);
        for phase in ["A", "AVU"] {
            disk::write(&pending, phase).map_err(|_| IO)?;
            assert!(
                batch(root, ID, 13, true)
                    .err()
                    .is_some_and(|s| s.contains("Ethernet"))
            );
        }
        disk::write(&pending, "AV").map_err(|_| IO)?;
        let recovery = batch(root, ID, 13, true)?;
        let token = step_token(root, ID, &recovery, 0)?;
        change_kind(root, ID, &token, true, NIC)?;
        check_step(root, ID, &recovery, 0)?;
        let file = config.join("SOFTWARE");
        let image = Image::read(root, ID, PROXY)?;
        let projected = image.project(PROXY, &image.bytes)?;
        disk::write(&file, projected.after).map_err(|_| IO)?;
        assert!(step_token(root, ID, &recovery, 1).is_err());
        assert!(batch(root, ID, 13, true).is_err());
        disk::write(&file, image.bytes).map_err(|_| IO)?;
        assert!(step_token(root, ID, &recovery, 1).is_err());
        restore_prefix(root, 13, 1)
    }

    #[test]
    fn second_interruption_during_undo_requires_fresh_plan_for_remaining_prefix() -> Result<()> {
        let (temp, config, _) = setup()?;
        let root = temp.path();
        add_proxy_fixture(&config)?;
        stage_plan(root, &config, 15)?;
        let old = batch(root, ID, 15, true)?;
        let token = step_token(root, ID, &old, 0)?;
        change_kind(root, ID, &token, true, PROXY)?;
        drop(old);
        restore_prefix(root, 15, 7)?;
        stage_plan(root, &config, 15)?;
        restore(root, 15)
    }
}
