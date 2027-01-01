//! A move-only local proposal for one boot. The provider only gets status
//! sentences. No plan, token, observed registry value or path crosses that boundary.
use super::*;
use std::sync::Arc;

pub(crate) struct Proposal {
    plan: hosts::BatchPlan,
    stable: String,
    disks: Arc<Vec<Device>>,
    index: usize,
    created: Instant,
}

pub(crate) struct Outcome {
    pub verified: Vec<(u8, Report)>,
    pub error: Option<String>,
}

fn bit(kind: Kind) -> u8 {
    match kind {
        Kind::Spooler => 1,
        Kind::Search => 2,
        Kind::Link(Link::Ethernet) => 4,
        Kind::Link(Link::Proxy) => 8,
        Kind::Hosts => 0,
    }
}

fn action(kind: Kind, undo: bool) -> Result<&'static str> {
    match (kind, undo) {
        (Kind::Spooler, false) => Ok("service-apply"),
        (Kind::Spooler, true) => Ok("service-undo"),
        (Kind::Search, false) => Ok("search-apply"),
        (Kind::Search, true) => Ok("search-undo"),
        (Kind::Link(Link::Ethernet), false) => Ok("ethernet-apply"),
        (Kind::Link(Link::Ethernet), true) => Ok("ethernet-undo"),
        (Kind::Link(Link::Proxy), false) => Ok("proxy-apply"),
        (Kind::Link(Link::Proxy), true) => Ok("proxy-undo"),
        _ => Err(STALE.into()),
    }
}

fn order(steps: &[Kind], mask: u8, undo: bool) -> bool {
    if steps.is_empty() || !matches!(mask, 3 | 13 | 14 | 15) {
        return false;
    }
    let ordered = [1u8, 2, 4, 8].into_iter().filter(|b| mask & b != 0);
    let observed = steps.iter().copied().map(bit);
    if undo {
        // Recovery can only undo a contiguous, verified forward prefix.
        observed.rev().eq(ordered.take(steps.len()))
    } else {
        observed.eq(ordered)
    }
}

fn clear_other_plans() -> Result<()> {
    TICKET.lock().map_err(|_| STALE)?.take();
    transfer::take()?;
    Ok(())
}

pub(crate) fn prepare(
    disks: Arc<Vec<Device>>,
    index: usize,
    mask: u8,
    undo: bool,
    tx: Progress,
) -> Result<Proposal> {
    let _gate = DISK_GATE.try_lock().map_err(|_| "Disco occupato.")?;
    clear_other_plans()?;
    let first = Selected::new(&disks, index)?;
    require(!super::super::is_esp(first.part), STALE)?;
    notify(
        &tx,
        "Controllo il volume, le configurazioni e gli eventuali backup…",
    )?;
    runtime::prepare(&disks, &tx)?;
    let target = Selected::new(&disks, index)?;
    require(first.stable == target.stable, STALE)?;
    let plan = with_volume(&target, false, |root| {
        windows(root)?;
        hosts::batch(root, &target.stable, mask, undo)
    })?;
    require(
        plan.mask == mask
            && plan.undo == undo
            && order(&plan.steps, mask, undo)
            && !plan.token.is_empty()
            && !plan.lines.is_empty(),
        STALE,
    )?;
    Ok(Proposal {
        plan,
        stable: target.stable.clone(),
        disks: disks.clone(),
        index,
        created: Instant::now(),
    })
}

impl Proposal {
    pub(crate) fn execution_mask(&self) -> u8 {
        self.plan
            .steps
            .iter()
            .fold(0, |mask, &kind| mask | bit(kind))
    }

    pub(crate) fn lines(&self) -> &[String] {
        &self.plan.lines
    }

    pub(crate) fn summary(&self) -> String {
        self.plan
            .steps
            .iter()
            .map(|k| k.status(!self.plan.undo))
            .collect::<Vec<_>>()
            .join(" | ")
    }

    pub(crate) fn bound_to(
        &self,
        disks: &Arc<Vec<Device>>,
        index: usize,
        mask: u8,
        undo: bool,
    ) -> bool {
        Arc::ptr_eq(&self.disks, disks)
            && self.index == index
            && self.plan.mask == mask
            && self.plan.undo == undo
    }

    pub(crate) fn current(
        &self,
        disks: &Arc<Vec<Device>>,
        index: usize,
        mask: u8,
        undo: bool,
    ) -> bool {
        self.bound_to(disks, index, mask, undo) && self.created.elapsed().as_secs() < 180
    }

    /// A remote consultation can outlive the proposal. Re-read the volume and
    /// compare the complete projection, never refresh the age of an old plan.
    pub(crate) fn revalidate(self, tx: Progress) -> Result<Self> {
        require(!self.plan.undo, STALE)?;
        let next = prepare(self.disks, self.index, self.plan.mask, false, tx)?;
        require(
            next.stable == self.stable && next.plan.token == self.plan.token,
            STALE,
        )?;
        Ok(next)
    }

    pub(crate) fn execute(self, tx: Progress) -> Outcome {
        let mut verified = Vec::new();
        let error = self.apply(&tx, &mut verified).err();
        Outcome { verified, error }
    }

    fn apply(self, tx: &Progress, verified: &mut Vec<(u8, Report)>) -> Result<()> {
        let _gate = DISK_GATE.try_lock().map_err(|_| "Disco occupato.")?;
        clear_other_plans()?;
        let plan = &self.plan;
        let undo = plan.undo;
        require(
            self.created.elapsed().as_secs() < 180 && order(&plan.steps, plan.mask, undo),
            STALE,
        )?;
        let mut history = String::new();
        for (i, &kind) in plan.steps.iter().enumerate() {
            let target = Selected::new(&self.disks, self.index)?;
            require(target.stable == self.stable, STALE)?;
            let id = action(kind, undo)?;
            let label = match kind {
                Kind::Spooler => "Spooler di stampa",
                Kind::Search => "Windows Search",
                Kind::Link(link) => link.label(),
                _ => return Err(STALE.into()),
            };
            mark(&format!("KERNAID_BATCH_STEP action={id}"));
            notify(
                tx,
                format!(
                    "{history}{} di {}   ·   {label}\nRicontrollo del piano e del disco",
                    i + 1,
                    plan.steps.len()
                ),
            )?;
            let token = with_volume(&target, false, |root| {
                windows(root)?;
                hosts::step_token(root, &target.stable, plan, i)
            })?;
            notify(
                tx,
                format!(
                    "{history}{} di {}   ·   {label}\n{}",
                    i + 1,
                    plan.steps.len(),
                    if undo {
                        "Verifico il backup e ripristino la configurazione precedente."
                    } else {
                        "Salvo il backup e applico la modifica."
                    }
                ),
            )?;
            mark("KA_RC6_WRITER");
            let changed = with_volume(&target, true, |root| {
                windows(root)?;
                require(
                    token == hosts::step_token(root, &target.stable, plan, i)?,
                    STALE,
                )?;
                hosts::change_kind(root, &target.stable, &token, undo, kind)
            })?;
            // Once the writer has returned, complete the independent readback
            // even if the graphical progress receiver has gone away.
            let _ = notify(
                tx,
                format!(
                    "{history}{} di {}   ·   {label}\nRileggo il registro e controllo il backup.",
                    i + 1,
                    plan.steps.len()
                ),
            );
            let receipt = with_volume(&target, false, |root| {
                windows(root)?;
                hosts::check_step(root, &target.stable, plan, i)
            })?;
            let status = kind.status(undo);
            require(
                receipt.lines.first().is_some_and(|s| s == status)
                    && receipt
                        .journal_ref
                        .as_ref()
                        .is_some_and(|s| s.len() == 12 && s.bytes().all(|c| c.is_ascii_hexdigit()))
                    && if undo {
                        receipt.undo.is_none() && changed.undo.is_none()
                    } else {
                        receipt.undo.is_some()
                            && receipt.undo == changed.undo
                            && receipt.apply.is_none()
                    },
                STALE,
            )?;
            history.push_str(&format!(
                "{label}   ·   Verificato su disco   ·   KA-{}\n",
                receipt
                    .journal_ref
                    .as_deref()
                    .ok_or(STALE)?
                    .to_ascii_uppercase()
            ));
            verified.push((
                bit(kind),
                Report {
                    link_verified: if let Kind::Link(k) = kind {
                        Some(k)
                    } else {
                        None
                    },
                    summary: Some(status.to_string()),
                    journal_ref: receipt.journal_ref,
                    ..Report::default()
                },
            ));
            mark(&format!("KERNAID_BATCH_VERIFIED action={id}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_exact_apply_or_reverse_of_nonempty_prefix() {
        let all = [
            Kind::Spooler,
            Kind::Search,
            Kind::Link(Link::Ethernet),
            Kind::Link(Link::Proxy),
        ];
        for mask in 0..=255 {
            let mut selected = all
                .into_iter()
                .filter(|k| mask & bit(*k) != 0)
                .collect::<Vec<_>>();
            let permitted = matches!(mask, 3 | 13 | 14 | 15);
            assert_eq!(order(&selected, mask, false), permitted);
            assert!(!order(&[], mask, true));
            for n in 1..selected.len() {
                let mut prefix = selected[..n].to_vec();
                assert!(!order(&prefix, mask, false));
                prefix.reverse();
                assert_eq!(order(&prefix, mask, true), permitted);
                assert!(!order(&selected[n..], mask, true));
            }
            selected.reverse();
            assert_eq!(order(&selected, mask, true), permitted);
            if permitted {
                assert!(!order(&selected, mask, false));
                assert!(!order(&selected[..selected.len() - 1], mask, true));
                if selected.len() > 2 {
                    let mut gap = selected.clone();
                    gap.remove(1);
                    assert!(!order(&gap, mask, true));
                }
                selected.push(Kind::Hosts);
                assert!(!order(&selected, mask, true));
            }
        }
    }
}
