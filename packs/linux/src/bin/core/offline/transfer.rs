//! Separate destination lease and one-use approvals for copies and quarantine.
use super::*;

const DEST: &str = "/run/ka-export";
const MEDIA: &str = "Collega un solo disco separato con una partizione NTFS chiamata KERNAIDDATA. Controlla la destinazione prima di approvare.";
const CHANGED: &str = "Piano scaduto, dati o supporti cambiati. Ripeti il controllo.";
const TTL: u64 = 300;

pub(super) struct Grant {
    seal: String,
    since: Instant,
}
static SLOT: Mutex<Option<Grant>> = Mutex::new(None);
pub(super) fn take() -> Result<Option<Grant>> {
    Ok(SLOT.lock().map_err(|_| STALE)?.take())
}

fn seal(target: &Selected, op: &str, plan: &str) -> String {
    format!(
        "{:x}",
        Sha256::digest(format!(
            "KernAid.Approval.v1|{}|{}|{}|{}|{}",
            target.stable, target.disk.disk_sequence, target.part.identity, op, plan
        ))
    )
}

fn allow(target: &Selected, op: &str, plan: &str, grant: Option<Grant>, given: &str) -> Result<()> {
    require(
        !plan.is_empty()
            && plan == given
            && grant.is_some_and(|g| {
                g.since.elapsed().as_secs() < TTL && g.seal == seal(target, op, plan)
            }),
        CHANGED,
    )
}
fn offer(
    target: &Selected,
    op: &str,
    plan: String,
    lines: Vec<String>,
    undo: bool,
) -> Result<Report> {
    require(!plan.is_empty() && !lines.is_empty(), CHANGED)?;
    *SLOT.lock().map_err(|_| STALE)? = Some(Grant {
        seal: seal(target, op, &plan),
        since: Instant::now(),
    });
    let mut r = Report {
        lines,
        ..Report::default()
    };
    if undo {
        r.undo = Some(plan)
    } else {
        r.apply = Some(plan)
    }
    Ok(r)
}

fn destination(disks: &[Device], source: &Device) -> Result<usize> {
    let mut candidates = partitions(disks)
        .enumerate()
        .filter(|(_, (_, p))| p.label.as_deref() == Some("KERNAIDDATA"));
    let (index, (disk, part)) = candidates.next().ok_or(MEDIA)?;
    require(
        candidates.next().is_none()
            && disk.children.len() == 1
            && disk.identity != source.identity
            && disk.disk_sequence != source.disk_sequence
            && part.fstype.as_deref() == Some("ntfs")
            && !super::super::is_esp(part),
        MEDIA,
    )?;
    Ok(index)
}

fn export(
    disks: &[Device],
    target: &Selected,
    scope: DataScope,
    given: Option<String>,
    grant: Option<Grant>,
    tx: &Progress,
) -> Result<Report> {
    require(scope.protect, CHANGED)?;
    let dest = Selected::new(disks, destination(disks, target.disk)?)?;
    require(target.stable != dest.stable, MEDIA)?;
    let binding = format!(
        "{:x}",
        Sha256::digest(format!("KA.Export.v1|{}|{}", target.stable, dest.stable))
    );
    let operation = format!(
        "export|{}|{}|{}",
        dest.disk.disk_sequence, dest.part.identity, binding
    );
    if let Some(ref token) = given {
        allow(target, &operation, token, grant, token)?;
    }
    let at = format!(
        "Destinazione · {} su {} · KERNAIDDATA · {:.1} GiB",
        dest.part.name,
        dest.disk.name,
        dest.part.size as f64 / 1073741824.
    );
    with_volume(target, false, |root| {
        let mut plan = with_mount(&dest, false, DEST, |out| {
            require(
                !out.join("Windows").try_exists().map_err(|_| MEDIA)?
                    && !out.join("Users").try_exists().map_err(|_| MEDIA)?,
                MEDIA,
            )?;
            user_export::plan(root, out, scope, &binding, tx)
        })?;
        let Some(token) = given else {
            plan.lines.insert(0, at);
            plan.lines.push(
                "Copia in chiaro su un supporto affidato al tecnico. L’originale resta intatto."
                    .into(),
            );
            return offer(target, &operation, plan.token, plan.lines, false);
        };
        require(plan.token == token, CHANGED)?;
        target.current()?;
        with_mount(&dest, true, DEST, |out| {
            target.current()?;
            user_export::copy(root, out, scope, &binding, &token, tx).map(|_| ())
        })?;
        target.current()?;
        let mut verified = with_mount(&dest, false, DEST, |out| {
            user_export::verify(root, out, scope, &binding, &token, tx)
        })?;
        target.current()?;
        dest.current()?;
        require(
            verified.files == plan.files
                && verified.bytes == plan.bytes
                && verified.folder == plan.folder,
            CHANGED,
        )?;
        verified.lines.insert(0, at);
        verified.lines.push(
            "Controlla le esclusioni prima di riparare. Nessuna modifica alla sorgente.".into(),
        );
        Ok(Report {
            lines: verified.lines,
            transfer: Some("Copia selettiva verificata con rilettura SHA-256 sul secondo disco."),
            ..Report::default()
        })
    })
}

pub(super) fn execute(
    disks: &[Device],
    target: &Selected,
    action: Action,
    grant: Option<Grant>,
    tx: &Progress,
) -> Result<Report> {
    match action {
        Action::Export(scope, token) => export(disks, target, scope, token, grant, tx),
        Action::Quarantine(undo, given) => {
            let op = if undo { "release" } else { "quarantine" };
            if let Some(ref token) = given {
                allow(target, op, token, grant, token)?;
            }
            let plan = with_volume(target, false, |root| {
                quarantine::plan(root, &target.stable, undo, tx)
            })?;
            let Some(token) = given else {
                return offer(target, op, plan.token(), plan.lines(), undo);
            };
            require(plan.token() == token, CHANGED)?;
            with_volume(target, true, |root| plan.stage(root))?;
            with_volume(target, false, |root| plan.staged(root))?;
            mark("KERNAID_QUARANTINE_BACKUP_VERIFIED");
            with_volume(target, true, |root| plan.apply(root))?;
            with_volume(target, false, |root| plan.verify(root))?;
            let result = if undo {
                "File ripristinato. La segnalazione è ancora valida. Non aprirlo."
            } else {
                "File spostato in quarantena e verificato. L’originale è recuperabile con U."
            };
            mark(if undo {
                "KERNAID_QUARANTINE_RESTORED"
            } else {
                "KERNAID_QUARANTINE_VERIFIED"
            });
            Ok(Report {
                lines: vec![
                    result.into(),
                    "Rilettura del contenuto e confronto SHA-256 completati.".into(),
                ],
                transfer: Some(result),
                ..Report::default()
            })
        }
        _ => Err(STALE.into()),
    }
}
