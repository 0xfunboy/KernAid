//! Optional bench-only exercise. No paths or disk selections cross this boundary.
use super::{mark, read_choice};
use kernaid_linux_pack::{
    execute_missing_fstab_device_repair, preview_missing_fstab_device,
    preview_missing_fstab_device_rollback, rollback_missing_fstab_device_repair,
};
use std::fs;

const BROKEN: &[u8] = b"# KernAid RAM fixture\nUUID=missing-data /mnt/data ext4 defaults 0 2\n";

pub(super) fn run() -> Result<(), ()> {
    // The image boots directly into initramfs. Never follow or reuse an existing
    // lab tree and do not accept paths from the operator, disk or environment.
    let root = std::path::Path::new("/run/kernaid-fstab-lab");
    fs::create_dir(root).map_err(|_| ())?;
    let result = exercise(root);
    fs::remove_dir_all(root).map_err(|_| ())?;
    result
}

fn exercise(root: &std::path::Path) -> Result<(), ()> {
    let target = root.join("target");
    let backup = root.join("backup");
    let path = target.join("etc/fstab");
    fs::create_dir(&target).map_err(|_| ())?;
    fs::create_dir(target.join("etc")).map_err(|_| ())?;
    fs::create_dir(&backup).map_err(|_| ())?;
    fs::write(
        target.join(".kernaid-disposable-fixture"),
        b"KERNAID_DISPOSABLE_FIXTURE_V1\n",
    )
    .map_err(|_| ())?;
    fs::write(&path, BROKEN).map_err(|_| ())?;
    let evidence = vec!["E-missing-uuid".to_owned()];
    let preview = preview_missing_fstab_device(&target, &evidence).map_err(|_| ())?;
    println!("\x1b[2J\x1b[H\x1b[1;36m  KernAid   /   Laboratorio fstab in RAM\x1b[0m\n");
    println!("  Esempio: un volume obbligatorio assente puo' bloccare l'avvio Linux.");
    println!("  Riga da disattivare nel file di prova, con backup e verifica:\n");
    println!("    UUID=missing-data /mnt/data ext4 defaults 0 2\n");
    println!("  L'operazione non modifica i dischi. Il campione viene poi eliminato.");
    println!("  Digita APPLICA e premi Invio per provare. Invio da solo annulla.");
    mark("KERNAID_LAB_PREVIEW");
    if read_choice() != "applica" {
        return Ok(());
    }
    let receipt = execute_missing_fstab_device_repair(
        &target,
        &backup,
        &preview.target_fingerprint,
        &evidence,
        "A-local-lab",
    )
    .map_err(|_| ())?;
    let undo = preview_missing_fstab_device_rollback(&target, &receipt).map_err(|_| ())?;
    if !receipt.validation_passed
        || !receipt.metadata_preserved
        || receipt.before_fingerprint == receipt.after_fingerprint
        || undo.backup_sha256 != preview.target_content_fingerprint
        || undo.installed_sha256 != receipt.after_fingerprint
        || fs::read(&receipt.backup_path).map_err(|_| ())? != BROKEN
    {
        return Err(());
    }
    println!("  Backup verificato. Riga commentata, metadati preservati.");
    println!("  Digita RIPRISTINA e premi Invio per annullare la modifica.");
    println!("  Invio da solo chiude la prova e scarta il campione.");
    mark("KERNAID_LAB_BACKUP_AND_REPAIR_OK");
    if read_choice() != "ripristina" {
        return Ok(());
    }
    let rolled =
        rollback_missing_fstab_device_repair(&target, &receipt, "A-local-undo").map_err(|_| ())?;
    if !rolled.validation_passed
        || !rolled.metadata_preserved
        || rolled.automatic
        || rolled.restored_fingerprint != preview.target_content_fingerprint
        || fs::read(path).map_err(|_| ())? != BROKEN
    {
        return Err(());
    }
    println!("  Ripristino verificato byte per byte. Premi Invio per uscire.");
    mark("KERNAID_LAB_ROLLBACK_OK");
    read_choice();
    Ok(())
}
