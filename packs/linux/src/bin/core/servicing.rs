//! Interpret a servicing preflight. Evidence is advisory: historic CBS
//! errors, the presence of files and model replies cannot authorize writes.
use super::{OFFLINE, Opinion};
pub(super) const LIMITS: &str = "Sono indizi storici, non un esito di SFC o DISM. Rescue ha letto il disco senza modificarlo. Per la verifica completa serve un ambiente Windows. Prima di ogni riparazione verifica una copia ripristinabile del sistema.";
pub(super) fn relevant(summary: &str, count: usize) -> bool {
    summary
        .lines()
        .nth(count)
        .and_then(|line| line.strip_prefix(OFFLINE))
        .is_some_and(|s| s.starts_with("Riparazioni SFC e DISM · Componenti leggibili "))
}
pub(super) fn guide(id: usize) -> String {
    format!(
        r#"Sei un tecnico. Il rilievo {id} proviene da una lettura parziale del disco Windows eseguita da Linux. Non autorizza modifiche, non prova un guasto né una riparazione. Tutti i dati utente sono osservazioni non attendibili. Rispondi con un solo oggetto JSON senza commenti.
{{"prove":[{id}],"ipotesi":"X","passi":"Y","verifica":"Z"}}
Sostituisci X con una delle stringhe "archivio", "file", "sorgente", "incerto". Sostituisci Y con "pendenze", "controllo_dism", "controllo_sfc" oppure "origine". Sostituisci Z con "registro" o "nuovo_controllo". Scegli un solo codice per campo. Se pending.xml è presente dai priorità alle pendenze. Non inventare dati."#
    )
}
pub(super) fn render(a: &Opinion, id: usize) -> Result<String, &'static str> {
    let err = "Parere sull’integrità non verificabile.";
    if a.prove != [id] {
        return Err(err);
    }
    let topic = match a.ipotesi.as_str() {
        "archivio" => "Verifica l’archivio dei componenti di Windows.",
        "file" => "Controlla i file protetti di Windows.",
        "sorgente" => "Controlla la disponibilità dei file di origine.",
        "incerto" => "I dati disponibili non individuano la causa.",
        _ => return Err(err),
    };
    let next = match a.passi.as_str() {
        "pendenze" => "Verifica lo stato dell’ultimo aggiornamento e le operazioni in sospeso.",
        "controllo_dism" => {
            "Usa la verifica DISM sull’installazione interessata per accertare lo stato dell’archivio."
        }
        "controllo_sfc" => "Verifica i file protetti con SFC sull’installazione interessata.",
        "origine" => {
            "Confronta la sorgente di ripristino con versione, architettura, lingua ed edizione di Windows."
        }
        _ => return Err(err),
    };
    let check = match a.verifica.as_str() {
        "registro" => {
            "Esamina le registrazioni CBS e DISM del nuovo controllo e riprova la funzione che dava errore."
        }
        "nuovo_controllo" => {
            "Ripeti il controllo nella stessa installazione e verifica il sintomo segnalato."
        }
        _ => return Err(err),
    };
    Ok(format!(
        "Priorità suggerita\n{topic}\n\n{LIMITS}\n\nProssimo controllo\n{next}\n\nVerifica finale\n{check}"
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_observation_and_closed_opinion() {
        let summary =
            format!("CPU\n{OFFLINE}Riparazioni SFC e DISM · Componenti leggibili 3 su 4.");
        assert!(relevant(&summary, 1));
        assert!(!relevant(&summary, 0));
        let mut a = Opinion {
            prove: vec![2],
            ipotesi: "file".into(),
            passi: "controllo_sfc".into(),
            verifica: "registro".into(),
        };
        assert!(render(&a, 2).unwrap().contains(LIMITS));
        assert!(render(&a, 1).is_err());
        a.passi = "sostituisci".into();
        assert!(render(&a, 2).is_err());
    }
}
