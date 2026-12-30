//! Read-only guidance on the frozen Rescue observations. The remote answer
//! never supplies a navigation target, an action or a disk selection.
pub(super) const STOP: &str =
    "Rischio rilevato su disco o volume. Sospendi le prove sull’originale.";
// Supplied by the local consultation, never by a disk or a provider.
pub(super) const UPDATE_FOCUS: &str = "Verifica mirata a Windows Update e hosts. ";
pub(super) const BCD_UNCONFIRMED: &str = "Richiesta sul BCD senza un riscontro specifico. ";

// These are symptoms, not evidence that a particular file is damaged.
pub(super) fn boot_code(word: &str) -> bool {
    matches!(
        word.strip_prefix("0x").unwrap_or(word),
        "c000000e" | "c000000f" | "c0000034" | "c0000098" | "c000014c" | "c0000225"
    )
}

pub(super) fn mentions_bcd(words: &[&str]) -> bool {
    words.contains(&"bcd")
        || words.windows(3).any(|p| {
            p == ["boot", "configuration", "data"]
                || p == ["configurazione", "di", "avvio"]
                || p == ["configurazione", "dell", "avvio"]
        })
}

pub(super) struct Advice {
    pub(super) body: String,
    pub(super) network: bool,
    pub(super) remote: bool,
}

pub(super) fn local(summary: &str, prior: &str, symptom: &str, available: &[usize]) -> Advice {
    let question = if symptom.is_empty() { prior } else { symptom }.to_lowercase();
    let mentions = |words: &[&str]| words.iter().any(|w| question.contains(w));
    let net = mentions(&[
        "rete",
        "internet",
        "ethernet",
        "wifi",
        "wi-fi",
        "dhcp",
        "dns",
        "connession",
    ]);
    let drivers = mentions(&[
        "driver",
        "periferic",
        "scheda video",
        "audio",
        "scanner",
        "stampant",
    ]);
    let words: Vec<_> = question
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let bcd = mentions_bcd(&words);
    let code = words.iter().any(|w| boot_code(w));
    let boot = bcd
        || code
        || mentions(&[
            "avvi",
            "non parte",
            "boot",
            "schermo nero",
            "accende",
            "grub",
            "uefi",
        ]);
    let files = mentions(&[
        "disco",
        "dischi",
        "ssd",
        "nvme",
        "volume",
        "partizion",
        "ntfs",
        "ext4",
    ]);
    let data = mentions(&[
        "backup",
        "salv",
        "recuper",
        "copi",
        "foto",
        "document",
        "file",
        "bitlocker",
    ]);
    let performance = mentions(&["lent", "blocca", "spegne", "ottimizz", "crash", "blu"]);
    let warning = summary.lines().any(|s| s == STOP);
    let mut steps = Vec::new();
    if warning {
        steps.push("Proteggi i dati. Evita altri test sul supporto. Per dati unici o rumori anomali rivolgiti a un laboratorio di recupero. Lavora su un’immagine verificata.");
    } else if data {
        steps.push("La diagnosi monta il volume Windows selezionato in sola lettura e non copia file personali. Prima di intervenire, salva i dati su un supporto distinto e verifica che le copie si aprano.");
    }
    if net {
        steps.push(if summary.lines().any(|l| l == "Ethernet Rescue · DHCP attivo") {
            "La rete cablata di Rescue ha ottenuto un indirizzo. Questo non verifica Internet, Wi-Fi o il driver del sistema installato. Confronta la stessa porta e lo stesso cavo nel sistema interessato."
        } else if summary.contains("Ethernet Rescue · disattivata in emergenza") {
            "La modalità di emergenza tiene la rete spenta. Per una prova Ethernet usa l’avvio assistito con cavo collegato."
        } else {
            "Apri Rete e driver. Verifica la porta e il cavo su un apparato funzionante, poi rinnova il DHCP. Controlla se lo stato cambia. Un modulo lento non dimostra un guasto della scheda."
        });
    }
    if drivers {
        steps.push("I moduli elencati appartengono a Rescue. Per i driver di Windows apri KernAid sul Windows interessato, verifica ID della periferica, codice errore e versione. Confronta un’offerta compatibile e prepara backup e ripristino prima di aggiornare.");
    }
    if boot && !warning {
        steps.push(if bcd || code {
            "Un codice di avvio da solo non identifica il guasto. In Windows offline (F5) scegli la partizione EFI di Windows e premi D per controllare il gestore di avvio e l’archivio BCD. Tieni disponibile la chiave BitLocker senza inviarla in chat."
        } else if summary.contains("ESP non rilevata") || summary.contains("ESP: FAT non rilevato") {
            "Controlla la partizione EFI anche sugli altri dischi. La sua assenza su un solo disco non dimostra che il caricatore sia perso. Annota l’errore di avvio e confronta la modalità del sistema con quella della chiavetta."
        } else {
            "Distingui arresto prima del logo, errore del caricatore e blocco del sistema. Confronta il disco rilevato con quello previsto. La modalità di avvio qui indicata è quella di Rescue. L’inventario non verifica i file di avvio."
        });
    }
    if (files || boot || data) && !warning {
        if summary.contains("Cifrato. Serve la chiave.") {
            steps.push("Volumi cifrati rilevati. Usa gli strumenti ufficiali con il proprietario. Non condividere la chiave con l’assistente.");
        }
        if summary.contains("SMART n.d.") {
            steps.push(
                "Per almeno un dispositivo SMART non è disponibile. Lo stato fisico resta incerto.",
            );
        }
        if !data && !available.is_empty() {
            steps.push("In Dischi scegli tu il volume identificato per capacità e formato. Il controllo è in sola lettura. Su NTFS è limitato. Torna qui dopo la verifica per includere il risultato.");
        } else if available.is_empty() {
            steps.push("Nessun altro volume verificabile in questa scansione. Se manca un disco atteso, esamina i moduli di archiviazione e ripeti l’inventario solo se il supporto è stabile.");
        }
    }
    if performance && !warning {
        steps.push("Le informazioni su CPU e RAM descrivono l’hardware. Durante il rallentamento misura carico e memoria nel sistema installato. Confronta lo stesso lavoro prima e dopo e annota eventuali codici di arresto.");
    }
    if steps.is_empty() {
        steps.push("Indica il sistema interessato, il sintomo preciso, quando compare e cosa è cambiato. Se il problema si presenta solo nel sistema installato, raccogli le misure anche da lì.");
    }
    let mut body = String::from("Prossime verifiche\n");
    for (i, step) in steps.iter().enumerate() {
        body.push_str(&format!("{}. {step}\n", i + 1));
    }
    body.push_str("\nRilievi di Rescue\n");
    body.push_str(summary);
    Advice {
        body,
        network: !warning && (net || drivers),
        remote: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networking_and_installed_drivers_do_not_select_a_volume() {
        let guide = local(
            "Ethernet Rescue · DHCP attivo",
            "",
            "Niente Wi-Fi e driver audio",
            &[1, 2],
        );
        assert!(guide.network && !guide.remote);
        assert!(
            guide.body.contains("ottenuto un indirizzo")
                && guide.body.contains("ID della periferica")
        );
        assert!(!guide.body.contains("In Dischi"));
        assert!(
            !local("Ethernet Rescue · DHCP non riuscito", "", "Internet", &[])
                .body
                .contains("ottenuto un indirizzo")
        );
    }

    #[test]
    fn data_and_health_take_priority_over_checks() {
        let healthy = local("SMART n.d.", "", "Il PC non si avvia", &[1]);
        assert!(healthy.body.contains("incerto") && healthy.body.contains("In Dischi"));
        let danger = local(STOP, "", "Avvio e driver", &[1]);
        assert!(danger.body.contains("Proteggi i dati") && !danger.network);
        assert!(!danger.body.contains("In Dischi"));
        let files = local(
            "Cifrato. Serve la chiave.",
            "",
            "Salva i file su USB e verifica il disco",
            &[1],
        );
        assert!(files.body.contains("non copia file") && files.body.contains("cifrati"));
        assert!(!files.body.contains("In Dischi"));
    }
}
