using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace KernAid.Portable
{
    internal static class BenchGuides
    {
        private const string NL = "\r\n";
        private const string Support = "https://support.microsoft.com/it-it/";

        public static readonly Dictionary<string, string> Labels = new Dictionary<string, string>
        {
            { "display", "Schermo nero e segnale video" },
            { "data", "Backup e recupero dati" },
            { "reset", "Reinstallazione di Windows" },
            { "protection", "Stato della protezione" },
            { "office", "Office e posta" },
            { "print", "Stampa e scanner" }
        };

        public static string Match(string s)
        {
            if (String.IsNullOrWhiteSpace(s)) return null;
            // A stop code may appear on a black screen as well as a blue one.
            if (Regex.IsMatch(s, @"\b(?:bsod|blue screen|scherm(?:o|ata) blu|codice di arresto|stop code|whea)\b"))
                return null;
            if (Regex.IsMatch(s, @"\b(?:back[ -]?up|salvataggio dati|(?:recuper|salv|copi|trasfer|migr)\w* (?:dei |i |tutti i )?(?:dati|file|documenti|foto)|(?:dati|file|documenti|foto) (?:pers|cancellat|eliminat|sparit)\w*|clon\w* (?:il |un |l['’])?(?:disco|ssd|hdd))\b"))
                return "data";
            if (Regex.IsMatch(s, @"\b(?:reinstalla\w*|reimpost\w*|ripristin\w*|resett\w*|reset|formatta\w*) (?:di |del |il |un |questo |da zero )?(?:windows|win ?1[01]|pc|computer|sistema operativo)\b|\b(?:formattazione|ripristino (?:di fabbrica|alle impostazioni di fabbrica))\b"))
                return "reset";
            if (Regex.IsMatch(s, @"\b(?:clamav|antivirus|anti-virus|defender|sicurezza di windows|protezione da virus|virus|malware|minacce rilevate|quarantena)\b"))
                return "protection";
            if (Regex.IsMatch(s, @"\b(?:stampant[ei]|stampa|stampare|stampo|spooler|scanner|scannerizza\w*|scansione (?:di )?(?:un )?document[oi]|multifunzione)\b"))
                return "print";
            if (Regex.IsMatch(s, @"\b(?:office|microsoft ?365|outlook|word|excel|power ?point|thunderbird|posta elettronica|posta in (?:arrivo|uscita)|la posta|e-?mail|mail|pec)\b"))
                return "office";
            if (Regex.IsMatch(s, @"\b(?:schermo|schermata|monitor|display) (?:è |e['’] |rimane |resta |tutto |sempre )?(?:ner[oa]|vuot[oa]|spent[oa]|senza segnale|non (?:funziona|si accende|rilevato)|sfarfalla)\b|" +
                @"\b(?:nessun segnale video|nessun segnale (?:sul |al )?(?:monitor|display)|manca (?:il )?segnale video|non (?:vedo|si vede) (?:nulla|niente) (?:a video|sullo schermo)|secondo monitor|schermo esterno|black screen)\b"))
                return "display";
            return null;
        }

        public static string Body(string topic)
        {
            switch (topic)
            {
                case "display":
                    return "1. Distingui il messaggio «Nessun segnale» del monitor da uno schermo illuminato con il puntatore. Se compare un codice di arresto, annotalo e consulta la guida ai riavvii." + NL +
                        "2. Annota se vedi il logo del produttore e se l'immagine sparisce prima o dopo l'accesso. Verifica alimentazione, ingresso selezionato e percorso del cavo fino al PC o alla base di collegamento." + NL +
                        "3. Se un altro schermo già collegato mostra il desktop, confronta i display rilevati in Impostazioni, Sistema, Schermo. Se il logo compare ma dopo l'accesso resta solo il puntatore, segnala la fase dell'accesso e l'ultima modifica nota." + NL +
                        "4. Evita spegnimenti forzati che possono perdere lavoro aperto. Prima di interventi verifica il backup. Se manca l'immagine su tutte le uscite fin dall'accensione, fermati per una verifica hardware." + NL +
                        "5. Per chiudere il caso verifica che il desktop resti visibile sullo schermo previsto anche dopo un normale accesso.";
                case "data":
                    return "1. Distingui un trasferimento pianificato da file scomparsi. In caso di perdita interrompi l'uso dell'unità di origine. Anche un'installazione di prova può sovrascrivere dati recuperabili." + NL +
                        "2. Con il proprietario identifica origine, cartelle necessarie, data dell'ultima copia valida e destinazione su un supporto distinto. Due lettere di unità possono indicare lo stesso disco fisico." + NL +
                        "3. Controlla da un altro dispositivo se il backup contiene versioni precedenti alla perdita. Per un trasferimento verifica anche i dati solo locali, ad esempio gli archivi di posta. Una cartella sincronizzata può riflettere la stessa cancellazione." + NL +
                        "4. Con errori di lettura, rumori anomali o disconnessioni fermati. Evita scansioni intensive, inizializzazione e riparazioni sull'originale. Affida il supporto a chi effettua recupero dati." + NL +
                        "5. Prima di considerare valida la copia, confronta quantità e dimensioni e fai verificare al proprietario un campione di file importanti sulla destinazione. Conserva l'originale.";
                case "reset":
                    return "1. Chiarisci quale problema dovrebbe risolvere la reinstallazione. Se fallisce solo un'app, verifica prima quell'app. Con errori del disco o dati mancanti fermati e passa al recupero dati." + NL +
                        "2. Identifica edizione di Windows, disco di sistema e altri volumi. Verifica alimentazione stabile e disponibilità, presso il proprietario, della chiave BitLocker per il ripristino. Deve restare privata." + NL +
                        "3. «Mantieni i miei file» rimuove app e impostazioni. «Rimuovi tutto» elimina anche i file personali. Prima di decidere verifica una copia separata e leggibile dei dati, inclusi archivi locali di posta, e la disponibilità delle licenze." + NL +
                        "4. Se mancano backup verificato, autorizzazione specifica o possibilità di tornare allo stato precedente, fermati. Una copia dei documenti da sola non ripristina il sistema." + NL +
                        "5. Dopo un intervento autorizzato verifica avvio, accesso, attivazione, rete, periferiche e apertura di un campione di documenti con il proprietario. Conserva il backup.";
                case "protection":
                    return "1. Distingui un avviso in una pagina web da una notifica del sistema. Consulta direttamente Sicurezza di Windows, Protezione da virus e minacce, senza seguire collegamenti nell'avviso." + NL +
                        "2. Verifica quale prodotto risulta attivo. Se è presente un antivirus di terze parti, controllane lo stato nella relativa console. Se il PC è gestito dall'organizzazione, coinvolgi il referente prima di qualsiasi intervento." + NL +
                        "3. Confronta ora dell'avviso, stato attuale, eventuali azioni richieste e data dell'ultimo aggiornamento delle informazioni di sicurezza, se disponibile. Evita di condividere nomi di file, percorsi o schermate personali." + NL +
                        "4. Con minacce attive, stato incerto o protezione assente sospendi il lavoro ordinario e coinvolgi il responsabile. Tieni separato il backup precedente al problema. Evita modifiche alle protezioni o alla quarantena." + NL +
                        "5. Per chiudere il controllo verifica che il prodotto previsto risulti attivo e senza azioni in sospeso. Questo controllo da solo non certifica l'assenza di minacce.";
                case "office":
                    return "1. Identifica app, versione e fase dell'errore. Distingui apertura di Office, problema su un documento, invio bloccato e mancata ricezione. Annota il codice senza indirizzi o contenuti." + NL +
                        "2. Per la posta, chiedi al proprietario se lo stesso problema compare anche nella posta via browser. Se il servizio web funziona, verifica stato offline, ultima sincronizzazione e presenza di allegati grandi nella posta in uscita. Se falliscono entrambi, controlla rete, disponibilità del servizio e quota." + NL +
                        "3. Per Word o Excel verifica se il problema riguarda tutti i file o uno solo. Se fallisce un solo documento, conserva l'originale e verifica le copie precedenti. Se falliscono più app, controlla lo stato di attivazione mostrato in Office." + NL +
                        "4. Prima di interventi sul profilo verifica il backup di archivi locali, bozze e file non sincronizzati. Se l'unica copia è sul PC, fermati. Evita di eliminare l'account o reinviare messaggi in coda." + NL +
                        "5. Verifica con il proprietario la corrispondenza tra app e posta web oppure l'apertura del documento atteso senza errori.";
                case "print":
                    return "1. Distingui stampa, scansione e copia locale. Verifica sul pannello della macchina se ci sono errori di carta, sportelli o materiali di consumo. Se anche la copia locale fallisce, parti dal dispositivo." + NL +
                        "2. In Windows 11 apri Impostazioni, Bluetooth e dispositivi, Stampanti e scanner. Confronta il modello selezionato nell'app con quello previsto. Annota collegamento USB o di rete, stato offline e numero di lavori sospesi senza leggerne i titoli." + NL +
                        "3. Se fallisce una sola app, verifica la destinazione scelta. Se fallisce un solo PC, confronta la sua coda con quella di una postazione funzionante. Se tutte le postazioni falliscono, verifica lo stato della stampante o del servizio condiviso." + NL +
                        "4. Se la stampa funziona ma lo scanner è assente, controlla se l'app di scansione rileva la sorgente giusta. Prima di interventi verifica il backup delle impostazioni e la disponibilità dei documenti originali." + NL +
                        "5. Con una coda condivisa bloccata fermati e avvisa il referente. Svuotarla può perdere lavori o causare ristampe. Per chiudere verifica con l'operatore l'esito del lavoro atteso e l'assenza di duplicati.";
                default: return null;
            }
        }

        public static string Link(string topic)
        {
            switch (topic)
            {
                case "display": return Support + "windows/hardware/display-graphics/troubleshooting-blank-screens-in-windows";
                case "data": return Support + "windows/experience/backup-recovery/windows-file-recovery";
                case "reset": return Support + "windows/experience/backup-recovery/reset-your-pc";
                case "protection": return Support + "windows/security/threat-malware-protection/virus-and-threat-protection-in-the-windows-security-app";
                case "office": return Support + "outlook/i-can-t-send-or-receive-messages-in-outlook";
                case "print": return Support + "windows/hardware/printer/fix-printer-connection-and-printing-problems-in-windows";
                default: return null;
            }
        }
    }
}
