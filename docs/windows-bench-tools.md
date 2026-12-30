# Strumenti per il banco Windows

## Rete e Windows Update dalla chat

In **Full Auto** descrivi i sintomi e chiedi esplicitamente la riparazione.
Per esempio «Internet non funziona. Windows Update non cerca aggiornamenti.
Risolvi tutto». Se la scheda è disabilitata o il proxy locale è inattivo,
KernAid esamina prima i dati locali. Non invia il caso a GemRouter tramite
una connessione da riparare. La modalità Diagnosi rimane in sola lettura.
Con la coppia firmata e Full Auto la richiesta esplicita avvia i piani
supportati senza ulteriori conferme dell'app. Prima di inviare la richiesta,
attiva **Impostazioni → Lavoro → Chiedi conferma** per esaminarli a mano.
Restano gli eventuali avvisi di Windows per i privilegi amministrativi.

- **Ethernet**. È ammessa la riattivazione di una sola scheda riconosciuta
  con codice Plug and Play 22. Un cavo scollegato non basta. Non vengono
  rimossi dispositivi o installati driver.
- **WinHTTP**. Su un PC non gestito KernAid può ripristinare l'accesso
  diretto se trova un proxy statico su 127.0.0.1 senza servizi
  in ascolto e senza eccezioni. Verifica prima se il cliente usa una VPN
  o un filtro locale che deve essere riavviato. In quel caso usa Diagnosi.
  Un proxy inattivo da solo non dimostra la causa del guasto.
- **Più problemi**. Per Ethernet e WinHTTP il componente amministrativo
  controlla ogni piano separatamente. Dopo il primo intervento le letture precedenti scadono.
  La seconda revisione richiede nuovi dati e uno stato dei dischi noto.
  Se la verifica rimane incompleta, consulta il Registro prima di riprovare.

Il registro amministrativo conserva la configurazione precedente e la
ricevuta. Ripristina soltanto una configurazione ancora attribuibile
all'intervento. Se la console si interrompe durante la scrittura, apri
il registro e rileggi lo stato. In assenza di prova dell'autore l'eventuale
archiviazione conserva la configurazione e non autorizza il rollback.
Per verificare il servizio ripeti il controllo con la rete disponibile
e le ricerche online abilitate.

## Ricerca degli aggiornamenti

In Full Auto descrivi il problema di Windows Update. Dalla P48 la ricerca
può contattare automaticamente il servizio configurato. Per decidere
prima della ricerca attiva **Impostazioni → Lavoro → Chiedi conferma**.
Per disattivare anche gli invii a GemRouter e Microsoft Learn dalla chat,
seleziona **Privacy → Solo locale**. Su USB le preferenze sono condivise tra
le edizioni nella stessa cartella madre. Su PC e DVD valgono per la sessione.
La ricerca riguarda gli aggiornamenti software visibili
e non installati. Il servizio Windows può aggiornare i metadati locali.
KernAid non installa i pacchetti e non reimposta servizi o criteri.

Se la prima ricerca fallisce senza rete, KernAid riprova al massimo una volta
quando rileva una sola scheda, la stessa di prima, con indirizzo, gateway
e DNS. Se la scheda cambia o il risultato è parziale, controlla il dettaglio
prima di chiudere la pratica. Un risultato positivo conferma la ricerca
in quel momento. Dopo un intervento vengono ripetute solo le misure locali.

## Spooler

In un'unica richiesta puoi descrivere rete, aggiornamenti e stampa.
Per chiedere la ripresa del servizio fermo usa una frase autonoma come
«Riattiva lo spooler di stampa». Controlla l'identità della macchina,
la presenza dei documenti e l'intenzione di riprendere la stampa.
Il profilo sperimentale ammette una sola coda locale Microsoft Print to PDF
vuota, dipendenze in esecuzione e configurazione del laboratorio riconosciuta.
Una coda di produzione richiede un controllo separato. Non vengono cancellati
documenti. L'approvazione locale vale solo per il piano visualizzato.
Dal Registro e ripristino puoi rivedere il piano e annullare l'avvio
se l'istanza coincide e le condizioni sono ancora valide.

## Scansione antivirus

La [guida a ClamAV](windows-clamav.md) descrive i controlli di una cartella
o di tutte le unità fisse, le esclusioni e il significato dei contatori.

Conserva la cartella Antivirus accanto a Privata e Senza-chiave. In chat
scrivi «Analizza un file con ClamAV». Scegli **Analizza un file con ClamAV**
e seleziona un file locale da 1 byte a 64 MiB. Il nome e il percorso non
vanno scritti nel messaggio. Nel selettore rimangono locali.

Con **Sì**, FreshClam cerca firme aggiornate se necessario durante la
scansione. Serve un supporto scrivibile. Con **No** si usano le firme
presenti. Oltre sette giorni di età il controllo si ferma. Il motore
funziona su richiesta, senza installare servizi. Un archivio cifrato o
troppo complesso può produrre un esito incompleto. Un rilevamento richiede
verifica e isolamento manuale. Nessuna cancellazione automatica.

## Protezione dei file di sistema

Da Manutenzione puoi preparare una [immagine di sistema](windows-integrity-images.md)
su un disco dedicato. Il controllo del catalogo e delle impronte non
qualifica da solo il recupero su un PC che non si avvia.
La chat non esegue script, SFC o DISM. La sostituzione controllata di un
singolo file è in prova su dati sacrificabili. Prima di abilitare interventi
su più file servirà una prova di ripristino dell'immagine di sistema.
Vedi [protocollo e limiti](windows-file-protection.md).
