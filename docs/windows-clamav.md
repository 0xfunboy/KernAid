# Scansione antivirus con KernAid per Windows

Questa guida riguarda la versione portatile per Windows x64 con ClamAV
1.5.5. Il tecnico sceglie cosa analizzare. Il motore lavora sul PC, senza
installare servizi o inviare campioni. In Full Auto la scelta di
una cartella può anche isolare le minacce confermate. Per una scansione in
sola lettura scegli **Diagnosi**. La protezione residente di Windows rimane
separata.

## Prima di iniziare

- Su un sistema di prova apri `KernAid.exe` direttamente dalla [chiavetta P91](KERNAID_USB_P91.md). Il profilo di test della
  versione privata deve restare sotto il controllo del laboratorio.
- Avvia `KernAid.exe` come utente standard. Il motore verifica l'integrità
  dei componenti e usa una cartella temporanea privata su NTFS. Lascia
  spazio per il motore, le definizioni e i file temporanei degli archivi.
- Se KernAid segnala **Supporto a rischio**, sospendi la scansione
  sull'originale. Le letture prolungate possono affaticare un disco
  danneggiato. Proteggi prima i dati e lavora su una copia recuperabile.
- Per un portatile collega l'alimentatore. Una scansione di tutte le unità
  può richiedere ore. Mantieni collegato il supporto di KernAid fino alla
  comparsa dell'esito.

## Avviare il controllo dalla chat

1. Per lavorare senza collegamenti esterni dalla chat scegli **Privacy →
   Solo locale → Applica** prima di avviare il lavoro. Questo sospende
   anche gli aggiornamenti di FreshClam.
2. Scrivi «Controlla la protezione con ClamAV» oppure scegli **Antivirus**
   tra i controlli rapidi. Avvia la diagnosi. Non scrivere
   nomi di clienti, file o percorsi nel messaggio.
3. Attendi il riepilogo. La diagnosi iniziale legge lo stato della categoria
   antivirus nel Centro sicurezza di Windows e controlla la presenza dei
   file di ClamAV. Se il Centro sicurezza non risponde, lo stato resta
   da verificare. La presenza dei file non attesta la validità delle firme.
   In Full Auto la scansione parte quando scegli il perimetro. Una scansione
   di tutte le unità fisse può durare ore.
4. Nella scheda **Stato della protezione** scegli una delle azioni seguenti.

| Azione | Quando usarla | Cosa legge |
|---|---|---|
| **Scansione completa · unità fisse** | Vuoi controllare il PC senza scegliere le cartelle una per una. | Tutte le unità che Windows classifica come fisse, pronte e visibili con lettera di unità. Include eventuali dischi esterni classificati come fissi. |
| **Cartella** | Vuoi esaminare una cartella di download, una copia o un supporto rimovibile specifico. | Il percorso locale scelto nel selettore e le sottocartelle ammesse. Il pulsante è disponibile nella versione con manutenzione inclusa. |
| **Singolo file** | Vuoi verificare un elemento preciso prima di aprirlo. | Un file scelto nel selettore locale. Il motore riceve il contenuto tramite ingresso standard. |

Se l'azione manca, verifica che il lavoro sia corrente e che non ci siano
avvisi sul supporto. Per una pratica riaperta o con misure superate,
esegui una nuova diagnosi.

## Scegliere le definizioni

In **Full Auto** FreshClam cerca le firme se manca una banca dati o se le
firme giornaliere hanno almeno 24 ore. L'aggiornamento è separato dagli
invii a GemRouter. **Solo locale** ha sempre la precedenza e usa
esclusivamente le firme già disponibili.

Per decidere prima di ogni scansione, attiva **Impostazioni → Lavoro →
Chiedi conferma**. Anche in Diagnosi e Assistita, con la rete consentita,
compare la finestra **ClamAV · aggiornare se necessario?**.

| Scelta | Effetto |
|---|---|
| **Sì** | Consenti a FreshClam di contattare il servizio ufficiale se manca una banca dati o se le firme giornaliere hanno almeno 24 ore. Per pubblicare un aggiornamento servono rete, spazio libero e supporto scrivibile. |
| **No** | Usa soltanto le definizioni già disponibili. È la scelta per una VM isolata o un DVD con firme valide. |
| **Annulla** | Torna alla pratica senza avviare la scansione. |

KernAid verifica le firme di `main`, `daily` e `bytecode`. Con una banca
dati mancante o non valida, oppure con firme giornaliere di oltre sette
giorni, il controllo non può produrre un verdetto. Il programma registra
un tentativo di aggiornamento per giorno UTC e per supporto. Se il
download fallisce e le firme locali erano ancora valide, KernAid riprova
in una nuova cartella temporanea. Verifica di nuovo motore, firme, età
e versioni prima di leggere i dati da analizzare. L'esito indica il
mancato aggiornamento e la versione giornaliera utilizzata con data UTC.
In caso di errore verifica connettività, orologio e spazio libero. Per
un banco isolato prepara un pacchetto verificato su un altro sistema
autorizzato. L'aggiornamento delle firme lascia invariato il motore.

## Leggere l'avanzamento

L'età delle firme giornaliere viene ricontrollata anche durante l'esame
di cartelle e unità e alla fine di ogni scansione. Se viene superata la soglia
di sette giorni, il controllo non fornisce un esito negativo conclusivo.
Aggiorna le firme e ripeti la prova.

Il caricamento iniziale può richiedere tempo. Per una cartella o per tutte
le unità, il motore viene caricato una volta. Segui i contatori nella barra
di stato. Il totale dei file da visitare viene scoperto durante il percorso.

- **Percorsi analizzati** conta le letture con un esito utilizzabile,
  comprese le segnalazioni di possibili minacce. Un file può essere
  raggiunto tramite più percorsi. Vedi sotto il conteggio NTFS.
- **Rilevamenti** conta gli elementi segnalati. Una segnalazione richiede
  una verifica del tecnico.
- **Elementi esclusi o incompleti** comprende sia file sia cartelle. Una
  cartella inaccessibile conta come un elemento. I file al suo interno
  restano sconosciuti. Da questo numero non si ricava una percentuale di
  copertura.
- **Vuoti** conta i file di zero byte, separatamente.
- **Durata** comprende la preparazione, l'eventuale aggiornamento e
  il tempo di scansione trascorso, anche in caso di interruzione.

Nel riepilogo finale **Esclusioni** ripartisce gli elementi esclusi
o incompleti per motivo. Ogni elemento conteggiato compare in un solo
gruppo. La voce indica il primo limite incontrato. I contatori e i motivi
non includono nomi di file, percorsi o informazioni personali.

| Motivo | Interpretazione |
|---|---|
| Unità non pronte, accesso o lettura | Un'unità non era disponibile o un file o una cartella non potevano essere letti. Verifica prima lo stato del supporto e le autorizzazioni. |
| Percorso o profondità, dimensioni fuori limite | Un elemento supera i limiti o il percorso non è idoneo. Vedi i limiti sotto. |
| Nomi sensibili, cartelle di ClamAV | KernAid esclude percorsi potenzialmente riservati, la propria cartella antivirus e l'area temporanea in uso. |
| Collegamenti, offline, cloud o protetti | L'elemento è un collegamento o presenta attributi che impediscono una lettura locale sicura. |
| Archivi cifrati, limiti del motore | ClamAV non ha potuto esaminare tutto il contenuto. Nessuna deduzione di infezione da questo solo dato. |
| Esito non verificabile, file in corso all'arresto | Per il file in esame è mancato un verdetto valido. Restano sconosciuti anche gli elementi che il motore non ha ancora raggiunto. |

Per interrompere usa **Ferma** e attendi l'esito. Un rilevamento già
registrato rimane visibile anche se il controllo viene interrotto. Una
nuova scansione riparte dall'inizio.

## Interpretare l'esito

| Esito osservato | Azione consigliata |
|---|---|
| Nessun rilevamento sui dati analizzati, zero esclusioni e controllo terminato | Registra il perimetro, il numero di file e la versione delle firme. Il risultato riguarda i soli dati esaminati. |
| Copertura parziale | Registra anche le esclusioni. Se interessano la zona in cui si manifesta il problema, organizza una verifica separata su una copia accessibile. |
| Possibili minacce | Non aprire gli elementi. Verifica quanti sono stati isolati e quanti richiedono ancora un intervento. Per cartelle e unità puoi controllare fino a venti percorsi nella vista locale. |
| Interrotto, non completato o nessun file verificato | Conserva il motivo dell'arresto e gli eventuali rilevamenti. Riprova dopo aver risolto la causa. Mantieni aperta la pratica. |
| Motore o definizioni non verificati | Controlla la posizione della cartella Antivirus, l'integrità del pacchetto e la disponibilità della cartella temporanea. Usa un pacchetto verificato e conserva la prova del rifiuto. |

**Limiti della scansione completa.** Il controllo riguarda il flusso dati
principale dei file locali accessibili da 1 byte a 64 MiB per file. Restano
fuori memoria, settori di avvio, flussi alternativi, percorsi di rete e
volumi privi di lettera. Vengono esclusi collegamenti simbolici e altri
punti di analisi, segnaposto cloud, possibili archivi di credenziali,
file aperti in modo esclusivo e percorsi oltre i limiti del programma.
Sono previsti limiti di 245 caratteri per percorso e 96 livelli di
sottocartelle. I controlli sugli archivi hanno limiti di 256 MiB di dati
esaminati, 15 livelli di decompressione e 4.000 elementi interni. I limiti
segnalati e gli archivi cifrati producono un esito incompleto. Il controllo
ricorsivo prevede anche un limite operativo di dodici ore.

### Più nomi per lo stesso file

Nella P61 il controllo di una cartella o di tutte le unità fisse può
analizzare un file NTFS con 2–16 collegamenti fisici. Ogni nome deve
ricadere nel perimetro selezionato. Il motore controlla anche le altre
cartelle, i nomi riservati e l'identità sul volume prima e dopo la
lettura. In caso di ambiguità conta un'esclusione. Per la selezione
di un singolo file resta richiesto un solo nome.

Il riepilogo distingue letture e identità NTFS osservate tra i file
con più nomi. Se due nomi consecutivi sono stati verificati sullo
stesso file mantenuto aperto, con la stessa estensione e un primo
verdetto negativo, il secondo è contato a parte. In altre cartelle
il file può venire letto di nuovo. Il conteggio delle identità distinte
è limitato a 131.072 per scansione. Oltre quel limite compare «almeno».
Non sommare quel numero al totale analizzato.

La scansione delle unità fisse può terminare regolarmente
con copertura parziale. Mantieni attive le protezioni di Windows. Anche
un esito senza rilevamenti non certifica l'assenza di minacce.

## Quarantena e ripristino

1. Seleziona **Antivirus → Cartella**. Controlla l'avviso nella finestra.
   In Full Auto, scegliendo **Avvia scansione** autorizzi anche l'isolamento
   dei file idonei. Per esaminare prima l'elenco abilita **Chiedi conferma**.
   File singolo e unità fisse restano controlli senza spostamenti.
2. Controlla i conteggi finali. Le esclusioni, i limiti del motore, i
   verdetti euristici o un controllo interrotto impediscono la quarantena
   automatica. Se un file è cambiato non viene sovrascritto. Non aprirlo.
   Dalla P69 nei dettagli locali trovi anche il nome della firma quando
   il motore lo restituisce in un formato valido. Evita di condividere
   la schermata con i percorsi dei file.
3. Usa **Strumenti → Quarantena** sullo stesso PC con lo stesso account,
   anche riaprendo l'app. Il registro e la copia cifrata restano nel profilo
   locale. L'originale viene spostato su quel volume con esecuzione negata.
   Conserva il profilo e il registro fino alla chiusura del caso.
   Se ripeti la scansione dopo l'isolamento, un esito senza rilevamenti
   riguarda solo i file rimasti. La copia isolata resta in Quarantena.
   Dalla P69 puoi ripristinarla nella stessa pratica anche dopo questo
   secondo controllo, se le verifiche di sicurezza lo consentono.
4. Ripristina soltanto dopo aver accertato un falso positivo. Verifica
   il percorso mostrato e conferma l'operazione. Se il percorso è occupato
   o l'identità non coincide, ferma il lavoro e conserva entrambe le copie.

Il primo perimetro qualificabile richiede la coppia firmata e una cartella
selezionata sotto Download, Documenti o Desktop locali. Si applica a un
massimo di venti rilevamenti verificati, con tutti i candidati idonei.
Il limite è 64 MiB per file NTFS singolo con estensione exe, dll, com, scr,
txt, bin, zip o pdf. File con flussi aggiuntivi, inclusi alcuni download
marcati da Windows, percorsi reindirizzati, collegamenti multipli e file
di sistema restano esclusi dall'isolamento. Non rimuovere marcature o
protezioni per forzarlo. Non esiste un comando per eliminare i campioni.

## Se il contatore rimane fermo

Dalla P74 la barra indica anche l'attesa durante il caricamento delle
firme, l'invio di un file al motore e la ricezione del verdetto.
Il tempo trascorso può aumentare senza che cambi il numero di file.
Il contatore avanza alla ricezione di un risultato. Gli aggiornamenti
dell'interfaccia non estendono i limiti di attesa.

Per una scansione di cartella o unità fisse, il limite per il collegamento
al motore è 120 secondi. L'invio e l'attesa della risposta hanno ciascuno
un limite di 100 secondi. Restano separati il tempo di preparazione e la
durata massima di 12 ore del motore. Un driver che blocca l'accesso a un
disco può ritardare la chiusura.

Per interrompere un controllo premi **Ferma**. Attendi il riepilogo prima
di scollegare il supporto. Se la scansione è parziale non usarla per
dichiarare pulito il PC. Esamina le esclusioni e ripeti il controllo
su una cartella più piccola. Un controllo incompleto non autorizza
l'isolamento automatico.

## Conservare la prova

Prima di avviare un altro controllo, conserva il riepilogo nell'area
riservata del laboratorio. Una nuova scansione sostituisce la misura
ClamAV corrente della pratica. Se utilizzi **Rapporto tecnico**, verifica
che i dati necessari siano presenti e integra gli eventuali campi mancanti
con una nota. Non esportare schermate con percorsi personali o contenuti
dei documenti.

Per una prova in VM raccogli tre riscontri separati.

1. Il perimetro selezionato e la modalità prevista per le definizioni.
2. L'avanzamento con almeno un file analizzato. Questa schermata dimostra
   soltanto che la scansione è partita.
3. Il riepilogo finale con la dicitura **Unità fisse**, **Cartella** o
   **File**, la versione giornaliera delle firme, l'eventuale interruzione
   e i contatori disponibili. Registra l'esito anche se la prova fallisce.

Annota nella pratica identificativo del banco, versione di KernAid,
orari di inizio e fine, perimetro, aggiornamento consentito o disattivato,
firme, file analizzati, rilevamenti, esclusioni, file vuoti ed eventuale
verifica residua. Un singolo indicatore di completamento non attesta la
copertura. Una prova su cartella e una prova interrotta non convalidano
l'intero volume.
