# Collaudo di KernAid-LAB senza usare il desktop dell'operatore

Il laboratorio esistente usa Hyper-V e PowerShell 7.2 o successivo. Lo scambio
di brevi messaggi [KVP via VMbus](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/integration-services-data-exchange)
funziona con la scheda virtuale scollegata. Il controllo è limitato alle prove
descritte qui. Non apre finestre sul PC, non richiede un client RDP, non
legge gli appunti e non installa servizi. Non fornisce un terminale remoto.

## Avvio

1. Dalla radice del progetto, controllare lo stato con
   `& .\tools\windows-lab\LabHost.ps1 -Action Status`. Se necessario, usare
   `-Action Start` per avviare o riprendere la VM senza aprire la console.
   Lo stato iniziale richiesto è `Running` con `Connected=0` e
   `JobPresent=False`.
2. Nella sessione AiAgent di KernAid-LAB aprire **KERNAID_CTRL → AvviaLab.exe**.
   La [skill del laboratorio](../../.agents/skills/kernaid-hyperv/SKILL.md)
   permette di eseguire le prove già autorizzate con le periferiche virtuali
   del guest. Per vedere solo il suo schermo a rete scollegata usare
   `Get-LabFrame.ps1`. Se la console è nera o occupata, sospendere gli input.
   Il processo
   elevato pubblica soltanto l'esito nel registro del guest. I collaudi
   girano con i permessi ordinari di AiAgent.
3. Quando compare **Pronto**, si può chiudere la finestra di connessione.
   Lasciare aperto AvviaLab, con la VM accesa e la sessione utente attiva.
   L'operatore può terminare la sessione dal pulsante nella VM. La durata
   massima è di quattro ore, dopo le quali occorre riaprire AvviaLab.
4. Usare `-Action Probe`. Solo `READY` associato alla nuova richiesta
   conferma la comunicazione bidirezionale. `GuestResultPresent=True`
   può indicare il risultato precedente. La sola accensione della VM o
   l'invio di una richiesta non dimostrano che il programma sia pronto.

## Comandi dell'operatore

Eseguire un solo comando per volta. Ogni prova ripete il controllo iniziale.
`-WaitSeconds` imposta l'attesa della risposta a Probe o Stop, da 4 a 900
secondi con valore predefinito 25. I limiti dei collaudi sono separati.

| Azione | Operazione |
|---|---|
| `Status` | Legge identità, dischi, checkpoint, DVD, scheda e presenza dei messaggi. |
| `Start` | Controlla che la casella dell'host sia libera anche a VM spenta o salvata. Avvia o riprende la sola VM configurata e verifica l'isolamento. Il login resta separato. |
| `Save` | Richiede un nuovo Probe sotto lo stesso blocco, ricontrolla la rete e salva la sessione attiva su D. Riprendere con Start e verificare con Probe. Il salvataggio non rinnova la sessione. |
| `Probe` | Attende una risposta nuova con identificatore casuale. |
| `Suite` | Avvia otto gruppi di test offline, incluso il carico CPU della VM per un massimo di 20 secondi. Attesa complessiva fino a 1680 secondi per la suite. |
| `Network` | Parte con scheda scollegata. Attende la misura del guasto e collega temporaneamente la VM al Default Switch per provare Microsoft Learn e, dalla P5, tre casi sintetici con GemRouter. Attesa fino a 210 secondi. |
| `Run` | Esegue Suite e, solo in caso di successo, Network. |
| `Stop` | Chiede la chiusura del programma nella VM. Lascia Windows acceso. |

**Rete.** Solo Network e Run autorizzano la connessione temporanea. Durante
questa fase l'intera VM può usare la rete del Default Switch. Il programma
ricontrolla scheda, switch, richiesta e misura prima di collegarla. Al termine
e in caso di errore ordinario, scollega la scheda e controlla che sia tornata
offline. Evitare le prove di rete quando serve isolamento continuo.

Il controllo di rete usa misure reali del guest e la consultazione Learn.
I tre casi AI successivi usano domande prefissate e dati generati nel
programma di prova. Il client GemRouter è quello di KernAid.exe caricato
dal DVD privato. Ogni caso richiede una risposta accettata con riferimenti
alle misure pertinenti. Nessuna osservazione reale del PC viene inviata
al modello in questa prova. Il codice finale zero richiede che tutti i casi
siano riusciti. Il tempo complessivo dei tre casi AI è limitato a 105 secondi.

## Verifica e recupero

I rapporti dell'host si trovano in `D:\ailab\TestData\KernAid\Reports\KernAid-Channel-*.jsonl`.
Cercare il piano iniziale, `pending`, le risposte `reply` con lo stesso
identificatore, l'eventuale ripristino della rete, `cleanup` e `verified`.
Per Run verificare le tre sequenze distinte per Probe, Suite e Network.
Il controller pubblica l'esito di ciascuna fase dopo aver verificato la
rimozione della propria richiesta e l'isolamento della rete. Se la richiesta
è scomparsa o è stata sostituita, il risultato viene scartato. Il blocco
coordina i programmi del laboratorio. Un altro amministratore di Hyper-V
può comunque intervenire tra due letture.
Una scadenza con pulizia riuscita resta un collaudo senza esito.
Verificare il rapporto con
`& .\tools\windows-lab\Verify-LabReport.ps1 -Path <percorso-jsonl>`
prima di sostituire il DVD. Il verificatore accetta soltanto un Run completo
con gli hash della revisione attualmente configurata. Verifica la coerenza
delle registrazioni. Non attesta l'autenticità del guest o del rapporto.
Il rapporto completo di VerificaLab resta nella VM in
`%LOCALAPPDATA%\KernAid-Lab\<id>\Esiti.txt`.

Lo scambio usa solo `KernAid.Lab.v1.Job` e `KernAid.Lab.v1.Result`.
Le risposte sono dati non fidati, mai autorizzazioni per operare. I soli
verbi ammessi sono `probe`, `suite`, `network` e `stop`. La sessione
scarta identificatori già usati e richiede un primo Probe per le prove.
L'host convalida i contatori e confronta l'identificatore, senza eseguire
testo ricevuto. Un guest compromesso potrebbe falsificare le misure.
Questo strumento non può confermare un intervento per conto del tecnico.

- **Suite** restituisce nell'ordine gli otto codici di uscita di AgentTests,
  KnowledgeTests, OfflineWindowTests, MaintenanceTests, CollectorTests,
  DesktopTests, PackageTests e GuestFaultTests. Seguono CPU media sotto
  carico e a riposo, numero di campioni elevati, quota CPU del test,
  durate delle due misure in ms, picchi finali CPU e RAM, completezza
  PnP, dispositivi presenti, anomalie PnP e offerte driver. Il valore
  `9999999999` indica dato assente. Un inventario incompleto non qualifica
  i driver.
- **Network** restituisce interfacce configurate prima e dopo, numero di
  tentativi, stessa scheda, nuova consultazione Learn, verifica tecnica e
  conferma funzionale. L'ultimo campo deve restare zero. La conferma è
  riservata al tecnico.
- Se AvviaLab segnala un errore, verificare nel guest il canale KVP (41),
  il risultato già presente (42), un messaggio incoerente (43), un valore
  modificato da un altro processo (44), l'attesa del collegamento locale
  (45), l'avvio del processo con consenso (46) o un errore di sessione (47).
  Un errore dopo l'apertura del canale può comparire come 47.
- `FAILED` conserva il codice del programma se disponibile. Le fasi
  900–903 riguardano richiesta, VM, percorsi e verifica dell'eseguibile.
  Le fasi 904–906 riguardano esecuzione, riepilogo ed esiti. 907 e 908
  indicano annullamento e timeout. 909–911 indicano terminazione anomala,
  risposta finale assente o errore del processo di controllo.

Dopo un arresto forzato, l'host può aver saltato la pulizia. Usare Status
e confrontare l'ultimo registro con lo stato effettivo prima di riprovare.
Verificare che nessun altro collaudo sia attivo. Un messaggio residuo è
rimovibile solo se coincide integralmente con quello pubblicato dal lavoro
interrotto. Per la scheda verificare stato iniziale offline, evento di
collegamento, identità della VM, scheda e switch. Conservare ogni stato
di provenienza incerta per una verifica esplicita. Non forzare la rimozione
di un Result rimasto nel guest. Stop e la chiusura normale eliminano solo
il valore ancora posseduto dal programma. Non ripristinare automaticamente
un checkpoint.

## Diagnosi di una prova fallita

- Nel terzo gruppo le prime cifre del codice indicano la fase e l'ultima
  cifra la categoria di errore. Le fasi 10–12 riguardano l'apertura e i
  pulsanti. 20–22, 23–25 e 26–28 controllano immagini sintetiche con
  caratteri di dimensione 50, 40 e 52. Il codice 221 indica che il primo
  codice KB letto è mancante o diverso. Le fasi 30–31 controllano la resa,
  40–43 e 50–53 lo scorrimento. 60 controlla la chiusura. Dalla P9
  l'assenza del motore OCR sul DVD di prova è un errore esplicito.
  Dalla P11 le prove WPF usano il rendering software anche senza schermi
  disponibili e verificano il contenuto dell'immagine. Se il primo
  campione è vuoto, il controllo si ferma prima dell'OCR con codice 201.
  Questa impostazione vale solo per i processi di prova.
- Nel sesto gruppo, dalla P24, i codici 30–40 riguardano l'ambiente e il
  flusso grafico. I codici 51–56 e 60–75 distinguono le due letture PnP,
  la verifica degli identificativi e i conflitti con il catalogo. Il codice
  66 segnala inventari incoerenti, il 67 un catalogo non disponibile e il
  68 l'uso improprio di un catalogo parziale. Un catalogo parziale è privo
  di autorità sulle offerte. Il numero di offerte nei contatori del canale
  può essere zero anche quando il catalogo è incompleto.
  Nelle revisioni fino a P20 i codici 30–36 riguardano il controllo di laboratorio,
  le due letture PnP e il confronto tra due periferiche. Il codice 28 viene
  simulato su una copia in memoria dei dati di un dispositivo presente.
  La prova verifica anche scomparsa, disabilitazione, versione mancante e
  nuovo errore su un secondo dispositivo. Non sostituisce un driver.
- Nel quarto gruppo i codici 61–63 riguardano DVD, sessione e UUID.
  64–65 indicano profili dei servizi o verifica tramite WMI. 66–67 indicano
  l'inventario dei dispositivi. 68–71 riguardano SetupAPI, classe e ID
  hardware. Sono controlli in sola lettura.
- Nella prova di rete, 80–83 segnalano problemi di avvio o tempo dei casi
  AI. I gruppi 84–86, 87–89, 90–92 e 93–95 indicano rispettivamente
  assenza di risposte utilizzabili, diagnosi non convalidata, riscontro
  specifico mancante e limite di tempo raggiunto. In ogni terna l'ordine
  è driver, prestazioni, rete. Gli esiti parziali restano nel registro.

## Prova amministrativa separata su un servizio temporaneo

L'eseguibile di prova usa il motore di manutenzione compilato con
`KERNAID_SCM_TRIAL`. L'unico profilo è il servizio a richiesta del DVD.
I servizi di Windows in uso e i driver restano fuori dalla prova.
La sessione di AvviaLab deve essere terminata e la rete scollegata.

1. Salvare l'oggetto restituito da `Build-RepairDisc.ps1 -Revision N` per
   una revisione nuova. Contiene sessione, impronte e nome del servizio.
   Verificare che i due checkpoint e i DVD 1 e 2 siano quelli attesi.
2. Usare `Stage-RepairDisc.ps1 -Mode Mount -Revision N -ExpectedIso <SHA256>`.
   Finché il terzo DVD è inserito usare lo stesso comando con `-Mode Status`
   e gli stessi parametri di revisione e impronta per `Get-LabFrame.ps1`.
3. Aprire `AvviaProva.exe` su KERNAID_FIX. Confrontare servizio e impronta
   con la build. Le tre schermate riguardano il guasto, il ripristino
   esplicito e il ripristino automatico dopo un errore simulato di verifica.
   Le autorizzazioni della prova valgono solo per quel servizio nella VM.
4. Leggere `Read-RepairResult.ps1 -Session <id> -WaitSeconds 180` e registrare
   l'esito con `Record-RepairResult.ps1 -Revision N -ExpectedIso <SHA256> -Session <id>`.
   Soltanto `FINISHED|0|65535` conferma entrambi i cicli. `RECONCILED` indica
   un arresto osservato dopo il rifiuto 1061. Il bit 1 del codice riguarda
   la prima prova e il bit 2 la seconda. Una prova incompleta o interrotta
   resta da indagare. Lo scambio KVP riporta dati dichiarati dal guest.
5. Se la registrazione è avvenuta, esigere la verifica di rimozione prima
   di chiudere il collaudo ed espellere il DVD. Usare `-Mode Eject` con
   gli stessi riferimenti della fase 2. In caso di timeout rileggere Status.
   Con fase `eject` e slot già vuoto, ripetere Eject completa il registro
   senza inviare un altro comando di espulsione. Conservare ogni stato incerto.
   Verificare la fase `empty` e ripetere LabHost Status.

### Prova del servizio Windows Search con l'app firmata

Usare questo percorso per l'indisponibilità reale del servizio Windows
Search. Il DVD contiene solo `IndiceLab.exe`. Non installa servizi o
driver, non cambia il tipo di avvio e non forza la terminazione di processi.
Non usa le ricevute KVP del servizio temporaneo. Il programma da collaudare
è la coppia firmata sul DVD QA, identica a quella della cartella portatile.

1. Verificare il Run del DVD QA e chiudere il coordinatore con Stop.
   Controllare i due checkpoint e la scheda scollegata. Compilare
   `Build-IndexDisc.ps1 -Revision N` con un numero nuovo. Confrontare
   manifesto e impronte con l'albero usato per la firma.
2. Montare con Stage-RepairDisc, revisione e impronta esatte. Verificare
   lo slot 3. Nella VM aprire `F:\IndiceLab.exe`. Controllare il piano,
   sessione, PID e configurazione. Il banco richiede WSearch attivo,
   isolato, automatico e senza dipendenti attivi. Un arresto normale
   interrompe l'indicizzazione. L'helper protegge la prova iniziale e
   l'intento di arresto con ACL, DPAPI e rilettura prima del comando.
3. Dopo la conferma dello stato fermo aprire `E:\App\KernAid.exe`.
   In Automatica chiedere esplicitamente la riattivazione. Per la sola
   consultazione GemRouter applicare il protocollo nella skill di progetto.
   Verificare il ritorno offline prima di confermare il piano WSearch.
   Non attribuire al modello la scelta del piano o l'approvazione.
4. Controllare la rilettura della chat e il risultato della query. Riaprire
   IndiceLab per la verifica indipendente della versione salvata del piano
   e del token di processo. In Manutenzione, Ripristino, selezionare solo
   l'operazione identificata. Rivedere e confermare la restituzione allo
   stato Arrestato. Chiudere la console prima della verifica successiva.
5. Riaprire IndiceLab. Richiedere corrispondenza tra backup originale,
   configurazione e servizio fermo, catena con evento Verified e successivo
   ripristino. Rivedere il piano di rientro e riportare la VM allo stato
   iniziale Running. Conservare anche l'ultimo riscontro del nuovo processo.
   Un rientro senza piano registrato è solo recupero d'emergenza e non
   prova la riparazione. In caso di conflitto conservare tutto e indagare.
6. Chiudere le app, espellere il DVD di prova con Stage-RepairDisc e
   controllare slot vuoto, rete scollegata e canale libero.

Se l'avvio è rimasto Pending, non preparare un secondo arresto. In P32
IndiceLab controlla anche il registro prima di presentare il piano. In
Manutenzione usare **Rileggi e verifica**. Se Windows Search automatico
è attivo con la configurazione originale ma il processo non è attribuibile
al piano, conservare l'esito come prova fallita. Solo per il piano di ripresa
da arresto pulito la console può offrire **Esamina chiusura**. Controllare
identità, stato, backup e impronta prima di archiviare senza arrestare.
L'evento di archiviazione è definitivo, non consente l'annullamento, non
qualifica la prova e richiede P32 o successiva per leggere il registro.
Se il servizio o il piano non corrispondono conservare lo stato per indagine.

### Doppio guasto di stampa e Windows Search

Usare due revisioni nuove di Build-IndexDisc. Con `-PrintSearchPreflight`
verificare in sola lettura Spooler e WSearch in processi distinti, automatici
e attivi. Servono le dipendenze disponibili e la sola coda Microsoft Print
to PDF, vuota. Eseguire la seconda prova con `-PrintSearch` in isolamento,
confrontando identità, impronte, sessione e i due piani prima di approvarli.
Se si ferma solo il primo servizio, conservare il registro e seguire il
piano di recupero del banco. Non trattare un arresto parziale come successo.

Usare l'app firmata. Solo la diagnosi con dati sintetici può usare la
finestra di rete descritta sopra. Prima di chiedere la riparazione tornare
in isolamento, verificare la disconnessione e scegliere il percorso locale.
Riaprire IndiceLab dopo la richiesta combinata, dopo ogni annullamento
e dopo il rientro del banco. Verificare che il primo annullamento conservi
l'altra istanza, che le due transazioni siano distinte e che il recupero
finale non lasci azioni in sospeso. I controlli funzionali della coda e
dell'indice hanno esito separato dalla stampa e dalla ricerca di un file.

### Verifica della stampa e della ricerca dopo il rientro

Compilare `Build-FunctionalDisc.ps1` con una revisione nuova. Controllare
la sessione e l'impronta del DVD, poi seguire il protocollo dello slot 3.
Usare `F:\Funzioni.exe` soltanto nel guest offline con entrambi i servizi
attivi. La prova genera documenti sintetici in una cartella nuova e usa
solo la coda locale Microsoft Print to PDF vuota. Il verificatore confronta
il codice grafico della sessione sulla pagina renderizzata e cerca il nome,
l'URL e la dimensione di un file noto nel catalogo Windows Search.

Se l'indice è in ritardo, conservare le prove e rileggere una volta con
lo stesso DVD e le stesse istanze dei servizi. Il rilancio verifica il
registro e il PDF già prodotto. Una prova incompleta resta aperta.
Non forzare la coda o la ricostruzione dell'indice. Non attribuire
questa verifica alla stampa su carta.

Con `Build-IndexDisc.ps1 -Revision NN -PrintSearch -WithFunctional`
il DVD contiene sia IndiceLab sia Funzioni. Il primo verifica l'impronta
del secondo e i due programmi condividono l'identificativo della prova.
La stampa resta una prova separata, avviata senza elevazione. Prima del
guasto usare una revisione distinta con `-PrintSearchPreflight`.
Se la cartella di stampa contiene voci, il controllo mostra il numero di
lavori e il conteggio dei file per estensione, senza nomi. Anche file
di zero byte bloccano l'operazione. Non rimuoverli. Per non introdurre
nuovi file prima dell'annullamento, completare tutte le verifiche di
rientro con IndiceLab prima di stampare e distinguere i PID osservati
dal verificatore funzionale da quelli dell'intervento.

### Prova antivirus con le definizioni distribuite

Usare `tools/clamav/Build-OfficialSampleDisc.ps1` con una revisione nuova,
il numero della build e l'impronta dello ZIP senza chiave. Il DVD contiene
una copia verificata dello ZIP estratto. Campioni.exe e il PDF innocuo dei
test di ClamAV restano separati. Eseguire solo nella VM offline, senza
modificare le protezioni. Usare Campioni.exe per preparare e verificare la
cartella dedicata, l'app firmata per la scansione in Full Auto. Controllare
il nome della firma e i contatori, poi rileggere i 30 originali con il
verificatore. Ripristinare esplicitamente solo il PDF di prova noto e
controllare di nuovo tutte le impronte. Non aprire il PDF.

### Audio di Windows nella VM senza dispositivo audio

Per Audiosrv seguire lo stesso protocollo in due DVD dedicati, compilati con
numeri differenti. Il primo usa `-AudioPreflight` e controlla solo lo stato.
Occorrono avvio automatico, processo dedicato e identificato, arresto
ordinario consentito, dipendenze disponibili, nessun servizio dipendente
attivo e zero dispositivi audio WMI. Il secondo usa `-Audio`, ha per unico
obiettivo Audiosrv e richiede una nuova approvazione locale. Verificare
anche RpcSs e AudioEndpointBuilder, l'impronta di configurazione e la
ricevuta dello stesso piano dopo il rollback e il rientro. Non confermare
la prova di ascolto senza un dispositivo disponibile. La prova fisica
deve ripetere l'operazione segnalata con l'uscita audio corretta.

### Prova avviata dalla chat

`Build-RepairDisc.ps1 -Revision N -Chat` prepara una variante dei due cicli
con la stessa interfaccia WPF del portatile e un solo servizio temporaneo
con nome casuale. Il disco FIX contiene tre eseguibili. Il coordinatore
controlla anche l'impronta della chat. Questo disco non contiene profili
GemRouter, non supporta l'interruzione e non va distribuito ai tecnici.

1. Completare le verifiche di montaggio descritte sopra, sempre senza rete.
   Avviare `AvviaProva.exe` e confrontare il piano con la sessione. Dopo
   l'approvazione iniziale attendere `PLAN 110`. Il servizio è fermo con
   i codici 1066 e 7101. Il coordinatore attende la chat per quattro minuti.
2. Aprire `KernAid.exe` da Esplora file nella VM come utente normale.
   In Diagnosi chiedere perché il servizio indicato nel piano non funziona.
   Verificare che la prima lettura non apra alcuna revisione. Passare ad
   Automatica e inviare «Ora risolvilo». Verificare il piano della stessa
   istanza prima di confermare la riparazione e il successivo ripristino.
3. La chat rilegge tramite un processo separato lo stato effettivo prima
   del ripristino. Dopo `PLAN 210` chiedere nella stessa chat di risolvere
   la mancanza di rete e il nuovo guasto del servizio, citandone di nuovo
   il nome. Controllare il piano con errore di verifica simulato. Dopo la
   conferma la chat deve osservare lo stato Arrestato, lasciare aperto
   il problema e riesaminare la rete, senza tentare di collegarla.
4. Verificare il messaggio del secondo processo e la ricevuta terminale,
   chiudere entrambi gli eseguibili e registrare il risultato prima di
   espellere il DVD. Verificare anche `ChatTrial`, `ChatHash` e
   `ChatRemeasuredBoth`. Conservare le schermate per il caso multi-problema.
   I flag Hyper-V non attestano da soli il contenuto della conversazione.

La pipe è locale e vincolata agli eseguibili del DVD, alla sessione e alla
singola prova. Trasmette solo messaggi a dimensione fissa per richiedere
la revisione e confermare la rilettura. Il coordinatore mantiene il
controllo del piano e dell'approvazione. Le build ordinarie usano il
componente di manutenzione firmabile e non includono questa pipe.

## Interruzione e ripristino

Per una nuova prova usare una revisione libera con
`Build-RepairDisc.ps1 -Revision N -Interruption`. Aggiungere `-PowerLoss`
solo quando è prevista la perdita della sessione della VM di laboratorio.
Conservare il valore di Session e l’hash Iso del manifest locale.
Montare il DVD come per il collaudo ordinario. La chiave di sola
osservazione è `KernAid.Lab.v1.Interrupt`. Seguire
`Read-InterruptionResult.ps1 -Session <sessione>`.

1. Verificare l’assenza del servizio e il piano sul DVD. Ogni avvio
   richiede una nuova approvazione locale. Il processo di manutenzione
   termina in sei punti distinti. I codici 22, 12, 13 e 14 indicano il
   recupero della copia originale e i tre ripristini da controllare.
   Il codice 60 richiede di attendere l’uscita autonoma del servizio.
2. Nella variante con spegnimento, il codice 69 richiede la verifica
   del piano separato mai eseguito. Annotare l’impronta dell’evento a
   schermo. Solo con il servizio rimosso, console libera, due checkpoint,
   rete scollegata, DVD verificati e `INTERRUPTED|70|16383`, esaminare
   `Invoke-LabPowerTrial.ps1 -Action Cycle -Revision N -Session <sessione> -ExpectedIso <hash> -WhatIf`.
   Eseguire una volta senza `-WhatIf` se tutto coincide. Il comando toglie
   alimentazione alla sola VM e la riaccende. `Resume` può completare
   l’avvio di una VM spenta con intento registrato e senza avvio già richiesto.
3. Riaprire lo stesso DVD a Windows avviato. Al codice 71 verificare
   le impronte del piano e dell’evento prima di confermare la copia del
   sigillo. In caso di discordanza conservare i registri e i supporti.
   Gli strumenti sotto `recovery` e `Stage-PowerRecovery.ps1` sono
   circoscritti all’incidente storico della sola prova 11.
4. Usare `Record-InterruptionResult.ps1 -Revision N -Session <sessione> -ExpectedIso <hash>`.
   Solo `FINISHED|0|65535` conferma tutte le verifiche del guest. Per
   lo spegnimento servono anche le ricevute Hyper-V. Distinguere le prove
   che hanno richiesto recupero aggiuntivo. Chiudere la finestra, espellere
   il DVD di prova e controllare il lettore vuoto.

## Prova del supporto combinato

Il riferimento corrente è [Rescue RC8 B3 con Windows P91](../../docs/RESCUE_AI_RC8.md).
Le prove del [launcher P91](../../docs/KERNAID_USB_P91.md) e le riparazioni
offline da Rescue usano procedure distinte.

La prova del disco combinato richiede una copia VHD fissa interamente
allocata, con il prefisso confrontato byte per byte con l'immagine.
Conservare il master altrove. Il collegamento può aggiungere autorizzazioni
di Hyper-V alla cartella contenente il VHD. Mettere il solo VHD in una
nuova directory `Roadmap\USB-Trials\<nome-prova>` del laboratorio.

Chiudere il controller con Stop e controllare lo stato. Conservare SHA-256
del VHD intero, distinto da quello del disco raw. Verificare
`Stage-UsbTrial.ps1 -Mode Attach -Path <vhd> -ExpectedVhd <hash> -WhatIf`.
Solo dopo il controllo ripetere senza WhatIf. Per tutta la prova usare
lo stesso percorso e digest con le modalità Status, Frame e Detach.
Chiudere applicazioni e cartelle del supporto prima del distacco.
Verificare il ritorno allo stato iniziale con LabHost. I registri di
intenzione e chiusura restano accanto al VHD. L'hash dopo il collaudo
può cambiare per le normali scritture di Windows. Ricontrollare i file
e ripetere il boot su copia dopo il passaggio in Windows.

## Supporti e controllo della revisione

Prima di preparare una prova confrontare i supporti, le impronte e i
contatori con [LabHost.ps1](LabHost.ps1) e il verificatore della stessa
revisione. Il controller usa `KernAid-Control-02.iso` e la build di prova
`KernAid-PRIVATE-03-P91.iso`. Verificare sempre lo stato reale della VM.
Il terzo lettore resta vuoto durante la suite ordinaria.

Per una nuova versione del controllo usare `Build-Controller.ps1 -Revision N`
con un numero libero da 1 a 99. Compila in D, esegue prove isolate e crea
solo il DVD di controllo con AvviaLab. Non monta il supporto. Per cambiare
build preparare un nuovo DVD di test privato. Verificare anche la
compatibilità del formato del rapporto e del contenuto dei due DVD.
`Stage-TestDisc.ps1 -Revision N -ExpectedIso <SHA256>` verifica il nuovo
supporto, salva piano e copia dello script di controllo, aggiorna la lista
ammessa in `D:\ailab\Scripts\KernAid\Get-KernAidLabStatus.ps1` e cambia
solo il secondo lettore. Confrontare gli hash restituiti con quelli della
compilazione. Aggiornare in LabHost i riferimenti al DVD, allo script e ai
due eseguibili. Verificare nuovamente Status e Probe.
Il DVD privato contiene il profilo di test e deve restare nel laboratorio.
Tenere entrambi i DVD fuori dai pacchetti di produzione.

## Ripristino della configurazione del laboratorio

Per annullare una preparazione usare il piano `stage-plan.json` della
revisione interessata, nell’ordine inverso delle modifiche. Prima di ogni
passo verificare che lo stato corrente e gli hash coincidano con il piano.
Conservare il registro delle verifiche. In caso di discordanza fermarsi.

Per annullare P15 partire da `P15\stage-plan.json` e verificare P14.
Per annullare P14 usare `P14\stage-plan.json`. Prima di tornare
alla configurazione precedente della P11 verificare anche la modifica
in `Offline-Guard-01\plan.json` per la lettura di Heartbeat a VM spenta.
Per i cambi precedenti rispettare l'ordine inverso dei piani
`P11\stage-plan.json`, `P10\stage-plan.json`, `P9\stage-plan.json`, `P8\stage-plan.json`, `P7\stage-plan.json`,
`P6\stage-plan.json`, `P5\stage-plan.json` e `P4\stage-plan.json`.
Verificare ogni volta che il lettore 2 e lo script corrispondano al piano,
ripristinare il DVD precedente e poi il controllo precedente dal backup
verificato. Aggiornare gli hash di LabHost insieme al DVD. Se lo stato è
diverso da quello registrato, fermarsi e conservarlo per la verifica.

Per annullare il montaggio iniziale seguire `Control-02\stage-plan.json`. A sessione
terminata e canale libero, rimuovere soltanto il DVD di controllo previsto
dal lettore 1. Ripristinare `Control-02\Get-KernAidLabStatus.before.ps1`
solo se le impronte del backup e dello script attuale corrispondono al piano.
Verificare lettore 1 vuoto, P2 nel lettore 2, checkpoint intatti e rete
scollegata con lo script ripristinato. LabHost richiede entrambi i DVD.
