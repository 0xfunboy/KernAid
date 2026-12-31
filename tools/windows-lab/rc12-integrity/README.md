# Verifica dei file protetti su KernAid-LAB

## Prova grafica P97 in Full Auto

Questa procedura riguarda il singolo eseguibile Windows P97 su **KernAid-LAB**.
Verifica la richiesta in chat, il consulto GemRouter, il passaggio a
Manutenzione, il controllo dell'immagine e la verifica al riavvio. Il
ripristino integrale in WinRE richiede una prova separata. Il protocollo
descrive i risultati attesi. Per dichiarare un esito servono le prove della
specifica build.

Il [verbale RC16](../../../docs/RESCUE_AI_RC16.md) distingue la prova
Windows K1 dalla versione finale K2 del supporto. Per ricontrollare le
osservazioni esportate dopo la prova di WinRE esegui il comando seguente
dalla radice del repository con Python 3.11 o successivo.

```powershell
python -B tools/windows-lab/rc12-integrity/validate_recovery.py D:\ailab\KernAid-RC16\Prove --run K1 --launcher-sha256 685e705c978092bc1347a77edce202805e859411c89d78d3a41ddb81c97b4357
```

Il controllo confronta le osservazioni, la sequenza temporale, i file di
riferimento e le impronte delle tre immagini. Non autentica da solo le
ricevute. Verifica prima firme e impronte delle app e confronta le schermate
di WinRE con il computer, l'ora e i volumi previsti.

### Preparazione del banco RC16

* Acquisire il blocco esclusivo della VM. Verificare identità, catena dei
  dischi, checkpoint a macchina spenta, possibilità di ritorno e spazio.
  Usare un ramo sacrificabile e conservare il disco di partenza. Il nome
  Windows atteso è `KERNAID-RC10`. Il banco richiede la console locale del
  guest con AiAgent. Evitare RDP e il desktop dell'host.
* Preparare Windows 11 Enterprise Evaluation x64 italiano 26300.9457 su
  `C` da 100 GiB, senza riavvio pendente. Registrare le impronte delle
  risorse sane e verificare sul ramo guasto le due assenze previste,
  `System32\it-IT\charmap.exe.mui` e la risorsa italiana
  `cleanmgr.exe.mui` in WinSxS. Verificare il DVD Microsoft UDF in `D`,
  compreso `sources\install.wim` all'indice 1.
* Verificare `G` su LUN 4, disco dedicato GPT con volume NTFS
  `KERNAIDIMAGE` vuoto, cifrato completamente con BitLocker, protetto e
  sbloccato. Tenere separata la chiave di recupero. Applicare i
  [requisiti di spazio e recupero](../../../apps/portable-windows/README.md).
  In `H` su LUN 5 usare la copia virtuale da 1 GiB della partizione
  FAT `KERNAID` con il launcher privato. Le lettere e i LUN sono vincoli
  del banco. Su un altro PC il prodotto richiede le lettere effettive.
* In PowerShell 7.2 o successivo x64, [Build-P97.ps1](Build-P97.ps1)
  con `-Mode Check` verifica il launcher pubblico P97 e lo ZIP in
  `D:\ailab\TestData\KernAid\Windows`, controlla i componenti ClamAV e
  ricompila la coppia in `D:\ailab\TestData\KernAid\Laboratorio\tmp`.
  Dopo il controllo rimuove la propria compilazione temporanea riuscita.
  I launcher pubblicati si trovano in `D:\ailab\KernAid\Windows`.
  La procedura storica `-Mode Sign` dipende ancora dalla base P96 e dal
  banco RC16 dismesso. Non sovrascrive i file pubblicati.
  Verificare editore, versione `0.3.0.97`, marca temporale e SHA-256
  di launcher, chat e Manutenzione. Ricavare i due identificativi disco
  dal guest prima del lancio, indipendentemente dalle ricevute.
* Compilare insieme [P96UiTrial.cs](P96UiTrial.cs),
  [PortableChatTrial.cs](PortableChatTrial.cs) e
  [PortableRepairTrial.cs](PortableRepairTrial.cs) con il compilatore
  x64 di .NET Framework 4.8 e i riferimenti UI Automation indicati
  nell'intestazione. Usare `/target:winexe /platform:x64 /langversion:5`,
  `/codepage:65001 /define:PORTABLE_REPAIR_TRIAL` e
  `/main:KernAid.Lab.P96UiTrial`. Collocare `PortableRepairTrial.exe`
  in una nuova cartella protetta del guest
  `C:\ProgramData\KernAid-P97-Repair-NONCE`. Solo Administrators e SYSTEM
  possono scriverci. Il nonce è un GUID nel formato `N`, 32 cifre
  esadecimali minuscole. Tenere osservatore e chiavi fuori dalla chiavetta.

### Prima sessione

Collegare l'unica interfaccia del guest per il consulto. Garantire la
disconnessione anche in caso di errore o scadenza. Avviare
`H:\KernAid.exe` come AiAgent senza elevazione. Avviare separatamente
l'osservatore con privilegi elevati nella stessa sessione interattiva.
La sintassi seguente si applica al solo osservatore nel guest. Passare
tre SHA-256 e i due ID di 32 cifre esadecimali nell'ordine indicato.

```text
PortableRepairTrial.exe NONCE LAUNCHER_SHA APP_SHA BROKER_SHA H_ID G_ID portable auto
```

1. L'osservatore verifica
   **Full Auto** e GemRouter, poi invia dalla chat «Ripara Windows con DISM
   e SFC, con backup e rollback.» e registra `Request` e `Consulted` con
   nonce e PID coerenti, risposta convalidata `IntegrityAdviceVerified`
   e campo di scrittura bloccato. Senza risposta convalidata la prova con
   GemRouter resta incompleta.
2. Appena compare `Consulted.json`, scollegare la scheda da Hyper-V.
   Ricontrollare l'isolamento sia sull'host sia nel guest. Solo allora,
   entro 90 secondi da `Consulted`, creare `Offline.ok` nella cartella
   protetta con il solo nonce in ASCII, senza BOM o fine riga. Confermare
   l'elevazione Windows del componente firmato solo nel guest scollegato.
   Il segnale registra la disconnessione. **Mai creare `Approve.ok` in
   Full Auto.** La chat avvia il passaggio al componente firmato. Non
   eseguire Manutenzione direttamente.
3. Verificare il processo figlio della chat e `Broker.automatic_handoff`.
   L'osservatore inserisce `G` e `D` come dati mancanti e usa **Avvia con
   backup**. Controlla il piano combinato, i due danni, il WIM, la
   destinazione e l'assenza del pulsante di approvazione manuale.
   `Plan.automatic` e `Submitted.plan_observed` documentano la modalità
   e il piano osservato. L'autorizzazione monouso passa solo fra i due
   componenti firmati. Per l'esito attendere la fine dell'intervento.
4. Richiedere `Receipt` e `Done` con 89505, DISM prima di SFC e i due
   controlli immediati favorevoli. Verificare separatamente le impronte
   dei file rispetto alle risorse sane. Attendere `PortableClosed` e la
   rimozione della sessione temporanea. In caso di errore conservare
   `Failure.json`, se presente, il giornale e l'immagine. Verificare
   l'attività di Windows prima di spegnere o ripetere la prova.

### Verifica dopo un nuovo avvio

Arrestare ordinatamente Windows e riaccenderlo senza rete. Controllare
l'ora di avvio e le impronte delle risorse. Sbloccare il medesimo disco,
rilanciare l'app senza elevazione e avviare l'osservatore come sopra.
Conservare nonce, cartella e cinque riferimenti della prima sessione.

```text
PortableRepairTrial.exe NONCE LAUNCHER_SHA APP_SHA BROKER_SHA H_ID G_ID portable auto verify
```

L'osservatore mantiene **Full Auto** e invia `Controlla SFC e DISM.`
Il pulsante ordinario di Manutenzione apre la verifica locale. La ripresa
rilegge l'immagine e controlla Windows senza rieseguire la riparazione.
Richiedere `VerifyReceipt` con 89506, `VerifyDone` nella chat e
`VerifyPortableClosed` con rimozione della seconda sessione. In caso
di esito incerto esaminare `VerifyFailure.json` e lo stato del guest.

Esportare le ricevute in `D:\ailab\KernAid-RC16-Lab\Prove\UI-NONCE`.
Dalla radice del progetto sull'host verificare i riferimenti indipendenti.

```powershell
& .\tools\windows-lab\rc12-integrity\Test-P96Receipts.ps1 -Trial $nonce -Portable -FullAuto `
    -LauncherSha256 $launcher -AppSha256 $app -BrokerSha256 $broker -HId $hId -GId $gId
```

In alternativa ai cinque parametri usare `-ExpectedBundleSha256` con
lo SHA-256 della stringa UTF-8 dei cinque valori in minuscolo, nello
stesso ordine, separati da `|`. Il controllo Full Auto richiede una delle
due fonti. Le ricevute sono registrazioni locali prive di firma. I codici
89505 e 89506 provengono da Manutenzione. `GemRouterMs` include anche
il lavoro locale fra `Request` e `Consulted`.

Verificare il sintomo a parte. Per il ripristino seguire la
[guida WinRE](../../../docs/windows-integrity-images.md) sul ramo isolato.
Proteggere il backup originale, confrontare le impronte dei VHDX prima
e dopo e confermare con un avvio reale il ritorno alle due assenze
precedenti. Il solo ritorno al checkpoint Hyper-V lascia aperta la
verifica di WinRE.

## Prova grafica P96

`Build-P96.ps1 -Mode Check` compila e controlla la coppia locale. La modalità
`Sign` crea nuovi artefatti firmati, distinti per uso privato e senza credenziali.
Il laboratorio conserva le firme, le impronte e i segreti fuori dal repository.
Le prove hanno effetto solo nel guest sacrificabile. Prima del test verificare
il checkpoint, il disco di avvio, la sorgente Microsoft, il disco di backup,
la chiave di recupero separata e le due risorse mancanti. Mantenere il blocco
esclusivo Hyper-V durante ogni passaggio di controllo.

1. Compilare i runner indicati nelle intestazioni con il compilatore x64 di .NET Framework.
   `P96UiTrial.cs` prova la coppia originale. `PortableChatTrial.cs` verifica il
   launcher, la sessione temporanea e la chat senza aprire Manutenzione.
   `PortableRepairTrial.cs` riusa entrambi per il ciclo completo dal launcher.
   I valori di nonce, hash e identificatori dischi provengono dal controllo locale.
   Il runner richiede una cartella nuova con ACL protette e si rifiuta di
   funzionare su un layout diverso. Non includere i runner nella chiavetta.
2. Nella sessione AiAgent del guest avviare la chat senza elevazione. Usare
   un osservatore UI Automation distinto. Collegare la rete per il consulto,
   disconnetterla anche in caso di errore o timeout. Conservare `Request` e
   `Consulted` e verificare nonce, PID, risposta valida e piano combinato.
   Solo dopo la conferma dell'isolamento sia lato host sia lato guest, creare
   il segnale monouso `Offline.ok`. L'elevazione avviene attraverso Windows.
3. Rileggere `Plan` e il contesto della VM. Confermare solo il piano esatto
   che include entrambi i danni, il WIM atteso e il backup verificato. Il
   segnale `Approve.ok` contiene nonce e digest del piano. Le ricevute restano
   indipendenti dall'autorizzazione. `Submitted` indica solo l'invio.
4. Verificare che `Receipt` e `Done` attestino 89505, entrambi i comandi
   nell'ordine stabilito e i due controlli immediati. Verificare le impronte
   dei file rispetto alle risorse sane. Per il singolo EXE attendere anche
   `PortableClosed` e la rimozione della sessione temporanea.
5. Dopo un arresto regolare, avviare di nuovo Windows scollegato. Verificare
   l'ora di avvio e i file, sbloccare il solo disco di prova, aprire di nuovo
   l'app e usare il runner con `verify`. Conservare lo stesso nonce. Richiedere
   `VerifyReceipt` con 89506, `VerifyDone` e per il singolo EXE
   `VerifyPortableClosed`. Un'interruzione o un errore richiedono l'esame
   dello stato corrente prima di un altro tentativo.
6. La prova di ripristino è separata. Confrontare le impronte dei tre VHDX
   prima e dopo, proteggere la sorgente con un disco differenziale e seguire
   la [guida WinRE](../../../docs/windows-integrity-images.md) sul ramo
   sacrificabile. Verificare l'avvio e il ritorno alle due assenze iniziali.
   Un ritorno al checkpoint Hyper-V non vale come prova di WinRE.

Per verificare le ricevute esportate nel banco RC15 esegui
`Test-P96Receipts.ps1 -Trial $nonce`. Per il singolo EXE aggiungi `-Portable`
e confronta le impronte del pacchetto con il manifesto di compilazione e
gli ID dei dischi con quelli rilevati prima del lancio.

```powershell
& .\tools\windows-lab\rc12-integrity\Test-P96Receipts.ps1 -Trial $nonce -Portable `
    -LauncherSha256 $launcher -AppSha256 $app -BrokerSha256 $broker -HId $hId -GId $gId
```

In alternativa passa `-ExpectedBundleSha256` calcolato in modo indipendente.
Con il solo `-Portable`, `SessionConsistencyOnly` attesta solo la coerenza
fra le due sessioni. Le ricevute da sole non autenticano l’origine.

I valori 89505 e 89506 sono i codici di uscita di Manutenzione. La GUI
mostra il messaggio di riavvio e, nella seconda sessione, il risultato
delle due verifiche. `GemRouterMs` misura l’intervallo da `Request` a
`Consulted` e include il lavoro locale. Verifica a parte le impronte e
la prova funzionale del sintomo.

## Piano portatile P95

`Build-P95.ps1 -Mode Check` prepara il candidato locale senza firma. La modalità
`Sign` è riservata al profilo privato. Le operazioni disponibili da chiavetta
sono descritte nella [guida a SFC e DISM](../../../docs/windows-integrity-images.md).

`Invoke-P95UsbTrial.ps1` è una prova separata del motore di manutenzione firmato
nella sola KernAid-LAB. Usa PowerShell Direct e le stesse operazioni .NET della
finestra di manutenzione. La prova non avvia la finestra, non invia la richiesta
a GemRouter e non esegue comandi scelti dal modello. Richiede il ramo di prova
del checkpoint 06, il DVD di valutazione italiano, un secondo disco di prova
dedicato su LUN 4, già cifrato, e le ricevute private locali del banco.

- `-Action Inspect` legge le quattro impronte nell'installazione di prova.
- `-Action Repair` richiede entrambi i guasti, controlla il piano e avvia una
  sola volta backup, verifica e manutenzione. Ogni altro stato interrompe la prova.
- Dopo un arresto regolare e un nuovo avvio, `-Action Resume` sblocca il solo
  supporto del laboratorio e richiama la verifica dell'immagine e del sistema.
- Dopo il controllo post-avvio, `-Action RecoverFiles` monta in sola lettura
  il VHDX del sistema, controlla che contenga ancora i due guasti, recupera le
  due risorse integre in una cartella nuova del guest e ne verifica le impronte.
  Confronta lo SHA-256 dell'immagine prima del montaggio e dopo lo smontaggio.

Il runner lascia la creazione dei dischi e la gestione dei checkpoint al banco.
Il recupero di file è distinto dal ripristino integrale in WinRE. Prima di
ripetere la prova bisogna allestire un nuovo ramo isolato, verificare gli
identificativi dei volumi e aggiornare le impronte se la firma è cambiata.

## Controller separato P94

La procedura è limitata al guest Windows 11 Enterprise Evaluation x64 del
laboratorio. Il tecnico dispone di una sessione PowerShell Direct già
autenticata, del blocco esclusivo del laboratorio e del controllo Hyper-V
per il ripristino. La VM resta scollegata dalla rete. Il controller richiede
PowerShell 7.2 o successivo e Windows PowerShell 5.1 nel guest.

## Edizioni e preparazione

La coppia ordinaria P94 conserva solo la diagnosi e il percorso di backup
per SFC e DISM. L’edizione privata richiede una sessione firmata avviata
dal controller del laboratorio. Avviando il singolo eseguibile o la chat
ordinaria senza controller si ottiene il motivo del blocco.

Dalla radice del progetto, su PowerShell 7 x64, `Build-P94.ps1 -Mode Check`
verifica il pacchetto precedente, i componenti ClamAV e la compilazione
ordinaria in una cartella temporanea protetta. La modalità esplicita
`-Mode Sign` prepara una nuova uscita sotto `D:\ailab\KernAid-Windows-P94`
e firma le due coppie distinte e i due launcher. Richiede il profilo di
firma già predisposto, il riferimento P93 e la cartella di laboratorio
RC13. Non rieseguire la modalità di firma sopra una build parziale.
Il controller conserva la chiave di attestazione sotto DPAPI dell’utente
nella directory protetta `KernAid-RC13-Lab\Controller`. Solo il modulo
pubblico entra nei due componenti privati. Il riferimento di verifica
in `Controlled\KernAid-Windows-P94\Senza-chiave` appartiene alla sola
build privata. Distribuire come edizione ordinaria esclusivamente il
pacchetto senza chiave della directory di uscita principale.

## Controlli senza riparazioni

```powershell
$runner = '.\tools\windows-lab\rc12-integrity\Invoke-Integrity.ps1'
& $runner -Session $guest -Action VerifyOnly -CaseId ([guid]::NewGuid())
& $runner -Session $guest -Action ScanHealth -CaseId ([guid]::NewGuid())
```

Le verifiche usano [SFC](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sfc)
con `/verifyonly` e [DISM](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/repair-a-windows-image?view=windows-11)
con `/English /Online /Cleanup-Image /ScanHealth /NoRestart`. Windows può
scrivere registri e aggiornare lo stato diagnostico. Un esito sconosciuto,
parziale, contraddittorio o non riconosciuto impedisce la riparazione.
Conservare il riepilogo, il codice d’uscita e l’impronta dell’output.
Il timeout lascia il processo di manutenzione a Windows.
`Invoke-Integrity.ps1` resta il banco di prova RC12, compilato al momento.
Le sue prove non attestano l’esecuzione della coppia firmata P94.

## Prerequisiti delle prove di riparazione

1. Partire da una copia integrale VHDX verificata con un avvio reale e una
   prova di ritorno al checkpoint. Conservare separatamente il supporto di
   partenza. Usare un checkpoint creato a macchina spenta. La VM deve
   lavorare su un AVHDX figlio diretto e nello stesso percorso protetto
   del VHDX sotto `D:\ailab\KernAid-RC11-Lab`, `KernAid-RC12-Lab` o `KernAid-RC13-Lab`.
   Confermare la catena, il firmware, il TPM, il MAC, l’identità del volume
   e la disponibilità di ripristino prima di preparare un guasto.
2. Il responsabile della prova registra un JSON UTF-8 sotto
   `D:\ailab\KernAid-RC12-Lab\Prove` o `D:\ailab\KernAid-RC13-Lab\Prove` con `Schema` pari a
   `KernAid.Integrity.Boot.v1`, `VMId`, `CheckpointId`, `ParentVhdx`,
   `ParentSha256` e i booleani `BootVerified` e
   `InteractiveRecoveryVerified`. Devono documentare prove già eseguite.
   Il controller ricontrolla la struttura, la macchina e il digest del
   genitore prima di emettere il piano. L’attestazione di avvio è del
   responsabile della prova. La rilettura di un backup, una copia di file,
   il solo `RestoreDrill` o un checkpoint isolato sono insufficienti.
3. Per DISM montare l’ISO Microsoft indicata nel controller. È accettato
   soltanto il WIM italiano Enterprise Evaluation 26300.9457 all’indice 1.
   Il controller verifica l’ISO e il guest verifica l’impronta del WIM
   sul DVD UDF. `/Online` indica il Windows in esecuzione nella VM.
   `/LimitAccess` vincola il recupero a sorgenti locali. Non è un percorso
   per un Windows spento o per un’immagine montata su Linux.

## Ingresso dalla richiesta del tecnico

```powershell
$runner = '.\tools\windows-lab\rc12-integrity\Invoke-P94.ps1'
$run = @{
    Session = $guest
    CaseId = [guid]::NewGuid()
    CheckpointId = $cp.Id
    ParentVhdx = $full
    ParentSha256 = $hash
    BootEvidence = $json
}
& $runner @run -Action Chat -Request "Ripara i file di sistema con SFC." -GemRouter
```

Dopo la verifica al riavvio del primo caso, per l’archivio componenti creare
un nuovo caso. Specificare la lettera del DVD nel guest senza i due punti.

```powershell
$caseSFC = $run.CaseId
$run.CaseId = [guid]::NewGuid()
$caseDISM = $run.CaseId
$run.Dvd = 'E'
& $runner @run -Action Chat -Request "Ripara l'archivio componenti di Windows con DISM." -GemRouter
```

Il controller avvia `KernAid.exe` dalla cartella privata verificata
senza elevazione e senza mostrare finestre. La richiesta passa nel campo
`Prompt`, in `Submit` e in `Begin` prima della selezione di `WorkOrder`.
Per inserire il testo a mano sulla console dedicata si può scegliere
`-Interactive` al posto di `-Request`. Non usare l’opzione durante i
collaudi senza desktop. Una richiesta ambigua o mista, la modalità
assistita, una conferma richiesta o una sessione scaduta bloccano
l’operazione. La coppia firmata resta bloccata in lettura. Il guest
riceve i byte del manutentore firmato e verifica l’impronta trasferita.

Con `-GemRouter` il processo host invia la richiesta sintetica convalidata e
un solo dato aggregato misurato nel guest. Il profilo privato P94 resta
sull’host e viene letto dal solo processo della chat. Nessun testo del
modello è inoltrato al processo privilegiato. Il modello può ordinare al
massimo due controlli di validazione di un menu chiuso. L’esito del
consulto viene registrato separatamente dal consenso e dalla verifica.
Senza l’opzione il percorso rimane interamente locale. Il controller P94
accetta solo `Chat` e `Resume`. Le ricevute restano nel percorso protetto
`D:\ailab\KernAid-RC13-Lab\Prove\P94`.

## Transazione, riavvio e recupero

Ogni pratica ha un’autorizzazione monouso firmata dal controller della build privata.
È legata al checkpoint, alla copia, alla richiesta e all’operazione.
Con il blocco esclusivo il guest ricontrolla lo stato prima di agire.
Solo il danno confermato apre la transazione. Piano, impronte, giornale
pendente ed esiti sono protetti localmente da ACL e DPAPI. Nessun comando
generico, eliminazione o riavvio automatico.

- `NoChange` indica che la verifica locale non ha confermato un danno
  riparabile. Controllare il campo `Before`.
- `AwaitingColdBoot` o `RestartRequired` richiedono un avvio successivo
  controllato. Riaprire PowerShell Direct, usare `$run.Session = $guest`
  con la nuova sessione ed eseguire `& $runner @run -Action Resume` sul
  caso originale. Conservare la lettera DVD per DISM. La ripresa esegue
  soltanto verifiche. La procedura richiede il cambio dell’avvio rilevato
  tramite WMI e conserva il vincolo al piano. Solo `Verified` registra
  l’esito positivo del controllo successivo.
- Con `RecoveryRequired`, `Interrupted`, perdita della sessione o ricevuta
  mancante, vietare nuovi interventi. Preservare lo stato del differenziale
  e le prove. Se Windows è ancora attivo attendere la fine del servizio.
  Ispezionare ogni stato ambiguo o estraneo prima di autorizzare il recupero.

## Ripristino del ramo di prova

Spegnere ordinatamente la VM prima della prova. Il ritorno riguarda
tutto il ramo. Elencare le pratiche verificate in quel ramo, una o due.
La VM deve restare scollegata, anche nella configurazione del checkpoint.

```powershell
$restore = '.\tools\windows-lab\rc12-integrity\Restore-P94.ps1'
$branch = @{
    CheckpointId = $cp.Id
    ParentVhdx = $full
    ParentSha256 = $hash
    BootEvidence = $json
    CaseId = @($caseSFC, $caseDISM)
}
& $restore @branch -Purpose RollbackTrial
```

Per una singola pratica usare solo il relativo identificativo. Specificare
entrambi i file in `BootEvidence` se le prove differiscono. `RollbackTrial`
richiede `Verified` e ricevute della chat per tutte le operazioni.
`Recovery` richiede almeno un esito esplicito di recupero. Una ricevuta
mancante blocca entrambi i percorsi. Occorrono spazio sufficiente per una
copia integrale del differenziale corrente e altri 2 GiB liberi.
Il controller conserva il differenziale, ricontrolla digest e catena,
scrive una transazione pendente, ripristina il checkpoint e verifica
il nuovo ramo a VM spenta. Conservare anche il genitore originale.
`RestoredOffline` richiede ancora la verifica dell’avvio e dello stato
effettivo dei file della copia ripristinata.

### Prova locale senza duplicare il differenziale

A VM già spenta, se entrambe le pratiche sono verificate, si può
scegliere esplicitamente di conservare il ramo con un altro checkpoint
sullo stesso disco. Occorrono comunque almeno 2 GiB liberi prima di
crearlo. Eseguire una sola modalità di conservazione per lo stesso ramo.

```powershell
& $restore @branch -Purpose RollbackTrial -RetainSnapshot
```

Questo percorso verifica l’impronta dell’intero differenziale prima
del cambio di ramo. Conserva l’elenco degli ID preesistenti. All’atto
della creazione il nuovo checkpoint deve puntare al differenziale
originale e il figlio attivo deve discendere da esso. Dopo il ripristino
il figlio attivo deve essere nuovo e discendere direttamente dal VHDX
di base. Vengono ricontrollati anche la presenza del checkpoint
aggiunto, il suo ID, la sua catena e l’impronta del differenziale
conservato. Nessun checkpoint viene rimosso dal controller.

`ExternalBackup=false` identifica una prova locale di ripristino.
I due stati dipendono dallo stesso disco e dallo stesso genitore.
In presenza di transazione pendente o di errore, mantenere la VM
spenta, conservare l’intera catena e controllare le ricevute prima di
ogni altra operazione.

## Ripresa dopo la creazione del checkpoint

Se Hyper-V ha già creato il checkpoint di conservazione, un’interruzione può lasciare solo la ricevuta `-retain-intent.json`. Mantieni la VM spenta e controlla i riferimenti in Gestione Hyper-V. La ripresa richiede l’ID esatto del checkpoint appena creato. Deve essere l’unico checkpoint aggiunto, ancora padre diretto della macchina spenta. Non avviare il ramo provvisorio.

```powershell
& $restore @branch -Purpose RollbackTrial -RetainSnapshot -ResumeRetainedId $idVerificato
```

La ripresa rifiuta transazioni già avanzate, un disco provvisorio di dimensioni diverse dal differenziale iniziale da 4 MiB del banco, stati cambiati e ricevute discordanti. Ricontrolla le due catene e le impronte del disco padre e del differenziale conservato. Se è già presente `-pending.json`, ispeziona le catene a VM spenta e conserva i dischi. La ripresa non ripete il cambio di ramo. Solo una nuova verifica in Windows può chiudere il collaudo.

## Test locali

`Test-Integrity.ps1` compila e prova i vincoli di selezione, i messaggi
localizzati, il contratto del modello e le firme dei piani su dati sintetici.
Non esegue SFC, DISM, connessioni Hyper-V o richieste di rete. La prova
della GUI è nella suite `OfflineWindowTests` e in `IsolatedTests`.
`Test-P94Branch.ps1` controlla su file sintetici gli esiti di una o due
pratiche, il rifiuto di un ramo incompleto, la copia e il digest.
Controlla inoltre le identità dei checkpoint e la forma delle catene
prima e dopo il ripristino su metadati sintetici.
