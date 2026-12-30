# Verifica dei file protetti su KernAid-LAB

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
