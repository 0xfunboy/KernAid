# Verifica dei file protetti su KernAid-LAB

La procedura è limitata al guest Windows 11 Enterprise Evaluation x64 del
laboratorio. Il tecnico dispone di una sessione PowerShell Direct già
autenticata, del blocco esclusivo del laboratorio e del controllo Hyper-V
per il ripristino. La VM resta scollegata dalla rete. Il controller richiede
PowerShell 7.2 o successivo e Windows PowerShell 5.1 nel guest.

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
Il timeout non termina il processo di manutenzione di Windows.

## Prerequisiti delle prove di riparazione

1. Partire da una copia integrale VHDX verificata con un avvio reale e una
   prova di ritorno al checkpoint. Conservare separatamente il supporto di
   partenza. Usare un checkpoint creato a macchina spenta. La VM deve
   lavorare su un AVHDX figlio diretto e nello stesso percorso protetto
   del VHDX sotto `D:\ailab\KernAid-RC11-Lab` o `KernAid-RC12-Lab`.
   Confermare la catena, il firmware, il TPM, il MAC, l’identità del volume
   e la disponibilità di ripristino prima di preparare un guasto.
2. Il responsabile della prova registra un JSON UTF-8 sotto
   `D:\ailab\KernAid-RC12-Lab\Prove` con `Schema` pari a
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

Per l’archivio componenti creare un nuovo caso e indicare la lettera del
DVD nel guest senza i due punti. Ad esempio, con unità E,

```powershell
$run.CaseId = [guid]::NewGuid()
$run.Dvd = 'E'
& $runner @run -Action Chat -Request "Ripara l'archivio componenti di Windows con DISM." -GemRouter
```

La selezione usa `WorkOrder` e `BenchPolicy` dell’app in un processo
separato senza elevazione. Le richieste ambigue, miste e di sola diagnosi
sono escluse. Questa prova utilizza il testo della chat e il motore
dell’app. L’interfaccia WPF ordinaria espone soltanto le verifiche di
integrità e il percorso di backup.

Con `-GemRouter` il processo host invia la richiesta sintetica convalidata e
un solo dato aggregato misurato nel guest. Il profilo privato P91 resta
sull’host e viene letto dal solo processo di consulenza. Nessun testo del
modello è inoltrato al processo privilegiato. Il modello può ordinare al
massimo due controlli di validazione di un menu chiuso. L’esito del
consulto viene registrato separatamente dal consenso e dalla verifica.
Senza l’opzione il percorso rimane interamente locale. Le azioni tecniche
`Scannow` e `RestoreHealth` usano gli stessi vincoli senza la chat.

## Transazione, riavvio e recupero

Ogni pratica ha un’autorizzazione monouso firmata da una chiave effimera.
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
  L’operatore del laboratorio verifica la catena, ripristina il checkpoint
  originale a macchina spenta con le proprie guardie Hyper-V e controlla
  un nuovo avvio e i contenuti. Il runner non gestisce i dischi Hyper-V.
  Un cambiamento estraneo, ambiguo o successivo va preservato per l’esame.

## Test locali

`Test-Integrity.ps1` compila e prova i vincoli di selezione, i messaggi
localizzati, il contratto del modello e le firme dei piani su dati sintetici.
Non esegue SFC, DISM, connessioni Hyper-V o richieste di rete. La prova
della GUI è nella suite `OfflineWindowTests` e in `IsolatedTests`.
