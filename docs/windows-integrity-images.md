# Immagini prima della manutenzione Windows

## Verifiche nell’app

Nel candidato di manutenzione apri `KernAid.exe`, scrivi «Ripara i file
di sistema con SFC» e usa **Crea o verifica immagine USB · Controlla SFC
e DISM** in Assistita o Full Auto. Per le sole verifiche lascia vuota la
lettera del disco.

- **File protetti · SFC** avvia `/verifyonly` sul Windows in esecuzione.
- **Archivio componenti · DISM** avvia `/ScanHealth` sullo stesso sistema.

Controlla l’operazione e scegli **Avvia il controllo**. Windows può
aggiornare i registri e lo stato diagnostico. Il riepilogo distingue
danno rilevato, nessun danno rilevato, riavvio richiesto ed esito
inconclusivo. Un timeout lascia terminare il processo Windows. Evita di
avviarne un altro prima di averne controllato lo stato.

Il componente distribuito non abilita `/scannow` o `/RestoreHealth`.
La [procedura dedicata a KernAid-LAB](../tools/windows-lab/rc12-integrity/README.md)
ha vincoli separati per la copia integrale, il ripristino e l’avvio
verificati. Le prove del laboratorio non abilitano scritture sui PC dei
clienti.

## Immagine di sistema su USB

Il modulo [IntegrityBackup](../apps/portable-windows/maintenance/IntegrityBackup.cs)
prepara esclusivamente una copia di Windows e dei volumi critici usando
[Windows Backup](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wbadmin-start-backup).
La procedura è sperimentale. La creazione e il ripristino su hardware
fisico richiedono ancora una prova completa.

1. Preparare separatamente un disco USB dedicato, fisso, vuoto, GPT,
   con una sola partizione dati NTFS, BitLocker attivo, cifratura completa
   e volume sbloccato. Custodire la chiave di ripristino fuori dal PC e
   dal disco USB. KernAid non la chiede, non formatta e non inizializza il
   supporto. Non usare la chiavetta con cui si avvia KernAid.
2. Dalla schermata di integrità inserire la sola lettera del disco di
   destinazione e scegliere **Controlla destinazione**. Controllare
   nel piano lettera, numero disco, volume e impronta. Il disco deve essere
   distinto da quello di avvio e di sistema. La riserva minima comprende
   la capacità del disco di Windows più il maggiore fra il 10% e 8 GiB.
   La procedura rifiuta configurazioni ambigue, unità dati presenti,
   immagini precedenti e Windows privo del componente richiesto.
3. Approvare il piano solo dopo aver verificato i dati. È possibile
   annullare prima della creazione. Durante il backup lasciare collegati
   il disco e l'alimentazione. L'operazione può occupare diverse ore.
   Il servizio di Windows può continuare anche se il client si arresta.
4. Verificare l'esito. Il modulo controlla l'unica versione sul supporto
   con [get versions](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wbadmin-get-versions),
   cerca il volume Windows nel [catalogo](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wbadmin-get-items)
   e legge le immagini VHDX con SHA-256. Un catalogo ambiguo o illeggibile
   blocca la conferma. La riuscita della lettura non dimostra l'avvio.
5. Per rileggere una copia creata dalla P57 in poi tornare sullo stesso
   PC con lo stesso account.
   Selezionare **Verifica immagine esistente**. La lettera può
   cambiare. Il supporto, il volume di Windows e la ricevuta locale della
   versione devono corrispondere. Il controllo rilegge catalogo e VHDX.
   Di fronte a un errore conservare la copia e la ricevuta. Evitare di
   ricreare l'immagine o di inizializzare il disco.

La destinazione viene risolta tramite identità del disco e GUID del volume.
Il [controllo di cifratura](https://learn.microsoft.com/en-us/windows/win32/secprov/getconversionstatus-win32-encryptablevolume)
richiede anche la protezione attiva. Le sole lettere di unità o la
percentuale di cifratura non sono sufficienti. Il processo di manutenzione
apre l'eseguibile protetto di sistema, vincola l'impronta al piano e usa
argomenti fissi per includere il volume Windows e i volumi critici in una
copia VSS. Nessun programma, percorso o argomento del modello è ammesso.

Nella cartella locale protetta `KernAid Maintenance\SystemImages` la
registrazione `.pending` riserva la destinazione prima dell'avvio e resta
come prova anche a lavoro concluso. Il relativo documento `.readable`
registra separatamente la versione e le impronte delle immagini lette.
In caso di errore o interruzione, conservare i dati parziali, controllare
lo stato in Backup di Windows e non riprovare sulla stessa destinazione.
Il modulo non elimina copie e non sovrascrive un backup preesistente.

### Cosa resta da provare

Per qualificare una riparazione estesa occorre ancora ripristinare la
copia su una destinazione sacrificabile separata e verificarne l'avvio,
le risorse Windows e i dati. Il
[ripristino di sistema di Windows](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wbadmin-start-sysrecovery)
richiede l'ambiente di recupero. Nessuna voce del registro autorizza SFC,
DISM, il ripristino sul PC di origine o il riavvio del computer. Per le
prove di sostituzione di singoli file vedere [i limiti del protocollo NTFS](windows-file-protection.md).

## Laboratorio Hyper-V

La prova [IntegrityImage.ps1](../tools/windows-lab/IntegrityImage.ps1)
esercita un percorso diverso dal backup USB. Richiede KernAid-LAB già
accesa, rete scollegata, nessun comando o risposta KVP in corso, due
checkpoint originali e i dischi di controllo e collaudo già verificati.
Non eseguirla insieme a una prova di guasto. L'unico percorso ammesso
è la cartella privata di laboratorio su D. Una singola operazione
richiede una revisione del piano e un'impronta valida per 15 minuti.

```powershell
$script = '.\tools\windows-lab\IntegrityImage.ps1'
$run = [guid]::NewGuid().ToString('N')
$p = & $script -Action Backup -Run $run -WhatIf
$p | ConvertTo-Json -Depth 7
```

Dopo aver controllato lo spazio e il piano esatto, eseguire il backup.

```powershell
& $script -Action Backup -Run $run -Issued $p.Issued -Approval $p.Approval
& $script -Action Verify -Run $run
$d = & $script -Action RestoreDrill -Run $run -WhatIf
$d | ConvertTo-Json -Depth 7
```

Controllare il piano della prova di copia su una nuova destinazione.

```powershell
& $script -Action RestoreDrill -Run $run -Issued $d.Issued -Approval $d.Approval
& $script -Action VerifyDrill -Run $run
```

[Export-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/export-vm)
usa `CaptureDataConsistentState`, basato sui checkpoint di produzione.
Non ripiega su un'immagine incoerente in caso di errore. Il processo
verifica la configurazione esportata, la geometria dei dischi e le
dipendenze interne alla copia con [Test-VHD](https://learn.microsoft.com/en-us/powershell/module/hyper-v/test-vhd).
Calcola SHA-256 su tutti i file e protegge le registrazioni con DPAPI
per lo stesso utente locale. In caso di errore non riutilizzare l'ID
né cancellare automaticamente le immagini. Una seconda copia identica
su D verifica il trasferimento. Non prova il guasto del supporto fisico,
la registrazione della VM, il suo avvio o il recupero del TPM.
Il risultato mantiene `BootValidated`, `SeparatePhysicalMedia` e
`ServicingAllowed` su falso.

### Lettura indipendente del contenuto

Il controllo in sola lettura include la struttura delle sezioni e il punto
di ingresso dell'applicazione EFI x64, l'intestazione e i blocchi del
registro BCD, i limiti delle risorse e gli indici del catalogo WIM.
Controllare anche `SequenceMatched` e `BootIndex` nel risultato.
Restano da verificare la firma del boot manager, gli indirizzi delle
voci di avvio, la decompressione completa e il recupero del sistema
su un altro disco. Le prove sintetiche si eseguono in memoria con
`tools/windows-lab/Test-RecoveryContents.ps1`. I test non montano dischi.

La modalità `VerifyContents` è uno strumento interno di laboratorio.
Richiede i pacchetti NuGet di [DiscUtils](https://github.com/DiscUtils/DiscUtils)
0.16.13 (Streams, Core, Vhdx, Fat e Ntfs) nella directory
`D:\ailab\TestData\KernAid-0.2.0\Roadmap\RecoveryContents`, con i nomi
originali `discutils.<modulo>.0.16.13.nupkg`. Gli SHA-256 sono vincolati
in [RecoveryContents.ps1](../tools/windows-lab/RecoveryContents.ps1).
Queste dipendenze servono soltanto per ispezionare esportazioni Hyper-V
del banco. L'app portatile funziona senza di esse.

In una nuova sessione PowerShell 7, usare l'identificativo della stessa
esportazione già controllata con `VerifyDrill`.

```powershell
& .\tools\windows-lab\IntegrityImage.ps1 -Action VerifyContents -Run $run
```

Il controllo confronta il piano sigillato, i due checkpoint, il controller
e la catena dei dischi con la macchina di origine. I DVD di collaudo
possono essere cambiati nel frattempo. Verifica gli hash su ogni livello
riaperto in sola lettura. Non monta i dischi sul PC, non importa la VM e
non avvia alcun file delle copie. Verifica le intestazioni e confronta
dimensioni e impronte del gestore di avvio, del BCD e di Windows RE.
Un volume con marcatore BitLocker rimane chiuso. In questo caso il risultato
riporta `SystemFilesRead=false`. La leggibilità di queste risorse non dimostra
il ripristino di Windows o la validità dei file protetti del volume cifrato.
