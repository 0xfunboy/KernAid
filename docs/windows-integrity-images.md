# SFC e DISM dalla chiavetta con immagine di sistema

**Usa questa procedura se Windows x64 si avvia.** Avvia `KernAid.exe` dalla
chiavetta sul PC da riparare. SFC e DISM lavorano sul Windows in esecuzione.
Se Windows non parte, passa alla [procedura di recupero](#ripristino-in-winre)
solo se hai già un’immagine di quel PC. La sessione Linux della chiavetta
e il ripristino di un Windows offline seguono percorsi separati.

> **P97 · versione candidata.** Prima di usarla sui dati di un cliente, collauda
> creazione, ripristino e avvio su un disco di prova separato. La verifica
> del catalogo e dei file dimostra che la copia è leggibile. Per sapere
> se Windows riparte serve la prova di ripristino.

## Scegli il lavoro

| Obiettivo | Cosa fare |
| --- | --- |
| Controllare soltanto | In **Integrità e backup di Windows** lascia vuota la lettera del disco, scegli **File protetti · SFC** oppure **Archivio componenti · DISM** e premi **Avvia il controllo**. |
| Riparare i file protetti | Scrivi «Ripara i file di sistema con SFC» oppure scegli **Ripara con SFC**. |
| Riparare l’archivio componenti | Scrivi «Ripara con DISM» oppure scegli **Ripara con DISM**. |
| Verificare e riparare entrambi | Scrivi «Esegui DISM e poi SFC» oppure scegli **DISM e poi SFC**. Il piano prevede un’unica immagine, prima di entrambi gli strumenti. |
| Concludere un intervento dopo un riavvio | Scegli **Riprendi o ripristina** e usa il disco originale. Evita di aprire un nuovo piano. |

In chat usa **Assistita** o **Full Auto** per aprire il piano proposto.
Windows può chiedere l’elevazione della manutenzione. Tieni disponibile
lo stesso account amministrativo per le verifiche successive.
La sola verifica usa [SFC `/verifyonly`](https://learn.microsoft.com/it-it/windows-server/administration/windows-commands/sfc)
o [DISM `/ScanHealth`](https://learn.microsoft.com/it-it/windows-hardware/manufacture/desktop/repair-a-windows-image?view=windows-11).
Windows può aggiornare i registri diagnostici.

**GemRouter ha solo funzione consultiva.** Se la richiesta è idonea e
le impostazioni di privacy lo consentono, P97 invia la domanda, il tipo
di intervento e l’esito sintetico dei controlli sul disco. GemRouter può
indicare fino a due precauzioni predefinite. La scelta dei dischi e
l’approvazione restano locali. Se il consulto manca o non è valido,
puoi proseguire con i controlli locali.

## Prima della riparazione

1. **Proteggi i dati.** Salva a parte i file insostituibili e quelli sugli
   altri volumi. Se il disco segnala errori di lettura o si disconnette,
   fermati e dai priorità al recupero dati. Collega l’alimentazione.
2. **Controlla il PC.** Servono almeno 8 GiB liberi sul volume di Windows,
   Backup di Windows (`wbadmin`), avvio e sistema sullo stesso disco GPT
   interno sano (IDE, SAS, SATA o NVMe). Concludi eventuali aggiornamenti
   o interventi in sospeso. Verifica prima di iniziare che in WinRE sia
   disponibile **Ripristino dell’immagine di sistema** e che il supporto
   di recupero riconosca i dischi.
3. **Prepara un secondo disco USB dedicato.** Windows deve identificarlo
   come disco fisso, sano, GPT, con un solo volume dati NTFS, vuoto,
   senza condivisioni personalizzate o altri punti di montaggio.
   Tieni separata la chiavetta KernAid. Lo spazio **libero** richiesto è
   la capacità dell’intero disco Windows più il maggiore tra 8 GiB e il
   10% di tale capacità. Per un disco da 500 GiB servono almeno 550 GiB
   liberi sulla destinazione, anche se Windows occupa solo 80 GiB.
4. **Verifica BitLocker.** Il backup richiede [cifratura completata](https://learn.microsoft.com/en-us/windows/win32/secprov/getconversionstatus-win32-encryptablevolume),
   protezione attiva, volume sbloccato e una [password numerica di ripristino](https://learn.microsoft.com/en-us/windows/win32/secprov/getkeyprotectors-win32-encryptablevolume)
   configurata. Verifica di poter recuperare sia la chiave del backup
   sia quella del PC, se cifrato. Custodiscile separatamente. KernAid
   controlla la presenza del metodo di recupero. Non digitare chiavi
   nella chat o nel rapporto.
5. **Scegli l’eventuale origine DISM.** Lascia il campo vuoto per usare le
   origini di riparazione locali configurate da Windows. KernAid imposta
   [`/LimitAccess`](https://learn.microsoft.com/it-it/windows-hardware/manufacture/desktop/repair-a-windows-image?view=windows-11)
   per escludere Windows Update. Se occorrono file esterni, indica la lettera
   di un DVD Microsoft o di una ISO attendibile montata come unità ottica
   UDF distinta dal backup. In `\sources\install.wim` deve esserci un solo
   indice compatibile con Windows client x64, edizione, lingua di
   installazione, build e revisione esatte. File ESD e WIM suddivisi
   restano esclusi. Controlla la provenienza del supporto e l’impronta
   del file WIM mostrata nel piano.

## Esecuzione e controllo

1. Verifica PC, numero e capacità dei dischi e sorgente DISM. Indica la
   lettera del disco di backup. Con una richiesta esplicita in **Full Auto**
   e gli eseguibili firmati, premi **Avvia con backup**. Se Windows è sano,
   il danno è incerto o il supporto è inadatto, la riparazione si ferma.
2. In **Assistita**, con **Chiedi conferma** o dalla manutenzione manuale,
   scegli **Controlla e prepara il piano**. Verifica i dati e scegli
   **Approvo il backup e la riparazione** entro 10 minuti. Ogni piano vale
   una sola volta. Lascia alimentazione e dischi collegati fino alla fine.
3. KernAid crea una [copia VSS di Windows e dei volumi critici](https://learn.microsoft.com/it-it/windows-server/administration/windows-commands/wbadmin-start-backup).
   Verifica che ci sia [una sola versione](https://learn.microsoft.com/it-it/windows-server/administration/windows-commands/wbadmin-get-versions),
   verifica le voci EFI e Windows nel [catalogo](https://learn.microsoft.com/it-it/windows-server/administration/windows-commands/wbadmin-get-items),
   confronta il numero dei volumi con quello dei VHDX e calcola le
   impronte SHA-256 dei file. Mantiene aperti
   i file durante l’intervento. Se la verifica fallisce, la riparazione
   resta bloccata.
4. Prima di ogni modifica KernAid ricontrolla immagine e danno, registra
   l’intervento e avvia solo lo strumento previsto dal piano se il danno
   persiste. Nel piano combinato DISM `/RestoreHealth` precede SFC
   `/scannow`. Se DISM richiede un riavvio (codice 3010) o la sua
   verifica è inconcludente, la sequenza si ferma prima di SFC. Annota nella
   pratica il PC, il disco di origine, il volume del backup, la versione
   dell’immagine e l’esito. Conserva questi riferimenti fuori dal PC.
5. Se l’app chiede la verifica finale, scegli **Start → Riavvia**.
   Rientra con lo stesso account, sblocca il backup e apri
   **Riprendi o ripristina**. Inserisci la lettera attuale del disco,
   anche se è cambiata, e premi **Verifica e mostra il ripristino**.
   KernAid rilegge l’immagine e ripete i controlli previsti dopo il
   riavvio. La ripresa esegue solo verifiche, anche se SFC era rimasto
   in sospeso. Alla conferma, riproduci il problema segnalato dal cliente
   e verifica file e applicazioni prima di chiudere la pratica.

### Quando fermarsi

| Cosa osservi | Come procedere |
| --- | --- |
| Disco ambiguo, supporto già occupato, chiave irreperibile o WinRE privo del recupero da immagine | Annulla prima di avviare. Non inizializzare il disco e non disattivare BitLocker. |
| Errore di Backup di Windows | Annota la fase e il codice Windows se disponibile. Conserva la copia parziale e il registro. |
| Verifica dopo il riavvio inconcludente | Attendi che Windows termini le attività in corso. Riapri **Riprendi o ripristina** per ripetere soltanto i controlli. |
| Timeout, blocco dell’app o mancanza di alimentazione | Windows potrebbe essere ancora al lavoro. Non terminare i processi, non scollegare il disco e non rilanciare il comando. Appena possibile verifica lo stato del backup e riapri la pratica in sospeso. |
| Copia parziale, catalogo assente o impronte diverse | Conserva supporto e registrazioni locali. Sospendi ogni scrittura. Fai verificare la copia prima di decidere come recuperare il sistema. |
| Intervento interrotto o risultato non convalidato | Consulta `%windir%\Logs\CBS\CBS.log` e `%windir%\Logs\DISM\dism.log`. Usa **Riprendi o ripristina** per rileggere il backup. Un intervento incerto richiede valutazione tecnica. |

## Ripristino in WinRE

**Il ripristino integrale può sovrascrivere file, programmi e configurazioni
successivi alla copia.** KernAid verifica il backup e mostra le indicazioni.
Il tecnico decide separatamente se procedere al ripristino. L’immagine
riporta il PC allo stato precedente, compreso l’eventuale guasto originale.

1. Salva altrove le modifiche successive. Se Windows parte ancora, verifica
   la copia da **Riprendi o ripristina** e annota computer, versione e volume.
   Se Windows non parte, usa i riferimenti salvati nella pratica. Se non
   puoi identificare con certezza la copia e il disco da ripristinare, fermati.
2. Accedi all’[ambiente di ripristino Windows](https://support.microsoft.com/it-it/windows/ambiente-ripristino-windows-0eb14733-6301-41cb-8d26-06a12b42770b)
   tenendo premuto **Maiusc** mentre scegli **Riavvia**. Se Windows non
   si avvia, avvia il PC da un supporto Microsoft affidabile e scegli
   **Ripristina il mio PC** nella schermata di installazione.
3. In **Risoluzione dei problemi → Opzioni avanzate** cerca **Ripristino
   immagine del sistema**. Su alcune versioni compare solo dopo **Vedi altre
   opzioni di ripristino**. Se Windows chiede la chiave BitLocker confronta
   prima l’ID di ripristino e l’etichetta del volume. Sblocca solo il
   volume atteso.
   Se manca la voce o l’immagine non è visibile, fermati. Evita
   **Reimposta il PC**, la reinstallazione e la formattazione.
4. Confronta computer, data e ora della versione, disco di destinazione
   e volumi interessati. Verifica anche il fuso orario. Nel collaudo J2
   la versione delle 14:51 UTC corrispondeva alle 15:51 locali e la
   lettera del backup è passata da `G:` a `D:`. Se la
   procedura coinvolge un disco estraneo o richiede di ripartizionare
   dati ancora da salvare, annulla. Conferma solo dopo aver verificato
   il perimetro del ripristino e le copie dei dati da mantenere.
5. Al termine verifica l’avvio dal disco interno, lo stato di BitLocker,
   i dati e le applicazioni. Ripeti i controlli di integrità e registra
   il risultato. Conserva il supporto fino al collaudo.

## Copia indipendente e ricevute locali

Per creare solo l’immagine usa **Controlla destinazione** e poi
**Approva e crea l’immagine**. Per rileggerla sullo stesso PC con lo
stesso account usa **Verifica immagine esistente**. Ogni nuovo piano di
riparazione crea una nuova copia su una destinazione vuota.
Evita di creare una copia indipendente sul disco destinato al piano.

Il percorso locale `%ProgramFiles%\KernAid Maintenance\SystemImages`
contiene la prenotazione `.pending` e la ricevuta `.readable` della
copia verificata. La prenotazione rimane anche a lavoro concluso.
`IntegrityRepairs` registra le fasi della riparazione. Conserva i
registri e la cartella `WindowsImageBackup` sul disco dedicato. Se
l’account o le ricevute locali diventano indisponibili, KernAid può
perdere la possibilità di confrontare la copia.
Il ripristino dell’immagine può riportare Windows a un momento
precedente alla registrazione della ricevuta.

Vedi [gestione dell’immagine](../apps/portable-windows/maintenance/IntegrityBackup.cs),
[piano di riparazione](../apps/portable-windows/maintenance/IntegrityRepair.cs)
e [selezione dell’origine DISM](../apps/portable-windows/maintenance/IntegrityMedia.cs).

## Laboratorio Hyper-V

**Collaudo P97 in Full Auto.** In Windows 11 Enterprise Evaluation x64
it-IT 26300.9457, il piano con DISM e SFC ha creato l'immagine su un
disco virtuale cifrato prima di riparare due risorse. I controlli
dopo il riavvio sono tornati in chat. WinRE ha poi recuperato EFI e
Windows su un ramo di prova, con lo stato guasto precedente e tutte
e tre le impronte VHDX invariate. La sorgente era un DVD Microsoft
virtuale con install.wim corrispondente. Il disco di backup fisico USB
rimane da collaudare.

**Collaudo P95 e P96.** Sulla VM Windows 11 italiana, build 26300.9457,
la chat P96 in modalità Assistita ha completato la riparazione combinata
e le due verifiche dopo il riavvio. In tre prove distinte, il ripristino
nativo da WinRE ha recuperato EFI e `C:` dalle immagini cifrate P95,
della prima coppia firmata P96 e della J2, senza ripartizionare il disco. A ogni
nuovo avvio il confronto con le copie di riferimento ha confermato il
ritorno di entrambi i guasti iniziali. Tutte e tre le immagini VHDX del
backup P96 hanno conservato la stessa impronta. Resta da qualificare il
ripristino su hardware fisico.

Nel guest Hyper-V il piano può usare due dischi virtuali Microsoft
distinti identificati come `Msft Virtual Disk`, entrambi SCSI o entrambi
SAS. Il secondo deve avere etichetta `KERNAIDIMAGE` e rispettare
i requisiti di spazio, cifratura e isolamento della destinazione.
Verifica la collocazione sul sistema host. Due dischi virtuali possono
dipendere dallo stesso supporto fisico.

<details>
<summary>Prova separata di esportazione Hyper-V, riservata al laboratorio</summary>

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

</details>
