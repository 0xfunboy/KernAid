# KernAid Rescue RC16 K2 e Windows P97

30 dicembre 2026 · x64 · collaudo di laboratorio

La stessa immagine da 1 GiB avvia Rescue e presenta un singolo `KernAid.exe` a Windows. Il percorso di prova parte da Windows avviato per DISM e SFC e da WinRE per il ripristino dell’immagine. Rescue legge i segnali offline anche se Windows non parte. I due programmi nativi di Windows non vengono eseguiti da Linux.

## Impronte

| File | SHA-256 |
| --- | --- |
| KernAid-USB-PRIVATE-RC16-P97-x64.img | `30a7dd3099a182359e243e03ab6160300bf011288d8d539b1e4b28516b78beab` |
| KernAid-USB-RC16-P97-x64.img | `62e38afa42a0d483740470b426557169d3b743fd0058c97ac2b55f8d3a38ddec` |
| KernAid.exe privato 0.3.0.97 | `685e705c978092bc1347a77edce202805e859411c89d78d3a41ddb81c97b4357` |
| KernAid.exe senza chiave 0.3.0.97 | `a53dff1239bdc68125376fd12a439741078fc9125ada90b0e26985ae3e37697f` |

La lettura indipendente della FAT ha verificato la corrispondenza tra le due app e i rispettivi originali, entrambi con firma BISP&D S.R.L. valida e marca temporale. L’analisi ha verificato il motore ClamAV e sei file di definizioni su entrambe le piattaforme. Nessuna nuova prova di rilevamento antivirus in questa sessione. La versione privata contiene la credenziale di laboratorio, riutilizzabile da chi accede al supporto. Tienila in custodia. La versione senza chiave esclude il profilo e le operazioni offline sperimentali di scrittura.

## Riparazione dalla chat Windows

**Richiesta eseguita** · «Ripara Windows con DISM e SFC, con backup e rollback.»

Windows 11 Enterprise Evaluation x64 it-IT, build 26300.9457, VM Hyper-V dedicata. L’eseguibile privato P97 è stato aperto dalla FAT di un disco virtuale con la stessa impronta del launcher del master finale. La sigla K1 nei file Windows identifica la prova sul disco FAT dedicato. La sigla K2 indica il master USB successivo con la prova schermo Linux. La verifica del launcher, della chat e della manutenzione è vincolata alle impronte e all’identità dei due dischi del laboratorio.

La chat in Full Auto ha ricevuto un consulto valido di GemRouter in 3,591 secondi compresi i controlli locali. La rete è stata scollegata prima della manutenzione. Dopo l’elevazione Windows il collaudo ha fornito le lettere mancanti, G per il backup e D per il DVD Microsoft con WIM compatibile, indice 1. **Avvia con backup** ha avviato la verifica del piano e l’esecuzione senza una seconda approvazione. La risposta del modello non autorizza comandi o scritture. Il processo locale richiede evidenze fresche, una coppia firmata e un piano a uso singolo.

| Passaggio | Risorsa di Pulizia disco in WinSxS | Risorsa di Mappa caratteri in System32 |
| --- | --- | --- |
| Prima della richiesta | Assente | Assente |
| Dopo DISM RestoreHealth | Impronta corretta | Assente |
| Dopo SFC scannow | Impronta corretta | Impronta corretta |
| Verifica al riavvio | Impronta corretta | Impronta corretta |
| Avvio dal sistema ripristinato con WinRE | Assente | Assente |

I file sono `cleanmgr.exe.mui` e `charmap.exe.mui` in italiano. Le due copie sane indipendenti sono rimaste invariate. La ricevuta **89505** ha richiesto il riavvio. Il primo verificatore di laboratorio si aspettava il vecchio titolo inglese del piano e si è fermato prima di avviare i controlli. Ho conservato il tentativo, corretto e ricompilato il solo verificatore ed eseguito di nuovo la verifica sulla stessa riparazione. Il verificatore controlla il titolo con ID UTC, il piano originale, le impronte e lo stato dei due strumenti. La ricevuta **89506** è tornata in chat dopo la rilettura dell’immagine e i controlli locali. Mappa caratteri si è aperta in italiano nella prova funzionale separata. Durata dalla richiesta alla verifica finale circa 24 minuti, compreso il secondo tentativo.

## Rollback da WinRE

È stata conservata una copia riparata nel checkpoint 10. Su un ramo derivato da quella copia, il ripristino nativo di WinRE ha usato il backup delle 16:40:46 locali, protetto con BitLocker. Il volume G di Windows appariva come D in WinRE. Sono stati recuperati la partizione EFI e il volume di Windows sulle partizioni esistenti. Windows si è avviato, entrambi i guasti originari erano presenti e il registro successivo al backup era assente. I tre VHDX hanno mantenuto le stesse dimensioni e impronte SHA-256. Solo al termine di questi riscontri il laboratorio è tornato sul checkpoint riparato, spento, con un solo disco e rete scollegata.

Il recupero completo è un’operazione separata e può sovrascrivere il lavoro successivo. Vedi la [procedura di recupero](windows-integrity-images.md). Il disco di backup della prova era virtuale. L’uso di un disco fisico richiede un collaudo separato.

## Avvio e diagnostica Linux

- La versione privata è partita con UEFI in QEMU. Due cicli **F6**, 14 righe nel rapporto, CPU su un thread, quattro sequenze su 8 MiB di RAM, sette schermate manuali con **V**. La chat ha usato GemRouter e due riferimenti Microsoft Learn. La sola unità di avvio è rimasta in sola lettura.
- Entrambe le immagini finali hanno avviato la prova SATA offline. Su un disco virtuale di 256 MiB, il monitor QEMU ha confermato 64 letture da 64 KiB, dal primo intervallo all’ultimo. Zero scritture e zero scarti. Impronte invariate. Nei due casi NVMe privati con riserva ambigua o allarme critico, nessuna lettura di campionamento dopo la selezione.
- Superati 159 test Linux senza chiave, 172 con le funzioni private e 316 test Windows isolati. Clippy superato nelle due configurazioni Linux.
- La [guida hardware](DIAGNOSTICA_HARDWARE_RC16.md) indica i requisiti del segnale Wi-Fi, i driver inclusi, i limiti e i risultati da annotare su PC fisici. Firmware e BIOS restano in sola lettura.

## Prima della 1.0

Restano aperti il collaudo su PC e dischi USB reali, il percorso positivo su NVMe sano, la copertura di schede Wi-Fi e sensori, la verifica approfondita di RAM e GPU, ulteriori configurazioni Windows e driver OEM, la parità operativa di Rescue e la qualificazione della distribuzione. La prova schermo riguarda l’uscita video e non misura la stabilità 3D o della VRAM. Nessun aggiornamento automatico del firmware. La versione privata resta riservata al laboratorio.
