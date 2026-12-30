# KernAid Rescue RC15 J2 e Windows P96

30 dicembre 2026 · x64 · collaudo di laboratorio

La chiavetta include Rescue per l’avvio e un solo `KernAid.exe` per Windows. L’app Windows usa il motore nativo DISM e SFC del sistema avviato. Da Linux puoi controllare le risorse e i registri offline. Per l’intervento nativo serve Windows avviato. WinRE appartiene all’installazione di Windows.

| File | SHA-256 |
| --- | --- |
| KernAid-USB-PRIVATE-RC15-P96-x64.img | `e32444d0b57225f442dfcc4689097b89ba3fd906c9c672251634c1a85c7707c7` |
| KernAid-USB-RC15-P96-x64.img | `d048b46641096e8d1f77f8af43fa0bd5f7a14d6775f44502cf34e76885d44c6b` |
| KernAid.exe privato 0.3.0.96 | `e2fc38ef59cef27099e60fbd913c9ec66a2f4c9554cc91fea79739504d49ad78` |
| KernAid.exe senza chiave 0.3.0.96 | `d248511e3a26d7b9710dc1b854e8f50a1ff3da55041a007ac276156e6d7e756f` |

Le immagini sono da 1 GiB ciascuna. La rilettura della FAT ha verificato la corrispondenza byte per byte dei due eseguibili con i rispettivi originali, la firma BISP&D S.R.L., la marca temporale e il corredo ClamAV con sei file di definizioni. La versione privata contiene il profilo di test riutilizzabile da chi accede alla chiavetta. Custodiscila in laboratorio.

## Richiesta del tecnico

Apri l’eseguibile come utente normale e scrivi **«Ripara Windows con DISM e SFC, con backup e rollback»**. Per ripetere il collaudo usa Assistita con GemRouter attivo, un secondo disco dedicato vuoto NTFS con BitLocker attivo e sbloccato, chiave di recupero separata e una sorgente Microsoft compatibile. Leggi la [procedura completa](windows-integrity-images.md) prima di intervenire.

GemRouter può indicare le verifiche prioritarie. Il componente locale misura il danno, controlla il disco e decide se un intervento è ammissibile. Verifica rischi, lettere delle unità, origine, edizione e revisione. Nel piano combinato, dopo il backup e la rilettura dell’immagine, DISM precede SFC. Se un controllo resta incerto, preserva il disco e il registro. Il codice 3010 sospende ulteriori correzioni. Dopo il riavvio, la ripresa esegue solo verifiche. Il codice 89505 richiede un riavvio, il 89506 attesta il controllo positivo dopo un nuovo avvio. Il tecnico deve ancora riprovare il sintomo segnalato.

## Cosa è cambiato durante il collaudo

- L’etichetta dell’app ora deriva dalla versione dell’eseguibile. La finestra di Manutenzione indica la fase e il tempo trascorso.
- La verifica delle immagini controlla anche la presenza dei volumi critici. Gli errori distinguono la scrittura, il catalogo e la rilettura. Il codice di ripresa conserva i casi ambigui e consente di ripetere una verifica inconcludente.
- La lettura con buffer da 1 MiB mantiene gli handle aperti e l’impronta dell’intero file. In una misurazione isolata nella VM, la rilettura dei 7.261.255.959 byte del WIM ha richiesto 7,55 secondi e quella dei tre VHDX circa 15 secondi. Questi tempi dipendono anche dalla cache e dal supporto. Escludono backup, scansione del sistema, riparazione e riavvio.

## Prove distinte

**Windows.** Sulla compilazione finale sono passati 316 test isolati. Su copie della documentazione di prova il validatore ha accettato quattro casi positivi e respinto 42 casi alterati. Queste prove sono separate dalle sessioni interattive.

**Rescue J2.** Clippy ha superato i controlli in entrambe le configurazioni. In QEMU sono passati 143 test dell’edizione standard e 156 di quella di laboratorio. La chat sull’immagine privata J2 in UEFI ha consultato GemRouter e Microsoft Learn, letto misure di driver e avvio e mostrato due riferimenti. Il monitor ha registrato zero byte scritti sul supporto.

**WinRE con backup P95.** Sulla VM Windows 11 Enterprise Evaluation x64 italiana 26300.9457, dopo aver verificato entrambi i file riparati, ho selezionato in WinRE l’immagine di sistema precedente all’intervento. Il ripristino nativo ha recuperato EFI e Windows senza ripartizionamento. Il nuovo avvio ha confermato il ritorno dei due guasti, le due copie di riferimento intatte e l’assenza del registro della riparazione. L’impronta del VHDX sorgente di Windows è rimasta inalterata.

**Prima coppia P96 firmata.** La prova nella VM ha usato la modalità Assistita. Il consulto GemRouter si è concluso prima dell’apertura di Manutenzione. La rete è rimasta scollegata dal controllo preliminare in avanti. Ho verificato la firma nella richiesta di elevazione e la corrispondenza del piano ai due guasti. Il backup Windows ha acquisito tre volumi su un disco BitLocker distinto. La risorsa di Pulizia disco in WinSxS è tornata dopo DISM mentre quella di Mappa caratteri era ancora assente da System32. SFC ha corretto la seconda. Entrambi i controlli locali erano positivi alla ricevuta 89505. Le impronte hanno superato la verifica indipendente prima e dopo l’arresto regolare.

Dopo l’avvio di Windows ho riaperto la chat, chiesto il controllo di DISM e SFC e verificato sia il codice 89506 di Manutenzione sia l’esito di entrambi i controlli in chat. La prima compilazione mostrava ancora la vecchia etichetta P94, visibile nella prima schermata. La correzione è nella J2.

**WinRE con backup P96 iniziale.** Ho avviato il ripristino dell’immagine di sistema nativo sul ramo di prova. Il backup creato alle 15:05:34 locali era visibile con una lettera diversa. Dopo lo sblocco, WinRE ha recuperato EFI e Windows senza ripartizionamento. Windows ha riavviato il sistema con entrambi i file di nuovo assenti, le due copie sane ancora presenti e il registro dell’intervento assente. I tre VHDX hanno mantenuto le stesse impronte.

**Eseguibile unico della chiavetta J2.** Ho usato una copia del master privato come disco virtuale. L’app è partita da `H:\KernAid.exe` con privilegi normali. Il tempo dalla richiesta al consulto convalidato è stato di 11,87 s, compresi i controlli locali. La manutenzione ha richiesto la normale elevazione di Windows. Le riparazioni sono avvenute con la rete scollegata, una sorgente Microsoft separata su `D:` e un nuovo disco cifrato per il backup su `G:`. I due danni effettivi erano l’assenza di `cleanmgr.exe.mui` in WinSxS e di `charmap.exe.mui` in System32. Il laboratorio ha riprodotto lo stesso stato iniziale per confrontare le compilazioni.

Il caso Assistito è durato 22 minuti e 8 secondi dalla richiesta alla conferma finale. Include l’attesa del collaudatore, la copia, le verifiche e il riavvio. I due comandi di riparazione sono stati osservati in quest’ordine.

| Fase J2 | Pulizia disco in WinSxS | Mappa caratteri in System32 |
| --- | --- | --- |
| Prima del piano e all’approvazione | Assente | Assente |
| Dopo DISM `/RestoreHealth` | Impronta corretta | Assente |
| Dopo SFC `/scannow` | Impronta corretta | Impronta corretta |
| Dopo il riavvio, la verifica e al successivo avvio di controllo | Impronta corretta | Impronta corretta |
| Dopo il ripristino WinRE e un altro avvio | Assente | Assente |

La sessione portatile ha restituito il messaggio di riavvio. Dopo l’arresto regolare e il nuovo avvio, il secondo lancio ha ripreso lo stesso piano, riletto il backup e controllato l’integrità con DISM `/ScanHealth` e SFC `/verifyonly`. Entrambi i controlli hanno dato esito positivo. La chat ha mostrato il risultato combinato. Le due sessioni temporanee sono state rimosse. Ho verificato la corrispondenza delle tre impronte degli eseguibili e dei due identificativi dei dischi con i riferimenti indipendenti.

La verifica funzionale resta distinta dal controllo di integrità. Ho aperto separatamente Mappa caratteri dopo il riavvio e verificato il titolo italiano e la griglia. Non ho avviato una pulizia del disco. Il campo `FunctionalTest` della ricevuta di KernAid resta quindi falso.

**Ripristino WinRE della J2.** Dal sistema riparato ho avviato WinRE ed eseguito il ripristino nativo sul ramo di prova. Il backup `Backup 2026-12-30 145102` era indicato come 15:51:02 locali. In WinRE ho controllato il computer, l’etichetta e l’orario, sbloccato il disco del backup e confermato solo EFI e Windows. Dopo il ripristino, Windows si è avviato con i due guasti originali e senza il registro di riparazione. WinRE era ancora disponibile e i tre VHDX sorgente avevano impronte identiche. Il checkpoint Hyper-V è servito per isolare il test e, dopo la raccolta delle prove, riportare il banco allo stato riparato.

## Come leggere le prove

Nella cartella di distribuzione, `Prove/J2-validation.json` riassume nove misurazioni e gli orari dei quattro avvii. `chat-J2.json` contiene le ricevute convalidate e `J2-images.json` e `J2-images-recovered.json` permettono il confronto delle tre immagini. Le schermate che terminano in `-j2.png` si riferiscono alla build finale. I JSON sono registri locali di laboratorio. Le firme Authenticode riguardano il software.

**Nota sulla ripresa.** Prima della verifica, la schermata riporta ancora il requisito del riavvio e usa il codice `Both` per il piano combinato. Se il riavvio è già avvenuto, sblocca il disco, indica la lettera attuale e seleziona **Verifica e mostra il ripristino**. Attendi l’esito di entrambi i controlli.

## Limiti della prova

Questa è una versione di laboratorio. Il ripristino da immagine sovrascrive i volumi selezionati e può eliminare modifiche successive. Va avviato esplicitamente dal tecnico in WinRE dopo aver salvato i dati più recenti. Le prove su SCSI virtuale e sulle immagini di un solo Windows italiano non qualificano una chiavetta fisica, driver OEM, BitLocker sul disco di sistema o altre release. Occorrono inoltre il collaudo con tecnici, una configurazione senza credenziali di test e la verifica delle condizioni di distribuzione dei componenti.

## Riproduzione

- La [guida al banco](../tools/windows-lab/rc12-integrity/README.md) descrive i controlli grafici. La build privata firmata richiede il profilo di laboratorio. Le chiavi restano esterne al repository.
- Il master si crea con `tools/rescue-core/rc15.py`. Verificare entrambe le immagini con `rc15_media.py --final` usando gli SHA-256 indipendenti della tabella. `rc15_review.py --build J2 --attempt 2 --sha256` seguito dall’impronta privata ripete il consulto in QEMU su un nuovo overlay. La guida offline per il tecnico è `INIZIA-QUI.html` nella cartella della distribuzione.
