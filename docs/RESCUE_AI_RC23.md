# KernAid Rescue RC23 · Windows P97

**31 dicembre 2026 · x64 · collaudo di laboratorio.** La RC23 estende il recupero dei lavori interrotti su Ethernet e sul proxy WinHTTP. Le scritture offline restano riservate alla copia di prova con l’edizione privata. L’app Windows resta alla versione 0.3.0.97.

## Immagini

| Profilo | File da scrivere in modalità DD | SHA-256 |
| --- | --- | --- |
| Laboratorio privato | `KernAid-USB-PRIVATE-RC23-P97-x64.img` | `51836d24b93070e0a7f3310588ba894663383eb97cefd8df1cd8760e0ea03740` |
| Senza chiave | `KernAid-USB-RC23-P97-x64.img` | `e9de34341a7c88ff4a355862af98f0adeb3042acebc4874016c1c5b33aeca855` |

Ogni immagine contiene Rescue Linux avviabile e il launcher Windows P97. La scrittura DD cancella il contenuto della chiavetta selezionata. L’immagine privata contiene il profilo di test GemRouter. Tienila in laboratorio. Quella senza chiave esclude le scritture offline di Windows.

## Come riprendere il lavoro

1. Stabilizza l’alimentazione e riavvia Rescue, senza far partire Windows. Se possibile fai una copia indipendente del disco.
2. In **F3** ripeti la richiesta, scegli lo stesso volume e premi **U** per la verifica in lettura. Se c’è un singolo componente in sospeso, recuperalo prima di annullare gli altri. Per il proxy usa «Annulla riparazione proxy WinHTTP».
3. **2/3 conformi al backup** significa che manca un settore. A **3/3** può essere da chiudere solo il registro dell’operazione. Controlla disco, configurazione di partenza e backup. Scorri il piano fino in fondo e, quando appare il pulsante, premi **S** solo se vuoi ripristinare lo stato precedente.
4. Torna alla richiesta collettiva. Controlla cosa rimane da annullare. Il rollback può ripristinare anche i guasti iniziali. Se la copia o lo stato sul disco non corrispondono, conserva le prove e interrompi le modifiche.

La [guida illustrata](../tools/rescue-core/INIZIA-QUI-RC23.html) mostra entrambi i riavvii. Il recupero richiede una nuova conferma locale e può avvenire senza rete. Se fallisce durante l’annullamento, il registro conserva lo stato in sospeso. Rescue non riapplica la modifica per tornare alla situazione precedente all’errore.

## Cosa è stato interrotto

Windows 11 Enterprise Evaluation build 26300, disco virtuale con volume NTFS. In Windows sono stati disabilitati lo spooler, Windows Search e una scheda Ethernet. WinHTTP è stato indirizzato a un proxy locale inattivo. La causa simulata di Windows Update era quindi un problema di connettività.

La chat Linux ha ricevuto «Ripara la stampa la ricerca di Windows la rete e Windows Update». Il consulto con GemRouter è passato da una rete Wi-Fi virtuale, con prove WPA2 e WPA3. Il banco ha spento la rete prima delle modifiche. Per ogni piano Full Auto il controller ha confermato una sola volta. Il piano locale e le verifiche di Rescue determinano le scritture ammesse.

Le modifiche WinHTTP occupavano 39 byte distribuiti su tre settori logici di 512 byte del file SOFTWARE. La modifica Ethernet occupava un settore di SYSTEM. Il banco ha arrestato il solo processo della VM QEMU dopo la conferma di scrittura del settore prescelto, prima della verifica del componente. A macchina spenta un secondo lettore ha ricostruito i byte attesi dai backup e controllato entrambi i file del registro, i loro log e lo stato delle operazioni.

### Esito della build consegnata

| Interruzione sulla R2 | Stato trovato alla riapertura | Risultato |
| --- | --- | --- |
| Riparazione WinHTTP dopo 2 scritture | 1 settore su 3 conforme al backup | Ripristinato un settore prima del successivo taglio |
| Secondo taglio durante lo stesso recupero | 2 su 3 conformi al backup | Una scrittura, rilettura positiva |
| Rollback Ethernet prima della chiusura | Unico settore già conforme al backup | Chiusura senza riscrivere il registro di Windows |
| Rollback WinHTTP dopo una riparazione completa | 1 su 3 conforme al backup | Due scritture, rilettura positiva |
| Riparazione WinHTTP dopo una sola scrittura | 2 su 3 conformi al backup | Una scrittura, rilettura positiva |

Tre rollback completi hanno riprodotto i byte di SYSTEM, SOFTWARE e dei log della macchina guasta. Nella riparazione conclusiva, la quarta richiesta da chat con GemRouter sulla R2, Rescue ha verificato stampa, ricerca, Ethernet e proxy in sequenza. Non risultano transazioni pendenti.

La R2 ha richiesto 14 avvii di Rescue, con 5 interruzioni. La sequenza totale di 20 avvii include i 6 precedenti sulla R1, con altri 3 tagli e un rollback. Dopo la R1 è stata corretta la conferma da tastiera sui piani lunghi. Il tasto S viene accettato soltanto quando il pulsante è presente nell’ultima schermata disegnata.

### Avvio di Windows e disponibilità del banco

Windows 11 ha raggiunto la schermata di blocco in QEMU UEFI. Il fotogramma verificato è quello a 200 secondi. Il disco riparato era in sola lettura e le scritture di avvio sono rimaste in un disco differenziale separato. L’impronta del disco originale è rimasta invariata. Nessuna rete e nessun input inviato al guest durante questa prova.

Durante la serie sono scomparsi dal banco il disco collegato a Hyper-V e il profilo PowerShell Direct di RC21. Il numero dei checkpoint è passato da nove a quattro. La serie è proseguita in QEMU sulla copia RC23 verificata. L’avvio non dimostra l’effettiva stampa di un documento, l’indicizzazione di un file, la connettività della scheda Hyper-V o la ricerca online di aggiornamenti. Per ripetere queste prove servono il banco Windows con il suo profilo originale oppure una nuova installazione separata e qualificata.

## Come verificare le prove

`Documentazione/Prove/serie.json` nel pacchetto contiene le impronte delle immagini, i passaggi in ordine e l’esito di ogni lettura. Il campo `pending_sectors` conta i settori ancora diversi dal backup, non le scritture eseguite nell’ultimo avvio. Il campo `media_trial` isola la serie conclusiva sulla stessa immagine. Le ricevute originali, i file di registro e i dati del laboratorio restano separati dalla distribuzione.

La verifica completa richiede gli oggetti privati conservati sul banco. Eseguire dalla radice del progetto con il Python del laboratorio.

```powershell
python -B tools/rescue-core/rc22_evidence.py --rc23-lab --initial fault23 `
  --pass R1-apply-1:midproxy:3A2 `
  --pass R1-undo-1:midrecover:3U1 `
  --pass R1-undo-2:proxyback:3 `
  --pass R1-undo-3:midnic:2U0 `
  --pass R1-undo-4:nicback:2 `
  --pass R1-undo-5:initial:0 `
  --pass R2-apply-1:newmidproxy:3A2 `
  --pass R2-undo-1:newmidrecover:3U1 `
  --pass R2-undo-2:newproxyback:3 `
  --pass R2-undo-3:newmidnic:2U0 `
  --pass R2-undo-4:newnicback:2 `
  --pass R2-undo-5:newinitial:0 `
  --pass R2-apply-2:full:4 `
  --pass R2-undo-6:midundo:3U2 `
  --pass R2-undo-7:proxyrestored:3 `
  --pass R2-undo-8:restored:0 `
  --pass R2-apply-3:firstsector:3A1 `
  --pass R2-undo-9:firstback:3 `
  --pass R2-undo-10:restoredagain:0 `
  --pass R2-apply-4:final23:4 `
  --final-sha256 ebc561f1715a6568df47e82bdb990daa2ab07332cc1c2ab8a2aad4b69b9a6924 `
  --chain-sha256 b9f83cd3d154fd7263c9dd60dc64bac632bb410dc6fb082c5759ade061a5bc11 `
  --qualify-media 51836d24b93070e0a7f3310588ba894663383eb97cefd8df1cd8760e0ea03740
# SHA-256 del file series.json originale conservato nel laboratorio
# C8C5A166A83599F87FD6B2276E4AA580A5F1555F972A6750CB07532ABED8E964
```

## Verifiche della build

- Rust nel guest Linux, 221 test della privata e 204 della versione senza chiave. Controlli di formattazione e Clippy superati.
- Python, 68 superati su 77 e 9 esclusi per materiali o prove dedicate di versioni precedenti. Controlli PowerShell sintetici superati.
- Avvio BIOS della versione senza chiave, 12 passaggi di memoria su 528 MiB. Il dispositivo VGA virtuale non supporta il test GPU. Zero byte scritti sul supporto virtuale.
- Entrambe le immagini sono state ricostruite anche con gli asset verificati della corrispondente RC22. Le impronte coincidono con quelle ottenute usando gli asset RC19.
- Audit dei due supporti, controlli delle edizioni e verifica di entrambe le firme BISP&D S.R.L. con marca temporale sui launcher Windows. Le impronte delle immagini non costituiscono una firma del supporto.

## Limiti

La prova copre l’interruzione **tra scritture** che la VM aveva confermato. Rimangono da provare un settore scritto solo in parte dal dispositivo, la perdita di una cache fisica, le interruzioni durante la creazione del backup e un guasto reale di alimentazione. Un contenuto estraneo o un backup incompleto richiedono un’ispezione. La sequenza storica dei settori è ricostruita dal banco con osservazioni successive. Il registro locale conserva la fase del lavoro.

Non c’è ancora una qualifica per l’uso sui dischi dei clienti. Restano aperte le prove fisiche su USB, SSD, Wi-Fi, GPU e driver OEM e la distribuzione senza credenziali di test. Il [collaudo funzionale successivo](RESCUE_AI_RC23_REVIEW.md) ha usato una nuova installazione Windows. I risultati restano separati dalla serie di interruzioni descritta qui.
