# KernAid Rescue RC17 L3 e Windows P97

30 dicembre 2026 · x64 · collaudo di laboratorio

La chiavetta da 1 GiB avvia Linux e contiene il singolo eseguibile Windows P97. I pacchetti ausiliari restano nascosti sulla stessa partizione FAT. Lascia la chiavetta inserita per tutta la sessione. Le [istruzioni di avvio](../tools/rescue-core/INIZIA-QUI-RC17.html) e la [scheda per il banco](DIAGNOSTICA_HARDWARE_RC17.md) distinguono le prove in lettura dalle riparazioni.

## Impronte della consegna

| File | SHA-256 |
| --- | --- |
| KernAid-USB-PRIVATE-RC17-P97-x64.img | `171305b1be93be3e1bf48b09b6a766bb4f45e141c00a29650b8d58e27feccda5` |
| KernAid-USB-RC17-P97-x64.img | `0e5cc65fe8acece4f52fd8d627bf1cfe2a1b92de5f796b5ff6858c901510a6b0` |
| KernAid.exe privato 0.3.0.97 | `685e705c978092bc1347a77edce202805e859411c89d78d3a41ddb81c97b4357` |
| KernAid.exe senza chiave 0.3.0.97 | `a53dff1239bdc68125376fd12a439741078fc9125ada90b0e26985ae3e37697f` |

La lettura indipendente delle due FAT, degli archivi e dei pacchetti ha confermato le impronte delle due app, il motore ClamAV e i file delle definizioni. Le firme BISP&D S.R.L. e le marche temporali dei due eseguibili Windows erano valide al controllo. P97 resta quello della [prova precedente di SFC, DISM e WinRE](RESCUE_AI_RC16.md). Questa sessione ha riguardato il percorso Linux.

**Solo per il laboratorio.** La versione privata contiene il profilo GemRouter di test. Chi accede al supporto può riutilizzarlo. Conserva l’immagine e la chiavetta in un luogo controllato. L’edizione senza chiave esclude le scritture offline di Rescue.

## Prova di riparazione e annullamento

Su una copia indipendente di Windows 11 Enterprise Evaluation x64 build 26300 ho disabilitato la scheda Ethernet virtuale e configurato WinHTTP con un proxy locale senza servizio in ascolto. Windows ha confermato PnP 22 e il proxy. Il confronto offline ha trovato le due configurazioni WinHTTP a 32 e 64 bit.

I controlli hanno usato la GUI della chiavetta in QEMU UEFI e la richiesta **«Ripara la rete e Windows Update»**. Il test seleziona il volume, autorizza il consulto GemRouter e verifica che gli specialisti e gli strumenti abbiano risposto. La rete di Rescue viene scollegata prima delle scritture. Il controllo locale presenta un piano per la scheda e uno per il proxy. Il banco simula le conferme di entrambi e verifica che l’accesso diretto sia appropriato. Il modello non ottiene una shell o privilegi di scrittura.

| Passaggio | Osservazione dopo la rilettura indipendente |
| --- | --- |
| L1, riparazione | Scheda abilitata. WinHTTP diretto. Entrambi i backup e i registri verificati. |
| L1, annullamento senza scheda di rete in Rescue | Ripristinati i guasti iniziali in ordine inverso. |
| L2, riparazione e secondo annullamento | Nuovo consulto reale, nuova riparazione e ritorno allo stato guasto. |
| L3, riparazione | GemRouter e controlli locali su rete, driver e TCP. Rilettura delle due configurazioni dirette e della scheda riabilitata. |
| Riavvio della copia L3 in Hyper-V | Stessa scheda, PnP 0 e flag 0. WinHTTP diretto, con gli stessi byte iniziali. Verifica del backup riuscita. |

Il confronto ha verificato una modifica di un byte in SYSTEM e 39 byte in SOFTWARE, insieme ai registri delle operazioni. Impronta delle ricevute dei cinque passaggi `75cc8aca9ee9905babb3ec061e797d0034ce7f9d1f5f8ded8fee2699e6c270a7`. La scheda è rimasta scollegata dal commutatore Hyper-V durante la verifica Windows. Non sono stati verificati Internet, DHCP o una ricerca online di aggiornamenti da Windows. Il test riguarda due cause specifiche, senza attestare che ogni guasto di Windows Update sia risolto.

## Diagnostica da chiavetta

- **Memoria.** Il percorso UEFI ha verificato 64 MiB per 12 cicli e l’interruzione dei test da 832 e 1232 MiB. In BIOS senza rete, la seconda voce ha completato 12 cicli su 528 MiB. Una seconda prova con 6400 MiB assegnati alla VM ha completato 12 cicli su 4368 MiB in 96,55 secondi, senza errori nel campione.
- **[GPU e memoria video](RC17_GPU.md).** Il pacchetto contiene 788 file verificati. La prova in macchina virtuale ha caricato i 18 moduli e rifiutato il rendering CPU come prova fisica. La variante di laboratorio ha riconosciuto una singola alterazione intenzionale durante il confronto. Lo schermo virtuale ha completato la sequenza di sette figure. Serve il collaudo su Intel e AMD reali.
- **[Wi-Fi](RC17_WIFI.md).** Sono inclusi i driver e file selezionati per Intel e MediaTek. La prova comandi con una radio virtuale isolata ha riprodotto il timeout iniziale e verificato la correzione in L3. La GUI senza radio ha rifiutato la misura. Il valore dBm e le radio fisiche restano da qualificare.
- **SSD.** Le due edizioni hanno completato 64 letture da 64 KiB sul SATA virtuale, per 4 MiB. Le due prove NVMe con stato incerto o critico hanno evitato il campionamento. Nessuna scrittura sul disco di prova.
- **Consulto.** Un’ulteriore sessione senza disco Windows ha verificato la ricerca Microsoft Learn, i due riferimenti, il piano GemRouter e gli strumenti locali.
- **Controlli del codice.** Clippy senza avvisi in entrambe le configurazioni, 169 test superati nell’edizione senza chiave e 182 nella privata. I gruppi includono prove comuni.

## Riproduzione e limiti

In `tools/rescue-core`, `rc17_gpu_build.py --self-test` verifica il programma Vulkan. `rc17.py` produce i supporti. `rc17_media.py` verifica entrambe le immagini. `rc17_review.py`, `rc17_endurance.py`, `rc17_radio_trial.py` e `rc17_ssd_trial.py` controllano i percorsi hardware. `rc17_trial.py`, `rc17_readback.py` e `rc17_chain.py` legano gli esiti alla copia di Windows, ai supporti e ai backup. Le prove richiedono gli ingressi verificati del laboratorio. I profili privati, i dischi e i dati di registro restano fuori dal repository.

Per il rilascio restano il banco su PC fisici, la qualifica dei driver OEM e dei percorsi di ripristino su hardware diverso, le verifiche di distribuzione e la gestione delle credenziali di produzione indicate nello [stato del progetto](CURRENT_STATUS.md).
