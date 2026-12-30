# KernAid RC20 · Rescue Linux O3 e Windows P97

**30 dicembre 2026 · x64 · collaudo di laboratorio** · [Guida del tecnico](../tools/rescue-core/INIZIA-QUI-RC20.html)

## Quale immagine usare

| Immagine raw da 1 GiB | SHA-256 |
| --- | --- |
| `KernAid-USB-PRIVATE-RC20-P97-x64.img` · profilo di test e riparazioni Rescue | `acbeeea70a686d955ddeacda0d4318f2b769f0fc853d786aaaffe86b5b8b01fe` |
| `KernAid-USB-RC20-P97-x64.img` · senza chiave, diagnosi Rescue | `acecb62ddbfa526ba78d3dd6dc5c9e2e4753e0d8209ab6bc96c33b21c5b8a9f0` |

Scrivere l’immagine su una chiavetta dedicata ne sostituisce il contenuto. In Rufus scegliere DD se richiesto. Con Windows avviato aprire `KernAid.exe` dalla chiavetta. Per lavorare su Windows spento avviare il PC dalla USB e scegliere la voce grafica. Chi possiede la versione privata può riutilizzare il profilo di test. Tenerla in laboratorio, separata dai supporti destinati ai clienti.

## Una richiesta, un volume, un piano

1. **F4 → W** collega Rescue a una rete personale WPA2 o WPA3. Con **F3** chiedi «Ripara la stampa, la ricerca di Windows, la rete e Windows Update».
2. Controlla disco, partizione e dimensione. Scegli il volume NTFS e premi **A**. Il piano viene calcolato in sola lettura. Se un componente non soddisfa i requisiti, la sequenza si ferma. Rimangono disponibili i controlli singoli.
3. **G** prepara il consulto sulle misure rilevate. **Invio** apre l’anteprima. **S** autorizza il solo invio. Il consulto è facoltativo e il modello non può cambiare il piano. Una domanda modificata invalida il collegamento.
4. **P** mostra il piano locale. Prima di confermare verifica se la disabilitazione era intenzionale o se sono necessari proxy, filtri o VPN. **Esc** annulla. Scorri fino alla fine e premi **S** una sola volta per l’intera sequenza. Il piano scade dopo tre minuti se non viene autorizzato.
5. Conserva i riferimenti KA e usa **H** per il rapporto. Una verifica sul disco non dimostra che la funzione sia disponibile dopo l’avvio di Windows.

**Per annullare prima di avviare Windows**, usa **L → U**. Dopo un nuovo avvio di Rescue seleziona la stessa richiesta e lo stesso volume e premi **U** al posto di **A**. Rivedi il piano inverso e conferma con **S**. I guasti originari possono tornare. Se l’intervento è parziale, verifica il singolo componente e recupera prima l’ultima modifica. Non forzare l’annullamento se il registro è cambiato.

## Protezioni e limiti

Il piano comprende i due servizi oppure almeno uno dei servizi insieme alla coppia Ethernet e WinHTTP. Le operazioni restano distinte. Ogni passaggio ricontrolla volume, stato previsto e cronologia, crea o verifica il backup e registra l’avanzamento. La rilettura avviene dopo il rimontaggio in sola lettura. Il piano si arresta al primo errore. Le operazioni già verificate restano recuperabili separatamente. La sequenza non è una transazione atomica.

I backup risiedono sullo stesso volume in `Windows/System32/config`. Conserva prima una copia indipendente. Non usare il piano in presenza di errori fisici, ibernazione, BitLocker bloccato o procedure di aggiornamento pendenti. Nessuna scrittura di firmware. La riattivazione Ethernet collaudata riguarda la scheda virtuale Hyper-V. La riparazione relativa a Windows Update agisce sul proxy WinHTTP locale a 32 e 64 bit. Altri errori di Windows Update richiedono diagnosi separate.

## Prove sulla copia Windows 11

Il banco ha riutilizzato l’immagine con quattro guasti reali preparata per la RC19. I registri iniziali della copia di lavoro corrispondevano a quelli misurati sul caso originario, Windows 11 Enterprise Evaluation x64 build 26300. Le prove hanno usato QEMU con disco di lavoro VHDX e immagine USB di sola lettura.

| Componente | Stato guasto e ripristinato | Stato riparato |
| --- | --- | --- |
| Spooler | Avvio disabilitato | Avvio automatico |
| Windows Search | Avvio disabilitato | Avvio automatico, ritardo invariato |
| Ethernet Hyper-V | Scheda disabilitata | Scheda abilitata nella configurazione |
| WinHTTP 32 e 64 bit | Proxy locale del banco prova | Accesso diretto |

### Esito delle sessioni

| Build | Modalità | Consulto | Passaggi verificati | Conferme del piano | Tasti dopo la conferma |
| --- | --- | --- | ---: | ---: | ---: |
| O2 | Riparazione BIOS | GemRouter, WPA2 | 4 | 1 | 0 |
| O2 | Ripristino UEFI a freddo | Senza scheda di rete | 4 | 1 | 0 |
| O3 | Riparazione BIOS | GemRouter, WPA2 | 4 | 1 | 0 |
| O3 | Ripristino UEFI a freddo | Senza scheda di rete | 4 | 1 | 0 |
| O3 | Riparazione BIOS | GemRouter, WPA3 | 4 | 1 | 0 |

Ogni riga rappresenta un avvio distinto. Le tre riparazioni sono partite da **una richiesta nella chat Linux** ciascuna. GemRouter ha scelto gli strumenti di diagnosi e ha completato quattro analisi in parallelo. Le connessioni al provider erano reali. QEMU ha usato il kernel di Rescue e il suo initramfs con una sovrapposizione di laboratorio per simulare la radio e il punto di accesso. Il banco ha spento il punto di accesso e verificato la perdita di indirizzamento e DNS prima della conferma. La transazione locale ha proseguito offline.

Il controller ha misurato scritture nulle prima del consenso, avanzamento dei contatori di lettura, scrittura e scaricamento sul disco per ogni intervento e scritture nulle sulla USB. La prima esecuzione ha creato le copie. Le successive hanno verificato e riutilizzato i backup immutabili. Ogni ripristino ha riportato `SYSTEM` e `SOFTWARE` ai byte iniziali. Le due nuove riparazioni hanno riprodotto i byte del primo stato riparato. I registri di transazione e l’intero VHDX cambiano a ogni passaggio.

Per questa serie l’impronta delle prove concatenate è `08b01e36e09f47301b3f8873a24ba6332611ce1e2ca38cb57f9501d7a7d96c02`. Nella cartella di consegna `Prove/chain.json` riassume i cinque passaggi, le osservazioni e gli hash. Le copie grezze dei registri rimangono nel laboratorio. La prima preparazione WPA3 è stata interrotta prima dell’avvio per una cache mancante. Il laboratorio ha ripristinato i pacchetti verificati dall’indice fissato e ha ripetuto l’intera prova.

## Verifica dopo l’avvio di Windows

Il disco riparato da O3 è stato avviato due volte con Windows 11 nella stessa VM Hyper-V con Secure Boot e TPM attivi, senza rete. Prima dell’avvio è stata conservata una copia verificata del disco. Dopo ogni arresto regolare sono stati letti i registri nativi direttamente dal VHDX scollegato, senza riprodurre i log del registro. I due servizi conservavano l’avvio automatico, con ritardo per Windows Search. Il dispositivo Ethernet risultava abilitato e le due viste WinHTTP in modalità diretta.

Il primo rapporto `Prove/prima-lettura.json` ha registrato correttamente le impostazioni ma ha lasciato aperta la verifica di arresto. L’evento kernel 13 di quella sessione era disponibile solo nella seconda lettura. Il controllo aggiornato distingue l’evento del kernel da una chiusura riconosciuta tramite richiesta di arresto, eventi del servizio registro e ora di arresto salvata nel registro. La seconda lettura iniziale ha rilevato che il kernel del guest segnava un’ora anteriore di 1,386 secondi al comando di avvio dell’host. `Prove/bootcheck.json` usa come riferimento la lettura del disco scollegato tra i due avvii. Il controllo richiede anche l’apertura del servizio eventi dopo l’avvio richiesto dall’host, la corrispondenza dell’arresto precedente e la coerenza con il tempo di attività della VM. `rc20_controls.py --boots` confronta entrambe le sessioni con le misure di Hyper-V.

Durante le prove sono diventate indisponibili alcune directory precedenti del laboratorio, compresa quella con il profilo PowerShell Direct. Non sono state modificate autenticazione o politiche di Windows. Le misure confermano avvio e configurazione persistente. Restano da ripetere su questa build stampa di prova, interrogazione dell’indice, connettività e Windows Update online. Gli esiti funzionali della RC19 non sono conteggiati per la RC20.

## Ripetibilità e controlli negativi

- In entrambe le immagini il launcher Windows P97 ha firma Authenticode valida BISP&D S.R.L. e marca temporale. L’audit ha identificato 27 file del motore ClamAV e 6 file delle definizioni e delle firme. Il collaudo RC20 riguarda il nuovo percorso Linux. Non è stato eseguito un aggiornamento delle definizioni in questa prova.

- Il primo ciclo di test ha rilevato che l’ispezione dell’intera catena SYSTEM apriva il registro come singolo servizio anche quando era già stata applicata la modifica Ethernet. La lettura collettiva ora parte dal livello esterno. I vincoli di scrittura dei singoli componenti restano attivi.
- Clippy con avvisi trattati come errori in entrambe le configurazioni. In QEMU sono passati 211 test con il modulo privato e 195 senza chiave. Le 15 combinazioni provate nelle proiezioni sintetiche non rappresentano 15 scenari qualificati sul campo.
- Su copie in memoria delle ricevute reali il verificatore ha respinto 42 alterazioni, incluse autorizzazioni mancanti, ritorno della rete, scritture anticipate e assenza di flush. Ha accettato entrambi i tracciati originali.
- La seconda compilazione dei due eseguibili Linux ha prodotto gli stessi digest. Dopo che alcune directory di vecchie build sono diventate indisponibili, `rc20.py --assets-from-rc19` ha permesso di ricostruire i pacchetti invariati da immagini RC19 verificate dell’edizione corrispondente. Controlla l’impronta dell’intera sorgente, WOF, GPU, Wi-Fi e riferimenti di avvio. Il nuovo core, il launcher e il profilo privato provengono dai rispettivi input di build. La ricostruzione privata ha dato lo stesso SHA-256 dell’immagine O3 già usata nel test.
- Sull’edizione senza chiave in QEMU BIOS sono riusciti 12 passaggi su 544 MiB e 12 su 4.368 MiB, senza scritture sul supporto. VGA virtuale correttamente esclusa dal test Vulkan. Il risultato riguarda i campioni virtuali.

## Cosa serve per la 1.0

Usare un fisso e un portatile di prova recuperabili. Annotare modello, controller del disco, modalità di avvio, scheda Wi-Fi e risultato di collegamento, disconnessione e riconnessione su reti personali WPA2 e WPA3. Tenere separati password e dati cliente. Per gli interventi usare un clone sacrificabile con copia esterna verificata. Provare la stampa, la ricerca di un documento noto, la rete e la ricerca aggiornamenti in Windows dopo l’avvio. Le prove hardware sono descritte nella [scheda per il banco](DIAGNOSTICA_HARDWARE_RC17.md).

Restano da qualificare hardware reale, driver OEM, interruzione di alimentazione nel piano multiplo, percorsi di recupero con supporto indipendente, aggiornamenti online e distribuzione dei componenti concessi in licenza. Prima della distribuzione serve un profilo operativo privo della chiave di test. Le prove su Windows 11 non estendono la qualifica a Windows 10, macOS o Linux installato.
