# KernAid Rescue RC17 e RC18 · Diagnostica hardware dalla chiavetta

Avvia il PC dalla chiavetta, scegli **KernAid grafico** e premi **F6** oppure fai clic su **Hardware**. Attendi il rapporto. Premi **M** per la RAM, **W** per il segnale radio, **V** per la prova schermo o **S** per scegliere un SSD. Le prove sono locali e non richiedono GemRouter. Il normale avvio grafico può acquisire un indirizzo via Ethernet.

**Se la memoria restituisce dati discordanti o il disco segnala errori, sospendi le riparazioni.** Proteggi prima i dati. Una prova rapida riuscita vale solo per il campione esaminato.

## Leggere il rapporto F6

Usa le frecce o la rotella per vedere tutte le righe. **R** ripete le prove rapide. **Esc** torna alla panoramica. Annota i risultati prima di ripetere una prova o aggiornare l’inventario, perché la schermata precedente viene azzerata.

| Voce | Cosa misura | Come interpretarla |
| --- | --- | --- |
| CPU | Confronta la somma dei quadrati da 1 a 65.536, calcolata con interi e in virgola mobile, con il risultato atteso. | La prova impegna un thread per breve tempo. Restano da verificare stabilità sotto carico, altri core e raffreddamento. |
| RAM | Scrive e rilegge quattro sequenze in un’area riservata di 2 o 8 MiB. | Il campione può essere saltato con meno di 128 MiB disponibili, swap attivo o dati insufficienti. Se il difetto è intermittente, programma una prova estesa della memoria. |
| Video PCI e DRM | Conta controller, driver associati, schede e uscite video di cui Linux conosce lo stato. Mostra il carico massimo disponibile al momento. | Un controller senza driver indica un limite della sessione corrente. Accelerazione 3D e memoria video richiedono prove separate. |
| Sensori | Mostra la temperatura più alta leggibile in quel momento per CPU e GPU. | Il valore può mancare se il driver non espone il sensore. Il massimo si riferisce ai canali letti in quel momento. |
| Ethernet | Conta collegamenti attivi e interfacce visibili. Riporta la velocità negoziata più alta e la somma degli errori di ricezione e trasmissione dall’avvio. | Confronta due letture sullo stesso avvio. Il collegamento fisico da solo non garantisce DHCP, DNS o accesso a Internet. |
| Wi-Fi | Conta le interfacce radio e i collegamenti attivi. Se il driver fornisce una misura valida, mostra il segnale in dBm o la qualità nella scala del driver. | Una radio scollegata può essere visibile senza alcun valore di segnale. La qualità grezza non è una percentuale. |
| UEFI e BIOS | Legge la tabella ESRT, la versione numerica quando c’è una sola voce di sistema, gli stati di errore degli ultimi tentativi e la data BIOS disponibile. | Verifica la revisione con il produttore. La RC17 non cerca né installa aggiornamenti del firmware della macchina. |

**n.d.** indica una misura indisponibile. **Prova occupata o scaduta** indica un risultato incerto per quella voce. Leggi le altre righe prima di riprovare. Se l’avviso si ripete, annota la voce e la durata.

## RAM e memoria video

**F6 → M** apre la scelta della memoria. Con **1** usi 64 MiB, con **2** o **Invio** fino a metà della memoria libera con limite di 4 GiB. Con **3** usi fino a tre quarti della memoria libera con limite di 16 GiB. In ogni modalità KernAid riserva 384 MiB alla partenza e riduce il campione quando serve. Se lo spazio è insufficiente o lo swap è attivo, la prova non parte.

Ogni ciclo scrive l’intero campione prima di rileggerlo in ordine inverso. I 12 cicli alternano sequenze di bit, indirizzi e valori calcolati per posizione. Il limite è di otto minuti. **Esc** chiede l’interruzione. Verifica quanti cicli sono terminati e annota i MiB provati. Una prova incompleta lascia il risultato aperto. Le pagine occupate da Linux restano escluse.

Per il calcolo grafico riavvia dalla voce **Diagnostica GPU Intel / AMD** e lascia inserita la chiavetta. Premi **F6 → G → Invio**. Annota il modello rilevato, la quantità provata e gli errori. Il risultato copre quattro passate su un campione di 8–128 MiB. Una GPU integrata può usare RAM condivisa. La prova non certifica l'intera VRAM. Se il display si spegne, riavvia dalla voce grafica normale. Vedi [prova Vulkan e limiti](RC17_GPU.md).

## Prova visiva dello schermo

Dal rapporto F6 premi **V** oppure scegli **Schermo**. Annota la risoluzione indicata nella guida. È quella usata da Rescue e può differire dalla risoluzione nativa del pannello.

1. Seleziona un’anteprima con il mouse o premi il numero corrispondente. **Invio** sulla schermata iniziale comincia dalla griglia.
2. Controlla tutta la superficie, inclusi angoli e bordi. A schermo intero il cursore scompare. La figura resta ferma finché intervieni. **Invio** o **Spazio** passa alla successiva.
3. Premi **0** o fai clic sulla figura per tornare alle istruzioni. Dopo il nero, **Invio** torna alla guida. **Esc** riapre il rapporto F6 senza ripetere le prove.

| Tasto | Figura | Cosa osservare |
| --- | --- | --- |
| **1** | Griglia | Verifica che il contorno bianco sia visibile sui quattro lati e che le linee siano continue. Annota tagli o deformazioni. |
| **2** | Gradienti | Dall’alto vedi le scale di grigio, rosso, verde e blu. La luminosità cresce da sinistra a destra. Annota salti evidenti, bande irregolari o colori inattesi. |
| **3**, **4**, **5** | Rosso, verde, blu | Cerca punti che restano scuri o di un altro colore nella stessa posizione. |
| **6**, **7** | Bianco e nero | Controlla uniformità e macchie sul bianco. Sul nero cerca punti luminosi persistenti. Il nero uniforme è una schermata prevista. |

Il tecnico registra l’esito. Se vedi un’anomalia, annota numero della figura e posizione. Quando possibile ripeti con un altro cavo o monitor per distinguere un difetto dello schermo da un problema del collegamento. La prova non misura accelerazione 3D o integrità della memoria video.

## Wi-Fi nella sessione Rescue

In RC18, per usare GemRouter stacca il cavo e premi **F4 → W**. Scrivi il nome della rete, premi **Invio**, digita la password mascherata, poi premi **Invio**. Prova **F3** solo quando compare il collegamento. Se la rete richiede credenziali aziendali o un portale web, passa a Ethernet o a un hotspot WPA2/WPA3 Personal. **F4 → W → D** disconnette la radio. **F6 → W** è la prova separata del segnale e richiede una radio inattiva.

La richiesta grafica **Hardware**, compresa la ripetizione con **R**, avvia il caricamento dei driver radio. In RC18 puoi caricarli anche quando chiedi una connessione. La fase ha un limite di due secondi e può lasciare una copertura parziale. La riga **Rete PCI 0280** viene raccolta prima del caricamento. Se segnala un possibile controller senza driver, ripeti una volta con **R** e confronta anche le interfacce Wi-Fi. La classe PCI da sola non identifica una radio e non include le chiavette USB.

| Famiglia inclusa | Moduli per i dispositivi |
| --- | --- |
| Atheros | `ath5k`, `ath9k` |
| Intel PCIe e CNVio compatibili | `iwlwifi` e `iwlmvm` |
| MediaTek PCIe e USB | `mt7921e` e `mt7921u` |
| Realtek PCIe | `rtw88_8821ce`, `rtw88_8822be`, `rtw88_8822ce`, `rtw88_8723de` |
| Realtek USB | `rtw88_8821cu`, `rtw88_8822bu`, `rtw88_8822cu`, `rtw88_8723du` |
| Realtek PCIe | `rtw89_8851be`, `rtw89_8852ae`, `rtw89_8852be`, `rtw89_8852bte`, `rtw89_8852ce`, `rtw89_8922ae` |

L’immagine include le dipendenze dei moduli, i file Realtek per il caricamento temporaneo nel dispositivo, il database regolamentare firmato e lo strumento `iw`. L’elenco indica il contenuto della build. Ogni modello e revisione richiede una prova fisica. La RC17 aggiunge Intel AX200, AX210 e alcune AX201 e AX211, MediaTek MT7921 PCIe o USB e MT7922 PCIe. Vedi [driver e file inclusi](RC17_WIFI.md).

F6 non cerca reti e non effettua associazioni. Interroga lo stato del collegamento già attivo nella sessione Linux e scarta i campi identificativi. Se disponibile, un valore di −50 dBm indica un segnale più forte di −75 dBm. Non aspettarti che Rescue erediti la connessione di Windows. Con una sola radio compatibile inattiva, **W → Invio** chiede una misura passiva di massimo 20 secondi. Annota il valore più forte ricevuto e verifica che la radio sia tornata inattiva. La misura riguarda l’ambiente radio e non conferma la connessione a Internet. Per il consulto GemRouter usa Ethernet.

## Lettura SSD a campione

1. Apri **Dischi** con **F2** e premi **R** per aggiornare inventario e SMART. Annota nome, capacità e stato del disco di prova. Se due dischi sono indistinguibili, fermati.
2. Premi **F6**, attendi il rapporto e scegli **Prova SSD** con **S**. L’elenco mostra anche unità che potrebbero essere escluse dai controlli successivi.
3. Ricontrolla nome e capacità. **Verifica** avvia subito la prova sulla riga scelta. Puoi usare la cifra mostrata sulla riga visibile oppure **Tab** e **Invio** sul pulsante selezionato. Il numero dipende dall’inventario corrente.
4. Annota il messaggio iniziale, lo SMART precedente alla lettura, il conteggio, il tempo totale di campionamento e la lettura più lenta. Dal risultato, **Esc** o **S** riapre la scelta del disco. Un altro **Esc** torna al rapporto hardware.

La prova richiede un disco fisso non rotazionale, libero, con identità verificata e protezione in sola lettura anche sulle partizioni. KernAid controlla che i volumi siano smontati, richiede accesso esclusivo e rilegge SMART prima di procedere. Esclude i supporti di avvio e di lavoro riconosciuti. Eventuali problemi già rilevati sui volumi possono bloccare la prova.

| Esito | Azione del tecnico |
| --- | --- |
| Campioni leggibili e **64/64** | Sono stati letti 64 blocchi da 64 KiB distribuiti dall’inizio alla fine, in tutto 4 MiB. I GiB indicati descrivono la capacità del disco. Restano da valutare la superficie restante e l’integrità dei file. |
| SMART incerto o assente | Lascia l’originale protetto. L’interfaccia potrebbe non esporre SMART. Evita di forzare la prova. |
| Disco occupato o identità incerta | Attendi la conclusione delle altre operazioni. Se il disco è stabile, aggiorna con **F2** e **R** e riconferma la destinazione. |
| Lettura diretta non disponibile | Registra un risultato inconcludente. La prova richiede lettura diretta e non passa alla cache. |
| SMART a rischio, lettura incompleta o fallita | Ferma le prove sull’originale. Dai priorità alla conservazione dei dati e al recupero su copia. |
| Tempo limite raggiunto | Registra il conteggio parziale. Evita tentativi ripetuti. Il campionamento ha un limite di cinque secondi, separato dai controlli preliminari. |

## Se la grafica non parte

Nel menu di avvio scegli **Emergenza - testo senza rete**. Al prompt premi **H** e **Invio**. Attendi il rapporto e premi di nuovo **Invio** per tornare. La rete resta disattivata. In **Console testuale con rete**, lo stesso comando legge le interfacce già disponibili. Entrambe le modalità testuali lasciano inattivo il caricatore Wi-Fi di F6. La scelta del disco per il campionamento SSD richiede la grafica. **S** nella console testuale richiede lo spegnimento.

## Qualifica fisica sul fisso e sul portatile

Ripeti la lista per ciascun PC di laboratorio. Prepara la chiavetta della versione da collaudare, alimentazione stabile, un cavo e una porta Ethernet funzionanti, un SSD di prova senza dati importanti e un elenco dei modelli di rete installati. Se disponibili, usa un SSD SATA su una macchina e un NVMe sull’altra. Per la prova radio serve almeno una scheda della tabella.

- [ ] Avvia a freddo senza cavo. Attendi la panoramica e apri F6. La schermata deve restare utilizzabile anche in assenza di rete. Registra eventuali tempi scaduti.
- [ ] Scorri fino alla voce firmware. Verifica che le righe siano leggibili, che i calcoli risultino corretti e che il rapporto indichi la quantità effettiva di RAM provata. Registra ogni misura mancante separatamente.
- [ ] Premi **M → 3**. Annota MiB, cicli ed esito. Verifica anche **Esc** durante una seconda prova.
- [ ] Per Intel i915 o AMD amdgpu compatibili ripeti l’avvio con la voce GPU e usa **G → Invio** da F6. Confronta il tipo di GPU rilevato con quello installato.
- [ ] Premi **V**. Controlla le sette figure, la scomparsa del cursore e la permanenza del colore in assenza di comandi. Prova **0** per rivedere la guida e **Esc** per recuperare lo stesso rapporto. Annota risoluzione e difetti visivi.
- [ ] Collega il cavo alla porta attiva. Attendi la negoziazione e premi **R** nella pagina Hardware. Il numero di collegamenti deve aumentare sulla porta provata. Annota velocità ed errori. Scollega il cavo e ripeti il controllo.
- [ ] In RC18, prova una rete di laboratorio senza cavo. Controlla prima il rifiuto di una password errata, poi il collegamento con la password corretta. In F3 chiedi «Cerca sul web driver». Annota l’esito di GemRouter e della ricerca, senza salvare identificativi della rete. Scollegati, riavvia e verifica che Rescue non si riconnetta da solo.
- [ ] Con una scheda Wi-Fi prevista, confronta il primo rapporto e la ripetizione. Cerca un’interfaccia radio effettiva. La sola riga dei moduli caricati non basta. Prova **W → Invio** con una sola radio inattiva. Annota il valore e lo stato finale della radio. Se la misura manca, registra il messaggio intero.
- [ ] Esegui la lettura sul solo SSD di prova idoneo. Cerca **64/64** e annota i tempi. Se il controllo si ferma prima, conserva la dicitura precisa.
- [ ] Se hai un disco rotazionale di laboratorio sano e identificato, verifica che il campionamento SSD venga rifiutato. Non provocare guasti né scollegare unità durante la prova.
- [ ] Riavvia in emergenza testuale. Controlla che **H** mostri il rapporto, segnali la rete disattivata e consenta di tornare al prompt.

### Scheda di riscontro

Compila una riga per macchina e per avvio. Usa **superato**, **fallito** o **non verificato** per ciascuna prova. Una funzione assente resta non verificata. Riporta gli errori a parte con la sequenza dei tasti. Evita seriali, indirizzi di rete, nomi delle reti e dati del cliente.

| Macchina e versione Rescue | Avvio e modalità | CPU e RAM | Video e sensori | Ethernet | Scheda Wi-Fi e segnale | SSD e conteggio | Firmware e note |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Fisso | | | | | | | |
| Portatile | | | | | | | |
