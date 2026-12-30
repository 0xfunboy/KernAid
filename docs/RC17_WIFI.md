# RC17 · Wi-Fi da chiavetta

Avvia **KernAid grafico**, apri **Hardware** con **F6** e scorri fino a **Rete**. Se il primo controllo è parziale, attendi qualche secondo e premi **R**. Il test funziona offline.

| Cosa compare | Come interpretarlo |
|---|---|
| Moduli caricati | Il kernel ha caricato i driver. Verifica anche il numero di interfacce visibili. |
| Driver Wi-Fi | Linux ha associato quel driver a un’interfaccia radio. La riga compare solo se il collegamento è osservabile in sysfs. |
| Segnale in dBm | Il driver ha fornito una misura per un collegamento attivo. Un valore di −50 dBm indica un segnale più forte di −75 dBm. |
| Qualità | È un valore sulla scala del driver. Confrontalo solo sulla stessa scheda. |
| Segnale n.d. | Può mancare un collegamento attivo o una misura valida. Da solo questo risultato non indica un guasto. |

Il controllo **F6** carica i driver su richiesta locale e legge solo i collegamenti esistenti. La modalità di emergenza con rete disattivata salta le prove Wi-Fi. In RC17 il consulto GemRouter richiede Ethernet. Da RC18 premi **F4 → W** per inserire il nome della rete e la password, poi apri **F3**.

## Misurare il segnale prima della connessione

Da **Hardware** premi **W**, poi **Invio**. Per interrompere la misura premi **Esc** e attendi l’esito del ripristino. Serve una sola interfaccia radio riconosciuta, in modalità client, amministrativamente inattiva e senza collegamento. Se ci sono più radio o lo stato risulta incerto, la prova si ferma.

La prova attiva temporaneamente l’interfaccia nella sessione Linux, richiede a `iw` una scansione passiva con risultati nuovi e attende fino a venti secondi per la lettura. Non richiede sonde attive, associazione, indirizzo IP o password. Mostra esclusivamente il segnale più forte in dBm. Non salva nomi di rete o indirizzi e non invia la misura al modello.

Il valore può provenire da una rete vicina. Per verificare la ricezione, ripeti la prova in due posizioni rispetto a un access point di laboratorio. Se il driver fornisce soltanto la qualità relativa o rifiuta la scansione, la misura rimane indisponibile. Il test tenta di riportare inattiva solo l’interfaccia che ha attivato. Se il ripristino resta incerto, riavvia Rescue.

### Verifica della procedura in laboratorio

Il [codice di iw](https://kernel.googlesource.com/pub/scm/linux/kernel/git/jberg/iw/+/refs/heads/master/scan.c) documenta le opzioni della scansione. Nella prova senza dischi o rete esterna, una radio simulata dal kernel ha superato attivazione, ascolto passivo e ritorno allo stato inattivo. Con il primo limite di otto secondi il processo si interrompeva. La prova finale ha usato il limite di venti secondi sugli strumenti della build L3. Questa verifica riguarda i comandi e il ripristino dello stato. La misura in dBm e il riconoscimento del singolo modello richiedono una radio fisica.

## Prova fisica da registrare

1. Annota il modello della scheda e il tipo di connessione. Per un adattatore USB collegalo prima della prova.
2. Verifica che il PC arrivi alla grafica senza attendere la radio. Apri **F6** e annota l’esito di caricamento, il numero di interfacce e la riga **Driver Wi-Fi**. Ripeti con **R**.
3. Confronta la famiglia del driver con la scheda presente. Se il driver manca o il risultato resta parziale, registra il modello esatto e le due letture. Su una macchina senza radio verifica che non sia indicato alcun driver associato.
4. Prova **W** una volta fino alla fine e un’altra volta interrompendo l’ascolto con **Esc**. Controlla in entrambi i casi che la radio torni inattiva e che la prova si possa ripetere.
5. Verifica separatamente che in emergenza con rete disattivata compaia il messaggio di prova esclusa. Una VM con solo Ethernet non qualifica una radio fisica.

## Copertura da qualificare

La RC17 conserva la selezione Realtek e Atheros della RC16. Le famiglie aggiunte sono candidate alla prova fisica. La revisione e l’abbinamento alla piattaforma possono richiedere un file diverso da quelli inclusi. Per le famiglie previste dal kernel consulta la documentazione Linux Wireless per [Intel](https://wireless.docs.kernel.org/en/latest/en/users/drivers/iwlwifi.html) e [MediaTek](https://wireless.docs.kernel.org/en/latest/en/users/drivers/mediatek.html).

| Schede da provare | Moduli principali | Firmware Wi-Fi incluso |
|---|---|---|
| Intel AX200 e alcune AX201 | `iwlwifi`, `iwlmvm` | `cc-a0-77`, `QuZ-a0-hr-b0-77` |
| Intel AX210 e alcune AX211 | `iwlwifi`, `iwlmvm` | `ty-a0-gf-a0-89`, `so-a0-gf-a0-89` e i relativi PNVM |
| MediaTek MT7921 PCIe o USB | `mt7921e` o `mt7921u` | Coppie patch e RAM per MT7961, varianti 1 e 1a |
| MediaTek MT7922 PCIe | `mt7921e` | Coppia patch e RAM per MT7922 |

## Verifica della build privata

`tools/rescue-core/rc17_wifi.py` estende `rc16_wifi.py` con dieci moduli Debian per Linux `6.12.117+deb13-amd64`, dodici file firmware e i due avvisi originali dei pacchetti `firmware-iwlwifi` e `firmware-mediatek` versione `20250410-2`. I file vengono caricati in memoria nella sessione live. La prova lascia invariati i dischi e il firmware persistente del PC.

La build usa gli archivi locali verificati con SHA-256. Gli hash dei pacchetti sono ricavati dall’indice Debian `non-free-firmware/binary-amd64/Packages.xz` di Trixie associato a `InRelease` in `rc6_packages.lock.json`. Nell’immagine, `/usr/share/doc/kernaid/wifi.json` elenca origine, file e percorsi degli avvisi di licenza. Conservare gli avvisi insieme ai binari originali.

La funzione `audit` controlla il contenuto aggiunto, l’ordine dei 60 moduli del gruppo radio e la separazione dalle liste di avvio. Il caricatore Rust accetta solo quella sequenza e limita a due secondi l’attesa per il gruppo. Il controllo della rete ha un limite indipendente di 3,9 secondi. Un modulo rimasto occupato impedisce un secondo caricamento concorrente.
