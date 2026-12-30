# KernAid RC18 · Rescue Linux e Windows P97

**Edizione di laboratorio x64** · 30 dicembre 2026 · [Guida del tecnico](../tools/rescue-core/INIZIA-QUI-RC18.html)

## Quale immagine usare

Ogni file è un’immagine raw completa da 1 GiB. La scrittura sostituisce il contenuto della chiavetta. Da Windows apri `KernAid.exe` sul volume. Per usare Linux riavvia dalla USB e scegli **KernAid grafico**. Conserva l’edizione privata sotto il controllo del tecnico. Chi ne possiede una copia può riutilizzare il profilo di test.

| Immagine | SHA-256 |
| --- | --- |
| `KernAid-USB-PRIVATE-RC18-P97-x64.img` · M3, GemRouter e piani offline | `189aa5c70f7b0de6690c1bd31991a70aba8b97905947947a356d786a5f4c1595` |
| `KernAid-USB-RC18-P97-x64.img` · senza chiave, diagnosi Rescue | `e8c569404e55f2e5801b9e9a8f17d83b6f984033e84440b0855bcca5bc788314` |

## Collegamento senza cavo

1. Scollega Ethernet. Con una sola radio compatibile inattiva premi **F4 → W**. Puoi arrivare al pannello anche dalla chat senza collegamento. Il caricamento dei driver radio avviene su richiesta.
2. Scrivi l’SSID completo rispettando maiuscole e spazi. Premi **Invio** e inserisci la password nel campo mascherato. Il nome accetta fino a 32 byte e la password da 8 a 63 caratteri ASCII. Layout italiano con pulsanti per i simboli. Premi **Invio**. Con **Esc** puoi annullare un tentativo in corso.
3. Attendi **Wi-Fi connesso**. La scritta conferma l’indirizzo DHCP. Per verificare anche la connettività esterna, premi **F3** e chiedi «Cerca sul web driver». Controlla l’anteprima e conferma il consulto. Un collegamento a Internet non garantisce da solo la disponibilità del provider.
4. Per terminare la sessione premi **F4 → W → D**. Per misurare il segnale con la radio inattiva usa **F6 → W**. La modalità di emergenza resta senza rete.

Rescue supporta WPA2 e WPA3 Personal. Inserisci il nome a mano. Reti aperte, autenticazione aziendale, portali di accesso e selezione fra più radio non sono disponibili. Le credenziali Wi-Fi restano nella sessione in memoria. Il campo password è separato dal testo della chat. Il client riceve la password su un socket locale e richiede conferma prima di abilitare il profilo. La chiavetta non salva il profilo di rete.

## Prove radio

Il banco QEMU aggiunge due radio simulate tramite `mac80211_hwsim`. Una fa da punto di accesso e usa il collegamento esterno virtuale. L’ambiente di Rescue vede soltanto la seconda radio e il loopback. Il banco richiede una route predefinita su `wlan0`, verifica le risposte degli strumenti e controlla che alla fine spariscano route e DNS. Il client Wi-Fi viene caricato dal volume USB in sola lettura. Il simulatore e il programma del punto di accesso rimangono nel laboratorio.

| Prova M3 | Esito |
| --- | --- |
| WPA3 Personal, autenticazione SAE obbligatoria | Indirizzo DHCP, risposta GemRouter, misure locali e due riferimenti Microsoft Learn |
| WPA2 Personal | Password errata respinta senza accesso AI, nuovo tentativo riuscito, due riferimenti Microsoft Learn |
| Interruzioni | Annullamento durante l’associazione, nuovo collegamento, spegnimento del punto di accesso e rilascio della rete senza consulto AI |
| Cambio di interfaccia | Il test separato del gestore DHCP con interfacce simulate verifica il ritorno a Ethernet e il rifiuto di un rinnovo Wi-Fi obsoleto |

## Riparazione di Windows 11 dalla chat Linux

Sul solo guest sacrificabile Hyper-V, Windows 11 Enterprise Evaluation build 26300, il controllo iniziale ha verificato due servizi in esecuzione e la coda di stampa vuota. Il banco ha registrato la configurazione precedente, poi ha fermato e disabilitato i servizi reali Spooler e WSearch tramite le API di Windows. La verifica del guasto precede lo spegnimento regolare della VM.

La chat di Rescue ha lavorato su copie scollegate di quel disco. Queste prove usano l’immagine USB privata in avvio UEFI con **Ethernet virtuale** per il consulto. La prova della rete wireless è separata. Il banco ha controllato le chiamate effettive a GemRouter e agli strumenti, poi ha interrotto la rete prima del piano. Ha confermato il piano locale con la tastiera virtuale. Il modello non sceglie il disco né autorizza una scrittura.

| Fase | Spooler | WSearch | Verifica |
| --- | --- | --- | --- |
| Guasto | Disabilitato | Disabilitato | Windows e lettura indipendente del registro |
| «Ripara servizio di stampa» | Automatico | Disabilitato | Un solo byte diverso nella copia di SYSTEM |
| «Ripara servizio di ricerca» | Automatico | Automatico | Un altro byte diverso nella copia di SYSTEM |
| Annullamento ricerca e poi stampa | Disabilitato | Disabilitato | SYSTEM, SYSTEM.LOG1 e SYSTEM.LOG2 identici agli originali del guasto |
| Ripetizione di entrambi gli interventi | Automatico | Automatico | Backup invariati, stessa configurazione finale |

La prima sequenza usa M1 per la stampa, M2 per la ricerca, entrambi gli annullamenti e la ripetizione. La versione privata distribuita M3 incorpora l’ultima modifica al controllo della password. Su una copia nuova dello stesso guasto, M3 ha ripetuto i due interventi dalla chat. Il confronto verifica l’impronta dell’intero disco tra le sessioni, i backup dei servizi, l’esatto byte modificato, i log di Windows e la rilettura in sola lettura. Il rollback è stato esercitato sulla sequenza precedente.

Dopo entrambe le sequenze abbiamo riavviato in Hyper-V la copia riparata, con la rete scollegata. Windows ha trovato **Spooler e WSearch in esecuzione**. Su M3 la prova Microsoft Print to PDF ha creato un nuovo PDF di una pagina da 168.822 byte. Il controllo ha verificato il contenuto grafico e la coda vuota. Una query all’indice di Windows ha trovato il documento di prova. La stampa fisica rimane da provare.

Nella cartella di consegna, `Prove/verifica-rc18.json` distingue la sequenza con rollback dai due interventi della versione finale. `Prove/conferma.json` riassume i controlli in Windows. `Prove/audit-final.json`, `Prove/repro.json` e `Prove/firme.json` riportano rispettivamente contenuto delle immagini, ricompilazione e firme.

## Verifiche e limiti

Le prove del profilo standard e del profilo di laboratorio coprono rispettivamente 179 e 192 test Linux. Clippy è passato in entrambi i profili. La ricompilazione dai sorgenti finali ha riprodotto i due binari Linux. La prova BIOS senza chiave ha completato 12 passate su 528 MiB di RAM virtuale. Il test GPU ha indicato correttamente che la VGA virtuale non era idonea. La verifica FAT16 su copia in memoria controlla anche le aree Wi-Fi e GPU.

I due launcher P97 inclusi corrispondono agli eseguibili Windows con firma Authenticode valida e marca temporale di BISP&D S.R.L. La firma degli eseguibili non copre il supporto di avvio. Il [pacchetto radio](RC18_WIFI_PACK.md) ha un manifesto separato.

**Prima della 1.0** restano la [prova hardware su fisso e portatile](DIAGNOSTICA_HARDWARE_RC17.md), le radio reali, i driver OEM, GPU e VRAM, il recupero su disco indipendente, le prove di interruzione su USB e la verifica dei diritti di distribuzione. L’edizione privata contiene credenziali di test. Non distribuirla come versione di produzione.
