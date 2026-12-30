# KernAid RC21 · Rescue Linux O4 e Windows P97

**30 dicembre 2026 · x64 · collaudo di laboratorio** · [Guida del tecnico](../tools/rescue-core/INIZIA-QUI-RC21.html)

## Quale immagine usare

| Immagine raw da 1 GiB | SHA-256 |
| --- | --- |
| `KernAid-USB-PRIVATE-RC21-P97-x64.img` · profilo di test e riparazioni Rescue | `9442452e4dedfc456605f374b414a13bacb5b66b7c67d26d8c765bd95bfddb8a` |
| `KernAid-USB-RC21-P97-x64.img` · senza chiave, diagnosi Rescue | `ce1150cb938b32372fc69386dbcdc6a94fc67df2b09f7848db2b763b34fa1c9a` |

Scegli una sola immagine. Scrivila su una chiavetta dedicata usando DD in Rufus se richiesto. La scrittura sostituisce il contenuto della chiavetta. In Windows apri **KernAid.exe** dal volume USB. Per un PC che non si avvia, fai il boot dalla chiavetta. Il profilo di test nella versione privata può essere riutilizzato da chi possiede il supporto. Tienilo in laboratorio.

## Prova dal banco

1. Prima di lavorare sul disco prepara una copia esterna verificata. Con **F4 → W** puoi collegare Rescue al Wi-Fi. Apri **F3** e chiedi «Ripara la stampa, la ricerca di Windows, la rete e Windows Update».
2. Seleziona il volume NTFS, premi **A** e leggi le condizioni rilevate. **G** apre il consulto GemRouter con anteprima dei dati. In laboratorio la radio è stata scollegata dopo il consulto.
3. Premi **P**, verifica il piano e usa **S** per autorizzarlo una volta. Controlla la rilettura di ciascuna modifica. Per annullare prima di riavviare Windows torna all’elenco con **L** ed esamina il ripristino con **U**. Le eventuali modifiche di terzi richiedono una verifica manuale.
4. In Windows stampa una pagina e controllane il contenuto, verifica che la coda sia vuota e cerca un documento già indicizzato. Controlla la scheda di rete e il proxy. Solo con la configurazione attesa verifica gli aggiornamenti online. Una stampante fisica richiede anche il controllo del foglio in uscita.

## Perché una nuova versione

Su una seconda installazione di Windows 11 Enterprise Evaluation italiana, build 26300, la RC20 O3 bloccava il piano prima della conferma. La misura del disco virtuale ha registrato **zero byte scritti**. Nel file `SOFTWARE.LOG1` dopo la sequenza attiva c’erano dati residui di una rotazione precedente. Alcuni campi allineati imitavano una possibile intestazione e la diagnosi generica impediva di capire quale controllo non fosse passato.

La RC21 distingue questo caso nel lettore dei log di rete. Per escludere un’intestazione servono insieme una dimensione impossibile per il log e per lo spazio rimasto, un’estensione oltre l’hive, una prima pagina impossibile, nessuna posizione della firma corrispondente e un controllo dell’intestazione non valido. Devono seguire record precedenti verificati. Rimangono obbligatori i controlli sulla sequenza attiva e sulle pagine del registro originale. Il lettore non cancella i log e non ne riproduce le modifiche. Un blocco del piano identifica ora il registro interessato. [Formato dei record HvLE](https://github.com/msuhanov/regf/blob/master/Windows%20registry%20file%20format%20specification.md#log-entry)

## Prove

La VM Hyper-V è la stessa KernAid-LAB. Il profilo del vecchio Windows non era più disponibile. Ho conservato il disco RC20 e installato su un nuovo VHDX la stessa ISO di [Windows 11 Enterprise Evaluation](https://www.microsoft.com/it-it/evalcenter/download-windows-11-enterprise) verificata con SHA-256 `768bbee59cdab88a552fed6fb8cf13e6eb0be91884460838d947841a247303cc`. Accesso con PowerShell Direct e profilo locale protetto. L’installazione di riferimento è conservata spenta e in sola lettura. Il vecchio checkpoint 03 ha un disco mancante e non va usato come copia di recupero.

Il banco ha riprodotto i guasti con i servizi Spooler e WSearch disabilitati, la scheda Hyper-V in errore 22 e il proxy WinHTTP rivolto a una porta locale inutilizzata. Ha conservato due backup protetti e verificato il guasto prima di spegnere Windows. Le prove Linux usano lo stesso disco staccato e gli stessi guasti per RC20 e RC21.

| Passaggio | Esito verificato |
| --- | --- |
| RC21 O4, Wi-Fi simulato WPA2 | GemRouter attivo. Un piano per stampa, ricerca, Ethernet e proxy. Una conferma locale e quattro riletture riuscite. |
| Riavvio Rescue UEFI senza scheda di rete | Ripristino inverso dei quattro componenti. SYSTEM e SOFTWARE identici byte per byte agli originali. Stesse impronte dei quattro log. |
| RC21 O4, Wi-Fi simulato WPA3 | Nuova richiesta dalla chat, GemRouter e seconda riparazione completa. Nessun input dopo la conferma. |

Le due riparazioni sono state eseguite offline dopo il consulto. Un lettore indipendente ha controllato le copie e le transizioni dei registri tra ogni prova. Impronta della catena di verifica `7ff1798a4cdbea2e81eb4bb135eae66907f9f55a5ef25f7d19bda334f1ccfa0c`. Il verificatore ha respinto 42 ricevute alterate. Il confronto integrale riguarda gli hive interessati, non tutto il disco virtuale.

## Verifica funzionale dopo il ritorno a Windows

| Controllo | Misura |
| --- | --- |
| Accesso | Due avvii di Windows, sessioni PowerShell Direct autenticate. |
| Stampa | Una pagina Microsoft Print to PDF per avvio. PDF distinti da 168.009 byte, codice grafico verificato e nessun lavoro residuo. Manca la prova su carta. |
| Ricerca | Lo stesso documento sintetico, con contenuto controllato, è stato ritrovato tramite l’indice di Windows su entrambi gli avvii. |
| Rete | Stessa scheda virtuale, errore PnP passato da 22 a 0 e WinHTTP diretto. Verificate anche le due viste del registro. |
| Windows Update | Seconda ricerca online completata in 8,186 s. Cinque aggiornamenti software disponibili. Codice WUA 2, zero errori e zero avvisi. Collegamento al Default Switch per 12,238 s, poi disconnessione verificata. |

La prima ricerca online aveva restituito cinque risultati in 49,450 s. Il banco ha scartato il ciclo come incompleto perché Windows segnalava operazioni sui file da concludere al riavvio. Dopo uno spegnimento regolare e un nuovo avvio, l’indicazione era scomparsa. La nuova stampa è legata alla prova precedente tramite il documento e la ricevuta originali. Il controllo finale ha confermato lo stesso volume, la stessa sessione di avvio e l’assenza di operazioni in sospeso. Non è stato richiesto di scaricare o installare aggiornamenti.

Questa prova verifica il recupero del collegamento e la ricerca online dopo il guasto del proxy e della scheda. Non testa l’installazione di una patch, la riparazione di un archivio componenti corrotto o guasti del servizio Windows Update. Le radio WPA2 e WPA3 sono simulate. Il consulto GemRouter e la ricerca Windows Update sono reali.

## Verifiche di build e limiti

- Clippy senza avvisi in entrambi i profili. In QEMU sono passati 212 test con il modulo privato e 196 senza. Una compilazione da una nuova directory ha riprodotto le impronte di entrambi gli eseguibili Linux.
- L’audit delle immagini finali ha verificato le due edizioni, i manifesti di avvio e i componenti inclusi. Il launcher Windows P97 ha firma Authenticode valida BISP&D S.R.L. e marca temporale in entrambe le immagini. La firma riguarda il launcher, non l’intera immagine USB.
- In QEMU BIOS l’edizione senza chiave ha completato 12 passaggi di memoria su 544 MiB e 12 su 4.368 MiB senza scritture sul supporto. L’adattatore VGA virtuale non consente la prova Vulkan.
- La 1.0 richiede ancora prove fisiche su fisso e portatile con schede Wi-Fi, GPU e driver OEM reali, stampa su carta, interruzione controllata del piano multiplo, recupero da supporto indipendente e verifica delle condizioni di distribuzione. Prima dell’uso fuori laboratorio serve un profilo operativo privo della chiave di test. Questa prova non qualifica Windows 10, macOS o Linux installato.
