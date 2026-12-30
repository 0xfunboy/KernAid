# KernAid Rescue RC12 F5 e Windows P93

**30 dicembre 2026 · x64 · collaudo di laboratorio.** Questa versione non è una 1.0 per PC dei clienti. L'immagine da 1 GiB contiene Rescue Linux e il programma Windows portatile con il motore ClamAV e le definizioni. La firma BISP&D S.R.L. si riferisce ai programmi Windows. Controllare separatamente il digest dell'immagine. Per la scrittura e i tasti vedere la [guida rapida](../README.md).

## Impronte SHA-256

| Artefatto | SHA-256 |
| --- | --- |
| KernAid-USB-PRIVATE-RC12-P93-x64.img | `148443a8b3aeea2f724c23007780a1ffba55dc7b0ab8e9d1030e4487affd0237` |
| KernAid-USB-RC12-P93-x64.img | `acc4ad1bfaf2dc3e0b21f7425765690cb00da34620e7dccfa946a0642987a5f9` |
| KernAid.exe privato | `a9b95b2efacbcccd08d5e87362d33e551cbf3edf8785a1649eea69a762b64aa8` |
| KernAid.exe senza chiave | `f7b06c2fddd57d604821b48724efabbd2b6c315bdead79246bd89c55d3185027` |

La variante privata contiene il profilo di test riutilizzabile. Tenere il supporto sotto controllo del laboratorio. La variante senza chiave esclude gli interventi offline sperimentali sulla rete. La prova operativa con GemRouter riguarda la privata.

## Cosa fa l'assistente Linux

Il tecnico descrive il problema in F3, seleziona l'installazione e verifica cosa verrà inviato con G. Il [coordinatore](../packs/linux/src/bin/core/harness.rs) limita tempo e chiamate e distingue i dati dal testo delle istruzioni. Il modello può richiedere misure aggiuntive fra strumenti tipizzati. La revisione può dividere i riscontri di rete e Update in due analisi parallele. I riscontri raccolti sul sistema Rescue e quelli letti su NTFS hanno origine diversa. Una rete funzionante sulla chiavetta non dimostra che Windows riesca a collegarsi.

L'analisi di GemRouter non decide quale operazione è autorizzata. La modifica richiede conferma locale del piano e una nuova lettura. Il modello non dispone di una shell amministrativa. Il ripristino Ethernet copre una singola scheda sintetica Hyper-V. Il controllo WinHTTP esamina le due viste e rifiuta configurazioni non idonee. Il numero della porta non è codificato nel prodotto. Un proxy locale può essere del tutto legittimo. Controllare VPN, filtri e gestione aziendale prima di confermare la connessione diretta.

## Prove sulla chiavetta con Windows 11 su disco virtuale

Ho utilizzato un'installazione di Windows 11 in Hyper-V e una sua copia sacrificabile, con la VM spenta e il disco staccato durante i passaggi in QEMU. Il test UEFI ha usato il programma grafico della chiavetta, una tastiera USB virtuale e richieste in italiano. Le azioni e le conferme sono state inviate in laboratorio. I controlli di Hyper-V e del lettore offline sono indipendenti dall'interfaccia.

| Passaggio | Risultato osservato |
| --- | --- |
| Prima del guasto | Conservato il punto di partenza e il backup verificabile della configurazione. |
| Guasti concomitanti | Dispositivo Ethernet disabilitato, codice PnP 22. WinHTTP configurato su una porta di loopback inutilizzata in entrambe le viste. |
| «Ripara la rete e Windows Update» | Dopo i primi tre controlli il modello ha richiesto TCP e swap. Entrambe le analisi sono arrivate. La rete di Rescue è stata scollegata prima di intervenire sul disco. |
| Applicazione dalla GUI | Selezione del volume, conferma Ethernet, nuova lettura, conferma separata di WinHTTP DIRECT e nuova lettura. I registri SYSTEM e SOFTWARE corrispondevano alle modifiche previste dal lettore indipendente. |
| «Annulla riparazione rete e Windows Update» | Nuovo avvio senza adattatore virtuale. Annullamento prima di WinHTTP, poi di Ethernet. SYSTEM e SOFTWARE nuovamente identici agli originali guasti. |
| Seconda applicazione | Nuovo avvio di Rescue, diagnosi dalla chat con GemRouter e seconda applicazione dei due piani. La catena comprende anche l'applicazione e l'annullamento effettuati in F4. |
| Rientro in Windows | Codice PnP passato da 22 a 0 e WinHTTP su DIRECT. Rete, IPv4, gateway e DNS verificati. HTTPS con TLS verificato, HTTP 200 in 478 ms. Ricerca Windows Update completata in 41,43 s, 5 aggiornamenti software disponibili e zero avvisi. Nessuna installazione. Dopo un ulteriore spegnimento e avvio a rete scollegata, PnP, WinHTTP e impronta del backup sono rimasti corretti. |

Ho ricontrollato i [passaggi GUI](../tools/rescue-core/rc12_trial.py), i [dati su disco](../tools/rescue-core/rc12_readback.py) e la [continuità tra le prove](../tools/rescue-core/rc12_chain.py). Le cinque prove hanno prodotto due annullamenti integrali e tre applicazioni. Il confronto del registro ha misurato un byte cambiato in SYSTEM e 39 byte in SOFTWARE. La verifica del registro copre i contenuti dei file. Il contenitore VHDX e i metadati di NTFS cambiano anche durante un annullamento.

## Cosa ho misurato in sola lettura

- [Due avvii senza rete](../tools/rescue-core/rc12_negative.py), con quattro richieste. La privata ha rispettato «Controlla la rete e Windows Update» e «Non riparare la scheda Ethernet». Quella senza chiave ha rifiutato i due piani di riparazione. I contatori di scrittura su USB e disco erano a zero e le impronte dei file sono rimaste invariate.
- [Tre richieste nella stessa sessione](../tools/rescue-core/rc12_review.py). «Conta i PDF e le foto» ha trovato zero file nei percorsi inclusi di questa VM con 35 voci escluse. Ho aperto le viste tecnico e cliente. Il rapporto distingueva l'inventario da una copia. Non è una verifica su una raccolta di foto reale.
- Con «Ripara i file di sistema con SFC e DISM» Rescue ha letto tre componenti su quattro. I log CBS e DISM non erano leggibili. Ha segnalato il limite e consultato GemRouter senza effettuare riparazioni. La seconda fase ha concluso che non servivano altre misure.
- Con «Cerca sul web driver» il secondo giro ha aggiunto una misura di rete e la ricerca ha restituito risultati da Microsoft Learn. I riferimenti di Learn vengono aggiunti dall'applicazione separatamente dalla risposta di GemRouter. L'integrazione usa argomenti e sorgenti delimitati. L'intera sessione ha registrato zero byte scritti sui supporti.
- La build è passata attraverso Clippy nelle due configurazioni e 139 test Rust in QEMU. Su P93 sono passati 242 controlli dell'applicazione, 22 dell'interfaccia e 31 di manutenzione. Ho verificato la ricompilazione dei programmi Windows dopo normalizzazione dei metadati di compilazione e controllo dell'impronta del broker. In Hyper-V è stata verificata anche l'estrazione del contenitore senza chiave.
- La lettura delle immagini ha verificato il contenuto del pacchetto Linux, i due programmi Windows inclusi nel launcher, il motore ClamAV e sei file di definizioni per ambiente. Questo controllo non misura il tasso di rilevamento né dimostra l'aggiornamento delle definizioni su una nuova rete.

## Riparazioni SFC e DISM

La USB espone i **controlli**. Rescue esamina i segnali offline e Windows P93 può eseguire le verifiche native. L'esecuzione di una **riparazione** dei file protetti richiede ancora il [controller per KernAid-LAB](../tools/windows-lab/rc12-integrity/README.md), escluso dalla distribuzione. Windows era avviato e disconnesso. Il controller ha consultato GemRouter tramite il computer di laboratorio. Il percorso usa la richiesta testuale e la logica dell'applicazione, con un piano locale vincolato alla VM e alla copia verificata. Non equivale a lanciare SFC o DISM dalla GUI Linux.

### Prova su Windows 11 Enterprise Evaluation italiano, build 26300

1. Verifiche iniziali sane. Il [preparatore isolato](../tools/rescue-core/rc12_wrp.py) ha spostato nella sola copia di prova due risorse protette, conservandone i dati. Erano assenti sia la risorsa italiana di Mappa caratteri in System32 sia quella di Pulizia disco in WinSxS. Le due controparti sane hanno fornito riferimenti distinti.
2. «Ripara l'archivio componenti di Windows con DISM». ScanHealth ha confermato il danno. GemRouter ha risposto HTTP 200 in 1.191 ms. RestoreHealth con sorgente WIM Microsoft locale, indice 1, LimitAccess e NoRestart ha ripristinato la risorsa in WinSxS. Quella di System32 mancava ancora. La verifica dopo spegnimento ha confermato la riparazione dell'archivio.
3. «Ripara i file di sistema con SFC». Il primo tentativo si è fermato prima della scrittura. Il codice di uscita era zero ma il messaggio italiano indicava violazioni dell'integrità. P93 riconosce la variante osservata, conserva lo stato sconosciuto per gli esiti ambigui e richiede una misura nuova. Il secondo tentativo ha rilevato il danno, consultato GemRouter con HTTP 200 in 9.440 ms ed eseguito Scannow.
4. Dopo lo spegnimento e il nuovo avvio entrambe le verifiche erano valide. Ogni file ricostruito aveva lo stesso SHA-256 della rispettiva controparte e non risultava un pending.xml. Il ritorno al checkpoint precedente agli interventi, seguito da avvio e rilettura, ha riprodotto entrambe le assenze. Il banco ha poi ripristinato il punto pulito.

La prova dimostra un ritorno dell'intera VM. Su un PC fisico occorre prima qualificare la creazione e il ripristino di un'immagine completa su un secondo disco, inclusi EFI e ambiente di ripristino. Una copia dei soli file noti non copre le modifiche di servicing.

### Riferimenti degli strumenti Microsoft

I parametri usati nei due percorsi sono documentati in [SFC](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sfc) e [Riparare un'immagine Windows](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/repair-a-windows-image?view=windows-11).

## Precedenti che hanno cambiato il collaudo

- In una prima prova (F1) Hyper-V ha rifiutato il VHDX dopo il passaggio da QEMU. La causa non è stata isolata. La copia respinta è stata conservata in forma differenziale ed esclusa dagli avvii. Le prove successive hanno usato un nuovo contenitore con blocchi da 32 MiB e controlli degli errori I/O, della chiusura dell'emulatore e della leggibilità da Hyper-V. La riapertura dello stesso file in Windows resta essenziale.
- Con F4 il consulto supplementare è ricaduto tre volte sulla diagnosi disponibile. Le regole della prima richiesta imponevano almeno uno strumento e proponevano strumenti già eseguiti. Con F5 il secondo giro riceve soltanto gli identificativi residui, può chiudersi senza richiedere nuove misure e registra separatamente risposta non valida o indisponibilità. La validazione rifiuta ancora duplicati e parametri arbitrari.
- Nel test Windows, il primo controllo SFC aveva restituito un messaggio italiano inizialmente non riconosciuto. La nuova lettura dopo la correzione è stata necessaria per autorizzare il passo di laboratorio.

## Prima di impiegare KernAid sui PC dei clienti

- Usare un fisso e un portatile di prova con UEFI, tastiera USB e, se possibile, due diversi controller di rete e archiviazione. Verificare avvio a freddo, video, tastiera e touchpad con rete scollegata, poi DHCP e consulto con rete. Annotare modello, configurazione dei dischi, stato Secure Boot e punto di arresto. Non inviare identificativi dei clienti o chiavi di ripristino.
- Su Windows 10 e 11 x64 controllare firma e avvio del singolo eseguibile dal supporto, inclusi avvio offline, scansione su cartella di prova, rapporto e passaggio da Rescue. Servono periferiche fisiche per provare selezione del driver OEM, funzionamento e ritorno al driver originale.
- Per le prove distruttive riservare un PC sacrificabile, un disco di destinazione vuoto e separato di capacità sufficiente, un disco di ricambio e un supporto Microsoft compatibile. Provare prima il ripristino completo sulla seconda unità. Evitare esperimenti sulla sola copia dei dati. Le prove con interruzione, disco pieno, alimentazione persa e stato modificato da terzi devono precedere l'uso sul campo.
- Restano da qualificare la quarantena offline in Rescue, il backup selettivo su supporto separato e la riparazione automatica dei file protetti sui PC reali. Il [prototipo di esportazione](../tools/rescue-core/data-export/README.md) legge archivi di prova. Le sue 15 prove isolate non dimostrano una copia da NTFS verso un disco fisico.
- Prima della produzione servono credenziali operative distinte da quelle di test, controllo della distribuzione e verifica di ripetibilità con tecnici. Le prove riguardano il perimetro descritto. Non attestano compatibilità universale, parità con altri agenti o supporto macOS.
