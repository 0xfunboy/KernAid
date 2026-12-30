# KernAid Rescue RC10 D3 e Windows P91

30 dicembre 2026 · x64 · collaudo privato

## Risultato per il banco

Su Windows 11 Enterprise Evaluation x64 italiano, build 26300, sono stati fermati e disabilitati insieme Spooler e Windows Search. Due richieste distinte nella chat Linux hanno portato alla correzione di entrambi gli avvii. Windows è ripartito due volte. Entrambi i servizi risultavano attivi, con l'avvio ritardato della ricerca conservato. Il primo avvio ha prodotto un PDF di una pagina. L'indice ha restituito il documento di prova in entrambe le sessioni.

| Edizione raw da 1 GiB | SHA-256 dell'immagine |
| --- | --- |
| Laboratorio-PRIVATO | `6b2c1494c1e53bf36b7bbcebef1031179fa311f6b6c8ad93f7c942c448efacd6` |
| Senza-chiave | `a21d672fc5af6e3b557db0befdca4ae071e7c130741a9d92b1e87812ea801542` |

La prima immagine contiene il profilo GemRouter di test riutilizzabile. Custodirla in laboratorio. La seconda esclude gli interventi sperimentali e i sette riferimenti di riparazione EFI. Entrambe mostrano da Windows il launcher portatile P91 0.3.0.91. La rilettura dalla FAT è identica ai rispettivi eseguibili firmati BISP&D S.R.L. con marca temporale valida. La firma dell'eseguibile non copre il supporto avviabile.

## Prova reale da chat

1. Installazione su un disco dedicato da 100 GiB in KernAid-LAB. Conservati i checkpoint precedenti e un checkpoint della nuova installazione spenta. Secure Boot e TPM attivi, volume C con conversione, protezione e percentuale di cifratura a zero. Scheda Hyper-V scollegata.
2. Il banco ha verificato stato dei servizi, dipendenze, firme, versioni, coda e assenza del documento sintetico nell'indice. Ha sigillato il backup con DPAPI e provocato il doppio guasto. Windows ha confermato due servizi fermi e disabilitati. Dopo lo spegnimento, il lettore indipendente Offreg ha ritrovato entrambi i valori a 4.
3. Il disco guasto è rimasto separato. QEMU UEFI ha avviato l'immagine USB e ha presentato a Rescue la copia integrale del disco. La tastiera virtuale ha inviato **ripara servizio di stampa** e poi **ripara servizio di ricerca** in due sessioni. Per ciascuna, il banco ha selezionato esplicitamente la partizione NTFS del sistema, aperto il consulto GemRouter, atteso la risposta verificata e scollegato la rete. Il banco ha confermato un piano locale alla volta. Nessuna scrittura prima della conferma. Il modello non ha autorizzato l'accesso in scrittura.
4. Il lettore indipendente ha controllato le due copie di SYSTEM, i piani, i log, gli eseguibili e le transizioni. Ogni modifica al registro ha interessato un byte. I due log conservano gli stessi hash. Una seconda copia integrale ha permesso l'annullamento in ordine inverso prima di riavviare Windows.
5. Il disco riparato è tornato in Hyper-V. Lo Spooler e WSearch sono ripartiti senza comandi di avvio manuali. Microsoft Print to PDF ha prodotto 168.430 byte. Il lettore Windows ha renderizzato una pagina con il codice grafico della sessione. Due API hanno rilevato zero lavori in coda. La ricerca tramite SYSTEMINDEX ha trovato il documento esatto per nome, percorso e dimensione. Il secondo avvio a freddo ha confermato servizi, coda e indice.

| Fase sul disco spento | Spooler | WSearch | Verifica del file SYSTEM |
| --- | --- | --- | --- |
| Guasto confermato | 4 | 4 | 11.272.192 byte, sequenza 227 consolidata |
| Riparazione stampa | 2 | 4 | Solo posizione 7.075.428 da 4 a 2 |
| Riparazione ricerca | 2 | 2 | Solo posizione 7.332.572 da 4 a 2 |
| Annullamento ricerca su copia | 2 | 4 | Identico alla prima riparazione |
| Annullamento stampa su copia | 4 | 4 | Identico allo stato guasto |

SHA-256 del registro guasto e dopo i due annullamenti

`44aa987af80b078c670fcd10d7d951ead88db0645e8bdae41c777638e70b714d`

## Problemi incontrati e perimetro della correzione

- In due allestimenti il gestore dei servizi ha alterato anche il nome localizzato dello Spooler o il ritardo di WSearch. La prova è stata fermata e il checkpoint pulito ripristinato. Il banco conserva il valore iniziale di DelayedAutoStart durante la creazione del guasto. Il test copre la corruzione isolata dei due valori Start. Un valore di ritardo mancante o azzerato resta fuori dal profilo ammesso.
- La build D2 ha rifiutato il formato della risposta di GemRouter a una richiesta. In D3 il modello riceve una struttura JSON esplicita con una scelta per campo e l'identificatore del rilievo. Gli errori di protocollo sono distinti nei marcatori, senza salvare il testo. Rimangono il controllo dei riferimenti, il rifiuto dei campi estranei e al massimo una correzione.
- La prima attesa della stampa è scaduta mentre due file FP00000 vuoti erano presenti nella cartella di spool. Il banco ha riconciliato la pagina già prodotta senza ristamparla, verificando il legame con la prova, i byte renderizzati, le due API e i processi. Non è stato eliminato alcun file di spool.
- Il lettore Linux controlla i log HvLE rispetto allo stato iniziale consolidato, senza riprodurli. Vincola i due log al piano e al backup. Se manca una corrispondenza o esiste una modifica estranea, blocca la scrittura. Il plugin NTFS-3G WOF consente la lettura dei due binari compressi. Il controllo richiede ancora la corrispondenza esatta con i binari di laboratorio.

## Altre verifiche D3

| Prova | Risultato |
| --- | --- |
| Suite Rust in QEMU e Clippy | 100 superati, zero falliti e zero ignorati. Nessun avviso di Clippy. |
| Controller in memoria | PowerShell 5.1 e 7 superati |
| Richiesta ambigua, binario corrotto, edizione senza chiave | Tre rifiuti su copie ridotte, zero scritture |
| ClamAV in QEMU | Rapida UEFI su 31 file e completa BIOS su 35. Un rilevamento atteso per ciascuna, zero errori e zero scritture. |
| Blocco di Windows Update in hosts | Chat Linux in BIOS con GemRouter, una voce commentata e rollback offline verificato sul volume sintetico. Nessuna prova del download di aggiornamenti. |
| Rilettura delle due immagini | 65 e 54 componenti del pacchetto Linux, sei file di definizioni per edizione, WOF con sorgenti e licenza. P91 con dieci icone e 27 componenti del motore antivirus Windows. |

## Limiti rispetto a P91

La diagnosi di Rescue legge la configurazione sul disco spento. Per confermare l'esecuzione di un servizio, l'esito della stampa o la ricerca servono le API di Windows avviato. La prova funzionale usa il controller di laboratorio. La chiavetta non esegue automaticamente questi controlli dopo l'avvio. Il banco non ha verificato una stampante fisica.

Restano separati gli interventi nativi Windows su schede di rete, proxy, driver, altri servizi e quarantena. La scansione completa ha riguardato il piccolo volume di prova. Restano da qualificare altre build e configurazioni, Windows 10 installato, dischi cifrati e hardware fisico. Evitare scritture sul disco originale del cliente. I backup sul volume non sostituiscono una copia separata.

## Riproduzione

- La guida del banco è in `INIZIA-QUI.html`. La cartella `Prove` contiene le ricevute sintetiche, le impronte delle due immagini e i risultati aggregati. Nessun file SYSTEM o profilo di accesso viene esportato nelle ricevute.
- Nel repository, `tools/windows-lab/rc10-services/README.md` descrive l'allestimento. `rc10.py` costruisce l'immagine. `rc10_trial.py` esercita chat, consulto, piano e annullamento sulla sola copia esplicita. `rc10_readback.py` legge il disco virtuale scollegato.
- Nel laboratorio originale, `python -B -S tools/rescue-core/rc10_evidence.py` ricontrolla le ricevute D3 e le differenze byte per byte. `rc10_media.py --final` richiede la cartella di rilascio e le due impronte indipendenti. Il controllo locale di coerenza non sostituisce una certificazione di prodotto.
