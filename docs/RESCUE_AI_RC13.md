# KernAid Rescue RC13 G4 e Windows P94

30 dicembre 2026 · x64 · collaudo di laboratorio

La chiavetta avvia Rescue e contiene l’eseguibile Windows portatile con ClamAV. La firma BISP&D S.R.L. e la marca temporale dei due launcher sono valide. La rilettura delle catene FAT ha confermato la corrispondenza con i launcher firmati. Le immagini da 1 GiB sono distinte.

| File | SHA-256 |
| --- | --- |
| KernAid-USB-PRIVATE-RC13-P94-x64.img | `c3a75efe1ff6a421808010e60cf4f71d5b09aeb8bbc8b402c38c7d47410dc6f6` |
| KernAid-USB-RC13-P94-x64.img | `eca47c05a4f8a3291d74df5e971611d881074b1622aa55e9fe3a5c354de71d53` |
| KernAid.exe privato 0.3.0.94 | `5eaa89d617df6491245c62decb0f9226a707b55efafb624a22e4c5da6daee151` |
| KernAid.exe senza chiave 0.3.0.94 | `7b9ece3fac78a5de3b0fc1d7716220f99c90c7da9824e6751ae21097dde56477` |

La variante privata contiene il profilo GemRouter di prova. Chiunque abbia la chiavetta può riutilizzarlo. Custodirla in laboratorio. La versione senza chiave permette la diagnosi in Rescue. La rilettura di entrambe le immagini ha verificato firmware di avvio, layout, agent, bundle ClamAV, definizioni, dipendenze NTFS e separazione delle operazioni di scrittura.

## Riparazione di due guasti indipendenti

Windows 11 Enterprise Evaluation x64 italiano, build 26300.9457. Sul disco virtuale di prova erano state spostate due risorse protette, lasciando disponibile il rispettivo riferimento. La copia di partenza è stata ricostruita dalla prova RC12, verificata con SHA-256, avviata e provata nuovamente dopo il ripristino del checkpoint a freddo. Il test di riparazione utilizza entrambi i guasti contemporaneamente.

Il controller ha inviato due richieste in linguaggio naturale alla chat Windows P94 in modalità di prova senza desktop. Il processo di chat firmato e non elevato sul banco ha consultato GemRouter. L’app e il componente firmato eseguito nel guest corrispondono alle impronte della chiavetta privata. La VM era isolata dalla rete. Il modello ha proposto di confermare il danno. Il controller ha verificato le prove locali e autorizzato una sola operazione per richiesta. Nessun comando libero né nome dei file danneggiati nel prompt.

| Richiesta del tecnico | Risposta GemRouter | Riscontro, azione e verifica |
| --- | --- | --- |
| «Ripara l'archivio componenti di Windows con DISM.» | HTTP 200 al primo tentativo in 9,419 s | ScanHealth ha rilevato il danno. RestoreHealth con install.wim indice 1 dell’ISO di pari versione e LimitAccess ha restituito 0. Alla riaccensione, controllo nativo superato e risorsa WinSxS identica al riferimento. Il file System32 era ancora assente. |
| «Ripara i file di sistema con SFC.» | HTTP 200 al primo tentativo in 1,242 s | VerifyOnly ha confermato la seconda anomalia. Scannow ha restituito 0. Il controllo nativo successivo al secondo riavvio ha confermato la riparazione. Riletti entrambi i file, le impronte corrispondono ai rispettivi riferimenti. |

I tempi nella tabella riguardano il consulto remoto. La verifica di Windows richiede diversi minuti. Le ricevute iniziali riportano `AwaitingColdBoot`. Entrambe le pratiche sono passate a `Verified` solo dopo il rispettivo avvio a freddo. Nei controlli indipendenti non era presente `WinSxS/pending.xml`.

| Risorsa | SHA-256 verificato dopo la riparazione |
| --- | --- |
| cleanmgr.exe.mui in WinSxS | `2086678b2db1ef601eb1b2e0bb409ce10247b2314780ae6bbdb352ab0786cc6b` |
| charmap.exe.mui in System32/it-IT | `38e0ce94344094b1c6608e41148acd5f4cb54c7572896527ea5fc79f3145bc55` |

### Protezione e annullamento

Prima di eseguire le riparazioni, il banco ha verificato l’avvio della copia e la possibilità di tornare al checkpoint. Dopo la seconda verifica, il controller ha mantenuto intatto il ramo riparato e ripristinato lo stato iniziale a VM spenta. Alla prima creazione del checkpoint di conservazione, l’enumerazione Hyper-V non lo mostrava ancora. Il controller si è fermato. La correzione aggiunge un’attesa limitata e consente di riprendere dal checkpoint esistente solo dopo una nuova verifica delle catene, delle ricevute e delle impronte, prima della fase pendente. Il collaudo ha usato questa ripresa, senza creare un duplicato.

Dopo il ripristino, un ulteriore avvio di Windows ha confermato entrambe le assenze originarie e le due impronte di riferimento intatte. Il differenziale riparato ha mantenuto lo SHA-256 `4a15ad1a71d3617bd63fdb3bbf599248ff779e0a8b25c1ca193d4ffdef80d437`. Il banco è stato riportato al ramo pulito precedente, spento, con memoria iniziale, rete scollegata, lettori vuoti e otto checkpoint.

**Il rollback è locale e riguarda l’intero stato della VM.** Disco padre, differenziali e checkpoint risiedono sullo stesso supporto. Manca una prova di ripristino da disco fisico indipendente. L’avvio normale dell’eseguibile Windows offre verifiche native e funzioni di backup. L’esecuzione di SFC e DISM in scrittura richiede il controller P94 del laboratorio. Rescue Linux legge i segnali offline. Le due riparazioni provate sono avvenute con Windows avviato.

## Avvio USB e protezione dati

Le prove hanno avviato il master G4 come USB UEFI in QEMU con tastiera USB. I dati dei dischi NTFS sono sintetici. Le prove di copia e antivirus non hanno rete. Le operazioni sono partite da F3, con scelta del volume e autorizzazione locale del piano. Le due configurazioni Rust hanno superato Clippy e rispettivamente 141 e 154 prove in QEMU. Le suite si sovrappongono.

| Prova | Risultato osservato |
| --- | --- |
| Salva i PDF e le foto | 5 file, 1.053.583 byte corretti, 37 esclusioni. Copia riletta dopo riapertura di NTFS. Verifica indipendente dei percorsi, degli omonimi, dei byte e dei dati preesistenti. Sorgente intatta. |
| Salva solo i PDF del Desktop | Filtro non supportato. Nessun piano e zero byte scritti anche premendo P e S. |
| Stessa copia per categorie nell’edizione senza chiave | Solo inventario. Zero byte scritti su entrambi i dischi. |
| Metti in quarantena i virus | ClamAV ha identificato il [campione di prova EICAR](https://www.eicar.org/download-anti-malware-testfile/) tra 31 file. Due letture con una rilevazione e zero errori ciascuna. Backup verificato prima di rimuovere il nome originale. Controllo indipendente della quarantena e degli altri 30 file. |
| Ripristina dalla quarantena | Un secondo avvio della USB ha ritrovato il caso. Firma e impronta confermate, file ricollocato al percorso originale, backup conservato. Rilettura NTFS esterna e 30 file di controllo invariati. |

La copia selettiva della versione privata riguarda categorie intere nelle cartelle standard dei profili locali. Usa un secondo disco con una sola partizione NTFS denominata `KERNAIDDATA`. Dati e manifesto sono in chiaro. I collegamenti non vengono seguiti. AppData, percorsi personalizzati, cloud e backup applicativi richiedono un controllo separato. La ripresa funziona tra file completi. Un parziale discordante blocca la copia. Dopo la richiesta di salvataggio, riparazioni sospese per l’intera sessione.

La quarantena assistita accetta una sola rilevazione idonea tra al massimo 256 file direttamente in Download, con limite di 64 MiB per file. Le copie .KAQ sono in chiaro sullo stesso volume. Non aprirle. Il recupero richiede contenuti intatti e la stessa rilevazione. Se manca ITEM.KAQ o la firma non è riconfermata, conservare l’intera cartella per il recupero assistito. La prova EICAR verifica il flusso di rilevamento, isolamento e ritorno. Non misura l’efficacia su altre minacce.

## Consulto online da Rescue

Con l’immagine privata definitiva, una sessione QEMU distinta ha avviato soltanto la USB in lettura, con rete, senza disco cliente. Alla richiesta «Cerca sul web driver» il piano proveniva da GemRouter. L’agent ha raccolto le misure locali su driver, carico e avvio. Il secondo passaggio ha aggiunto una misura. La ricerca ha restituito due riferimenti, [ID hardware](https://learn.microsoft.com/it-it/windows-hardware/drivers/install/hardware-ids) ed [esempi PnPUtil](https://learn.microsoft.com/it-it/windows-hardware/drivers/devtest/pnputil-examples).

La build precedente presentava riferimenti di stampa generici e il parere AI poteva negare l’avvenuta ricerca. Ora il comando di ricerca appartiene al programma, il modello riceve il tema tecnico e il numero di riferimenti disponibili prima dell’analisi. I percorsi di Learn devono appartenere al dominio e alle famiglie di argomento previste. I testi delle pagine non diventano istruzioni. La ricerca per tema non verifica la compatibilità di un pacchetto con un dispositivo fisico.

## Cosa resta da qualificare

- Ripristino completo da un disco indipendente, con Windows anche non avviabile, e gestione dell’interruzione durante la manutenzione nativa. Nessuna autorizzazione generale delle riparazioni sui PC dei clienti.
- Nuova prova su Windows 10, su altre revisioni Windows 11 e su dispositivi OEM reali. Avvio, periferiche e salvataggio su USB fisica vanno verificati su fisso e portatile.
- Backup di applicazioni, filtri per singolo utente, file grandi interrotti a metà e dati reindirizzati. La quarantena attuale ha un campo limitato e non costituisce un ambiente di isolamento per l’esecuzione di file.
- Profilo di produzione senza chiave di test, qualifica della distribuzione e verifica delle condizioni dei componenti di terzi.

Documentazione tecnica di riferimento per i controlli nativi di Windows [SFC](https://learn.microsoft.com/it-it/windows-server/administration/windows-commands/sfc) e [ripristino di un’immagine con DISM](https://learn.microsoft.com/it-it/windows-hardware/manufacture/desktop/repair-a-windows-image?view=windows-11).

## Prova consigliata su fisso e portatile

Preparare un PC di prova ripristinabile, una USB dedicata da scrivere con l’immagine e un secondo disco vuoto già predisposto con una sola partizione NTFS chiamata `KERNAIDDATA`. Non usare dati di clienti. Annotare modello, versione Windows, modalità di avvio e stato di Secure Boot e BitLocker. Se il volume è protetto o non accessibile, annotare il blocco e fermarsi.

1. Da Windows aprire `KernAid.exe` dalla USB. Controllare versione e firma. In Diagnosi chiedere il controllo dei driver, quindi chiudere l’app e spegnere completamente Windows.
2. Avviare la USB senza cavo di rete. Verificare che tastiera e schermo rispondano. Ricollegare la rete e provare «Cerca sul web driver». Se il firmware blocca l’avvio, annotare il messaggio senza modificare le protezioni.
3. Per il salvataggio predisporre in anticipo file innocui, inclusi due PDF con lo stesso nome in cartelle diverse e una foto. In Rescue chiedere «Salva i PDF e le foto». Controllare il disco di destinazione nel piano. Dopo il completamento spegnere la macchina, verificare i contenuti da un altro sistema e confrontare le impronte. Non avviare riparazioni sulla base del solo conteggio.
4. Registrare per ogni macchina gli esiti di avvio, rete, copia e verifica, eventuali messaggi e il primo passaggio che fallisce. Non allegare il manifesto, identificativi personali o profili di accesso.

## Ripetere le verifiche nel laboratorio

- [Contratto del controller Windows P94](../tools/windows-lab/rc12-integrity/README.md) e [prova dei vincoli di ripristino](../tools/windows-lab/rc12-integrity/Test-P94Branch.ps1).
- [Preparazione dei dischi isolati e prove della copia](../tools/rescue-core/rc13_fixture.py), [prova antivirus](../tools/rescue-core/rc13_fixture_av.py) e [consulto online senza disco cliente](../tools/rescue-core/rc13_review.py).
- [Verifica dell’immagine finale](../tools/rescue-core/rc13_media.py) e [guida al tecnico](../tools/rescue-core/INIZIA-QUI-RC13.html).
