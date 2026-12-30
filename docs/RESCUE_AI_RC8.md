# KernAid Rescue RC8 B3 e Windows P91

**30 dicembre 2026 · x64 · collaudo privato**

La chat Linux riconosce le richieste di riparazione del BCD. L’operatore sceglie la partizione EFI, esamina la diagnosi e può interrogare GemRouter. Il modello interpreta misure limitate. Il motore locale rilegge l’identità del disco e calcola il piano. La prova in VM ha incluso la selezione del volume e la conferma locale dei piani tramite tastiera del guest. La sola domanda non dà al modello accesso in scrittura.

[Guida del tecnico](../tools/rescue-core/INIZIA-QUI-RC8.html) · [Configurazione BCD UEFI di Microsoft](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/bcd-system-store-settings-for-uefi?view=windows-11)

## Cosa contiene la chiavetta

Una singola immagine raw da 1 GiB per edizione. Il tecnico scrive l’immagine con Rufus in modalità DD su un’unità vuota. Questa operazione cancella il contenuto della chiavetta scelta. Se Windows parte, dalla partizione visibile si esegue KernAid.exe 0.3.0.91, già firmato e marcato temporalmente da BISP&D S.R.L. La firma riguarda l’eseguibile Windows. Per la sessione Linux occorre avviare il PC dalla chiavetta.

| Edizione | Contenuto verificato dopo la scrittura del file |
| --- | --- |
| Laboratorio-PRIVATO | P91 privato, profilo di test GemRouter, 65 componenti verificati nel pacchetto Linux, 6 file delle definizioni e 7 riferimenti EFI. Riparazioni offline di laboratorio. |
| Senza-chiave | P91 senza chiave, 54 componenti verificati nel pacchetto Linux, 6 file delle definizioni. Nessun profilo privato o riferimento EFI Microsoft di riparazione. Scritture di riparazione Linux disabilitate. |

Le immagini hanno le impronte riportate in SHA256SUMS.txt. Per la copia privata B3 lo SHA-256 è `1752dc3fa6b8cefec259dc74da65c506cf5810595cccdbdb85e0ecbb41f43e77`, per quella senza chiave è `c27f687fa91277c1489abdfd1593bc8547bf90274ccf8c16cf02408b49ca8787`. La verifica del launcher ha confrontato il file firmato con i byte letti dalla catena FAT di ciascuna immagine. Custodire l’immagine privata e la chiavetta. La credenziale di laboratorio è riutilizzabile da chi accede al supporto. Non distribuire questa edizione ai clienti.

## Ricostruzione e protezione dei dati

- Se manca EFI/Microsoft/Boot/BCD, è prevista una configurazione UEFI minima per un solo Windows x64, con Boot Manager riconosciuto, copia EFI corrispondente e layout GPT compatibile. Le due tabelle GPT, gli identificatori del disco e delle partizioni, gli intervalli e i CRC devono concordare. L’operazione non ricostruisce le voci WinRE, multiboot o personalizzate perse.
- Con NTFS accessibile occorrono i riscontri dell’installazione. Con BitLocker chiuso non si legge l’installazione. Per un archivio assente servono anche partizione di recupero e riscontri nel registro BCD.LOG del disco, delle partizioni e del percorso di winload.efi. Permane l’incertezza sul contenuto del volume. Procedere solo con identità nota, copia esterna e chiave di recupero disponibile fuori dalla chat.
- Con la firma iniziale del BCD danneggiata si interviene solo se è possibile convalidare l’archivio ricostituito. Il percorso dedicato al supporto PE italiano richiede la corrispondenza esatta con i riferimenti del supporto. Non è un recupero generico di qualunque danno interno.
- Il piano monouso identifica il contenuto e il disco. KA-BCD8 conserva piano, stato iniziale, archivio proposto e giornale. Se il file mancava, l’annullamento ristabilisce l’assenza. Se esisteva, conserva i byte preesistenti. Dopo le operazioni il volume viene riaperto in lettura. Un intervento EFI concorrente, registri incoerenti o modifiche estranee richiedono un controllo. Il backup locale sulla stessa EFI non protegge da un guasto fisico del disco.
- Non sono previste modifiche al firmware, alle partizioni o alle protezioni BitLocker. L’operatore deve conservare una copia separata del disco prima della prova.

## Windows 11 installato in Hyper-V

La copia usa un disco differenziale del checkpoint pulito del laboratorio. Windows 11 Enterprise Evaluation riporta licenza scaduta. Le prove sono circoscritte a questa installazione di laboratorio. Nessuna modifica alla licenza o al disco originale. Il dispositivo virtuale di avvio Linux usa il prefisso ISO dell’immagine e una copia identica dei suoi dati con footer VHD. L’avvio di una USB fisica resta da verificare.

1. Un DVD di prova, separato da KernAid, ha spostato il BCD sul disco della copia conservando l’originale e verificandone l’impronta. Nella prima iterazione l’avvio normale ha ceduto il passo al recupero Windows. Le schermate win-fault e win-recovery appartengono a questa prima iterazione.
2. Sulla nuova copia B3 il controllo indipendente ha confermato il percorso assente. In chat è stata digitata la richiesta «windows non parte ripara il bcd». È stata scelta la partizione EFI dello stesso disco. Solo durante il consulto GemRouter la scheda della VM Linux ha avuto rete. La risposta mostrava il rischio BitLocker.
3. Con la rete scollegata, le azioni locali T, S hanno creato il BCD. B, S hanno ripristinato l’assenza. Un nuovo piano T, S lo ha ricreato. Il verificatore indipendente ha confrontato archivio attivo e AFTER.BIN, ha verificato il file originale separato e letto la sequenza AVURAV.
4. Al ritorno sul disco Windows, entrambi gli avvii hanno raggiunto il desktop con Secure Boot attivo. Per il secondo è stata selezionata la sola voce UEFI di Windows Boot Manager sulla VM. Le schermate B3 e i file after-B3.json e cold-B3.json documentano le due prove. Le VM e i dischi differenziali temporanei sono stati rimossi a macchine spente. La VM principale e i checkpoint sono rimasti intatti.

## Windows 10 in QEMU UEFI

È stato verificato integralmente il flusso ESD Microsoft di Windows 10 22H2 x64 italiano, SHA-256 `94262a83e0acaa9241f7c303154831ba4c7e2fa8987745a9f6980f441c6b7234`. WinRE proviene dall’indice 8. La prima prova con un PE ridotto raggiungeva un errore per componenti di Setup mancanti anche sul controllo sano. Per questo la prova di avvio valida usa WinRE.

| Stato della copia | Risultato osservato |
| --- | --- |
| Controllo sano | Scelta del layout di tastiera |
| Quattro byte iniziali del BCD alterati | Errore 0xc000000f prima di WinRE |
| Chat «ripara bcd», GemRouter, rete scollegata, piano e conferma | Il BCD coincide byte per byte con l’originale. Registro AV. Al riavvio è ricomparsa la schermata di controllo e si è aperto il menu italiano di risoluzione dei problemi. |
| Annullamento da una copia separata | Il BCD coincide con quello guasto. Registro AVUR. Al riavvio è ricomparso lo stesso 0xc000000f. |

Le immagini dello schermo sano e riparato hanno lo stesso SHA-256, così come quelle del guasto e del ripristino dello stato guasto. Le ricevute RE e le due catene di dischi collegano le prove alla stessa build B3. Questa è una prova dell’ambiente di recupero. Manca un avvio completo fino al desktop di Windows 10 installato.

## Altri controlli sulla build consegnata

- Il motore Linux ha superato 79 test, compresi registri concorrenti, fasi interrotte, identificazione GPT e log incoerenti. Sono prove software. Il distacco fisico dell’alimentazione durante la scrittura su FAT resta da qualificare.
- La suite Python generale ha escluso quattro gruppi o casi senza i relativi supporti. Le due suite USB dedicate con supporti espliciti hanno poi superato 8 e 12 test, senza esclusioni. Per i test storici, la cartella di compilazione P19 non corrispondeva al manifesto. Il controllo l’ha rifiutata. È stata usata la versione P25 estratta dall’immagine senza chiave già verificata. L’eseguibile nella RC8 è P91.
- La mancanza di bootmgfw.efi è stata riparata dopo consulto GemRouter in QEMU Secure Boot. Il rollback da un altro avvio ha ripristinato il percorso assente. Il BCD di questa prova è rimasto invariato. Annullamento del piano e rifiuto nell’edizione senza chiave hanno prodotto zero scritture.
- Nei volumi NTFS ridotti con componenti Windows 10 e 11, la chat e GemRouter hanno preceduto la ricostituzione del collegamento winload.efi mancante. Per ciascun volume sono stati verificati kernel e file di controllo invariati, backup e ripristino dopo un nuovo avvio di Rescue. I volumi ridotti non sono installazioni avviabili.
- Il caso «ripara windows update» ha corretto un blocco locale nel file hosts. La rilettura indipendente dopo l’annullamento ha confermato i byte originali e l’identità di file e backup. Non è una prova del servizio Windows Update in esecuzione.
- ClamAV ha rilevato il campione di prova su 31 file in scansione rapida e 35 in scansione completa del piccolo volume NTFS. Entrambe hanno restituito zero errori e zero scritture. Un’ulteriore sessione di rete ha verificato l’aggiornamento delle definizioni in RAM alla versione daily 28225.
- Tre richieste nella build precedente avevano dato risposte non convalidate. B3 limita le opzioni nel prompt alle azioni compatibili con le misure e registra il campo rifiutato senza registrare la risposta. Nella prova B3 del Boot Manager una risposta è rimasta in formato inatteso anche dopo la correzione automatica. Il test è passato ripetendo la sessione. Il consulto B3 su WinRE ha richiesto una correzione. In caso di errore la diagnosi locale resta disponibile e il parere remoto non viene indicato come verificato.

## Perimetro ancora aperto

Rescue RC8 non raggiunge la parità con P91. Le API native dei servizi attivi, driver OEM, SFC/DISM con ripristino e quarantena reversibile richiedono un percorso Windows qualificato. La scansione Linux è in lettura. L’immagine non è una 1.0 e non è qualificata per la produzione. Mancano almeno la prova su Windows 10 installato, più revisioni e firmware, l’interruzione fisica, le prove sulle USB reali e la verifica dei diritti per la distribuzione dei componenti Microsoft.
