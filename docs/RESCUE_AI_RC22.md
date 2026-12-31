# KernAid Rescue RC22 · Windows P97

**31 dicembre 2026 · x64 · collaudo privato**

RC22 conserva i backup di ogni componente e ricostruisce il piano di annullamento anche quando il lavoro si è fermato dopo una parte delle modifiche. Il tecnico vede quali interventi sono ancora attivi. Una scrittura sospesa richiede prima il recupero del componente indicato. L’app Windows resta la P97.

## Immagini

| Una sola immagine da scrivere in modalità DD | SHA-256 |
| --- | --- |
| `KernAid-USB-PRIVATE-RC22-P97-x64.img` · diagnosi e interventi di laboratorio | `bc3c1711ce83eba18b3c96f266a8d20d4c7db4f7e46effbd507b5fe2799a2473` |
| `KernAid-USB-RC22-P97-x64.img` · Rescue in sola lettura | `2d36d169847c8b7f9a93ed8885a167add96cb1a34aaa5b070253ec582fa7bdf1` |

La scrittura sul supporto sostituisce il contenuto della chiavetta. Da Windows apri **KernAid.exe** dal volume USB. Il launcher P97 è già incluso. Custodisci l’immagine privata e la chiavetta in laboratorio. Il profilo di test è riutilizzabile da chi accede al supporto.

## Al banco dopo un’interruzione

1. Stabilizza l’alimentazione. Prima di avviare Windows torna in Rescue dalla chiavetta privata. Proteggi i dati con una copia indipendente. I backup di questi interventi sono sul volume Windows e un guasto del disco può compromettere anche quelli.
2. In **F3** ripeti la richiesta completa, scegli lo stesso volume e premi **U** nell’elenco. Il controllo si può fare senza rete. Per esempio, «Ripara la stampa, la ricerca di Windows, la rete e Windows Update» identifica l’insieme da ricontrollare.
3. **Ripristino parziale** elenca le sole modifiche verificate ancora attive, con i rispettivi backup. Controlla l’elenco. Una nuova conferma **S** le annulla in ordine inverso. Tornano anche i guasti iniziali. La conferma precedente è scaduta.
4. Se appare **Operazione interrotta**, ripristina prima il singolo componente indicato. Per la ricerca scrivi in **F3** «Annulla riparazione servizio di ricerca», seleziona il volume, premi **U** e verifica il piano prima di **S**. Poi ripeti il controllo collettivo per gli altri interventi. Se un file è cambiato in modo inatteso, il registro è incoerente o il backup non è verificabile, conserva le copie e interrompi le modifiche.

## Prove su Windows 11

Ho utilizzato una copia dedicata di Windows 11 Enterprise Evaluation, build 26300. Il banco ha disabilitato Spooler e Windows Search, disabilitato la scheda Ethernet virtuale e impostato un proxy WinHTTP locale non funzionante. La situazione di riferimento per i rollback è **dopo l’introduzione di questi guasti**, prima delle riparazioni.

Le richieste di riparazione sono partite da F3 nella GUI Linux. GemRouter ha ricevuto il consulto su Wi-Fi simulato. Il banco ha disconnesso la radio e verificato l’assenza di connettività prima dell’autorizzazione locale. Un solo **S** per piano, nessun altro input durante l’esecuzione. Ogni recupero è partito da un avvio UEFI senza scheda di rete.

L’interruzione consiste nella terminazione improvvisa del processo QEMU dedicato. Il banco verifica identità del disco, attività di lettura e scrittura, flush, ordine degli eventi e assenza di input dopo la conferma. Prima dell’avvio seguente un lettore separato esamina il VHDX scollegato. Ogni ritorno allo stato iniziale richiede il confronto dei byte di `SYSTEM`, `SOFTWARE` e dei rispettivi file `.LOG1` e `.LOG2`. Le cartelle di backup e la cronologia rimangono disponibili. Non viene ripristinato uno snapshot della VM.

| Punto del taglio | Riscontro al riavvio e recupero |
| --- | --- |
| RC21 dopo stampa e ricerca | RC22 ha proposto 2 interventi su 4. Ha annullato ricerca e stampa. Primo confronto integrale riuscito. |
| RC22 dopo stampa, ricerca ed Ethernet | Il piano successivo ha riconosciuto i tre interventi. WinHTTP era ancora nello stato di guasto. |
| RC22 durante il rollback, dopo Ethernet e ricerca | Il nuovo piano ha individuato la sola stampa. Secondo confronto integrale riuscito. |
| RC22 dopo la scrittura di Windows Search, prima della verifica | Registro di lavoro in fase A con i byte già modificati. Il comando singolo in chat ha annullato la ricerca, mantenendo la stampa. |
| RC22 dopo la scrittura durante il rollback dello spooler, prima della chiusura | Registro di lavoro in fase U e byte già ripristinati. Al nuovo avvio il comando singolo ha chiuso la transazione senza un’altra scrittura sul registro Windows. Terzo confronto integrale riuscito. |

I due recuperi di operazioni in sospeso hanno usato la richiesta singola in chat. L’operazione da recuperare è stata confrontata con il contenuto del disco prima di confermare. Nessuna autorizzazione è sopravvissuta al riavvio.

## Riparazione finale

Dopo il terzo rollback ho ripetuto dalla GUI la richiesta completa, con GemRouter su WPA3 simulato. Dopo lo scollegamento sono stati verificati in ordine Spooler, Windows Search, Ethernet e proxy WinHTTP. La rilettura indipendente ha confermato tutti e quattro i risultati, senza fasi in sospeso. L’ultima prova lascia le riparazioni applicate per la verifica in Windows.

Il verbale di Rescue si ferma prima di avviare Windows. Il campo `verified_rollback` indica se **l’ultima** osservazione è un rollback, mentre `complete_rollbacks` conta i ripristini completi nell’intera serie. I dieci avvii di Rescue sono legati dal digest del disco prima e dopo ciascuna prova.

| Impronta SHA-256 | Valore |
| --- | --- |
| Ricevute e sequenza delle interruzioni | `6ba9928994220b53d4cffdec2ab6530ef10f9f41307753324d66d62c223ce810` |
| Riletture del volume NTFS | `b3d3e7b4c2ac163f5dcda7d7ed253e89ccb6ea923b762a67e50fec2a8e2631ab` |
| VHDX prima di avviare Windows | `303bdc674ac7aee3dbea934d3b9580f5ea7770c9c96696150f86381bdc9048a9` |

## Riscontro in Windows dopo le interruzioni

Il banco ha avviato il VHDX riparato in Hyper-V e verificato macchina, volume, nuovo avvio, configurazione dei servizi e due ricevute di backup. Il primo ciclo di Windows Update ha trovato cinque aggiornamenti in 45,759 secondi. Windows segnalava ancora operazioni di manutenzione in sospeso. Il ciclo è stato scartato e il guest è stato riavviato con uno spegnimento regolare, senza modificare le voci in sospeso.

| Funzione | Esito dopo il nuovo avvio |
| --- | --- |
| Stampa | Spooler in esecuzione. Seconda pagina su PDF di 168.865 byte, codice grafico verificato e coda vuota. Il secondo documento è distinto e collegato alla prova iniziale. Nessuna stampa su carta. |
| Ricerca | Windows Search attivo. La query ha trovato il documento di prova nell’indice. |
| Rete | Sullo stesso adattatore Hyper-V il codice PnP è passato da 22 a 0. WinHTTP è tornato dalla configurazione locale errata a DIRECT in entrambe le viste. |
| Windows Update | Ricerca online completata in 7,385 secondi. Cinque aggiornamenti software disponibili, codice WUA 2, nessun errore o avviso. Connessione per 11,368 secondi e disconnessione verificata. |

La prova riguarda l’accesso a Windows Update dopo il ripristino della connettività. Il banco ha richiesto la sola ricerca del catalogo. Non ha richiesto il download o l’installazione degli aggiornamenti. I risultati Windows sono raccolti separatamente da quelli di Rescue.

## Ripetere il controllo delle prove

Per il manutentore, il comando seguente legge solo le ricevute e le copie conservate sul banco privato. Verifica nella stessa sequenza i piani della chat, le autorizzazioni, le interruzioni, i backup e il contenuto osservato sui dischi. Richiede l’ambiente di test Windows con le dipendenze di Rescue. Non avvia macchine virtuali.

```powershell
$passaggi = @(
    '--pass', 'O4-apply-1:cut2:2',
    '--pass', 'R1-undo-1:undo2:0',
    '--pass', 'R1-apply-1:cut3:3',
    '--pass', 'R1-undo-2:cutback:1',
    '--pass', 'R1-undo-3:restored:0',
    '--pass', 'R1-apply-2:midsearch:1A',
    '--pass', 'R1-undo-4:unsearch:1',
    '--pass', 'R1-undo-5:midprint:0U',
    '--pass', 'R1-undo-6:unprint:0',
    '--pass', 'R1-apply-3:final22:4'
)
python -B tools/rescue-core/rc22_evidence.py --initial fault22 @passaggi --chain-sha256 6ba9928994220b53d4cffdec2ab6530ef10f9f41307753324d66d62c223ce810 --final-sha256 303bdc674ac7aee3dbea934d3b9580f5ea7770c9c96696150f86381bdc9048a9
```

Le prove complete restano in laboratorio. La guida distribuita contiene solo gli esiti sintetici. Il valore dopo il nome della prova conta le modifiche verificate ancora attive. La lettera A indica una riparazione in sospeso e U un annullamento in sospeso sul componente successivo.

## Verifiche della build

- In QEMU sono passati 217 test Rust del profilo privato e 200 senza chiave. Clippy è passato per entrambi i profili. La seconda compilazione da una cartella nuova ha riprodotto i due eseguibili Linux byte per byte.
- La suite Python ha superato 43 test. Nove prove sono state saltate per l’assenza di supporti di riferimento o parametri dei vecchi banchi. I test sintetici PowerShell hanno verificato anche il rifiuto di ricevute incoerenti e l’associazione con il nuovo avvio.
- L’edizione senza chiave ha avviato la GUI BIOS in QEMU e completato 12 passaggi di memoria su 544 MiB senza scrivere sulla chiavetta. La VGA virtuale non consente il test Vulkan.
- Gli audit delle due immagini finali hanno verificato profili, componenti inclusi, manifesti e presenza delle operazioni di scrittura solo nell’edizione privata di Rescue. Il launcher Windows P97 in entrambe le immagini ha firma Authenticode valida BISP&D S.R.L. e marca temporale. La firma riguarda il launcher.

## Limiti della prova

La prova riguarda interruzioni su una VM, con disco Windows 11 integro e accessibile, avvio di recupero prima di Windows e rete Wi-Fi virtuale. L’interruzione a scrittura completata non riproduce un settore scritto solo in parte, un guasto del controller fisico o la perdita contemporanea di disco e backup. I test su registri incoerenti e modifiche esterne devono continuare a bloccare l’intervento.

Per la versione 1.0 restano da qualificare il supporto fisico su fisso e portatile, radio reali, GPU, driver OEM, stampa su carta, interruzione controllata su hardware da laboratorio e recupero da backup indipendente. Serve anche un profilo operativo privo della chiave di test, con diritti di distribuzione verificati per i componenti inclusi. Questo ciclo di prova non qualifica Windows 10, macOS o Linux installato.
