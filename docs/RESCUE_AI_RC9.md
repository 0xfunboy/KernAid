# KernAid Rescue RC9 C3 e Windows P91

30 dicembre 2026 · x64 · collaudo privato

## Cosa consegniamo

Due immagini raw da 1 GiB, ciascuna con Rescue Linux avviabile e l’app Windows portatile P91. L’eseguibile Windows 0.3.0.91 è invariato. La rilettura della catena FAT ha confermato la corrispondenza con gli eseguibili firmati BISP&D S.R.L., entrambi con marca temporale valida. L’immagine USB non è firmata.

| Edizione | SHA-256 dell’intera immagine | Contenuto verificato |
| --- | --- | --- |
| Laboratorio-PRIVATO | `b9d92996155bf89e11d23c4b428a2a8220258bc230083e285a9bfae6a5421a1d` | 65 componenti nel pacchetto Linux, 6 file di definizioni e 7 riferimenti EFI. Profilo GemRouter di test e interventi sperimentali. |
| Senza-chiave | `e6a402cc8892df20f2b0cd140b9a052f9b46e8810a6dc895b52c51bda549090b` | 54 componenti nel pacchetto Linux, 6 file di definizioni, nessun riferimento EFI di riparazione. Scritture di riparazione Rescue disattivate. |

La chiave privata è riutilizzabile da chi accede all’immagine o al supporto. Tieni questa edizione in laboratorio. Per entrambe le immagini verifica i termini delle dipendenze prima di qualsiasi distribuzione. L’uso su macchine dei clienti resta fuori dal perimetro di collaudo.

## Doppio guasto verificato da chat Linux

In QEMU UEFI si è usato un volume NTFS ridotto da 192 MiB, con registro SYSTEM e binari tratti da Windows 11 Enterprise Evaluation x64. La copia contiene i componenti necessari alla prova e non è avviabile come Windows. Entrambi gli eseguibili sono stati verificati con WinVerifyTrust e i cataloghi firmati Microsoft del supporto. Rescue confronta le impronte dei file con quei riferimenti.

Il guasto simulato imposta a 4 il DWORD Start dei due servizi nel ControlSet selezionato. Il tecnico indica **un solo servizio per richiesta**. La sequenza automatizzata usa la tastiera virtuale dell’interfaccia grafica, senza console privilegiata. Dopo F3 e la scelta del volume, G apre l’anteprima. Entrambe le riparazioni hanno ottenuto una risposta GemRouter valida. Il banco ha staccato il collegamento virtuale prima di aprire il piano con P e confermarlo con S. Gli annullamenti sono avvenuti con U e S in due avvii senza scheda di rete.

| Passaggio, in ordine | Spooler | WSearch | Verifica |
| --- | --- | --- | --- |
| Volume iniziale | 4 | 4 | Entrambi disabilitati |
| Ripara servizio di stampa | 2 | 4 | Primo backup e una modifica in SYSTEM |
| Ripara servizio di ricerca | 2 | 2 | Secondo backup, SYSTEM identico al riferimento sano |
| Annulla riparazione servizio di ricerca | 2 | 4 | Ripristinato lo stato intermedio |
| Annulla riparazione servizio di stampa | 4 | 4 | SYSTEM identico al file guasto iniziale |

Microsoft Offreg ha riletto i valori fuori da Rescue dopo ciascuna prova. Il confronto integrale di SYSTEM ha confermato l’assenza di modifiche inattese nel file. L’impronta sana è `f2aa216a4a56022f2d211af8f9397ba13c8ec3cda169f147d68d4df22ad73734`. Prima del primo intervento e dopo l’ultimo annullamento è `0df58d1d6869520601e00cfa6e8238b4c6225562ed3554350c17d88cfd509461`. I backup, i giornali e i metadati NTFS restano sul volume.

## Vincoli e recupero

- Su copie di laboratorio con Windows completamente spento, Rescue verifica identità del volume, intestazioni, ControlSet, schema e configurazione del singolo servizio, binario previsto e assenza di operazioni in sospeso. L’attivazione supportata modifica solo Start da 4 a 2. Windows Search conserva l’avvio ritardato. La verifica riguarda esattamente i profili collaudati.
- Un registro oltre 32 MiB, i log SYSTEM.LOG, LOG1 o LOG2 non vuoti, un aggiornamento in sospeso oppure una configurazione sconosciuta impediscono la modifica. Non rimuovere i log per forzare l’operazione. Le policy aziendali vanno verificate separatamente.
- Prima della modifica viene riletta la copia completa `SYSTEM.before` sotto `Windows/System32/config/KernAid-SVC-v1` o `KernAid-SEARCH-v1`. I file di registro e i backup contengono dati riservati. Custodisci l’unità. Il backup sullo stesso volume serve all’annullamento e richiede una copia indipendente per proteggere da un guasto fisico.
- Dopo il cambio il volume viene riaperto in lettura. Per annullare occorre mantenere uno stato riconosciuto. Procedi in ordine inverso e prima di avviare Windows. Se Windows o un altro programma modifica SYSTEM, non sovrascrivere il nuovo stato.
- Su una copia separata è stato simulato un annullamento in sospeso (giornale AU). Un nuovo intervento sulla ricerca è stato bloccato con zero byte scritti. Dopo un secondo avvio senza rete, il recupero dello spooler ha ripristinato esattamente il backup e concluso il giornale AUR. Resta da provare un’interruzione fisica dell’alimentazione.
- Tre prove negative su copie scrivibili hanno rilevato zero scritture e nessuna conferma di modifica. I casi coprono la richiesta congiunta di stampa e ricerca, un eseguibile di stampa danneggiato e un intervento richiesto all’edizione senza chiave.

## Regressioni su C3

| Prova | Risultato |
| --- | --- |
| Suite Rust su Linux in QEMU | 93 superati, nessun errore o test ignorato |
| Windows Update da chat con GemRouter in BIOS | Una voce bloccante in hosts commentata, backup e ripristino esatti, file e backup con identità preservata |
| ClamAV su volume sintetico | Rapida UEFI su 31 file e completa BIOS su 35. Un rilevamento atteso per ciascuna, zero errori e zero scritture |
| Piano EFI senza chiave | Rifiutato, nessuna scrittura sul disco di prova |

In Rescue l’antivirus resta in lettura. La quarantena appartiene all’app Windows. Le verifiche di avvio precedenti su BCD, WinRE e Windows installato sono documentate separatamente nel verbale RC8 B3. Le prove qui descritte non dimostrano l’avvio di un servizio, l’uscita di una pagina o l’indicizzazione di un file in Windows. Per la verifica funzionale serve Windows di laboratorio ripristinabile con NTFS accessibile e licenza valida.

## Ripetere le prove

Gli strumenti sono in `tools/rescue-core`. Il banco Windows usa la toolchain musl, QEMU, OVMF, Offreg, 7-Zip e i supporti verificati sotto D:\ailab. Nessun materiale Microsoft o profilo di accesso viene versionato. I test rifiutano una directory di prova già usata. Scegli un nuovo numero di tentativo e conserva lo stesso numero per la relativa prova di interruzione.

1. `rc9.py` costruisce la chiavetta con il core corrispondente all’edizione. `rc9_readback.py` controlla entrambe le immagini pubblicate nel laboratorio.
2. `rc9_fixture.py --verify-media` verifica i binari. Usa le copie NTFS di riferimento già verificate. `--bootstrap` serve a preparare una nuova base vuota per la revisione delle impronte, che possono variare con la formattazione.
3. `rc9_trial.py --build C3 --sha256 <impronta-privata> --service Both --attempt 2` esegue quattro avvii. `rc9_interruption.py --build C3 --sha256 <impronta-privata> --attempt 2` usa una copia dello stato dopo il primo intervento.
4. Per i casi negativi usa `rc9_trial.py` con `--refuse binary` o `--refuse ambiguous` sull’edizione privata. Usa `--refuse keyless` con l’impronta dell’edizione senza chiave.
