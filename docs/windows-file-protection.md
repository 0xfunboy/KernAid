# Protezione dei file in Windows

## Cosa può fare il tecnico

KernAid rifiuta i piani che chiedono di sostituire o eliminare file arbitrari,
eseguire comandi o riparare l'intera installazione Windows. Il processo di
manutenzione accetta solo gli interventi previsti per servizi e driver, con
le verifiche e il ripristino specifici per ciascuno. Questa regola si applica
anche ai piani riletti dal disco. I comandi avviati al di fuori di KernAid
restano fuori dalla sua protezione.

Se una diagnosi suggerisce danni ai componenti di Windows, **conservare le
evidenze e fermare la riparazione automatica**. I dati raccolti per un
servizio o per un driver non coprono i file che potrebbe modificare Windows.

| Operazione | Perché è importante |
|---|---|
| [SFC `/verifyonly` e `/verifyfile`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sfc) | Controllano l'integrità senza riparare i file. Richiedono privilegi amministrativi. Questo modulo non li esegue. |
| [SFC `/scannow` e `/scanfile`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sfc) | Possono sostituire risorse protette. Con la scansione completa l'insieme dei file da riparare è ignoto prima dell'esecuzione. |
| [DISM `/RestoreHealth`](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/repair-a-windows-image?view=windows-11) | Può riparare l'archivio dei componenti utilizzando una sorgente di ripristino. Una copia dei singoli file segnalati non copre l'operazione. |

[Windows Resource Protection](https://learn.microsoft.com/en-us/windows/win32/wfp/windows-resource-protection-portal)
protegge anche cartelle e chiavi di registro. Non sostituire direttamente le
risorse protette e non modificarne il proprietario per forzare l'intervento.

## Prova isolata della sostituzione di un file

Il coordinatore [SystemFileProtection](../apps/portable-windows/maintenance/SystemFileProtection.cs)
è separato dalle operazioni selezionabili. L'unico adattatore in grado di
scrivere è [SystemFileBench](../apps/portable-windows/maintenance/tests/SystemFileBench.cs),
compilato nei test. Usa due file sintetici dentro una cartella privata casuale
accanto all'eseguibile di prova, su NTFS x64 sotto `D:\ailab\`. Il programma
distribuito non include questo adattatore.

1. Il test blocca la transazione, mantiene aperte le cartelle superiori e
   verifica il percorso finale e l'identità di ogni file. Rifiuta file in uso,
   collegamenti multipli, punti di reparse, [flussi NTFS aggiuntivi](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_stream_info)
   e contenuti fuori dall'intervallo da 1 byte a 1 MiB.
2. L'approvazione simulata vale una sola volta per due minuti e riguarda
   esattamente il piano verificato. Prima di procedere, il coordinatore
   controlla di nuovo identità, contenuto, attributi, date di creazione e
   ultima scrittura, proprietario, gruppo e DACL. Il file candidato deve avere
   contenuto diverso e gli stessi permessi dell'originale.
3. Il coordinatore protegge una copia dei dati e dei metadati con
   [DPAPI per l'utente corrente](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata),
   la salva, la rilegge e ne confronta il contenuto. Solo dopo aver verificato
   anche la registrazione di `Pending` può iniziare la sostituzione.
4. L'adattatore sposta l'originale in custodia e poi pubblica il candidato.
   Ogni [rinomina tramite handle](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info)
   usa lo stesso file appena verificato e fallisce se il nome di destinazione
   esiste. Tra le due rinomine il nome principale può mancare. Il meccanismo
   è riservato ai file di prova offline.
5. Se la verifica dei file e il controllo funzionale riescono, il
   coordinatore registra `Verified`. In caso di errore tenta di riportare
   l'originale al proprio posto solo quando riconosce tutte le identità.
   Dopo una verifica riuscita, un annullamento richiede una nuova approvazione.

### Cosa succede dopo un'interruzione

| Ultima evidenza coerente | Azione alla riapertura |
|---|---|
| Solo backup | Controlla che l'originale sia ancora al proprio posto. |
| `Pending` senza esito | Riporta i due file allo stato iniziale se riconosce con certezza la fase raggiunta. Non prosegue con la pubblicazione. |
| `Verified` | Controlla il risultato e lo conserva. |
| `Restoring` | Riprende il ripristino dal punto verificato. |
| `Restored` | Conferma l'identità e i dati originali senza ripetere l'intervento. |
| File estraneo, originale mancante, backup illeggibile, registrazione o sigillo incompleti | Sospende le modifiche ai file. Conservare tutti i dati e richiedere una verifica manuale. |

Il ripristino riporta in uso lo stesso oggetto NTFS dopo il confronto con
il backup. Se manca l'originale in custodia, il coordinatore evita di creare
un nuovo file sotto un nome di proprietà incerta. Protegge le informazioni
di accesso sopra indicate. La SACL e la data di ultimo accesso restano fuori
dal confronto.

### Verifiche e limiti

[SystemFileTests](../apps/portable-windows/maintenance/tests/SystemFileTests.cs)
fa parte dei test isolati di manutenzione. Esegue nove interruzioni del
processo di scrittura tra il salvataggio del backup e la conferma del
ripristino. Copre anche il fallimento della verifica funzionale, il cambio di
permessi, l'accesso concorrente, il piano scaduto per modifica dei dati, il
backup alterato, la perdita di una registrazione e un file sostituito con una
copia byte per byte avente identità NTFS diversa. Fuori da `D:\ailab\` le
prove di scrittura risultano esplicitamente saltate.

Queste prove non simulano l'interruzione fisica dell'alimentazione.
Il backup e il registro sono sullo stesso volume e dipendono dal profilo
Windows. Il sigillo locale permette di rilevare una registrazione incompleta.
La perdita dell'intero supporto o la compromissione dell'account richiedono
protezioni ulteriori.

Prima di abilitare riparazioni estese occorrono un'immagine coerente dei
volumi di avvio e di sistema su supporto indipendente, una prova di ripristino
offline su macchina sacrificabile e una verifica di avvio e integrità.
L'eventuale intervento dovrà usare i meccanismi supportati da Windows,
specificare le sorgenti, presentare i rischi inclusa la perdita delle
modifiche successive e ottenere l'approvazione del piano esatto. Queste
condizioni restano da qualificare. Il solo backup di un file non abilita
SFC o DISM.
