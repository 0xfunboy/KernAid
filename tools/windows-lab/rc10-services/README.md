# RC10 · Prova di stampa e ricerca su Windows 11

Questa prova riguarda esclusivamente le installazioni scartabili
`KERNAID-RC10` di KernAid-LAB. Il protocollo precedente di IndiceLab rimane
separato. Non collegare la scheda di rete e non usare desktop, appunti o
cartelle condivise. Il file va inviato con PowerShell Direct dal controller
del laboratorio. Le credenziali rimangono nella sessione già autenticata.

## Prova combinata sul banco RC24

Il controller verifica la VM e il disco `D:\ailab\TestData\KernAid\Banco\Work.vhdx`
prima della sessione con il profilo dedicato `Setup\AiAgent.dpapi.xml`.
Il nome Windows resta `KERNAID-RC10`. Passare `RC24` come terzo argomento
di **tutti e tre** gli script del guest. La selezione predefinita resta
`RC10`. Per l'installazione RC21 passare esplicitamente `RC21` anche alla
prova di stampa. Il controllo della scheda blocca le installazioni incrociate.

Usare due GUID distinte. La prima lega i servizi alla pagina PDF e al
documento indicizzato, la seconda lega Ethernet e WinHTTP al proprio backup.
Conservare le due GUID in `Prove\case.txt` e `Prove\link.txt` rispettivamente.
Usare una terza GUID per la convalida da parte del controller.

| Fase offline | Chiamate PowerShell Direct in ordine |
| --- | --- |
| Prima del checkpoint | `GuestTrial.ps1 Preflight <servizi> RC24`, `GuestLink.ps1 Preflight <rete> RC24` |
| Dopo la verifica del checkpoint | `GuestTrial.ps1 Inject <servizi> RC24`, `GuestTrial.ps1 VerifyFault <servizi> RC24` |
| Nello stesso avvio | `GuestLink.ps1 Inject <rete> RC24`, `GuestLink.ps1 VerifyFault <rete> RC24` |
| Nuovo avvio dopo la riparazione della copia e la verifica offline | `GuestLink.ps1 VerifyRepair <rete> RC24`, `GuestTrial.ps1 VerifyRepair <servizi> RC24` |
| Stesso avvio delle due verifiche | `PrintTrial.ps1 <servizi> Initial RC24`, `GuestTrial.ps1 Functional <servizi> RC24` |

Verificare ciascuna ricevuta prima di procedere. Quando la scheda è
disabilitata il protocollo dei servizi si ferma. Tenere la scheda scollegata
dal commutatore anche dopo il recupero. Per un'altra verifica dopo il
riavvio, ripetere le ultime due righe usando `AfterRestart` al posto di
`Initial`. La nuova stampa richiede l'impronta della pagina precedente.
Per la correlazione delle ricevute e la ricerca WUA seguire il
[protocollo del controller](../rc21-checks/README.md).

## Controlli del controller

1. Confermare ID di KernAid-LAB, disco scartabile dedicato sotto
   `D:\ailab`, scheda scollegata, assenza di altri lavori e account locale
   AiAgent. Conservare i checkpoint esistenti.
2. Generare una sola GUID per la prova. Eseguire `Preflight` e verificare
   `Ok`, versione, identità, volume, servizi, coda e interrogazione di base.
   L’assenza del documento sintetico è il risultato atteso in questa fase.
3. Prima di `Inject` creare e verificare un checkpoint della copia scartabile.
   La verifica del checkpoint compete all’host. Il processo nel guest non ha
   accesso alla gestione Hyper-V. Confrontare le impronte del controllo
   iniziale con quelle della stessa installazione. Un errore interrompe la prova.
4. Eseguire `Inject` una sola volta e quindi `VerifyFault`. Entrambi i servizi
   devono essere fermi con Start 4. Conservare separatamente il risultato
   e la SHA-256 del backup sul controller. Confrontare a ogni passo successivo
   identità, GUID e impronta. Se la sessione si interrompe durante l’iniezione,
   non ripeterla.
5. Il controller gestisce arresto, riparazione della copia e riavvio.
   `VerifyRepair` richiede un nuovo avvio, Start 2, profili e binari invariati,
   processi distinti e dipendenze operative. Attendere l’avvio ritardato
   di Windows Search senza forzare l’avvio del servizio.
6. `Functional` ripete i controlli, interroga la coda PDF locale e attende
   fino a circa un minuto il documento della prova in SYSTEMINDEX. Controlla
   nome, posizione e dimensione senza enumerare i documenti personali.
   Un indice ancora in costruzione può richiedere una nuova verifica.
7. `Restore` serve a recuperare lo stato salvato in caso di necessità.
   Dopo il suo avvio la prova non può più attestare una riparazione indipendente.
   Uno stato estraneo, un backup non verificabile o un ripristino fallito
   richiedono il recupero della copia tramite il checkpoint del controller.

Il controller invoca una sola azione alla volta. L’esempio mostra il solo
controllo iniziale.

```powershell
$caseId = [guid]::NewGuid()
$script = '.\tools\windows-lab\rc10-services\GuestTrial.ps1'
$result = Invoke-Command -Session $guest -FilePath $script -ArgumentList 'Preflight', $caseId
if (!$result.Ok) { throw "$($result.Stage) / $($result.Reason) / $($result.FailureLine)" }
```

## Dati e limiti

Il backup protetto con DPAPI per l’utente di prova e i registri delle fasi
rimangono in `C:\ProgramData\KernAid-RC10-<GUID senza trattini>` **nel guest**.
Il documento sintetico resta nella cartella Documenti dello stesso account.
`GuestTrial.ps1` non elimina file, non stampa, non cambia criteri e non riavvia
Windows. L’unico guasto indotto interessa la configurazione di avvio e lo
stato di Spooler e WSearch tramite le API del gestore dei servizi. Il valore
DelayedAutoStart viene confrontato con quello iniziale. Durante la creazione
del guasto, se il gestore azzera il ritardo, il banco ripristina il DWORD
dopo aver verificato proprietà della transizione, backup e configurazione.
Il guasto simulato interessa solo Start per ciascun servizio. Un valore di
ritardo perso insieme al tipo di avvio è fuori da questa prova.

La coda vuota e interrogabile non certifica l’uscita su carta. Una singola
corrispondenza nell’indice verifica la ricerca mirata. Le dimensioni dei log
SYSTEM durante l’esecuzione di Windows sono informative. La coerenza del
registro sul disco spento deve essere verificata dal motore di Rescue.

`GuestTrial.Tests.ps1` verifica il controller con adattatori in memoria.
Copre arresti parziali, ordine inverso, blocco delle ripetizioni, variazioni
delle impronte, nuovo avvio e verifica funzionale. Non si connette alla VM.

## Conferma funzionale e ripetibilità

Dopo `VerifyRepair` eseguire `PrintTrial.ps1` con il solo parametro `CaseId`
della sessione. La prova genera una pagina tramite Microsoft Print to PDF
e ne controlla il disegno tramite il lettore PDF di Windows. Se il controller
si interrompe, una seconda invocazione nello stesso avvio può riconciliare il
file legato all’intenzione registrata. Non invia un altro lavoro. Le due API
della coda devono vedere zero lavori. Dopo la stampa, solo la coppia vuota
FP00000.SPL e FP00000.SHD creata a partire dall'intenzione può restare
nella cartella di spool. Le prove precedenti alla stampa richiedono la
cartella vuota.

Il controllore del banco esegue quindi `Functional` per cercare il file noto
nell'indice, ne confronta posizione e dimensione e verifica la stabilità
dei processi. `tools/rescue-core/rc10_evidence.py` ricontrolla la catena
delle ricevute D3 senza aprire il profilo, i dischi o la sessione del guest.
