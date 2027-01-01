# Prova funzionale di Windows Update

Questi script sono riservati al banco KernAid-LAB e rimangono fuori dalla chiavetta.
Il [protocollo RC11](../rc11-link/README.md) verifica già la ricerca quando il caso
di guasto, il backup DPAPI e la prova di riparazione sono ancora disponibili.
Questa variante riusa i suoi controlli nativi e la ricerca asincrona WUA per
misurare il funzionamento su un avvio indipendente, senza richiedere quel caso
o una seconda connessione a Microsoft Learn. La cronologia della riparazione
va verificata separatamente sul disco esatto.

## Banco RC24

Il banco per la nuova installazione è `D:\ailab\TestData\KernAid\Banco`.
Il profilo PowerShell Direct di questa installazione resta in
`Setup\AiAgent.dpapi.xml`. Conservare anche `Trials\Pristine.vhdx` e
`Prove\Pristine.sha256`. Con il disco di lavoro collegato, il controllo
`Get-BenchInventory.ps1 -RC24Lab` verifica il percorso di `Work.vhdx`,
il suo identificativo e i dischi registrati. La verifica online richiede
un disco autonomo sul controller SCSI 0, posizione 0, e 4 o 8 GiB all’avvio.

1. In `Prove` conservare i due GUID distinti in `case.txt` e `link.txt`.
   Per il primo avvio servono le ricevute JSON di `PreflightB`, `InjectB`,
   `VerifyFaultB`, `PreflightLinkA`, `InjectLinkA` e `VerifyFaultLinkA`.
2. Con il disco scollegato da Hyper-V, conservare le osservazioni dei tre
   passaggi di Rescue RC23 R2. La prima applicazione usa GemRouter con
   WPA2, il ripristino avviene offline e la seconda applicazione usa
   GemRouter con WPA3. Per questa serie le interruzioni di corrente sono zero.
   Prima di ricollegare il disco, calcolarne l’impronta e verificare la
   catena con `rc22_evidence.py --rc24-lab --initial fault24 --pass R2-apply-1:fixed24:4 --pass R2-undo-1:restored24:0 --pass R2-apply-2:final24:4 --final-sha256 <sha-disco> --qualify-media <sha-usb>`.
   Solo dopo esito positivo, salvare il JSON UTF-8 senza BOM in
   `Prove\series.json`. Conservare l’impronta del file e quella misurata
   sul disco scollegato. Dopo l’avvio il contenuto del VHDX cambia.
3. Riavviare Windows offline e aggiungere le ricevute `VerifyRepairA`,
   `VerifyRepairLinkA`, `PrintTrialA` e `FunctionalA`. Lanciare
   `Confirm-RepairTrial.ps1 -RC24Lab -RunId $runId` per controllare i due
   backup, la configurazione dei servizi, la stampa PDF, l’indicizzazione,
   la scheda Ethernet e il proxy. Per il secondo avvio applicare la
   procedura delle ricevute B descritta sotto.
4. Nella sessione PowerShell Direct già autenticata e sotto il lock esclusivo,
   usare `Invoke-UpdateWindow.ps1 -Guest $guest -HostLock $lock -RunId $runId -RC24EvidenceSHA256 $shaSerie -RC24DiskSHA256 $shaDisco`.
   Il controller verifica la serie e le ricevute Windows prima di collegare la
   rete, controlla il distacco anche in caso di errore e registra il risultato
   con entrambe le impronte. Rilegge la VM dal suo ID a ogni controllo della
   scheda e passa `RC24` come quarto argomento a `VerifyUpdate.ps1` nelle tre
   fasi. Il terzo argomento è vuoto nella prima fase. Non combinare i
   parametri RC24 con RC22 o RC23.

## Banco RC21

RC21 identifica una nuova installazione scartabile del banco. L'immagine
in prova resta la RC20 O3. Il controller usa PowerShell 7.5 o superiore
sull'host e Windows PowerShell 5.1 nel guest. `Get-BenchInventory.ps1`
enumera anche le dipendenze dei checkpoint. Un errore non autorizza a
eliminare file. Prima di ogni copia controllare anche collegamenti, spazio,
stato offline, ID del disco e percorso sotto la radice protetta.

Su un disco vuoto già verificato utilizzare la procedura di installazione
RC10 con `Prepare.ps1 -RC21` una sola volta. Il profilo DPAPI è legato
all'installazione e all'utente dell'host. Non ripetere la preparazione
per tentare l'accesso a un'installazione esistente. Conservare il profilo,
la copia spenta di riferimento e la sua impronta. Smontare il DVD di
installazione e quello delle risposte prima dei controlli.

Usare due ID distinti per i protocolli di stampa e rete e l'opzione
`-Installation RC21` di GuestLink. Per ogni passaggio da Rescue aggiungere
`--rc21-lab` a lettore, prova, controlli e verifica della catena. Il banco
accetta O3 (RC20) e O4 (RC21) con le rispettive impronte private. Prima del ritorno a
Windows verificare le osservazioni e l'impronta dell'intero VHDX spento.

Dopo il riavvio controllare il recupero dei due servizi, la pagina PDF,
il documento indicizzato e l'identità della scheda. Il controller richiama
`Invoke-UpdateWindow.ps1 -Guest $guest -HostLock $lock -RunId $runId`
all'interno della sessione PowerShell Direct e del blocco esclusivo.
`Confirm-RepairTrial.ps1` correla le dieci ricevute. Il campo
`RepairBinding` permette di confrontare macchina, volume, avvio e build
con ciascuna delle tre osservazioni WUA. Il controller verifica anche le
impronte degli script e il disco attivo. I percorsi, le credenziali e i
rapporti dettagliati rimangono nel laboratorio.

Se l'osservazione conclusiva rileva operazioni pendenti, il risultato della
ricerca resta documentato ma non si accetta il ciclo. Scollegare la rete e
riavviare il guest con uno spegnimento regolare. Non modificare le voci di
registro in sospeso. Dopo il riavvio, verificare sia le configurazioni sia
le funzioni con gli stessi ID di caso, salvando le nuove ricevute con suffisso
`B` separato dal primo `A`. Passare `AfterRestart` come secondo argomento a
`PrintTrial.ps1`. Serve il primo PDF integro con la sua ricevuta protetta.
Il secondo lavoro ha un proprio identificativo e non può sostituire il primo
PDF. Usare un nuovo RunId e `-Pass AfterRestart` sul controller e sul
validatore della riparazione. Una nuova esecuzione non vale come autorizzazione
a ripetere ulteriormente il test online.

## Copia di interruzione RC22

Il banco RC22 usa una copia separata della stessa installazione. Il file di lavoro è `D:\ailab\KernAid-RC22-Lab\Work.vhdx`. Durante gli interventi di Rescue il disco resta scollegato da Hyper-V. La raccolta usa `rc22_readback.py` a ogni spegnimento e `rc22_evidence.py` per confrontare interruzioni, ricevute, contatori, cronologia e backup. Prima del nuovo avvio confrontare il digest dell’intero VHDX scollegato con `--final-sha256` e conservare l’output verificato in `Prove\series.json`. Calcolare la sua impronta prima dell’avvio.

Sul guest avviato senza rete controllare le dieci osservazioni della copia con `Confirm-RepairTrial.ps1 -RC22Lab`. La finestra online, quando autorizzata, richiede `Invoke-UpdateWindow.ps1 -RC22EvidenceSHA256` con l’impronta precedente, la stessa sessione e il lock esclusivo. Questa opzione seleziona solo il disco e le ricevute RC22, inclusa la prova di una riparazione conclusa dopo i recuperi. Senza l’opzione resta attivo il banco RC21. Resta necessario controllare la disconnessione anche in caso di errore.

## Sequenza del controller

1. Rispettare la [procedura del banco](../../../.agents/skills/kernaid-hyperv/SKILL.md).
   Tenere il blocco host. Verificare identità della VM, copia del disco, supporti,
   postcondizioni della riparazione, assenza di altri lavori e unica NIC scollegata.
   Usare la sessione PowerShell Direct già autenticata del guest. La prova
   richiede Windows 11 Enterprise Evaluation x64 del banco, nome KERNAID-RC10,
   account AiAgent e scheda sintetica originale. L'identificativo Windows
   dell'interfaccia viene riletto a ogni verifica e confrontato con quello
   della specifica installazione. RC22 e RC23 usano il profilo RC21.
2. Eseguire il controllo iniziale. Il controller deve interrompersi se manca
   una risposta univoca valida. Confrontare anche il Build con il caso atteso.

   ```powershell
   $script = '.\tools\windows-lab\rc21-checks\VerifyUpdate.ps1'
   $runId = [guid]::NewGuid()
   $pre = @(Invoke-Command -Session $guest -FilePath $script -ArgumentList 'Offline',$runId -ErrorAction Stop)
   if ($pre.Count -ne 1 -or !$pre[0].Ok -or $pre[0].Stage -cne 'Complete' -or
       $pre[0].Schema -cne 'KernAid.RC21.Update.v1' -or $pre[0].Action -cne 'Offline' -or
       $pre[0].RunId -cne $runId.ToString('D') -or $pre[0].BindingSHA256 -cnotmatch '^[0-9A-F]{64}$' -or
       $pre[0].Checks.Link -cnotin 'Down','LowerLayerDown' -or $pre[0].Checks.WinHTTP -cne 'DIRECT') {
       throw 'Controllo iniziale fallito'
   }
   $binding = $pre[0].BindingSHA256
   ```

3. Solo il controller host può collegare la scheda al Default Switch.
   Aprire una finestra di durata limitata. Includere connessione e attesa
   DHCP nel blocco protetto. Inviare una sola ricerca quando la NIC è pronta.
   Il seguente frammento va eseguito dentro quel blocco.

   ```powershell
   $search = Invoke-Command -Session $guest -FilePath $script -ArgumentList 'Online',$runId,$binding -AsJob -ErrorAction Stop
   if (!(Wait-Job -Job $search -Timeout 130) -or $search.State -ne 'Completed') {
       throw 'Finestra diagnostica scaduta o interrotta'
   }
   $online = @(Receive-Job -Job $search -ErrorAction Stop)
   ```

4. Nel `finally` del controller scollegare subito la scheda anche su eccezione,
   perdita della sessione o timeout. Verificare l'isolamento dal lato host prima
   di qualsiasi altra operazione. Se il lavoro è rimasto sospeso, preservare
   l'esito come incompleto. Attendere la perdita della portante nel guest.
   Nello stesso avvio eseguire il riscontro finale e validare la serie completa.

   ```powershell
   $post = @(Invoke-Command -Session $guest -FilePath $script -ArgumentList 'VerifyOffline',$runId,$binding -ErrorAction Stop)
   & .\tools\windows-lab\rc21-checks\Confirm-UpdateTrial.ps1 -RunId $runId -Offline $pre -Online $online -VerifyOffline $post
   ```

La verifica offline abbina l'impronta di prova, firmware, volume, avvio,
build, NIC e configurazione WinHTTP a 32 e 64 bit. L'impronta serve per
confrontare le osservazioni e non sostituisce la verifica host del VHDX.
Una disconnessione verificata a fine prova resta necessaria anche quando
Windows Update ha restituito un risultato valido.

## Criteri e limiti

La ricerca usa `Microsoft.Update.Session`, `ServerSelection=2` e `Online=true`.
Interroga gli aggiornamenti software disponibili, visibili e non installati.
Esclude l'aggiornamento automatico dell'agente nella singola ricerca, richiede
il callback, il completamento osservato tramite WUA, `EndSearch` con risultato
2 e zero avvisi. Sono ammessi zero risultati. Richiede l'interruzione a 90
secondi se il lavoro è ancora aperto. Il limite del thread è 100 secondi.
Un timeout invalida la prova anche se la risposta arriva in ritardo.

La ricerca può aggiornare i metadati locali di Windows. Il runner non richiede
scaricamento di pacchetti o installazioni, non cambia criteri, servizi, proxy o
schede e non restituisce identificativi di aggiornamenti. I dettagli sul
laboratorio restano nell'area protetta del banco.

`VerifyUpdate.Tests.ps1` controlla su dati sintetici la sequenza, i limiti
di rete, gli esiti e le ricevute. Non esegue WUA né accede alla VM.

## Consulto Windows dopo il rollback della R2

Queste prove sono separate dalla serie R2. La copia in `Banco\Trials\Review\Work.vhdx` parte dal disco restituito dal rollback, prima della seconda applicazione della R2. La copia ha lo stesso identificativo della sorgente. A VM spenta collegare un solo disco per volta, controllando sia il percorso sia l’impronta. Non avviare un guest sui dischi originali delle prove di interruzione.

Il controllo `rc23_review_trial.py --review-lab` usa le immagini private di sviluppo. Le ricevute restano in `Review\Prove` e la rilettura indipendente degli hive in `Review\Observed`. Le modalità `--r4`, `--r5`, `--r6` e `--r7` selezionano R4b, R5, R6 e R7. Il collaudo di R7 richiede i verbali precedenti di sola diagnosi e una copia identica al disco iniziale. Prima di ogni conferma sulle misure ottenute in Windows il banco ricontrolla le due ricevute originali, l’identità della scheda e i risultati delle API.

Su R7 un secondo riesame valido ferma l’automazione. Il banco simula il tecnico con **M** soltanto quando conosce il guasto introdotto e può verificare le sei ricevute delle due famiglie di guasti. Ricontrolla le prove anche prima della conferma locale **S**. La ricevuta conserva il parere `recheck` e distingue questo percorso con `manual_review=true`. Un parere non valido, un’incoerenza nelle prove o una difformità sul disco bloccano il collaudo.

1. Verificare il risultato con `--r7 --readback after --disk-sha256` e l’impronta della copia scollegata. Conservare l’impronta di `after-r7.json` separatamente.
2. Solo se `Confirm-RC24Review.ps1` ha convalidato l’intera riparazione e il VHDX corrisponde ancora all’impronta, passare al controllo funzionale in Hyper-V. `Confirm-RepairTrial.ps1 -RC24Review` usa le ricevute iniziali comuni e le sole prove Windows della copia.
3. La finestra di ricerca richiede `Invoke-UpdateWindow.ps1 -RC24ReviewSHA256` con l’impronta del verbale e `-RC24DiskSHA256` con quella del disco prima dell’avvio. Mantenere il blocco esclusivo e usare la sessione PowerShell Direct del banco. Non riutilizzare i risultati Windows della R2.
4. A prova terminata scollegare la rete, arrestare Windows normalmente e ripristinare il solo disco di lavoro del banco. Verificare nuovamente la configurazione con `Test-RC24Access.ps1`.

## Recupero multisettore RC23

**Disponibilità del banco.** Durante la serie RC23 è venuta meno la cartella RC21 che conteneva il profilo PowerShell Direct e il disco associato a Hyper-V. La verifica interna descritta qui richiede il ripristino del profilo autentico e dei dischi corrispondenti. Non ricreare le credenziali, riutilizzare percorsi mancanti o avviare un checkpoint incompleto. La verifica in QEMU con `rc23_boot.py` usa una copia differenziale e osserva soltanto l’avvio. Non apre la rete né esegue il collaudo funzionale Windows.

Il banco usa esclusivamente `D:\ailab\TestData\KernAid\Laboratorio\Work.vhdx` e la sottocartella protetta `Prove`. Le ricevute restano separate da RC21 e RC22. La macchina si avvia in Hyper-V solo dopo la verifica della copia scollegata con `rc22_evidence.py --rc23-lab`, l’intera serie in ordine, `--final-sha256` calcolato sul VHDX e `--qualify-media` calcolato sull’immagine USB privata finale. Conservare il JSON come `Prove\series.json` e vincolarne l’impronta al controllo Windows. Il campo `media_trial` conta solo gli avvii consecutivi della build conclusiva iniziati dal guasto originale.

Per le verifiche funzionali usare `Confirm-RepairTrial.ps1 -RC23Lab` e fornire a `Invoke-UpdateWindow.ps1` il parametro `-RC23EvidenceSHA256` con l’impronta del file JSON. Il controllo rifiuta prove di edizioni diverse e richiede interruzioni durante la modifica del proxy, il recupero e il rollback. Le due opzioni di selezione del banco si escludono a vicenda. La procedura per il riavvio e i vincoli sulla finestra di ricerca restano quelli descritti sopra.
