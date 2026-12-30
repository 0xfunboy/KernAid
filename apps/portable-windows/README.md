# KernAid Agent per Windows

**P97 · 0.3.0.97 · Windows x64 · Anteprima privata di laboratorio**

Apri `KernAid.exe` direttamente da una chiavetta fidata, senza elevarlo,
su un PC di prova con .NET Framework 4.8. Il [launcher](../../tools/portable-single/Launcher.cs)
verifica il pacchetto incorporato e prepara i componenti, compreso ClamAV.
La chat e [Manutenzione](maintenance/README.md) sono due processi firmati
separati. Windows gestisce la richiesta di privilegi.

L'edizione senza chiave richiede un profilo autorizzato per le analisi
remote. Chi controlla il PC o la chiavetta privata può riutilizzare la
credenziale di prova. Usa la versione preconfigurata solo nel laboratorio
fidato. Mantieni privati eseguibile, archivio, cartella e immagine.

## SFC e DISM dalla chiavetta

Questo percorso interviene **sul Windows in esecuzione**. Se il PC non
si avvia serve un ambiente di recupero separato. Per la sola verifica
dei file usa i controlli di Manutenzione in Assistita o Full Auto.
In questo caso puoi procedere senza disco di backup.

| Scrivi nella chat | Risultato atteso |
| --- | --- |
| Controlla SFC e DISM. | Apre la scelta dei controlli, del backup o della ripresa tramite il pulsante di Manutenzione |
| Ripara i file di sistema con SFC. | Controlla i file protetti e prepara SFC in caso di danno |
| Ripara l'archivio dei componenti con DISM. | Verifica l'archivio e prepara DISM in caso di danno riparabile |
| Ripara Windows con DISM e SFC, con backup e rollback. | Verifica entrambi e usa una sola nuova immagine per gli interventi necessari, prima DISM e poi SFC |

**Diagnosi** raccoglie osservazioni senza riparare. In **Assistita**, con
**Impostazioni → Lavoro → Chiedi conferma** o entrando manualmente in
Manutenzione, esamina e approva il piano esatto. In **Full Auto** la
richiesta esplicita corrente può avviare direttamente Manutenzione.
Servono un unico obiettivo riconosciuto, un controllo recente favorevole
del disco e i due processi firmati attivi. Una richiesta separata di copia
dei dati ha la precedenza. Se la destinazione o l'azione è incerta il
percorso automatico si ferma.

Per una richiesta di riparazione idonea, se Privacy lo consente, GemRouter
può ricevere la domanda, l'ambito scelto e un indicatore sulla verifica
del disco. Può ordinare fino a due precauzioni predefinite. Se il consulto
scade o la risposta viene scartata, i controlli locali restano disponibili.
Il modello non sceglie dischi o comandi, non autorizza il piano e non
può ripristinare un'immagine.

### Prima della riparazione

1. Collega l'alimentatore, completa i riavvii pendenti e verifica che
   Backup di Windows e il ripristino da immagine in WinRE siano disponibili.
   Prepara un supporto di recupero avviabile. Servono avvio e sistema sullo
   stesso disco interno GPT e almeno 8 GiB liberi sul volume di Windows.
2. Usa un **disco USB dedicato, vuoto e di tipo fisso**, distinto dalla
   chiavetta KernAid, con una sola partizione dati NTFS su GPT. Verifica
   che BitLocker abbia terminato la cifratura, che la protezione sia
   attiva e il volume sbloccato. Custodisci a parte la password numerica
   di recupero. Lo spazio libero deve coprire la capacità del disco di
   Windows più il maggiore fra il 10% e 8 GiB. Salva separatamente le altre
   unità dati. In laboratorio Hyper-V è ammesso un secondo disco virtuale
   dedicato SCSI o SAS con etichetta `KERNAIDIMAGE` e gli stessi vincoli di
   backup.
3. Per DISM puoi usare i file locali oppure indicare un DVD Windows
   originale UDF con `sources\install.wim` compatibile per architettura,
   edizione, lingua di installazione, build e revisione. Windows Update
   è escluso da questo percorso.

### Dalla richiesta alla verifica

1. Invia la richiesta. Se Windows chiede l'elevazione, verifica il
   componente firmato. In Manutenzione indica **solo la lettera** del
   disco di backup. Per DISM puoi anche indicare la lettera del DVD.
   Lascia vuota la sorgente per usare esclusivamente i componenti locali.
2. In **Full Auto** premi **Avvia con backup** dopo aver inserito i dati
   mancanti. Da quel momento il programma può eseguire il piano idoneo
   senza un'altra conferma. Windows può sostituire file protetti. In
   **Assistita** o con revisione attiva premi **Controlla e prepara il
   piano**, verifica dischi, danni, origine, operazioni e recupero, quindi
   scegli **Approvo il backup e la riparazione** solo se il piano coincide
   con la richiesta.
3. In base alla richiesta, Manutenzione controlla l'archivio con
   `DISM /Online /Cleanup-Image /ScanHealth`, i file protetti con
   `SFC /verifyonly` o entrambi.
   Se il controllo è incerto o non rileva danni, si ferma prima della
   riparazione. L'autorizzazione automatica è locale e monouso. La coppia
   firmata la lega alla richiesta corrente e all'impronta del piano esatto,
   che scade dopo dieci minuti.
4. Lascia collegati i supporti. La creazione e la verifica dell'immagine
   dei volumi critici possono durare ore. KernAid controlla le voci EFI e
   Windows del catalogo, confronta il numero di volumi e VHDX e calcola le
   impronte delle immagini. Un errore di backup blocca la riparazione.
   Controlla la fase indicata e il codice Windows, se disponibile.
5. Il componente ricontrolla lo stato prima di ciascun intervento,
   registra l'operazione pendente ed esegue soltanto le riparazioni ancora
   necessarie. Nel piano combinato DISM con `/RestoreHealth` precede
   `SFC /scannow`. Se DISM richiede un riavvio con codice 3010, KernAid
   salta la riparazione SFC anche alla ripresa. Il riavvio è manuale.
6. Quando richiesto, riavvia Windows dal menu Start e accedi con lo stesso
   account. Ricollega e sblocca il disco originale, apri KernAid e scrivi
   «Controlla SFC e DISM». Apri **Controlli SFC e DISM · immagine di
   sistema (admin)**. In Manutenzione usa **Integrità → Riprendi o
   ripristina**, indica la lettera attuale del disco e premi **Verifica
   e mostra il ripristino**. La ripresa rilegge l'immagine e ripete solo
   i controlli richiesti. Un controllo incerto può essere ripetuto senza
   rilanciare la riparazione. Il rapporto registra l'esito locale.
7. Riprova la funzione che dava problemi prima di chiudere la pratica.
   Conserva l'immagine anche dopo il controllo positivo.

### Interruzione e ripristino

Se l'operazione si interrompe, Windows potrebbe essere ancora al lavoro.
Evita di spegnere o ripetere il comando. Conserva disco e giornale, esamina
i registri CBS e DISM e controlla la copia originale prima di procedere.

**Il ripristino completo è manuale in WinRE** e può sovrascrivere i dati
più recenti sui volumi interessati. Salva a parte le modifiche successive
al backup. In WinRE le lettere possono cambiare. Verifica computer,
etichetta del disco, data e ora dell'immagine e volumi interessati. Se un
riferimento è incerto, fermati. Segui la
[guida all'immagine e al recupero](../../docs/windows-integrity-images.md).
Un ripristino riuscito riporta anche gli eventuali danni già presenti nel
backup.

## Modalità e lettura dei risultati

La versione con Manutenzione si apre in **Full Auto** e coordina fino a
quattro ambiti di guasto per lavoro. **Assistita** permette di scegliere
i passaggi. Nell'edizione di sola lettura è disponibile soltanto
**Diagnosi**, che raccoglie riscontri e prepara rapporti.

Parti da **In breve** e apri i dettagli per controllare misure e limiti.
La risposta breve deriva dai riscontri locali. Per blocchi e antivirus
il modello può ordinare controlli predefiniti. I titoli si distinguono
nel documento di sola lettura e il testo viene mostrato alla lettera.
Se il campo è vuoto e l'esito recente lo consente, **Passo suggerito**
propone una bozza. Tab o un clic la inserisce, Esc la nasconde. Solo
Invio o **Avvia lavoro** invia la richiesta e ricontrolla il contesto.
Se modifichi una bozza di scansione o ricerca driver, il testo diventa una
normale domanda e perde il collegamento all'operazione precedente.

### Servizi, rete e driver

Per i piani idonei su servizi, Ethernet e proxy WinHTTP, Full Auto usa un
canale locale monouso con il componente amministrativo firmato e verificato.
Occorre la richiesta attuale del tecnico. Preferenze salvate e proposte
del modello non costituiscono un'autorizzazione.

* Il catalogo comprende spooler, Audio di Windows, Acquisizione immagini
  e Windows Search. Un servizio fermo da solo non giustifica l'avvio.
  Dopo un unico guasto di servizio recente nello stesso lavoro,
  «Ora risolvilo» può riprendere la sola identità locale del servizio.
  KernAid misura di nuovo lo stato e vincola l'intervento al nuovo piano.
  Per i casi esclusi mostra il motivo del blocco.
* Dopo un avvio o ripristino confermato del servizio, KernAid ripete
  localmente i controlli sugli altri problemi del lavoro, senza nuove
  copie, ricerche online, richieste al modello o modifiche. Un controllo
  interrotto conserva l'esito precedente. Il codice della console descrive
  l'ultima operazione. Solo il giornale privilegiato identifica l'intervento.
  Il [protocollo del laboratorio](../../tools/windows-lab/README.md) descrive
  anche la distinta edizione per servizi temporanei.
* Per i driver la prima ricerca consulta la cache di Windows Update.
  La ricerca online è separata e segue le impostazioni del lavoro.
  La [ricerca di Windows Update Agent](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-search)
  usa il servizio configurato per rilevare driver visibili e non installati.
  In diagnosi non accetta licenze né scarica o installa pacchetti.
* Il processo locale confronta l'[ID dell'offerta](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iwindowsdriverupdate-get_driverhardwareid)
  con gli ID hardware e compatibili dei [dispositivi presenti](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-pnpentity).
  Distingue corrispondenza diretta univoca, sola compatibilità, ambiguità,
  nessuna corrispondenza e inventario incompleto. Mantiene locali gli ID
  grezzi. Una corrispondenza diretta può mostrare la versione installata.
  Prima di procedere verifica necessità, pacchetto, licenza e possibilità
  di ripristino.

### Copia selettiva e quarantena

Nell'edizione con Manutenzione puoi salvare file per estensione, una
cartella intera o un'esportazione nativa di un'applicazione. Scegli una
cartella NTFS sul disco fisso e una destinazione NTFS su una chiavetta
rimovibile distinta. Controlla la selezione prima di indicare la
destinazione. In Full Auto la selezione avvia la copia. Ogni copia ha
un proprio manifesto e una propria destinazione. Per un programma occorre
un'esportazione coerente e una prova di ripristino separata confermata dal
tecnico. Il selettore conserva sul PC i nomi dei programmi installati.
Percorsi, impronte e contenuti restano locali. File e giornale sulla USB
sono in chiaro. Conserva gli originali e considera incompleta ogni copia
priva di verifica. L'edizione diagnostica esclude il motore di copia.
Vedi i [limiti della prova USB](../../docs/windows-usb-qualification-it.md)
e la [proposta di integrazione Birdesk](../../docs/windows-birdesk-proposal-it.md).

Lo stato del Centro sicurezza di Windows e la disponibilità di ClamAV
portatile sono due misure distinte. Nella versione firmata con Manutenzione,
scegliendo una cartella in Full Auto autorizzi anche la quarantena dei
rilevamenti confermati localmente. Servono una scansione completa verificata,
firme aggiornate, la coppia firmata e un'autorizzazione monouso per file.
L'operazione avviene senza elevazione, usa un giornale cifrato per utente,
ricontrolla contenuto, permessi e identità e sposta il file sullo stesso
volume. Usa **Quarantena** con l'account Windows originale per controllare
o ripristinare i file. Per le esclusioni e il recupero consulta la
[guida a ClamAV](../../docs/windows-clamav.md).

## Sessione, riscontri e privacy

1. Il programma sceglie i controlli in base al problema. I dodici lettori
   Windows coprono sistema, dispositivi presenti, driver, aggiornamenti
   recenti, rete, eventi, spazio, CPU e memoria, servizi selezionati,
   dischi fisici, cronologia di affidabilità e tempi di avvio. Il lettore
   di avvio esamina intervalli limitati degli eventi e non apre i dump.
   Per stampa, scanner e audio distingue i servizi interessati. Gli stati
   sconosciuti restano fuori dai conteggi prima e dopo l'intervento.
2. Ogni strumento diagnostico usa un processo figlio dello stesso
   eseguibile, un identificativo fisso e una scadenza. Possono lavorare
   al massimo tre processi alla volta. Il modello non esegue PowerShell né
   fornisce comandi, URL o percorsi da eseguire. Una lettura fallita o
   scaduta resta inconcludente. Puoi ispezionare i riscontri, ripetere una
   misura, confrontare i dati disponibili e salvare un nuovo rapporto.
3. Le 17 guide integrate includono fonti datate Microsoft, Debian e Apple.
   Sei schede di laboratorio trattano schermo, protezione dei dati,
   ripristino Windows, antivirus, Office e posta, stampa. Gli elenchi di
   controllo sono disponibili localmente e nel contesto per il modello.
   Per Linux e macOS l'app Windows offre consulenza. La ricerca Microsoft
   Learn è preselezionata e invia un argomento predefinito o un codice
   errore o KB convalidato. Titoli ed estratti sono dati esterni. La cache
   rimane in memoria.
4. Con un profilo attivo l'invio a GemRouter è automatico. Il modello
   riceve la domanda corrente, misure strutturate e riferimenti pertinenti.
   I lettori escludono nomi dei dispositivi, versioni driver, ID hardware
   e testo grezzo degli eventi. Il filtro è parziale. Tieni dati personali
   e segreti fuori dalla domanda. In **Privacy** puoi richiedere una
   revisione per lavoro, incluse le misure aggregate successive. Un rifiuto
   vale per l'intero lavoro. **Solo locale** esclude dalla chat modello,
   web, ricerca online Windows Update e aggiornamento delle firme.
5. In **Aspetto** scegli Sistema, inizialmente attivo, Chiaro o Scuro.
   Manutenzione segue Windows. Su una USB verificata le opzioni prive di
   segreti si salvano in `KernAid.preferenze.v1` accanto all'eseguibile.
   Le credenziali di sessione restano fuori dalle preferenze. Impostazioni
   non valide riportano alla diagnosi locale, disponibile anche senza chiave.

### Coordinamento con GemRouter

Prima delle misure il modello può proporre gli ambiti e la selezione
dei dati in base alla richiesta. Un controllo locale rifiuta azioni e
percorsi imprevisti. Con **Approfondisci** il coordinatore può avviare
due richieste specialistiche in parallelo, con riscontri autorizzati e
gruppi distinti di strumenti di lettura. Ogni risposta può scegliere fino
a tre identificativi inutilizzati. Il coordinatore riceve le misure nel
rispetto delle stesse opzioni di privacy. Il testo libero degli specialisti
viene scartato e la domanda precedente resta esclusa. La chiamata finale
non dispone di strumenti.

Il limite ordinario per ambito è di quattro richieste logiche e due
gruppi di controlli. La modalità estesa consente sei richieste e quattro
gruppi, compresi specialisti e correzioni di formato. Un ordine libero
può richiedere una chiamata iniziale di interpretazione. Proposte
ripetutamente invalide o un gruppo aggiuntivo inconcludente fermano la
selezione di altri strumenti.

Il verificatore confronta campi e valori citati con i riscontri locali
e richiede almeno una fonte primaria. La GUI compone localmente i
riepiloghi. Controlla le conclusioni e i passi suggeriti anche quando
le fonti coincidono. Con inventario completo e anomalie o offerte
driver, spooler fermo o carico persistente, il modello può ordinare
controlli ammessi. Il client scarta risposte libere, calcola riferimenti
e testo in base alle misure e usa la stessa tabella di codici
dell'inventario. Vedi Microsoft Learn per il
[codice 28](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/cm-prob-failed-install)
e il [codice 12](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/cm-prob-normal-conflict).

Il client richiede `gemini-4-helium` e una risposta JSON. Il profilo
GemRouter seleziona il modello effettivo. Il client evita richieste
concorrenti a modelli diversi per ottenere la stessa risposta. Ogni
ambito dispone di 90 secondi complessivi, con un massimo
di 20 per specialista. Nel conteggio rientrano i tentativi e una sola
volta gli intervalli sovrapposti. Misure locali e revisione del tecnico
restano escluse. Alla scadenza il programma annulla la richiesta HTTP e
scarta le risposte tardive. Restano disponibili le misure locali.

* Prima dell'inizio della risposta del modello, un errore 502, 503 o
  504 consente un solo nuovo tentativo con ritardo variabile se l'attesa
  richiesta è al massimo di cinque secondi. Il codice 429 sospende le
  richieste secondo `Retry-After`. Il processo ammette due tentativi
  contemporanei e 30 avvii per minuto mobile.
* La pratica mostra in memoria i metadati tecnici filtrati, il passaggio
  e l'eventuale motivo di rifiuto. Una correzione di formato usa istruzioni
  predefinite nel tempo residuo, senza reinviare la risposta scartata.
  Il rapporto esportato esclude le tracce e il testo della chat.

Il programma portatile usa riscontri parziali e i limiti di
[Windows P0](../../packs/windows/README.md). Non produce gli undici
documenti del contratto Resident, le sue prove firmate o i suoi piani
di intervento. L'eseguibile diagnostico lascia al tecnico le modifiche
attraverso i pannelli Windows aperti dall'app.

## Criteri di verifica in laboratorio

La [guida ai casi di laboratorio](../../docs/windows-lab-knowledge.md)
descrive i primi tre scenari e l'origine dei conteggi anonimi. Ripeti
i confronti sullo stesso PC. Dopo tentativi inconcludenti resta valido
il primo guasto misurabile.

* **Rete.** Mostra prima la misura recente o la sua indisponibilità.
  La verifica richiede una sola scheda identificabile con indirizzo,
  gateway e DNS sulla stessa interfaccia. Un nuovo risultato HTTPS
  favorevole di Microsoft Learn attesta la raggiungibilità di quel
  servizio. Riprova anche l'applicazione segnalata dal cliente.
* **Prestazioni.** Il carico è persistente se raggiunge almeno il 90%
  in quattro dei cinque intervalli. Per misurare un calo servono durate
  confrontabili, entrambi i picchi sotto l'85% e almeno dieci punti in
  meno nella media di ciascuna risorsa prima satura. Un avviso sul disco
  ferma gli approfondimenti del modello e impedisce la chiusura tecnica.
* **Driver.** Confronta anomalie, versioni e offerte. Il numero di
  pacchetti da solo non identifica il dispositivo. Le stesse istanze PnP
  devono essere ancora presenti e prive di errori. Un dispositivo assente,
  disabilitato dopo la misura o un nuovo guasto impediscono l'esito
  positivo. Se hai indicato una classe, il problema iniziale deve
  riguardarla e la classe deve comparire in entrambi gli inventari finali.
  Il tecnico può confermare la prova funzionale solo sull'ultima misura
  entro 15 minuti. Un intervento invalida la verifica precedente.

### Pratiche, rapporti e foto

Il salvataggio è facoltativo. Il file `.kac` contiene fino a dieci serie
di contatori convalidati, riferimenti pseudonimi e misure dei guasti
aperti. Windows DPAPI lo vincola all'account e al PC correnti. Alla
riapertura ripeti la misura. Gli stati di esecuzione non restano validi.
I rapporti tecnico e cliente sono testi in chiaro privi di chat,
credenziali, identificativi hardware, tracce del modello e registri grezzi.

In **Pratica → Da Rescue** confronta i riferimenti KA del rapporto di
Rescue con il backup e il giornale locali. Il lettore segnala le prove
inaccessibili senza richiedere privilegi. Verifica a parte sul sistema
installato lo stato effettivo del registro e dei servizi di rete.

**Codice da foto** legge un PNG o JPEG in un processo locale separato.
Propone solo codici KB ed errori esadecimali completi entro i limiti
previsti. Dopo due scale senza risultati riprova al 60% e al 40%.
Il riconoscimento di lettere grandi può perdere il prefisso KB. Confronta
le cifre con l'immagine o inseriscile a mano se il motore OCR locale
manca. La foto rimane sul PC. La funzione è separata da Vision remoto.

## Compilazione e verifiche

Dalla radice del progetto usa PowerShell su Windows x64. Per la
compilazione servono il compilatore di .NET Framework 4.8 e i metadati
dell'SDK di Windows 10 o 11 per il lettore OCR opzionale. L'SDK serve
solo in fase di sviluppo. La compilazione ordinaria non legge credenziali.
I risultati sono in `target/portable-windows` e `target/portable-qa`.

```powershell
.\apps\portable-windows\build.ps1
.\apps\portable-windows\verify.ps1
.\apps\portable-windows\verify.ps1 -HostChecks -SearchChecks
```

Le prove predefinite usano riscontri sintetici, guide offline, WPF fuori
schermo, giornali e dati temporanei e operazioni simulate su servizi e
dispositivi. Vedi le [prove isolate](maintenance/README.md) per la
copertura e la verifica separata del pacchetto.

* `-HostChecks` legge lo stato corrente e la cache degli aggiornamenti
  e prova navigazione WPF, confronto e annullamento.
* `-SearchChecks` consulta Microsoft Learn con domande diagnostiche
  pubbliche. `-LiveSynthetic` interroga GemRouter per driver e rete
  usando dati sintetici. Combinandoli si prova anche un errore di
  aggiornamento con documentazione online. Queste opzioni lasciano
  disattivata la scansione online di Windows Update.
* `PackageTests.cs` carica il pacchetto con il profilo privato in un
  dominio applicativo separato e rifiuta l'anteprima AI.

### Pacchetti e gestione privata

[Build-P97.ps1](../../tools/windows-lab/rc12-integrity/Build-P97.ps1)
prepara due coppie distinte e i rispettivi launcher. Entrambe le edizioni
firmate con Manutenzione supportano il piano di integrità P97. Solo la
coppia privata controllata include la chiave pubblica e il codice per il
controller del guest. Un profilo del modello non abilita quel controller.
Tieni la chiave di firma del controller sull'host di laboratorio.

Per la cartella di prova autorizzata usa
`build.ps1 -PrivateTesting -OutDir <nuovo-percorso-locale>` con
`KERNAID_PRIVATE_GEMROUTER_KEY_FILE` riferito al profilo esterno
esistente. La compilazione limita l'accesso alla nuova cartella NTFS,
copia il binario ordinario e mantiene separato il profilo. Il singolo
eseguibile privato incorpora il profilo. I supporti USB possono perdere
le autorizzazioni della cartella originale. Non caricare, allegare o
registrare nel repository alcun file contenente la credenziale.

### Portata delle prove e requisiti per il rilascio

Nel [rapporto RC15](../../docs/RESCUE_AI_RC15.md) la coppia P96 firmata
in Assistita e il singolo eseguibile J2 hanno completato la riparazione
combinata e le verifiche al nuovo avvio su Windows 11 italiano 26300.9457
in VM. WinRE ha recuperato EFI e `C:` dai backup cifrati P95, P96 e J2
senza ripartizionamento. Le impronte hanno confermato il ritorno dei due
guasti iniziali. Per P97 Full Auto servono ricevute dedicate della
[prova grafica del laboratorio](../../tools/windows-lab/rc12-integrity/README.md),
le verifiche indipendenti e un nuovo collaudo di recupero.

Il precedente controller P94 accetta una sola richiesta esplicita per
volta nel guest isolato. Interpreta `NoChange` insieme al riscontro
iniziale. `AwaitingColdBoot` e `RestartRequired` richiedono un nuovo
avvio e la verifica della stessa pratica. `Verified` riguarda i controlli
dopo l'avvio. Per i casi interrotti consulta le
[protezioni di Manutenzione](maintenance/README.md#windows-integrity).

Prima del collaudo controlla le firme con marca temporale del launcher
P97, della chat e di Manutenzione. Restano necessari la
[qualificazione su USB fisica](../../docs/windows-usb-qualification-it.md),
i [test OEM e di ripristino](../../docs/windows-oem-signing-it.md),
le prove con account standard e criteri gestiti di aggiornamento,
riscontri diagnostici indipendenti e credenziali operative separate
dal profilo di test.
