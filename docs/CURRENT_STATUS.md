# Stato di KernAid

**2 gennaio 2027 · Rescue RC23 R2 e Windows P97 · x64 · collaudo privato**

Il [verbale RC23](RESCUE_AI_RC23.md) indica le impronte delle due immagini, il perimetro del collaudo, i risultati e i limiti. L’app Windows è alla versione `0.3.0.97`. Le firme e le marche temporali BISP&D S.R.L. riguardano gli eseguibili Windows.

Il [verbale del nuovo banco](RESCUE_AI_RC23_REVIEW.md) distingue la ripetizione della RC23 R2 dalla build interna **RC23 R7**. La R7 conserva il client P97 e cambia il consulto per i guasti multipli su Windows offline. L’immagine privata di sviluppo è in `D:\ailab\TestData\KernAid\Banco\Trials\Review\R7`. Il nome del file è lo stesso della R2, quindi controllare il percorso e l’impronta. Le immagini pubblicate nella cartella `Chiavetta` sono rimaste invariate.

## RC23 R2 e P97

La prova privata ha interrotto la VM durante le scritture di rete su Windows 11. Cinque tagli sulla R2 hanno coperto la modifica del proxy dopo il primo e il secondo settore, il ripristino di un lavoro completo, una nuova interruzione durante il recupero e Ethernet in attesa di chiusura. Tre rollback completi hanno ripristinato i byte di partenza. La [guida al recupero](../tools/rescue-core/INIZIA-QUI-RC23.html#interruzione) mostra cosa fare dopo ciascun riavvio.

Il collaudo resta limitato a settori logici completati in QEMU e Wi-Fi virtuale. L’immagine prevede la riparazione Windows offline solo nell’edizione privata di laboratorio. Le prove fisiche e le anomalie durante la creazione del backup restano aperte.

### Avvio di Windows e disponibilità del banco

Windows 11 ha raggiunto la schermata di blocco in QEMU UEFI. Il fotogramma verificato è quello a 200 secondi. Il disco riparato era in sola lettura e le scritture di avvio sono rimaste in un disco differenziale separato. L’impronta del disco originale è rimasta invariata. Nessuna rete e nessun input inviato al guest durante questa prova.

La serie di interruzioni su RC23 è proseguita in QEMU dopo la perdita dell’installazione RC21. Le prove funzionali successive riguardano una nuova installazione di Windows 11 Enterprise Evaluation x64. La sigla RC24 identifica il banco e il profilo di accesso, non una nuova chiavetta pubblicata.

Su questa installazione abbiamo disabilitato la coda di stampa, Windows Search e la scheda Ethernet e configurato un proxy WinHTTP locale irraggiungibile. La stessa immagine privata R2 ha riparato i quattro guasti dalla chat Linux con una conferma locale, ripristinato i byte iniziali con un rollback completo e ripetuto le quattro riparazioni. Le due consultazioni GemRouter hanno usato rispettivamente WPA2 e WPA3 virtuali. Durante le scritture il collegamento era disattivato. La serie funzionale non include tagli di alimentazione.

Su due avvii di Windows la coda ha stampato una pagina PDF con grafica verificata, l’indice ha restituito il documento di prova, la scheda ha restituito codice 0 anziché 22 e WinHTTP è passato da proxy locale a connessione diretta. Il controllo ha verificato entrambi i backup del guest. La prima ricerca online ha trovato cinque aggiornamenti, ma la prova è stata scartata per operazioni pendenti. Dopo il riavvio Windows Update ha restituito cinque aggiornamenti in 10,129 secondi con zero avvisi. La rete è rimasta collegata per 14,294 secondi ed è stata scollegata e ricontrollata. Il test richiede solo una ricerca software. Non misura la stampa su carta né l’installazione degli aggiornamenti.

La R7 ha riparato gli stessi quattro guasti su una copia separata. Dopo due pareri GemRouter con esito `recheck`, il banco ha simulato la revisione del tecnico sulla base delle sei ricevute di Windows. Le verifiche su due avvii hanno confermato due PDF diversi, il documento indicizzato, il ritorno della rete e i due backup. Dopo un primo arresto della prova per manutenzione pendente, Windows Update ha trovato cinque aggiornamenti in 48,606 secondi. Il [verbale R7](RESCUE_AI_RC23_REVIEW.md) riporta i limiti del percorso assistito.

### Dove trovare la chiavetta e il client

La cartella `D:\ailab\KernAid` contiene soltanto i due prodotti correnti. Per le prove in negozio usa le edizioni private. Custodisci i file come una credenziale. Le edizioni `Senza-chiave` non includono il profilo di test.

| Materiale | Percorso sotto `D:\ailab\KernAid` |
| --- | --- |
| Immagine da scrivere con Rufus | `Chiavetta\Laboratorio-PRIVATO\KernAid-USB-PRIVATE-RC23-P97-x64.img` |
| Client Windows portatile | `Windows\Privata\KernAid.exe` |
| Guida e impronte | `Chiavetta\INIZIA-QUI.html` e `Chiavetta\SHA256SUMS.txt` |
| Verbale, schermate, manifesti e sorgenti | `Chiavetta\Documentazione` |

### Materiale mantenuto per le prossime build

Conserva i file di lavoro in `D:\ailab\TestData\KernAid`. Le uscite temporanee vanno nel banco, separate dai prodotti. Non creare in radice nuove cartelle per le revisioni.

- `Linux` contiene pacchetti, Python, Cargo e musl. Per riprodurre esattamente i binari R2 usa `--remap-path-prefix=D:\ailab\TestData\KernAid\Linux\cargo=D:\ailab\KernAid-USB-RC6-P91\cargo` nelle opzioni di Rust per il target musl. La parte destra identifica solo le stringhe dei sorgenti incorporate nel binario. Non occorre ricreare quella cartella.
- Con `tools/rescue-core/rc23.py` indica in `--assets-from-rc23` l’immagine verificata della stessa edizione e una destinazione nuova. Le due ricostruzioni coincidono con le impronte del verbale. La verifica finale usa `rc23_media.py --final D:\ailab\KernAid\Chiavetta` con le due impronte indipendenti.
- `Windows` conserva i componenti firmati, le definizioni, i sorgenti di distribuzione e lo ZIP pubblico. `tools/windows-lab/rc12-integrity/Build-P97.ps1 -Mode Check` verifica il launcher pubblico, lo ZIP e i 54 componenti del pacchetto antivirus, ricompila la coppia Windows e rimuove la propria compilazione temporanea riuscita. La procedura di firma storica è separata.
- `Laboratorio\Work.vhdx` è il disco storico del collaudo delle interruzioni RC23. Resta scollegato. Per l’avvio QEMU usa una copia differenziale dopo avere verificato la serie in `Observed` e `Prove`. Il nome storico del banco nelle ricevute è immutabile.
- `Banco` contiene il disco Hyper-V della nuova installazione, il profilo protetto di PowerShell Direct, una copia pulita in sola lettura e le prove successive. Per accedere senza usare il desktop dell’operatore esegui `& .\tools\windows-lab\rc10-setup\Test-RC24Access.ps1`. Usa `-Start` solo per avviare la VM spenta. Segui il [protocollo del banco](../tools/windows-lab/rc21-checks/README.md) per le verifiche di stampa, ricerca e rete.
- `WinPE` conserva i supporti WinPE e WinRE per Windows 10. `Scripts` e `Reports` sono riservati ai controlli del banco. `D:\ailab\TestData\KernAid-0.2.0` mantiene le dipendenze vincolate ai percorsi di QEMU, firma, ISO Linux e supporti di Hyper-V.
- `D:\ailab\VMs\KernAid-LAB` contiene la configurazione Hyper-V e la sede `Checkpoints`. La configurazione di riposo prevede un solo disco `Banco\Work.vhdx`, DVD vuoti e una scheda di rete scollegata. I riferimenti a snapshot precedenti non valgono per la nuova installazione. L’ISO di Windows 11 rimane nella cartella condivisa `D:\ailab\ISO`.

## RC22 R1 e P97

Sulla copia Windows 11 di laboratorio, la chat Linux e GemRouter hanno preparato piani di riparazione per stampa, ricerca, Ethernet e proxy WinHTTP. Cinque arresti improvvisi di QEMU hanno verificato il recupero fra interventi, durante il rollback e dopo la scrittura di un servizio prima della verifica. Tre rollback completi hanno restituito i byte iniziali di SYSTEM, SOFTWARE e dei rispettivi log. Il primo ha recuperato un lavoro della RC21. Consulta la [procedura dopo un’interruzione](../tools/rescue-core/INIZIA-QUI-RC22.html#interruzione).

Dopo l’ultima riparazione e due avvii di Windows, il banco ha convalidato la stampa PDF, la ricerca di un documento nell’indice, Ethernet e WinHTTP. Dopo il riavvio richiesto dalla manutenzione in sospeso, Windows Update ha trovato cinque aggiornamenti in 7,385 secondi senza avvisi. Il banco ha verificato la disconnessione.

La nuova prova copre l’interruzione a scrittura completata per Spooler e Windows Search. Per la rete è stata verificata l’interruzione dopo la rilettura di Ethernet. Alla RC22 restavano aperti i guasti nel mezzo della scrittura dei settori di rete, le prove di alimentazione e periferiche su hardware fisico e la qualificazione per la distribuzione.

## RC21 O4 e P97

Su Windows 11 Enterprise Evaluation build 26300, la RC20 ha fermato la diagnosi per un falso positivo nel log del registro SOFTWARE prima di qualunque scrittura. La RC21 ha riparato in un piano Spooler, Windows Search, scheda Ethernet e WinHTTP dalla chat Linux con GemRouter. Un ripristino inverso a rete assente ha restituito entrambi i registri e i log originali. Dopo la seconda riparazione sono riusciti due avvii, la stampa su PDF e la ricerca di un documento nell’indice. La ricerca online di Windows Update ha restituito cinque aggiornamenti in 8,186 secondi, senza avvisi. Il primo ciclo di verifica era rimasto incompleto per operazioni pendenti, risolte dopo il riavvio.

Le prove si riferiscono alla [procedura di banco](../tools/windows-lab/rc21-checks/README.md), con radio virtuali e consulto reale. Alla RC21 restavano da provare Wi-Fi su schede fisiche, driver OEM, GPU, stampa su carta e recupero dopo interruzione. L’immagine privata contiene il profilo di test e va custodita in laboratorio.

## RC20 O3 e P97

**Full Auto da Rescue privato.** Dopo la richiesta in **F3** e la selezione del volume, **A** prepara un piano comune. **G** apre il consulto facoltativo e **P** mostra il piano da confermare in locale con **S**. L’invio all’AI resta separato. Ogni passo deve superare la rilettura su disco. **L → U** permette di esaminare il ripristino inverso dei componenti prima di avviare Windows. Una richiesta ambigua o un insieme non interamente idoneo richiede il controllo dei singoli componenti.

Sul medesimo caso Windows 11 con Spooler, Windows Search, scheda Ethernet e WinHTTP danneggiati, la serie O2/O3 ha concluso tre riparazioni dalla chat e due ripristini UEFI senza rete. O3 ha ripetuto l’intero ciclo con GemRouter sulle reti simulate WPA2 e WPA3. Per ciascun piano è bastata una conferma locale e non sono serviti altri tasti. I due registri ripristinati coincidono byte per byte con le copie iniziali. Dopo due avvii di Windows 11 isolato le quattro impostazioni risultano confermate. Da ripetere le verifiche di stampa, ricerca nell’indice e accesso alla rete. Il collaudo non ha interrogato Windows Update online.

## RC19 N2 e P97

**F3** accetta richieste con più problemi sullo stesso volume NTFS. Per esempio, «Ripara la stampa, la ricerca di Windows, la rete e Windows Update». **1**, **2** e **3** avviano i controlli, **L** riapre la lista. Verifica prima i servizi e poi la rete. In Rescue privato ogni piano richiede una conferma locale. L’ordine di annullamento riguarda le modifiche della sessione corrente.

Il collaudo con Windows 11 ha combinato i due servizi disabilitati con Ethernet disattivata e un proxy WinHTTP senza servizio in ascolto. Il banco ha eseguito consulti reali via Wi-Fi virtuale, disconnesso il punto di accesso prima della scrittura e verificato il ritorno di SYSTEM e SOFTWARE allo stato iniziale dopo il rollback. La build N2 ha ripetuto i quattro interventi. Dopo il riavvio Windows ha stampato una pagina PDF, ritrovato un documento nell’indice e riconosciuto lo stesso adattatore senza errore PnP. Il proxy WinHTTP è tornato alla configurazione originale. La VM Windows era scollegata, quindi resta da verificare Windows Update online.

## RC18 M3 e P97

**F4 → W** collega Rescue a una rete WPA2 o WPA3 Personal. **F3** apre la chat, **F4 → W → D** scollega la radio. In M3 due prove con radio simulate hanno raggiunto GemRouter e Microsoft Learn, inclusa una seconda autenticazione dopo una password errata. Una terza ha verificato l’annullamento e la perdita del segnale. **F6 → W** conserva la misura passiva separata. Il laboratorio ha ripetuto dalla chat gli interventi su stampa e ricerca di Windows 11 dopo un rollback completo del registro interessato. Windows 11 ha avviato entrambi i servizi dopo la riparazione M3. Microsoft Print to PDF ha prodotto una pagina verificata e Windows Search ha ritrovato il documento di prova.

## RC17 L3 e P97

Da **F6** scegli **M** per provare la RAM libera, **G** per il [calcolo GPU e la memoria video](RC17_GPU.md) e **W** per la [misura passiva Wi-Fi](RC17_WIFI.md). La seconda voce del menu di avvio abilita i driver grafici opzionali. L’avvio normale continua a usare il framebuffer. La [scheda di banco](DIAGNOSTICA_HARDWARE_RC17.md) indica i risultati da annotare. I risultati virtuali non qualificano i driver Intel, AMD o MediaTek su hardware fisico.

Il [verbale RC17](RESCUE_AI_RC17.md) distingue la consulenza GemRouter dal lavoro sulla copia di Windows 11 a rete scollegata, i controlli del registro e la verifica dopo il riavvio. La 1.0 resta in attesa dei collaudi fisici e dei controlli di distribuzione.

## Prove precedenti su RC16 K2 e P97

Da Linux, **F6** avvia la [diagnostica hardware](DIAGNOSTICA_HARDWARE_RC16.md). **V** apre la prova visiva e **S** consente di scegliere il disco. In QEMU sono stati verificati i 64 intervalli di lettura su SATA, il rifiuto di due NVMe con SMART incerto o critico e l’assenza di scritture sulle unità di prova. Restano da verificare su hardware fisico sensori, NVMe sano, segnale Wi-Fi e compatibilità di avvio. Il firmware è in sola lettura.

Nella VM Windows 11 la richiesta esplicita di riparazione in **Full Auto** ha aperto la manutenzione firmata. Il consulto GemRouter ha preceduto l’isolamento della rete. Dopo le lettere del backup e della sorgente, il piano è partito senza una seconda approvazione. Le due risorse sono state recuperate in ordine e sono rimaste integre al riavvio. Il verificatore di laboratorio è stato riallineato al nuovo testo della finestra di ripresa e rieseguito sulla stessa riparazione. L’esito è tornato in chat. L’avvio di Mappa caratteri in italiano è stato controllato separatamente.

WinRE ha ripristinato EFI e Windows dal backup cifrato senza ripartizionamento. Il secondo avvio di controllo ha ritrovato i due guasti, le copie sane e nessun registro della riparazione. Le impronte dei tre VHDX coincidono. Il checkpoint 10 conserva lo stato riparato. La 1.0 richiede ancora qualifica fisica e di distribuzione.

## Prove precedenti su RC15 J2 e P96

Il [verbale di collaudo](RESCUE_AI_RC15.md) separa l’avvio Rescue in QEMU, il consulto GemRouter in Windows, la manutenzione locale e il ripristino completo in WinRE. La chat Windows mostra le priorità del consulto solo se la risposta è valida. Il piano locale verifica sorgente, danno, identità del disco e immagine di backup. Il tecnico vede la fase e il tempo trascorso. La lettura sequenziale continua a verificare tutti i byte.

Su Windows 11 Enterprise Evaluation x64 it-IT 26300.9457, due prove dalla chat in modalità Assistita hanno completato il consulto GemRouter, il backup cifrato, DISM, SFC e la verifica al riavvio. La seconda è partita dall’eseguibile unico del master J2 su un disco virtuale. Mappa caratteri si è aperta in italiano. Le due sessioni del launcher sono state rimosse regolarmente. Il controllo finale comprende 316 test Windows e 143 e 156 test Rescue nelle due configurazioni.

Il ripristino nativo da WinRE è riuscito con tre backup distinti. Ho provato la P95, la prima coppia firmata P96 e infine il backup della J2. Dopo il recupero di EFI e Windows sono ricomparsi entrambi i guasti precedenti alla riparazione. Per la J2 ho verificato le impronte delle tre immagini prima e dopo il ripristino. Le prove lasciano aperti il collaudo fisico, le altre versioni di Windows, i driver OEM e la qualificazione della distribuzione. La prova della chat non estende la qualifica a Full Auto.

## Prove precedenti su [RC14 H1 e P95](RESCUE_AI_RC14.md)

Da Windows avviato si può aprire il piano SFC, DISM o combinato dalla chat della chiavetta. La [guida al backup e al ripristino](windows-integrity-images.md) descrive il disco separato, l'eventuale sorgente Microsoft, il nuovo controllo dopo il riavvio e la decisione di recupero in WinRE. La versione avviata da Linux offre la diagnosi offline e spiega quando passare a Windows.

Le due configurazioni Rust hanno superato 143 e 156 test in QEMU. La prova della chat in UEFI ha usato GemRouter e Microsoft Learn. L'audit delle due immagini da 1 GiB ha verificato l'eseguibile P95 sulla FAT, la firma BISP&D e la marca temporale.

La P95 privata ha creato e verificato un'immagine Windows di tre volumi su un disco BitLocker, corretto due guasti indipendenti con DISM e SFC e confermato il risultato al riavvio (ricevuta 89506). Il recupero di due file dalla copia è riuscito. L'annullamento dell'intero sistema è stato provato tramite checkpoint Hyper-V. La successiva prova in WinRE ha usato il disco della VM di laboratorio. Il recupero su un secondo disco fisico resta da qualificare.

## Prove sulla [RC13 G4](RESCUE_AI_RC13.md)

Le due configurazioni Rust hanno superato 141 e 154 prove in QEMU. La copia selettiva privata utilizza un disco di destinazione separato, conserva gli originali e verifica i contenuti dopo la riapertura di NTFS. Le categorie interessano tutti i profili locali nelle cartelle standard. La quarantena privata richiede una rilevazione univoca nei file diretti di Download. Le copie di sicurezza sullo stesso volume e i dati esportati sono in chiaro.

DISM e SFC hanno riparato due risorse Windows mancanti. Le verifiche a freddo hanno confermato entrambe le riparazioni. Un ulteriore avvio dopo il rollback ha riprodotto i due guasti iniziali. Il flusso di collaudo P94 usa la chat di Windows, il consulto GemRouter e un broker nella VM isolata. La scrittura richiede un controller esterno, la verifica del disco padre e un checkpoint avviabile. Una chiavetta avviata direttamente non dispone di questa garanzia. Vedi [procedura e limiti](../tools/windows-lab/rc12-integrity/README.md).

## Prove sulla [RC12](RESCUE_AI_RC12.md)

Le verifiche statiche hanno riguardato entrambe le configurazioni Linux. In QEMU sono passati 139 test Rust. Il banco ha distinto la consultazione del modello dall’autorizzazione dei singoli piani. La stima dei file selezionati su NTFS e la scansione ClamAV in Rescue restano in sola lettura.

La nuova app consente di riconoscere operazioni documentate da Rescue e richiedere verifiche native SFC e DISM. La scrittura di file protetti è confinata al [controller di collaudo](../tools/windows-lab/rc12-integrity/README.md), escluso dalle distribuzioni. Rimane necessaria la prova su un secondo supporto fisico prima di qualificare la protezione dai guasti del disco.

Nella GUI di Rescue F5, due richieste con GemRouter hanno riparato Ethernet e WinHTTP. Fra i due interventi un avvio senza rete ha ripristinato i registri originali. Windows 11 ha poi riconosciuto la scheda, raggiunto un servizio HTTPS e trovato cinque aggiornamenti software in 41,43 secondi. Nessun aggiornamento installato. Il controllo successivo a freddo ha confermato entrambe le configurazioni.

Nel solo laboratorio Windows, DISM e SFC hanno ripristinato due file protetti distinti. Ho verificato la corrispondenza delle impronte dopo riavvio e il ritorno al guasto tramite checkpoint. Il percorso usa Windows in esecuzione e il controller di prova. Per le differenze rispetto alla versione distribuita vedere il [verbale RC12](RESCUE_AI_RC12.md).

## Prove sulla RC11 E3

- Sulla VM Windows 11 del laboratorio abbiamo disabilitato la scheda virtuale Ethernet e impostato un proxy locale senza servizio in ascolto. Windows ha confermato il codice 22 e il guasto WinHTTP anche dopo un riavvio. La ricerca di aggiornamenti a scheda scollegata è fallita con `0x8024402C`.
- La prima build E1 ha applicato e annullato entrambi gli interventi sulla copia completa del disco Windows tramite Rescue avviato in QEMU. Una lettura indipendente ha verificato il ritorno alle impronte iniziali dei due registri, di tutti e quattro i log e di `hosts`.
- In E2 la diagnosi combinata, la richiesta negata e le due richieste sull'edizione senza chiave hanno prodotto zero scritture. La suite Linux ha superato 110 test in QEMU.
- In E3 è stato aggiunto un nuovo tentativo per la sola mancata risoluzione DNS prima dell'invio. Superati 111 test Linux. Una nuova esecuzione dei quattro casi di sola lettura ha registrato zero scritture.
- Dopo le due riparazioni dalla chat Linux con GemRouter in E3, Windows ha confermato PnP 0 e profilo WinHTTP diretto. Verificati DHCP, gateway, DNS e HTTPS 200. Windows Update ha restituito cinque aggiornamenti software in 17,663 secondi, senza avvisi o errori. Il collaudo ha richiesto la sola ricerca. Dopo un secondo avvio a freddo Windows ha confermato PnP 0 ed entrambe le configurazioni WinHTTP dirette, a 32 e 64 bit.
- I riscontri sulle schede PCI sono preliminari. Le scritture sono limitate al profilo virtuale e al proxy di prova. La correzione di configurazioni hardware diverse, delle politiche aziendali e dei componenti corrotti di Windows Update resta fuori dal perimetro verificato.

## Prove precedenti su [RC10 D3](RESCUE_AI_RC10.md)

- Windows 11 Enterprise Evaluation x64 italiano, build 26300. Installazione nuova su disco dedicato in Hyper-V, volume C interamente in chiaro e scheda virtuale scollegata.
- Spooler e WSearch disabilitati insieme. Dalla chat di Rescue avviato in QEMU sulla copia integrale, due consulti reali con GemRouter seguiti da due interventi locali senza rete. Registro SYSTEM, log e backup riletti dopo ciascun passaggio.
- In Hyper-V i due servizi sono ripartiti automaticamente. La stampante Microsoft Print to PDF ha prodotto una pagina col codice grafico della sessione verificato. L’indice ha restituito il documento sintetico atteso. La stampa su carta resta da provare.
- Su una seconda copia prima dell’avvio, il doppio annullamento ha restituito il registro originale byte per byte. Tre prove negative su volumi ridotti hanno registrato zero scritture. La suite Rust in QEMU ha superato 100 test.
- I controlli ammettono solo le versioni previste di spoolsv.exe e SearchIndexer.exe e i log riconducibili al registro consolidato. Le operazioni Linux e le verifiche di Windows restano separate. La guida descrive i limiti e le prove da ripetere sul banco.

## Prove precedenti su [RC9 C3](RESCUE_AI_RC9.md)

- Due servizi disabilitati sullo stesso volume NTFS di prova con registro e file di Windows 11. Da chat Rescue, due consulti GemRouter, riparazioni separate, verifica indipendente con Offreg e due annullamenti. Il file SYSTEM finale è identico alla copia guasta iniziale.
- Con un annullamento interrotto simulato il primo avvio blocca l’altro servizio. Il secondo completa il recupero. Nessuna scrittura con una richiesta ambigua, l’eseguibile di stampa danneggiato o l’edizione senza chiave.
- Ripetuti il controllo del blocco locale di Windows Update con ripristino del file `hosts`, le scansioni ClamAV e il rifiuto di scrittura EFI senza chiave. Entrambi gli eseguibili P91 corrispondono ai file firmati. Superati 93 test Rust in macchina virtuale.

La prova RC9 si ferma al volume ridotto. RC10 estende la verifica a un’installazione avviabile di Windows 11 e ai suoi log non vuoti.

## Sviluppo successivo alla C3

La chiavetta RC9 C3 corrisponde al commit `495cc8e`. La revisione successiva gestisce con errori espliciti le letture GPT troncate e il superamento dei limiti numerici durante il confronto di una partizione. Questa modifica riguarda i sorgenti successivi alla chiavetta consegnata. Clippy è passato con gli avvisi trattati come errori. In QEMU sono passati 94 test Rust e la prova su un disco GPT con sola EFI, con riparazione del Boot Manager da UEFI e annullamento dopo un nuovo avvio in BIOS. Il BCD è rimasto invariato.

## Prove precedenti su [RC8 B3](RESCUE_AI_RC8.md) e Windows P91

| Ambiente | Prova | Limite |
| --- | --- | --- |
| Windows 11 Enterprise Evaluation in Hyper-V | Il BCD mancante è stato ricostruito dalla chat Linux con consulto GemRouter. Verificati annullamento, nuova applicazione e due avvii fino al desktop con Secure Boot attivo. | Copia differenziale di laboratorio, con lo stato di licenza da verificare al momento dell’uso. |
| WinRE 10 italiano in QEMU UEFI | Guasto sui primi quattro byte del BCD, errore `0xc000000f`, riparazione, apertura del menu di ripristino e ricomparsa dell’errore dopo l’annullamento. | Resta da provare Windows 10 installato fino all’accesso. Il PE ridotto non ha superato il controllo sano. |
| Windows Boot Manager in QEMU | Ripristino del file mancante `bootmgfw.efi` e annullamento dopo un nuovo avvio. Il BCD è rimasto invariato. | Servono corrispondenze esatte con i riferimenti verificati. |
| Volumi NTFS di prova con componenti Windows 10 e 11 | Verificati ripristino del collegamento `winload.efi`, correzione di un blocco locale in `hosts` e relativi rollback. | Prove su volumi ridotti. Il servizio Windows Update richiede una verifica in Windows. |
| ClamAV in Rescue | Rilevamento del campione in scansione rapida su 31 file e completa su 35, senza errori o scritture. Verificato aggiornamento delle firme in RAM. | La scansione Linux è in lettura. La [quarantena Windows](windows-clamav.md) segue una procedura distinta. |
| Windows P91 | Entrambe le edizioni avviate da disco virtuale. Verifiche di firma, estrazione, controlli locali e richieste sintetiche con GemRouter. | Il disco virtuale SCSI non verifica il comportamento di una chiavetta fisica. |

Il consulto remoto può fallire la validazione. Nella prova B3 del Boot Manager è servita una nuova sessione. Per WinRE è bastata la correzione automatica. In caso di errore rimane la diagnosi locale. Il modello non sceglie il disco e non conferma gli interventi.

## Cosa manca per la 1.0

- Provare il collegamento Wi-Fi senza cavo su schede Intel, MediaTek e Realtek fisiche. Verificare anche la tastiera italiana, la disconnessione, il ritorno a Ethernet e il riavvio senza profilo Wi-Fi salvato.

- Provare la stessa immagine su fisso e portatile con bus USB reale, anche senza rete. Controllare compatibilità del firmware, input, video, preferenze e riuso della cache. Verificare anche la perdita di alimentazione durante una scrittura su FAT.
- Verificare altre revisioni di Windows, driver OEM su periferiche reali, rollback e ripristino da immagine su un disco indipendente. Provare recupero dopo interruzione, copie di grandi dimensioni e ripristino su un secondo disco fisico.
- Completare il collaudo con tecnici, profili operativi e pacchetti privi della chiave di test. Verificare i diritti di distribuzione dei componenti Microsoft prima di distribuire le immagini.
- Qualificare separatamente Desk, Fleet e il percorso Rescue con Vault. La prova RC8 non estende le garanzie di quei prodotti.

[Materiale per il banco](physical-harness-it.md) · [Scheda di qualifica USB](windows-usb-qualification-it.md) · [Driver OEM e firma](windows-oem-signing-it.md) · [Indice](PROJECT_MAP.md)
