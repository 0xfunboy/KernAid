# KernAid · ClamAV per Windows x64

Il modulo aggiuntivo si chiama `Antivirus`. Va posto accanto alle cartelle
dell'applicazione Privata e Senza-chiave. Il motore è ClamAV 1.5.5 di
Cisco Talos, eseguito come processo separato e senza installare servizi.
Il controllo è su richiesta. Il tecnico può scegliere un singolo file,
una cartella locale o tutte le unità fisse visibili all'utente Windows.
Per un file singolo il motore riceve i byte tramite ingresso standard.
Nessuna opzione di rimozione, spostamento o invio del campione.

## Conoscere la copertura

Per una cartella o per tutte le unità, KernAid carica le definizioni una
sola volta per operazione. Invia un percorso per volta a `clamscan.exe`
tramite una pipe locale e controlla che il lettore sia il processo
avviato per il controllo. Tiene aperti il file e le cartelle superiori
fino alla risposta. Il totale dei file e dei rilevamenti va confrontato
con il riepilogo del motore. Un errore o un conteggio incoerente impedisce
di dare per concluso un controllo senza rilevamenti.

La scansione copre il flusso dati principale dei file locali accessibili
con il profilo attivo, da 1 byte a 64 MiB ciascuno. I file vuoti hanno un
contatore proprio. Restano esclusi i percorsi troppo lunghi, le directory
inaccessibili, i collegamenti, i segnaposto cloud, i file cifrati non
leggibili, gli archivi oltre i limiti, il pacchetto del motore e i percorsi
riconoscibili come archivi di credenziali. Il contatore delle esclusioni
comprende le cartelle saltate, senza stimare quanti file contengano.
Se ci sono esclusioni la copertura è parziale. Un controllo su tutte
le unità fisse può quindi restituire un esito incompleto anche quando
termina regolarmente. Restano fuori settori, memoria e flussi alternativi.

La scansione può essere annullata. Un rilevamento già registrato rimane
visibile anche in questo caso. I primi venti percorsi rilevati restano
disponibili in memoria per una vista locale separata. Il progresso e il
riepilogo contengono solo dati aggregati. Non inviare i percorsi al modello.
Non aprire gli elementi segnalati. Valuta l'isolamento manuale del supporto.

Prima della scansione KernAid copia solo i componenti previsti in una
cartella privata temporanea NTFS e verifica ciascuna impronta SHA-256.
Serve spazio di lavoro locale. ClamAV può creare file temporanei durante
l'analisi. Un'interruzione improvvisa può lasciare residui nella cartella
KernAid-AV del profilo corrente. Non usare dati reali in laboratorio.

Le definizioni main, daily e bytecode sono verificate con le firme
distaccate di Talos prima di ogni uso. Se daily ha almeno 24 ore, con
consenso alla rete il client esegue FreshClam per contattare il servizio
ufficiale. Le nuove versioni vengono pubblicate nella cartella Definitions,
senza sostituire le precedenti. È necessario spazio sul supporto. Per
un'operazione senza rete usare il pacchetto aggiornato su un banco
fidato. Oltre sette giorni la scansione resta bloccata. Un risultato
senza rilevamenti vale solo per i dati esaminati. I file cifrati,
gli errori e i limiti segnalati richiedono ulteriori verifiche.

## Preparazione del pacchetto di laboratorio

1. Prelevare l'[archivio ufficiale](https://www.clamav.net/downloads)
   `clamav-1.5.5.win.x64.zip` e la firma associata. Seguire la
   [verifica Talos](https://docs.clamav.net/faq/faq-upgrade.html).
   Impronta della chiave usata per questa versione
   `5BADCA2665EF59DCF8A23D8B707F0DB480836771`.
2. Eseguire `New-ClamBundle.ps1` da PowerShell 7 con `-Archive` e
   `-Destination` su una cartella nuova `Antivirus` in D:\ailab.
   `-Definitions` facoltativo importa una directory prodotta da
   [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html)
   contenente i tre CVD completi e i file .sign della stessa versione.
3. Il motore è bloccato alla revisione verificata. Per aggiornarlo serve
   un nuovo rilascio del client con le nuove impronte controllate.
   [Ciclo di vita ClamAV](https://docs.clamav.net/faq/faq-eol.html).

Le licenze originali di ClamAV e dei componenti sono in Licenses.
[Sorgenti della versione](https://github.com/Cisco-Talos/clamav/tree/clamav-1.5.5).
Questo pacchetto è destinato alle prove interne. Prima di distribuirlo a
terzi verificare gli obblighi di redistribuzione di sorgenti e licenze.
