# KernAid al banco e presso il cliente

28 dicembre 2026 · Ricerca di prodotto per P31 · Requisiti da collaudare

**Il tecnico dovrebbe poter scrivere il guasto, passare al PC successivo e
capire al ritorno se deve prendere una decisione, provare la funzione o
consegnare il rapporto.** L'app deve mantenere distinta ogni richiesta
anche quando il tecnico ne detta tre in un solo messaggio.

## Dove iniziare

La [rilevazione aggregata Birdesk del 15 dicembre](windows-lab-knowledge.md)
comprende 5.768 schede. Fra le 4.853 schede PC con difetto descritto,
484 contengono almeno un termine dei tre gruppi esaminati. I conteggi
seguenti sono menzioni, possono sovrapporsi e dipendono dal vocabolario.
I campi di risoluzione e di restituzione nella copia esaminata sono vuoti.
Non conosciamo né l'ordine di frequenza di **tutti** i guasti né la quota
risolta in autonomia.

| Segnale osservato | Schede | Scorciatoia proposta | Evidenza da mostrare al ritorno |
|---|---:|---|---|
| Lentezza | 288 | PC lento | Carico sostenuto o picco, eventuale rischio del disco e tempo della stessa attività prima e dopo |
| Rete | 191 | Rete e Wi-Fi | Stessa scheda, collegamento, indirizzo, gateway, DNS e raggiungibilità del servizio segnalato |
| Driver o periferiche | 33 | Driver e dispositivi | Dispositivo interessato, errore attuale, pacchetto compatibile, versione riletta ed eventuale ripristino |

Le tre scorciatoie dovrebbero preparare richieste modificabili. La chat
libera resta l'ingresso per sintomi inattesi e vincoli come «prima salva
le esportazioni del gestionale». Nessun dato di una singola scheda è stato
usato in questa ricerca.

## Cosa aggiunge il confronto di mercato

Le pagine ufficiali documentano funzioni offerte dai produttori e servizi
pubblicizzati in Italia. Non misurano il tempo risparmiato con KernAid.

| Fonte | Osservazione | Decisione proposta per KernAid |
|---|---|---|
| [RepairTech · TechSuite per Windows](https://www.repairtechsolutions.com/documentation/techsuite-for-windows/) | Eseguibile da USB, procedure ordinate, avanzamento visibile e segnalazione delle attese del tecnico. | Evidenziare il controllo in corso e il prossimo passaggio. Mettere in primo piano le sole decisioni aperte. |
| [PC-Doctor · Service Center](https://www.pc-doctor.com/solutions/computer-technicians) | Riunisce in un rapporto le sessioni svolte in ambienti diversi dalla stessa chiavetta. | Collegare Rescue e Windows alla stessa pratica, indicando ambiente, ora e origine per ogni misura. |
| [RepairDesk · configurazione degli interventi](https://help.repairdesk.co/portal/en/kb/articles/repair-module-configuration-28-1-2025) | Permette di richiedere controlli funzionali prima e dopo il lavoro e note di diagnosi. | Mostrare una riga di esito per sintomo e un riepilogo cliente separato dal registro tecnico. |
| [NinjaOne · servizi Windows](https://www.ninjaone.com/blog/fixing-a-down-windows-service-with-automation/) | Associa un'azione a uno specifico servizio e distingue l'avvio manuale o disabilitato. | Mostrare servizio, tipo di avvio, motivo dell'arresto e dipendenze prima di proporre il ripristino. Evitare tentativi ciclici. |
| [Atera · Robin](https://support.atera.com/hc/en-us/articles/20037204628124-Robin-by-Atera) | L'assistente consulta lo stato, esegue azioni ammesse e passa il caso a un collega con il lavoro già fatto. | Collegare ogni passaggio della chat a una misura o a una ricevuta. Preparare una nota per il collega con il controllo mancante. |
| [Memory Informatica · attività di laboratorio](https://mem.it/index.php/listino/) e [Teklabs · assistenza sul posto](https://www.teklabs.it/portfolio/assistenza-hardware/) | Gli esempi italiani comprendono salvataggio dei dati, stampanti, rete e passaggio dalla sede del cliente al laboratorio. | Affiancare ai tre casi Birdesk la tutela dei dati e la stampa. Consentire la ripresa locale della pratica anche se il cliente non dispone di internet. |

## Ordine di sviluppo e criteri di prova

Le priorità qui sotto sono proposte. Per gli esiti verificati consulta lo [stato corrente](CURRENT_STATUS.md). I servizi temporanei e le richieste
sintetiche al modello non qualificano una riparazione su un servizio di
Windows.

| Priorità | Lavoro del tecnico | Criterio di accettazione |
|---|---|---|
| 1 | Aprire la chiavetta e descrivere il guasto | A 1024 × 768 restano accessibili dalla tastiera testo, modalità, avvio e stato della pratica. Diagnosi rimane in sola lettura. Il profilo AI configurato è distinto dalla risposta effettiva del provider. |
| 2 | Dire «risolvilo» dopo una diagnosi | Con un unico guasto recente e verificabile, rileggere il componente e presentare un solo piano locale con prova, rischio, prerequisiti, backup, verifica e annullamento. Un esito AI non vale come autorizzazione. L'arresto intenzionale o ambiguo lascia aperta la pratica. |
| 3 | Riprendere dopo un errore, un riavvio o un cambio turno | Mostrare l'ultima misura e la ricevuta dell'intervento. Verificare lo stato corrente prima di riprendere. Un ripristino riuscito lascia il sintomo aperto. Una modifica esterna impedisce di sovrascrivere il nuovo stato. |
| 4 | Proteggere dati e applicazioni | Vincolare l'intervento alla copia richiesta e verificata. Per un gestionale richiedere una prova di ripristino separata. Se la copia è incompleta mostrare che cosa manca e tenere sospese le modifiche. |
| 5 | Passare dalla sede cliente al laboratorio o da Rescue a Windows | Conservare una pratica locale con identificativo opaco. Ricontrollare destinazione e versione del sistema al cambio di ambiente. Distinguere le misure storiche da quelle attuali. |
| 6 | Seguire più PC e aggiornare Birdesk | Nel gestionale ordinare per decisioni in attesa. La [proposta Birdesk](windows-birdesk-proposal-it.md) prevede un abbinamento monouso. Provare due PC omonimi, rete assente e ricevuta persa. Una sola nota interna per esito, senza cambiare lo stato di riconsegna. |

## Prova di accettazione trasversale

«Non stampa, lo scanner funziona e internet cade. Prima salva i PDF».
Il banco usa documenti fittizi, un secondo disco e una stampante di prova.

1. Rifiutare la copia una volta. Controllare che la manutenzione rimanga
   sospesa. Ripetere accettando il manifesto e verificare file e contenuti.
2. Scollegare la rete di prova. L'app deve conservare il lavoro, registrare
   quali controlli dipendevano dalla rete e mostrare le letture locali.
3. Distinguere coda, spooler e driver, come nella
   [guida Microsoft allo spooler](https://support.microsoft.com/it-it/windows/hardware/printer/fix-print-spooler-service-not-running-errors-in-windows).
   Preservare i lavori in coda. Verificare la stampa di una pagina e la
   raggiungibilità del servizio richiesto separatamente.
4. In una seconda prova provocare il fallimento della verifica sul solo
   componente ammesso nel banco. Rileggere lo stato dopo il ripristino,
   conservare gli esiti della copia e ripetere i controlli degli altri
   problemi. Se una lettura manca, indicarne il nome nel riepilogo.

Per valutare la produttività, ripetere gli stessi casi partendo dalla
stessa configurazione con flusso manuale e KernAid, alternando l'ordine.
Distinguere minuti di presenza attiva del tecnico, durata totale, decisioni
richieste e obiettivi verificati. Contare a parte le modifiche non previste,
i ripristini falliti e i casi dichiarati risolti senza prova funzionale.
Qualsiasi occorrenza di queste tre anomalie richiede indagine prima del
rilascio. Il [piano fisico](physical-harness-it.md) descrive i materiali.
