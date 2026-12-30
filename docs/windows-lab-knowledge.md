# KernAid Windows · Tre verifiche da banco

## Evidenza disponibile

La copia locale Birdesk/SmartAssist del 15 dicembre 2026 contiene 5.768 schede. La lettura in modalità immutabile ha restituito solo conteggi aggregati. Tra le schede con categoria PC, 4.853 hanno una descrizione del difetto compilata. Di queste, 484 contengono almeno uno dei termini nella tabella.

| Tema | Schede | Termini cercati nella descrizione |
| --- | ---: | --- |
| Lentezza | 288 | lento, lenta, lentezza, lentissim, rallent |
| Rete | 191 | internet, wi-fi, wi fi, wifi, ethernet, connession, scheda di rete, dns, dhcp |
| Driver e periferiche | 33 | driver, periferic, plug and play, plug-and-play, gestione dispositivi |

Il filtro comprende le categorie computer, notebook, pc, desktop, laptop, portatile, pc fisso, pc portatile, all in one, all-in-one e fisso. La ricerca considera anche parole parziali, in minuscolo. Ogni scheda conta al massimo una volta per tema e può rientrare in più temi. Sono menzioni, con possibili omissioni e falsi positivi.

**Nessun esito tecnico è verificabile da questi conteggi.** In questa copia i campi di risoluzione e note di restituzione sono vuoti. La chiusura amministrativa da sola non dimostra l’efficacia di un intervento. Le procedure seguenti descrivono i controlli disponibili in KernAid.

## PC lento

1. Riproduci il rallentamento e misura il tempo dell’operazione. Se il disco segnala anomalie o errori di lettura, sospendi le prove intensive e verifica prima il backup.
2. Apri **PC lento**. KernAid segnala carico persistente quando CPU o RAM raggiungono il 90% in almeno quattro intervalli su cinque. Confronta i processi con Gestione attività. Se l’operatore riconosce un’app superflua, salva il lavoro e chiudila normalmente.
3. Usa **Ripeti e confronta** durante la stessa attività. Servono campioni completi di durata simile, entrambi i picchi sotto l’85% e almeno 10 punti di calo medio per ogni risorsa prima sotto pressione. Se il sintomo persiste, confronta spazio libero, eventi e affidabilità all’ora del problema. Ripeti la misura dei tempi.

## Rete e Wi-Fi

1. Verifica se falliscono tutti i servizi o uno solo. Confronta un altro PC sulla stessa rete. Controlla collegamento, indirizzo IP, gateway e DNS sulla stessa scheda.
2. Se il collegamento è inattivo, verifica il cavo o riconnetti la rete Wi-Fi prevista. Per parametri mancanti confronta la configurazione attesa con il referente di rete. Evita modifiche indiscriminate a DNS e indirizzi statici.
3. Attiva **Ricerca web** se consentito e ripeti il controllo. KernAid richiede la stessa scheda identificabile, configurazione ripristinata e una risposta HTTPS da Microsoft Learn. Con più schede o accesso web limitato, registra il limite. Prova sempre il servizio segnalato.

## Driver e dispositivi

1. Confronta Gestione dispositivi, codice di errore, versione installata e offerte compatibili. Il catalogo locale può essere incompleto. Un’offerta da sola non giustifica un aggiornamento.
2. Nella versione di prova usa **Manutenzione** solo in ambiente sacrificabile. Procedi su un singolo dispositivo idoneo con pacchetto firmato, corrispondenza univoca, backup verificato e approvazione locale. Se serve un riavvio, concordalo prima. In caso di regressione consulta **Ripristino** e fermati se lo stato è cambiato.
3. Ripeti l’inventario. Gli errori iniziali devono rientrare sulle stesse istanze, con identità e versioni verificabili, senza nuovi errori o disabilitazioni. Ripeti la funzione interessata, ad esempio la riproduzione audio.

## Chiusura della pratica

Usa **Conferma prova** sull’ultimo controllo tecnico superato, entro 15 minuti e solo dopo aver verificato il sintomo iniziale. Esporta il rapporto tecnico e il riepilogo cliente. Alla riapertura di una pratica ripeti le misure. Un dato mancante resta sconosciuto.

I criteri sono definiti in [Harness.cs](../apps/portable-windows/Harness.cs), [PerformanceDiagnosis.cs](../apps/portable-windows/PerformanceDiagnosis.cs) e [DriverDiagnosis.cs](../apps/portable-windows/DriverDiagnosis.cs).
