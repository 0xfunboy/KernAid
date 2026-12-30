# KernAid · Piano di qualifica della chiavetta

Ogni verifica vale per la revisione identificata nel relativo verbale.
Registrare errori e ripetizioni, compresi i limiti delle prove simulate.

1. **Agente Windows**. Interpretare l'incarico con GemRouter. Accettare
   obiettivi composti e salvataggi per tipo di file, cartella o esportazione
   applicativa. Conservare una via locale. Separare proposta e autorizzazione.
2. **Prove Windows**. Ricompilare, provare selezione e annullamento, verificare
   backup, interruzione, conflitti, immutabilità dell'origine e ripristino.
   Verificare su Windows isolato interfaccia, misure e rete. Rieseguire le
   prove sulla build finale dopo eventuali correzioni.
3. **Rescue Linux**. Conservare la base funzionante, la GUI e l'emergenza.
   Verificare le funzionalità dell'agente effettivamente presenti, i limiti
   della modalità in lettura e l'assenza di modifiche ai dischi bersaglio.
4. **Supporto combinato**. Partire da file disco vergini. Controllare i
   contenuti Windows dopo la creazione dell'immagine, verificare BIOS,
   UEFI e Secure Boot, avviare l'app da Windows e verificare accessibilità,
   integrità degli eseguibili e isolamento della configurazione privata.
5. **Produzione**. Validare separatamente supporti fisici, firmware,
   UAC standard, driver OEM con rollback su dispositivi effettivi,
   profili di servizio e ripristino di un export con l'app d'origine.
   Verificare distribuzione firmata senza chiave di test, gestione delle
   credenziali operative e collaudo con i tecnici prima di dichiarare la 1.0.

## Evidenze e prove da ripetere sul banco

Parti dal [verbale RC8 B3](RESCUE_AI_RC8.md) e dalla [scheda P91](KERNAID_USB_P91.md).
Ripeti le prove su una chiavetta scrivibile, prima sul fisso e poi sul portatile.
Imposta tema, privacy e conferme dal primo PC. Verifica l’indicatore USB,
espelli il supporto e riaprilo sul secondo PC. Devono tornare le preferenze,
senza conversazioni o autorizzazioni della sessione precedente. Ripeti a
ruoli invertiti per entrambe le edizioni.

Prova il suggerimento in chat con Tab. Deve restare modificabile fino
all’invio. Dopo un intervento sui servizi controlla la funzione effettiva
con una pagina stampata o la ricerca di un documento noto. Per l’avvio
offline, distingui l’accesso a Windows dall’apertura del menu WinRE.

## Punto 5 · requisiti ancora aperti

Registrare in ogni riga la revisione, l'impronta, la data, il modello
senza identificatori del cliente, l'esito osservato e il verbale.
Usare dati sintetici e PC sacrificabili. Se un esito resta dubbio conservare
lo stato iniziale e il registro, sospendendo il rilascio di quella funzione.

| Prova | Condizione di superamento | Stato |
|---|---|---|
| Chiavetta reale | Sul fisso e sul portatile Windows apre il programma dal volume. Dopo l'espulsione e il riavvio funzionano grafica, rete, tastiera e console. Ripetere offline. | Da eseguire |
| UAC standard | L'assistente resta senza privilegi, la firma è corretta. Annullare la richiesta amministrativa lascia invariati i dati. Un nuovo avvio apre la sola manutenzione. | Da eseguire |
| Copia e recupero | Seconda USB NTFS, origini sintetiche, annullamento, interruzione, nomi in conflitto, esito SHA-256 e apertura dei file copiati su un altro sistema. | Da eseguire |
| Programma | Export nativo ed effettiva reimportazione isolata, inclusi allegati e verifica del tecnico. | Da eseguire |
| Servizi e driver | Piano idoneo su profilo supportato, prova della funzione e ritorno alla versione precedente. Seguire la [guida OEM](windows-oem-signing-it.md) e ripetere le interruzioni sulla candidata finale. | Da eseguire |
| Distribuzione | Nessuna chiave di test, gestione delle credenziali operative, revisione del materiale consegnato, esito del collaudo con i tecnici. | Da eseguire |
