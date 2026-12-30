# KernAid · Prove sul banco

Usa solo hardware di prova ripristinabile. Conserva un'immagine del sistema e
verifica che il supporto di recupero parta prima di modificare un driver.
Non includere dati di clienti, password, chiavi o numeri di serie nei rapporti.

## Materiale

- Un fisso e un portatile Windows x64, alimentati, con UAC normale e credenziali
  amministrative disponibili al tecnico. Registra modello, versione di Windows
  e stato di Secure Boot. Tieni il PC di lavoro fuori dalla prova.
- Una chiavetta dedicata all'avvio, un secondo disco esterno NTFS vuoto per
  le copie e una rete di prova con cavo scollegabile. Un supporto privato
  contiene il profilo di laboratorio. Usalo solo su macchine fidate.
- Una periferica OEM non essenziale, per esempio audio o scanner USB.
  Servono il modello esatto, il driver attuale e quello successivo compatibile
  con quella versione di Windows. Prepara entrambi i pacchetti originali
  estratti, inclusi INF, CAT, file binari e dipendenze. Annota fornitore,
  versione, classe e ID hardware. Evita controller disco, rete necessaria
  al recupero, dispositivi di avvio e firmware.
- Una cartella di file fittizi con PDF, documenti da escludere, sottocartelle
  e due file omonimi in cartelle diverse. Per un gestionale prepara anche
  un'esportazione nativa di esempio e un'installazione isolata per il ripristino.
- Per Desk su Mac servono macOS avviato su Apple Silicon e Intel, alimentatore
  e rete di prova. Per Linux usa un PC con un'installazione sacrificabile
  e un disco esterno distinto. L'avvio da USB x64 e Desk per macOS sono prove separate.

## Sequenza minima per macchina

1. Avvia la USB prima con cavo assente, poi con cavo presente. Registra i
   tempi fino alla schermata operativa e se tastiera e mouse rispondono.
   Prova il ritorno alla console con F10. Se si blocca fotografa l'ultima
   schermata e annota se risponde ancora la tastiera. Non formattare eventuali
   altre partizioni che Windows non riconosce.
2. Nel sistema Windows già avviato apri KernAid.exe dalla partizione KERNAID.
   Controlla entrambe le firme. In Diagnosi descrivi il sintomo e salva il
   rapporto tecnico. Chiudi e riapri la pratica per controllare che le misure
   precedenti siano distinte da quelle nuove.
3. In Automatica prova «Non va la rete, risolvi». Ricollega il cavo quando
   inizia la nuova misura. Confronta la stessa scheda, indirizzo, gateway,
   DNS e prova HTTPS. Poi prova il servizio che usavi. Registra separatamente
   il ritorno della rete e l'effettivo funzionamento del servizio.
4. Prova «Salva i PDF di questa cartella sul disco esterno, poi verifica lo
   scanner». Verifica la selezione, i percorsi relativi e i contenuti. Ripeti
   annullando la copia. In questo caso la manutenzione deve restare sospesa.
   Per il gestionale ripristina la copia in un ambiente separato e apri
   dati e allegati prima di confermare la prova.
5. In Automatica chiedi di aggiornare i driver. Annota l'esito della ricerca
   e l'abbinamento hardware. Per la prova di modifica usa un solo dispositivo
   e controlla che il piano mostri backup convalidato e ripristino. Interrompi
   se manca un requisito. Verifica la versione effettivamente caricata e
   ripeti un'azione reale, come la scansione di una pagina. Esegui il ripristino
   dal registro e verifica di nuovo versione e funzione. Zero offerte è un
   risultato di ricerca, non una prova di aggiornamento.
6. Su Mac segui la sezione delle prove locali nel [pack macOS](../packs/macos/README.md).
   Su Rescue confronta le misure mostrate per rete, avvio e dispositivi
   con l'hardware installato. Le verifiche sui volumi restano in sola lettura.

## Verifiche dopo la ripresa dei servizi

- **Ricerca di Windows**. Su un PC di prova con indice pronto, individua
  dal menu Start un documento fittizio già indicizzato. Registra la stessa
  ricerca durante il guasto, dopo l'intervento e dopo l'annullamento. Un
  catalogo che risponde non garantisce di trovare un file specifico.
- **Audio di Windows**. Prima della prova chiudi chiamate e registrazioni.
  Annota l'uscita, il volume e la condizione iniziale. Ripeti il test
  integrato della stessa uscita dopo la ripresa. Per un guasto di ingresso
  verifica separatamente l'indicatore microfono senza salvare registrazioni.
  Non dichiarare l'ascolto verificato sulla sola base del servizio attivo.
- L'annullamento di una ripresa riporta il servizio alla condizione di fermo
  osservata prima della riparazione. Al termine ripristina lo stato del banco
  e verifica di nuovo la funzione. Non usare dati o PC di clienti.

## Esito da conservare

Per ogni caso registra build e hash, modello, modalità, frase digitata,
stato iniziale, strumenti eseguiti, eventuale piano approvato, stato finale,
risultato della prova funzionale e del rollback. Allega il rapporto tecnico
locale depurato dei dati identificativi. Per un fallimento indica il primo
passo non riuscito, il codice e la durata. Evita di ripetere una modifica
in sospeso prima di avere verificato il registro di ripristino.
