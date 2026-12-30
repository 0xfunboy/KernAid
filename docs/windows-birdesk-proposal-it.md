# KernAid e Birdesk in laboratorio

**Proposta da collaudare.** Il collegamento richiede sviluppo in entrambi i
prodotti. Nessun servizio è stato attivato. KernAid deve funzionare anche
senza Birdesk, con il guasto scritto dal tecnico e il rapporto locale.

## Esperienza al banco

1. Dalla scheda in SmartAssist il tecnico sceglie **Affida a KernAid**.
   Il negozio genera un abbinamento monouso a breve scadenza, per esempio
   un QR distinto dal codice di tracciamento del cliente.
2. Sulla macchina in assistenza, KernAid recupera l'incarico già associato
   alla sessione oppure legge il QR al primo utilizzo. Una corrispondenza
   ambigua, scaduta o incompatibile richiede il tecnico. Nome del PC,
   modello e seriale da soli non autorizzano l'accesso a una scheda.
3. La stessa schermata usata sui PC senza Birdesk mostra guasto, eventuale
   richiesta di copia e modalità scelta. In **Diagnosi** produce il
   rapporto. In **Assistita** il tecnico guida le verifiche. In
   **Automatica** KernAid le coordina e segnala solo le decisioni necessarie.
   La descrizione del guasto è un dato da verificare. Ogni modifica richiede
   comunque un piano locale preciso, approvato una volta, con prove, rischi,
   prerequisiti, backup, controllo finale e ripristino.
4. Se si richiede prima una copia, il tecnico identifica la destinazione.
   Finché la copia richiesta non è verificata, le riparazioni restano
   sospese. Foto, video e percorsi personali restano sui supporti locali.

## Collegamento proposto

SmartAssist Store in negozio conserva la scheda. Un connettore locale
apre una connessione in uscita verso un servizio separato, eventualmente
sullo stesso host del relay Birdesk. Questo servizio inoltra messaggi
cifrati da un capo all'altro, con scadenza e ricevuta. Ha identità, chiavi,
permessi e limiti di risorse propri. Il traffico di teleassistenza rimane
indipendente. Per la prima prova basta il collegamento in rete locale.

- Lo Store associa una sola scheda a un incarico revocabile, vincolato a
  negozio, sessione e chiave temporanea del dispositivo. L'accesso consente
  solo il recupero dell'incarico e il deposito del relativo esito. Nessuna
  credenziale gestionale sulla USB e nessuna esecuzione remota di comandi.
- Una nuova vista lato Store estrae solo identificativo opaco dell'incarico,
  revisione, categoria, modello se utile, sintomo depurato e vincolo di
  backup. Il dettaglio completo può contenere anche il PIN decifrato.
  Escludere anagrafica, contatti, credenziali, codici di tracciamento e
  importi. Evitare di inoltrare testo libero della scheda, identificativi
  o dati personali a GemRouter e alla ricerca web.
- Il ritorno contiene esito, verifiche prima e dopo, operazioni convalidate,
  stato di copia e ripristino, eventuale prossimo passo. Il connettore
  accetta campi tipizzati e limitati. Se manca la rete, il rapporto resta
  locale e appare **Invio in attesa** fino alla ricevuta dello Store.

## Quando il lavoro è finito

| Esito tecnico proposto | Condizione |
|---|---|
| Diagnosi pronta | Controlli conclusi, senza attestare una riparazione. |
| Intervento umano | Servono autorizzazione, supporto, riavvio, prova fisica o gestione di un conflitto. Anche un ripristino riuscito lascia aperto il guasto originale. |
| Risolto e verificato | Tutti gli obiettivi hanno una verifica positiva, incluse le copie richieste e le verifiche successive al riavvio. |

Per la prima versione il connettore scrive una nota interna
`workflow.activity` di 1–1.200 caratteri solo negli stati 300 e 500 e
mantiene separato l'esito tecnico. Lascia al negozio il passaggio a
**pronta al ritiro** (600) e la **riconsegna** (700), con i relativi
adempimenti. Non invia messaggi al cliente.

Il nuovo punto di ingresso nello Store deve registrare una sola volta
l'identificativo dell'evento insieme alla nota, nella medesima transazione.
Se si perde la risposta, lo stesso evento restituisce la ricevuta esistente.
Per eventi nuovi verificare identità, autorizzazione, stato e revisione opaca
`updated_at`. Su conflitto HTTP 409 conservare la bozza per confronto.
Nessuna sovrascrittura automatica delle modifiche di un collega.

## Riferimenti e collaudo

Riferimenti relativi al progetto Birdesk ispezionato in sola lettura.

- `docs/HOSTING.md` e `infra/server/src/main.rs`, funzione `run_relay_only`.
  Il profilo relay non avvia il gestionale.
- `docs/API.md`, `smartassist/store/src/lib.rs` e
  `smartassist/core/src/api.rs`. Le schede usano
  `/smartassist/api/repairs/{id}` con autenticazione del tecnico.
- `smartassist/core/src/repairs.rs` e `smartassist/core/src/workflow.rs`.
  Il controllo di revisione e le regole della nota interna sono già presenti.
  L'abbinamento, la vista minima e la deduplicazione sono da implementare.

Provare su schede sintetiche con due PC omonimi, abbinamento riutilizzato,
testo ostile nel guasto, revoca, disconnessione dopo il salvataggio,
modifica concorrente, copia incompleta, riavvio e ripristino. Verificare che
un guasto del collegamento lasci utilizzabili KernAid locale e teleassistenza
e che nessuna prova chiuda per errore una pratica.
