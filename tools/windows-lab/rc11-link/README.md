# Collaudo rete e aggiornamenti sulla VM KernAid-LAB

Questi strumenti sono destinati alla sola installazione di Windows 11 Enterprise Evaluation del banco. I vincoli di identità e le autorizzazioni sono descritti in [AGENTS.md](../../../AGENTS.md) e nella [skill Hyper-V](../../../.agents/skills/kernaid-hyperv/SKILL.md). Gli script del banco restano fuori dalla chiavetta.

## Preparazione e guasti

Per RC24 seguire la [sequenza combinata con stampa e ricerca](../rc10-services/README.md).
Inviare `GuestLink.ps1` con i tre argomenti `<azione> <GUID-rete> RC24`.
Mantenere la stessa installazione e lo stesso identificativo per ogni fase.
Il protocollo verifica GUID di interfaccia, MAC della scheda abilitata,
percorso VMBus e registro. Una nuova installazione richiede la verifica
indipendente della sua identità prima di aggiornare gli script.

1. Il controller verifica ID Hyper-V, firmware, singola scheda virtuale, disco, checkpoint, assenza di console interattiva e assenza di rete. Conserva una base avviabile e usa un differenziale sacrificabile. Tiene il blocco del laboratorio per la durata di ogni operazione.
2. In una sessione PowerShell Direct del solo guest passa a `GuestLink.ps1` l'azione `Preflight` e un nuovo `CaseId`. Sono necessari una scheda sintetica abilitata, WinHTTP diretto, assenza di gestione e di aggiornamenti in corso, volume in chiaro e porta locale di prova libera.
3. `Inject` prepara una copia protetta con DPAPI e registra ogni passaggio. Configura il proxy locale di prova su una porta priva di listener, quindi disabilita la scheda Ethernet virtuale. `VerifyFault` deve riconoscere entrambi i guasti, anche dopo un riavvio a rete scollegata. Il recupero automatico del generatore, se intervenuto, invalida la prova indipendente.
4. Spegni normalmente il guest. Crea una copia VHDX dinamica completa, slegata dai checkpoint, senza collegarla all'host. Verifica GPT, NTFS e SHA-256 prima di ogni sessione. Conserva il differenziale guasto.

## Rescue da USB virtuale

`tools/rescue-core/rc11_trial.py` avvia il supporto privato in QEMU UEFI con la copia completa del disco Windows. Le azioni passano dalla tastiera virtuale di Rescue. Per una riparazione il controller controlla la richiesta in chat, la selezione del volume, la risposta GemRouter con osservazioni valide, la perdita di portante, il piano locale e la conferma prima della scrittura. Il ripristino avviene con un nuovo avvio privo di NIC.

- Usa una cartella nuova per ogni prova. La sequenza è `ethernet`, `proxy`, `undo-proxy`, `undo-ethernet`. Ogni passaggio riceve l'impronta del disco chiuso al termine del precedente.
- Dopo ogni passaggio esegui `rc11_readback.py` sul disco staccato. Verifica le copie integrali, i manifesti, la sequenza delle fasi, i log, gli esiti di Offreg e l'assenza di modifiche inattese. Confronta gli hash degli hive ripristinati con quelli dei file prima degli interventi.
- Con i guasti ripristinati, `rc11_negative.py` pone le immagini in sola lettura e controlla i contatori QMP, i tasti e la sequenza degli eventi. Ripeti le due riparazioni sulla versione da consegnare.

## Verifica funzionale

Ricollega la copia finale alla sola VM del banco. Mantieni la scheda scollegata dal commutatore e verifica con `VerifyRepair` l'avvio successivo, l'identità della scheda, il codice PnP, ConfigFlags, le API WinHTTP e il confronto con la copia DPAPI precedente al guasto.

Per RC21 e RC24 usare esclusivamente la [finestra WUA del controller](../rc21-checks/README.md) dopo la convalida di tutte le ricevute di riparazione. Mantenere il blocco del banco fino alla verifica della disconnessione.

Solo per l'installazione RC10 originale, dopo la verifica offline, collega temporaneamente il Default Switch alla scheda del guest. Attendi DHCP e invia `VerifyOnline.ps1` tramite una nuova sessione PowerShell Direct con lo stesso `CaseId`. Controlla indirizzo, gateway, DNS, risposta HTTPS e risultato di una ricerca Windows Update. Lo script seleziona il servizio Windows Update per la singola ricerca, esclude l'aggiornamento automatico dell'agente e non richiede download né installazioni. Scollega sempre la scheda nel blocco `finally`, anche su errore o timeout. Verifica nuovamente senza rete.

Conserva i registri grezzi, i percorsi locali e le prove del guest soltanto nell'area protetta del laboratorio. Pubblica solo risultati aggregati. Il [verbale RC11](../../../docs/RESCUE_AI_RC11.md) descrive quali verifiche sono state effettivamente eseguite.
