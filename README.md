# KernAid

KernAid aiuta il tecnico a diagnosticare un guasto, controllare le prove e verificare l’esito di una riparazione. La stessa chiavetta x64 offre due percorsi.

| Situazione | Come iniziare | Cosa puoi verificare |
| --- | --- | --- |
| Windows si avvia | Apri **KernAid.exe** dal volume USB come utente normale. Per P97 serve .NET Framework 4.8. | Servizi, rete, Windows Update, driver, salvataggi, ClamAV e riparazioni DISM e SFC con immagine di sistema. |
| Windows non si avvia | Avvia **Rescue RC23** dalla chiavetta. Premi **F3**, descrivi il problema e seleziona il volume. | File di avvio sulla EFI, installazione NTFS accessibile, stampa e ricerca, configurazione di rete, WinHTTP, blocchi in `hosts` e scansioni in lettura. L’edizione privata aggiunge copia selettiva e quarantena assistita. |

**RC23 e Windows P97 sono versioni di laboratorio.** Usa macchine di prova ripristinabili e una copia indipendente del disco. La versione 1.0 richiede ancora [verifiche su hardware reale](docs/CURRENT_STATUS.md).

[Guida del tecnico](tools/rescue-core/INIZIA-QUI-RC23.html) · [Chiavetta e client nel laboratorio](docs/CURRENT_STATUS.md#dove-trovare-la-chiavetta-e-il-client) · [Risultati e impronte SHA-256](docs/RESCUE_AI_RC23.md) · [Indice della documentazione](docs/PROJECT_MAP.md)

## Consultare GemRouter senza cavo

Nella sessione grafica di Rescue premi **F4 → W**, digita il nome esatto della rete, premi **Invio** e inserisci la password nel campo mascherato. Premi ancora **Invio**. Quando leggi **Wi-Fi connesso**, apri la chat con **F3**. Per disconnetterti usa **F4 → W → D**. Serve una sola radio supportata e una rete WPA2 o WPA3 Personal. Le credenziali Wi-Fi restano nella sessione in memoria. **F6 → W** serve per misurare il segnale con la radio inattiva.

## Più guasti sulla stessa installazione

Entra nella chat con **F3** e scrivi «Ripara la stampa, la ricerca di Windows, la rete e Windows Update». Seleziona il volume NTFS e premi **A** per preparare in sola lettura il piano Full Auto dell’edizione privata.

1. Per un consulto facoltativo con GemRouter premi **G**, **Invio** e conferma i dati da inviare.
2. Apri il piano con **P**. Leggi i rischi e i backup. Se il PC richiede un proxy o i servizi sono stati disabilitati intenzionalmente, annulla con **Esc**. Una sola conferma **S** avvia gli interventi in sequenza. Ogni modifica deve superare la rilettura prima di proseguire.
3. Per annullare prima del riavvio premi **L** e **U**. Dopo un nuovo avvio di Rescue ripeti la domanda sullo stesso volume e scegli **U**. Il ripristino in ordine inverso riporta anche i guasti originari.

Per intervenire separatamente usa **1** per la stampa, **2** per la ricerca e **3** per Ethernet e WinHTTP. La prova Ethernet riguarda la scheda virtuale Hyper-V. La verifica su disco va completata provando le funzioni in Windows.

### Secondo parere nella build di sviluppo RC23 R7

Questa funzione riguarda la prova privata successiva alla RC23 R2. Nel consulto collettivo l’anteprima elenca solo gli stati Windows rilevati. Se il modello segnala una possibile scelta intenzionale, usa **C** per chiarire quali impostazioni servono. Seleziona con i numeri solo i fatti verificati sul PC. Per esempio, un proxy locale può essere necessario al filtro aziendale. Se hai dubbi, **L** riporta all’elenco senza modifiche.

Se hai una diagnosi precedente di Windows sullo stesso PC puoi aggiungere due riscontri facoltativi. Seleziona **5** solo se hai verificato il passaggio della stessa scheda da abilitata a disabilitata con codice 22. Seleziona **6** solo se la connessione WinHTTP era diretta e hai verificato che il nuovo proxy locale non aveva un servizio in ascolto. Rescue non può verificare da Linux se un servizio Windows era in ascolto prima dello spegnimento.

Premi **Invio** per controllare la nuova anteprima. Mostra separatamente i riscontri del controllo offline e le tue conferme. È possibile chiedere un solo secondo parere. Se appare **Verifica il piano**, **P** rilegge il volume e confronta i passaggi con la proposta originale.

Se il secondo parere segnala ancora dubbi, l’automazione si ferma. Con tutte le misure richieste disponibili, **M** permette di esaminare il piano in modalità assistita. La rilettura avviene senza modifiche. Annulla con **Esc** se non puoi spiegare i dubbi o verificare le condizioni sul PC. Il tecnico che conferma il piano con **S** si assume la decisione. Il rapporto indica la revisione manuale. Un parere non valido, un disco diverso o un piano cambiato interrompono questo percorso.

## Se si interrompe una riparazione

Prima che parta Windows, torna in Rescue dalla chiavetta privata. Con **F3** ripeti la richiesta completa, scegli lo stesso volume e premi **U** nell’elenco. Puoi farlo anche senza rete. Se leggi **Ripristino parziale**, controlla i nomi e i backup. **S** annulla in ordine inverso soltanto i passaggi elencati. Il ripristino riporta anche i guasti iniziali.

Se una scrittura è rimasta in sospeso, recupera prima il componente indicato seguendo la [guida](tools/rescue-core/INIZIA-QUI-RC23.html#interruzione). Se WinHTTP mostra **2/3 conformi al backup**, resta da ripristinare un settore. A **3/3** può essere necessario soltanto chiudere l’operazione. Attendi che appaia il pulsante di conferma. Poi ripeti il controllo collettivo. Se il disco risulta cambiato o il backup non è verificabile, conserva le copie e interrompi le modifiche.

## Preparare la chiavetta

1. Scegli l’immagine raw x64 da 1 GiB. La versione **Senza-chiave** permette la diagnosi in Rescue. **Laboratorio-PRIVATO** abilita i piani offline supportati e contiene un profilo GemRouter di test riutilizzabile da chi accede al supporto. Tienila in laboratorio.
2. Confronta lo SHA-256 del file `.img` con quello della stessa edizione nel [verbale RC23](docs/RESCUE_AI_RC23.md). Usa una chiavetta dedicata e verifica con attenzione l’unità selezionata. **La scrittura cancella il contenuto della chiavetta.**
3. Seleziona l’immagine in Rufus, premi **Avvia** e, se compare la scelta, seleziona **Immagine DD**. L’eseguibile Windows è già incluso. Non occorre copiare altre cartelle.

## Diagnostica hardware in Rescue

**F6** avvia prove brevi di CPU e memoria, con lettura di sensori, rete e firmware. **M** consente una prova di 12 cicli sulla RAM libera. **G** apre il test [Vulkan e memoria video](docs/RC17_GPU.md) dopo l’avvio dalla voce GPU Intel / AMD. **W** misura il segnale con una sola [radio Wi-Fi](docs/RC17_WIFI.md) compatibile inattiva. Per collegare Rescue al Wi-Fi usa **F4 → W**. **V** apre la prova visiva dello schermo. **S** mostra i dischi per un campionamento in sola lettura subordinato a SMART. Se i risultati sono incerti, proteggi i dati prima di proseguire. La [guida hardware](docs/DIAGNOSTICA_HARDWARE_RC17.md) indica copertura, esclusioni, tasti e procedura di prova su PC reali.

## Riparazione dalla chat Windows

Su un PC di laboratorio avviato in Windows, scrivi **«Ripara Windows con DISM e SFC, con backup e rollback»**. Il consulto GemRouter rispetta le preferenze di privacy. In Full Auto con la coppia firmata specifica il disco di backup e l’eventuale sorgente Windows, poi premi **Avvia con backup**. Il piano corrente viene controllato e usato una sola volta. Per rivederlo prima dell’esecuzione scegli **Assistita**. Il [recupero da WinRE](docs/windows-integrity-images.md) è separato e sovrascrive le modifiche successive alla copia.

## Rete e Windows Update dalla chat Linux

Premi **F3**, scrivi **«Non va la rete e Windows Update»** e scegli la partizione NTFS di Windows. La vista congiunta è in sola lettura. Le schede registrate possono riferirsi anche a periferiche scollegate. Per verificare la connessione serve Windows avviato.

Nell’edizione privata puoi chiedere **«Ripara la rete e Windows Update»**. Controlla il volume selezionato. Con **G** apri il consulto GemRouter. Le misure iniziali possono portare a una seconda richiesta di strumenti. Quando sono disponibili entrambi i riscontri, l’assistente esamina separatamente Ethernet e WinHTTP.

Esamina ogni piano con **P**. Controlla se la configurazione è intenzionale e conferma con **S** solo il passaggio richiesto. Rescue rilegge l’installazione dopo ogni modifica. Per annullare prima dell’avvio di Windows chiedi **«Annulla riparazione rete e Windows Update»** e usa **U** sullo stesso volume, in ordine inverso. La correzione di Ethernet riguarda la scheda sintetica Hyper-V. Per un proxy locale, verifica prima la necessità di filtri e VPN. La prova funzionale richiede Windows avviato.

## Dati, integrità e rapporto

- **«Conta i PDF e le foto»** avvia la stima locale su NTFS. Verifica le esclusioni. Se chiedi di salvare i dati, Rescue sospende le riparazioni della sessione. Il conteggio non crea un backup.
- **«Salva i PDF e le foto»** prepara la copia delle categorie intere per tutti i profili nelle cartelle standard. Nella versione privata collega un secondo disco con una sola partizione NTFS chiamata `KERNAIDDATA`. Esamina il piano con **P** e conferma con **S**. I dati e i nomi nel manifesto restano in chiaro sul supporto. Controlla le esclusioni e prova ad aprire i dati recuperati prima di iniziare una nuova sessione.
- **«Metti in quarantena i virus»** controlla i file idonei direttamente nelle cartelle Download. Se il risultato è univoco, leggi il nome e la firma prima di premere **S**. **U** prepara il recupero sullo stesso volume. Le due operazioni richiedono l’edizione privata e una verifica a disco riaperto. I file `.KAQ` sono in chiaro. Non aprirli.
- **«Controlla i file di sistema con SFC e DISM»** legge in Rescue i segnali disponibili su disco. Gli errori nei registri possono essere storici. Se Windows si avvia, esegui `KernAid.exe` dalla chiavetta e chiedi **«Ripara Windows con DISM e SFC»**. Il piano nativo richiede un secondo disco USB dedicato, NTFS e BitLocker. Leggi i [requisiti e la procedura di ripristino in WinRE](docs/windows-integrity-images.md) prima di intervenire.
- **H** mostra il rapporto tecnico e **C** la vista cliente. Annota i riferimenti prima dello spegnimento. In Windows, **Pratica → Da Rescue** verifica i registri accessibili e le impronte dei backup riconosciuti.
- Per aggiungere riferimenti Microsoft Learn inizia la richiesta remota con **«Cerca sul web»**. La ricerca usa un argomento predefinito. Il contenuto delle pagine non impartisce istruzioni al programma.

## Riparazione offline di un servizio

Nella chat di Rescue scrivi **«Ripara servizio di stampa»** oppure **«Ripara servizio di ricerca»**. Scegli il volume NTFS. Se la configurazione è riconosciuta e l’avvio è disabilitato, premi **G** per il consulto facoltativo e **P** per esaminare il piano locale. Verifica che la disattivazione non sia una scelta aziendale. **S** autorizza il solo piano mostrato. Prima di avviare Windows puoi annullare con **U**, partendo dall’ultimo servizio modificato.

Per RC10 abbiamo interrotto e disabilitato entrambi i servizi in Windows 11 Enterprise Evaluation. Dopo gli interventi da Linux, Windows ha stampato una pagina PDF verificata e trovato un documento di prova nell’indice. La prova riguarda quella build, i due eseguibili riconosciuti e una stampante virtuale. Per il confronto con la prova su volume ridotto consulta il [verbale RC9](docs/RESCUE_AI_RC9.md).

## Esempio di diagnosi di avvio

In Rescue scrivi «Windows non parte, controlla il BCD». Scegli la partizione EFI del disco interessato. Se il volume è ambiguo, fermati. **G** prepara un consulto facoltativo con GemRouter. Controlla l’anteprima prima di inviare i dati. Puoi proseguire anche senza rete.

Nell’edizione privata **T** mostra il piano locale disponibile. Controlla il componente, la partizione, il backup e l’effetto dell’annullamento. **Esc** annulla. **S** conferma il piano visualizzato. **B** permette di esaminare il ripristino dello stato precedente, che può reintrodurre il guasto. Conserva la chiave BitLocker fuori dalla chat.

Dopo la verifica dei file riavvia dal dispositivo interessato. Per Windows installato controlla l’accesso al sistema. Per WinRE verifica che si aprano gli strumenti di ripristino. La rilettura di un file da sola non dimostra l’avvio.

## Sviluppo

Il workspace usa [Rust 1.88.0](rust-toolchain.toml), [Node 24.18.0 e pnpm 9.15.9](package.json), Bash e [just](justfile). Su Debian o Ubuntu prepara le dipendenze native di Tauri e WebKitGTK prima di avviare Desk.

```bash
just bootstrap
just check
just test
just run-desk
```

Questi comandi riguardano il workspace di sviluppo. Per le prove specifiche consulta [Windows portatile](apps/portable-windows/README.md), [manutenzione](apps/portable-windows/maintenance/README.md) e [laboratorio Hyper-V](tools/windows-lab/README.md). Desk, Fleet e le immagini Rescue con Vault hanno procedure di qualifica separate.

## Progetto e licenza

Titolare del progetto e referente del repository è [0xfunboy](https://github.com/0xfunboy). Per il materiale originale coperto si applica la [0xfunboy Non-Commercial License 1.1](LICENSE.md). L’uso commerciale richiede autorizzazione scritta preventiva. Restano validi i termini dei componenti di terzi e le concessioni precedenti. Consulta [ambito e attribuzioni](LICENSING.md) e [segnalazioni di sicurezza](SECURITY.md).
