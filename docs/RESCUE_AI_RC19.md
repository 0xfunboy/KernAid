# KernAid RC19 · Rescue Linux e Windows P97

**Edizione di laboratorio x64** · 30 dicembre 2026 · [Guida del tecnico](../tools/rescue-core/INIZIA-QUI-RC19.html)

## Quale immagine usare

Ogni file è un’immagine raw completa da 1 GiB. La scrittura sostituisce il contenuto della chiavetta. Da Windows apri `KernAid.exe` sul volume. Per usare Linux riavvia dalla USB e scegli **KernAid grafico**. Conserva l’edizione privata sotto il controllo del tecnico. Chi ne possiede una copia può riutilizzare il profilo di test.

| Immagine | SHA-256 |
| --- | --- |
| `KernAid-USB-PRIVATE-RC19-P97-x64.img` · N2, GemRouter e piani offline | `d984a909356d7fa9d18a101725d24e7df1f350666a35d1a88b6510b0f267aa61` |
| `KernAid-USB-RC19-P97-x64.img` · senza chiave, diagnosi Rescue | `c90a7b20966dc3af6e0a4d6c0108f2eed9467f77cd32770be661acc37f38c17a` |

## Una pratica, più guasti

Con **F4 → W** collega una radio compatibile a una rete personale WPA2 o WPA3. Dopo l’assegnazione di un indirizzo apri **F3** e scrivi «Ripara la stampa, la ricerca di Windows, la rete e Windows Update». Scegli il volume di Windows. Le voci disponibili dipendono dai componenti che hai nominato. La lista riconosce combinazioni esplicite dei due servizi e della coppia rete e Windows Update. Per richieste più generiche controlla prima l’ambito riconosciuto.

- **1** controlla Spooler. **2** controlla Windows Search. **3** esamina Ethernet e il proxy WinHTTP. Se vuoi intervenire su tutti, inizia dai servizi.
- **G** prepara una domanda sulle osservazioni selezionate. Controlla l’anteprima. Se modifichi la domanda, il piano collegato decade e puoi tornare allo stesso volume con **W**. **L** riapre la lista dopo il controllo.
- **P** apre un piano disponibile. **S** conferma un solo piano. **Esc** permette di rinunciare prima della scrittura. I consigli del provider restano separati dalle autorizzazioni locali.
- **U** apre il ripristino. Prima di avviare Windows torna indietro dall’ultimo intervento. Per il ciclo completo ripristina WinHTTP, Ethernet, ricerca e stampa. La lista ricorda l’ordine nella sessione corrente. Se hai riavviato Rescue, riapri il volume e verifica i backup disponibili prima di procedere.

Il backup di ogni componente risiede sul volume di destinazione. Serve a ripristinare la configurazione precedente nei casi riconosciuti. Per proteggerti da un guasto del disco conserva anche una copia separata.

## Windows 11 con quattro guasti simultanei

Su una copia sacrificabile di Windows 11 Enterprise Evaluation x64, build 26300, il laboratorio ha disabilitato i due servizi e la scheda Ethernet virtuale e ha assegnato a WinHTTP un proxy locale senza servizio in ascolto. Windows ha confermato i quattro stati prima dello spegnimento.

| Controllo | Guasto su Windows | Prima riparazione | Dopo il ripristino | Seconda riparazione |
| --- | --- | --- | --- | --- |
| Spooler di stampa | Disabilitato | Automatico | Disabilitato | Automatico |
| Windows Search | Disabilitato | Automatico ritardato | Disabilitato | Automatico ritardato |
| Ethernet Hyper-V | Codice PnP 22 | ConfigFlags 0 | Disabilitata | ConfigFlags 0 |
| Proxy WinHTTP | Loopback senza listener | Diretto | Loopback originale | Diretto |

La prima riparazione usa N1. N2 esegue il ripristino completo e ripete le riparazioni sugli stessi dati. In ogni ciclo il banco digita la richiesta combinata nella chat grafica Linux, apre lo stesso volume e sceglie in successione i tre ambiti. Riavvia Rescue per ciascun ambito per poter esaminare il disco chiuso da un lettore indipendente. Le due modifiche di rete avvengono nella stessa sessione con un nuovo controllo fra le due. Il banco conferma ciascun piano con la tastiera virtuale. L’intero ciclo richiede nove avvii di Rescue, sei consulti reali con 26 osservazioni degli strumenti e dodici conferme locali fra riparazioni e ripristini.

La rete di Rescue vede una sola stazione Wi-Fi simulata con `mac80211_hwsim`. Il punto di accesso simulato, in uno spazio di rete distinto, dispone dell’uscita Internet della macchina virtuale. La stampa e la rete usano WPA2, la ricerca usa WPA3 SAE. Il banco richiede una risposta di GemRouter e misure degli strumenti, quindi disattiva il punto di accesso e verifica la perdita di route e DNS prima di aprire il piano in scrittura. Per i tre avvii UEFI di ripristino non viene creata alcuna scheda di rete. Una prova separata su N2 verifica il rifiuto della password errata, la riconnessione, la risposta del provider e due riferimenti Microsoft Learn. Un’altra interrompe il collegamento e verifica l’assenza di richieste AI.

Nel secondo consulto sulla rete KernAid ha rifiutato un’analisi che non rispettava lo schema richiesto. Il provider ha restituito un’analisi valida dopo una richiesta di correzione. Il verificatore dei verbali richiede la correzione associata al rifiuto e l’esito positivo successivo.

## Cosa verificano le prove

La riparazione Ethernet condivide il file SYSTEM con i servizi. Per ricostruire lo stato di origine, KernAid convalida i backup dei servizi già modificati, l’ordine esatto dei cambiamenti, l’identità del volume e del file, le ricevute e i log di Windows. Un cambiamento estraneo blocca la composizione. In N2, dopo una modifica Ethernet, occorre prima annullarla per applicare altri interventi sui servizi nello stesso registro.

Il controllo esterno conserva l’impronta dell’intero VHDX tra un passaggio e il successivo. Verifica le proiezioni delle modifiche, i backup, i giornali di transazione e i log di Windows. Il ripristino ha riportato **SYSTEM e SOFTWARE ai byte iniziali**, inclusi i rispettivi log. Le registrazioni di KernAid e i backup restano sul volume. La prova non implica che l’intero disco virtuale torni identico.

Dopo la seconda riparazione il laboratorio ha riavviato il disco in Hyper-V con la rete scollegata. Windows ha trovato **Spooler e WSearch in esecuzione**. Microsoft Print to PDF ha prodotto un nuovo documento di una pagina da 167.681 byte. La verifica ha controllato il codice grafico e la coda vuota. Una query all’indice ha ritrovato il documento di prova.

Windows ha riconosciuto lo stesso adattatore, con codice PnP passato da 22 a 0 e ConfigFlags a zero. WinHTTP ha ritrovato la configurazione originale di accesso diretto, verificata anche nei byte. Il test copre la configurazione che impediva le connessioni. Restano da verificare la stampa su hardware, il traffico Ethernet reale e la ricerca online di aggiornamenti.

I verbali allegati nella cartella di consegna derivano da queste prove.

- `Prove/chain.json` collega le nove sessioni, i dispositivi, le conferme e i risultati del controllo indipendente. SHA-256 della catena `2fdf0fa8d2d4912898a1f99478a160fa041c1eba1a9ec8dae1ff7d2fd1ca5af0`.
- `Prove/rollback.json` descrive lo stato al termine dei quattro annullamenti. `Prove/esito-windows.json` riassume i controlli al riavvio.
- `Prove/audit-final.json`, `Prove/repro.json` e `Prove/firme.json` riportano le verifiche di contenuto, riproducibilità e firma. I file grezzi dei registri Windows restano nel laboratorio.

## Ripetere l’audit nel laboratorio originale

Il comando seguente legge le ricevute private sotto `D:\ailab\KernAid-RC19-Lab`. Richiede Python e le dipendenze del banco. Non avvia la VM. L’elenco completo distingue la prima compilazione usata per generare lo stato riparato dalla seconda usata per il rollback e per la nuova riparazione.

```powershell
$steps = @(
    'N1-print-1', 'N1-search-1', 'N1-repair-1',
    'N2-undo-1', 'N2-undo-search-1', 'N2-undo-print-1',
    'N2-print-1', 'N2-search-1', 'N2-repair-1'
)
$pins = @(
    '--usb', 'N1=9f2316e5b9ec6982affbead1c3b5c65d4b2277a1a2ae5a833eb49f5d87d8f775',
    '--usb', 'N2=d984a909356d7fa9d18a101725d24e7df1f350666a35d1a88b6510b0f267aa61',
    '--chain-sha256', '2fdf0fa8d2d4912898a1f99478a160fa041c1eba1a9ec8dae1ff7d2fd1ca5af0'
)
python -B tools/rescue-core/rc19_audit.py @pins @steps
```

Per una nuova esecuzione usa esclusivamente una copia sacrificabile e disconnessa. `rc19_trial.py` accetta solo il disco previsto in laboratorio e verifica le impronte del disco e della chiavetta prima dell’avvio. `rc19_readback.py` legge il disco chiuso e conserva gli oggetti per impronta. `rc19_evidence.py` controlla ogni transizione. `rc19_audit.py` confronta queste letture con le ricevute, gli eventi della console seriale e i contatori di I/O. I dati raccolti per questa prova riguardano la sola macchina virtuale di valutazione.

## Verifiche e limiti

Clippy superato in entrambi i profili. In QEMU sono passati 189 test sul profilo standard e 202 sul profilo privato. Una seconda compilazione ha riprodotto i due binari Linux. La versione senza chiave si è avviata in modalità BIOS dalla voce GPU e ha completato 12 passate su 528 MiB di RAM virtuale. In una seconda prova con 6.400 MiB di RAM virtuale ha completato altre 12 passate su 4.368 MiB in 83,33 secondi. La VGA emulata è stata segnalata come non supportata.

La firma Authenticode con marca temporale di BISP&D S.R.L. riguarda gli eseguibili Windows P97. Il supporto di avvio è verificato separatamente tramite le impronte delle immagini. Il [pacchetto radio](RC18_WIFI_PACK.md) conserva il manifesto introdotto in RC18.

Prima della 1.0 servono la [prova hardware su fisso e portatile](DIAGNOSTICA_HARDWARE_RC17.md), radio e driver OEM reali, GPU e VRAM, ripristino su disco indipendente, interruzione su USB e qualificazione della distribuzione. L’immagine privata contiene il profilo di test e materiale Windows per il laboratorio. Tienila fuori dalle distribuzioni ai clienti.
