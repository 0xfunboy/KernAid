# KernAid Rescue RC11 E3 e Windows P91

30 dicembre 2026 · x64 · collaudo di laboratorio

## Cosa può fare il tecnico

Se Windows non parte, avvia Rescue e premi **F3**. Chiedi «Non va la rete e Windows Update» e scegli la partizione NTFS del sistema. La diagnosi congiunta esamina i dati della scheda registrata, il proxy WinHTTP e le regole locali di Windows Update in `hosts`. Non avvia modifiche. I profili esterni al collaudo possono fornire riscontri aggregati, se il formato è riconosciuto. La scheda con cui Rescue si collega a Internet e la configurazione di Windows sul disco sono due cose distinte.

Per intervenire nell'edizione privata richiedi in chat una sola operazione. **G** apre il consulto GemRouter con anteprima. I risultati restano dati di diagnosi. **P** prepara il piano locale e **S** conferma quello specifico intervento. Per il recupero usa **U** sullo stesso volume prima di riavviare Windows. Annulla prima l'ultima operazione.

| Richiesta in Rescue | Configurazione verificata | Verifica dopo l'avvio di Windows |
| --- | --- | --- |
| Ripara scheda Ethernet di Windows | Singola scheda virtuale Hyper-V identificata. Variazione di ConfigFlags da 1 a 0. | Identità, stato PnP, collegamento, DHCP e HTTPS |
| Ripara proxy WinHTTP di Windows Update | Proxy locale del banco, identico nelle due viste, senza eccezioni. Ripristino dell'accesso diretto. | Configurazione WinHTTP nativa e ricerca Windows Update |
| Annulla riparazione proxy WinHTTP | Ripristino dei byte della configurazione precedente | Il proxy guasto torna attivo |
| Annulla riparazione scheda Ethernet | Ripristino della configurazione precedente | La scheda torna disabilitata |

## Immagini

| File | SHA-256 |
| --- | --- |
| `Laboratorio-PRIVATO/KernAid-USB-PRIVATE-RC11-P91-x64.img` | `8f31efe40dbb42cdf8f883ce88d961dbcb35a9a38a1e6a3e459c927ecf315b3c` |
| `Senza-chiave/KernAid-USB-RC11-P91-x64.img` | `4baa03d7dde43ba3b92a755032e1979449f861d99bfe30b289f28f0ebb3d9062` |

Ogni immagine occupa 1 GiB e contiene già l'app portatile Windows P91 e l'ambiente Linux con ClamAV. Scrivi l'immagine completa su una chiavetta dedicata. L'operazione cancella il contenuto della chiavetta. La firma BISP&D S.R.L. e la marca temporale riguardano il file Windows. L'edizione privata include il profilo GemRouter di test riutilizzabile e i riferimenti per il ripristino di avvio in laboratorio. Conservala su supporti controllati. L'edizione senza chiave lascia disabilitate le scritture Rescue.

## Metodo ed esiti

1. **Guasti su Windows avviato**. Un checkpoint conserva la configurazione precedente della VM Windows 11 Enterprise Evaluation italiana, build 26300, senza BitLocker. Tramite le API di Windows abbiamo impostato WinHTTP su una porta di loopback senza listener e disabilitato la scheda Ethernet sintetica. Entrambi i guasti sono sopravvissuti a un riavvio a freddo. La scheda risultava in codice 22. Una ricerca reale senza rete ha restituito `0x8024402C`. Poiché la scheda era anche scollegata, la prova non isola l'effetto del solo proxy.
2. **Recupero da Linux**. Rescue ha operato in QEMU UEFI su una copia VHDX integrale da 100 GiB, senza montarla sull'host. La chat ha raccolto misure aggregate selezionate da GemRouter. Dopo la risposta è stata tolta la portante. L'automazione ha confermato il piano nella GUI locale. Il modello non ha ricevuto un interprete di comandi né il permesso di scrivere.
3. **Prova E1 di andata e ritorno**. Rilettura con Offreg dei due registri, controllo dei backup e dei log dopo ogni passaggio. Per Ethernet è cambiato un byte in SYSTEM. Per WinHTTP sono cambiati 39 byte su cinque settori logici di SOFTWARE, con verifica delle viste a 32 e 64 bit. Gli annullamenti sono avvenuti con due avvii senza NIC. Le impronte di SYSTEM, SOFTWARE, dei quattro log e di `hosts` sono tornate a quelle dello stato guasto. Backup e diario restano sul volume.
4. **Prova E2 e correzione DNS**. Un tentativo ha raggiunto solo la diagnosi locale dopo un errore DNS. Il successivo ha consultato GemRouter e riabilitato Ethernet. Un nuovo annullamento ha ripristinato il guasto prima di provare la E3. La E3 consente un solo nuovo tentativo per mancata risoluzione prima dell'invio, entro la scadenza originale. Il comportamento in caso di errore DNS è verificato con test sintetici.
5. **Prove E3 senza scritture**. Nella versione privata la richiesta composta mostra entrambi i rilievi e la frase negata permette solo la lettura. Nella versione senza chiave i due piani sono inaccessibili anche premendo P. Contatori QMP a zero scritture e impronta del disco invariata. Superati 111 test Linux in QEMU e le prove simulate di compensazione PowerShell. Clippy è passato in entrambe le configurazioni.
6. **Riparazione E3 e riavvio**. I due consulti reali hanno restituito il piano di osservazione e la risposta GemRouter. Dopo le due correzioni, SYSTEM, SOFTWARE e i rispettivi quattro log hanno le stesse impronte della prima riparazione. Al riavvio in Hyper-V la scheda ha mantenuto la stessa identità con codice PnP 0, errore nativo 0 e ConfigFlags 0. WinHTTP ha restituito accesso diretto con profilo identico all'originale.
7. **Verifica funzionale E3**. Sul Default Switch temporaneo sono riusciti il collegamento, DHCP IPv4, il controllo del gateway, il DNS e la richiesta HTTPS a Microsoft Learn con stato 200. La ricerca tramite Windows Update Agent ha restituito codice 2, cinque aggiornamenti software disponibili, zero avvisi e zero errori in 17,663 secondi. Il collaudo ha richiesto la sola ricerca. Non ha richiesto download o installazioni. La scheda è stata scollegata dal commutatore al termine. Dopo un secondo avvio a freddo Windows ha confermato PnP 0 ed entrambe le configurazioni WinHTTP dirette, a 32 e 64 bit.

## Confini del collaudo

Questa prova verifica due guasti di configurazione. Il profilo di rete abilitato alla scrittura è quello della scheda sintetica Hyper-V con i componenti Microsoft riconosciuti. WinHTTP richiede il preciso profilo locale di prova, su entrambe le viste, e l'assenza degli indicatori di gestione controllati. Il lettore PCI è stato provato su dati sintetici. Il banco non autorizza la modifica di driver OEM, VPN, filtri aziendali o proxy arbitrari. Il backup sul volume consente l'annullamento fino a quando il contenuto e i log corrispondono alla transazione. Mantieni una copia indipendente.

L'applicazione Windows sulla chiavetta resta P91. Le verifiche successive all'avvio appartengono al controller di laboratorio. Restano da qualificare la ripresa automatica in Windows, l'hardware di negozio, altre build e Windows 10 installato. Le operazioni native sui driver e la quarantena Windows restano separate. La scansione ClamAV da Rescue è in sola lettura. Le scritture SFC e DISM restano disabilitate.

## Materiale di prova

Il [protocollo del banco](../tools/windows-lab/rc11-link/README.md) descrive i controlli del guest. I programmi `rc11_trial.py`, `rc11_negative.py` e `rc11_readback.py` in `tools/rescue-core` esercitano l'interfaccia, misurano le scritture e verificano il disco indipendentemente da Rescue. Le ricevute aggregate accompagnano le immagini nella cartella `Prove`. Le copie dei registri, i dati di accesso del guest e i log integrali restano nell'area protetta.

[Stato del progetto](CURRENT_STATUS.md) · [Servizi di stampa e ricerca nella RC10](RESCUE_AI_RC10.md) · [Applicazione portatile P91](KERNAID_USB_P91.md)
