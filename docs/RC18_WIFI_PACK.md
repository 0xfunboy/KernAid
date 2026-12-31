# RC18 · Pacchetto Wi-Fi di Rescue

## Contenuto

Il pacchetto del client contiene `wpa_supplicant` di Debian Trixie amd64, versione `2:2.10-24`, le sue dipendenze ELF, il caricatore, gli avvisi di licenza e l’elenco delle fonti. I 39 file occupano 17.775.606 byte prima dell’intestazione del contenitore. Il programma e le librerie vengono preparati nella sessione live sotto `/run/kernaid-wifi`. La cartella `doc` contiene gli avvisi dei pacchetti e `pins.json`.

La build importa solo il client. Esclude `wpa_cli`, `wpa_passphrase`, il programma per il punto di accesso, i servizi di sistema e gli script di installazione Debian. Il pacchetto statico non contiene impostazioni di una rete né password. Nel simulatore radio isolato, `lab_ap` aggiunge `hostapd` e il suo avviso di licenza dopo aver controllato il client. Il controllo del manifesto di distribuzione rifiuta questa estensione.

## Riproduzione nel laboratorio

Gli ingressi sono il file [rc18_wifi.lock.json](../tools/rescue-core/rc18_wifi.lock.json), la cache verificata di RC6 e la cache aggiuntiva `D:\ailab\KernAid-RC18-Lab\WiFi`. La build non scarica pacchetti e non esegue script al loro interno. Il lock registra per ciascuno dei 14 pacchetti il percorso sotto il mirror Debian, la versione, la piattaforma, la dimensione e l’impronta. Uno dei 14 serve solo per il simulatore.

Con Python e le dipendenze del costruttore Rescue, dalla cartella `tools/rescue-core` è possibile ripetere il controllo.

```python
from pathlib import Path
import rc18_wifi as wifi
from usb import sha

cache = Path("D:/ailab/TestData/KernAid/Linux/packages")
wifi.verify_index(cache)
files = {}
wifi.add(files, cache)
entries = [[name, len(data), sha(data)] for name, data in sorted(files.items())]
wifi.audit(entries)
print(len(files), sum(map(len, files.values())))
```

`verify_index` controlla la corrispondenza con la copia già verificata di `InRelease` vincolata dal lock RC6, poi controlla l’indice compresso e le singole voci. Il costruttore legge solo pacchetti ordinari con lunghezza e impronta previste. Verifica le librerie necessarie ricorsivamente. L’audit confronta il manifesto ordinato per percorso, che include dimensione e SHA-256 di ciascun file, con l’impronta indipendente `75c8547d1eaee20fa16b6f5d6a4279d6a6748d422ac85db742c920e3ae30ca38`.

## Risultati e limiti

La prova del pacchetto ha respinto 160 varianti non valide. Per ciascun file sono state provate assenza, impronta errata, lunghezza errata e percorso alterato. Seguono riordinamento, duplicazione, secondo inserimento e inclusione degli strumenti di simulazione.

In QEMU senza dischi né rete, il caricatore incluso ha avviato i due programmi per la verifica di versione. Il client ha mostrato il supporto `nl80211`. La prova separata `rc18_air.py` usa due radio simulate in QEMU e il programma di Rescue estratto dal supporto. Con WPA2 e WPA3 Personal la GUI ha ottenuto una concessione DHCP e raggiunto GemRouter e Microsoft Learn. La prova copre anche password respinta, annullamento, nuovo tentativo, disconnessione volontaria e perdita del punto di accesso. Il test di `tests/test_network.py` controlla il cambio di interfaccia e il rifiuto di un rinnovo obsoleto. Restano da verificare la copertura su radio fisiche e le sessioni prolungate.
