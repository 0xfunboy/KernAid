# Prove di ClamAV per KernAid

Eseguire da PowerShell 7.2 o successivo, come utente standard.
Usare solo una nuova directory di prova in D:\ailab. L'esempio
suppone che la cartella AV36 contenga già `Antivirus`, generata da
`New-ClamBundle.ps1` con le definizioni originali.

```powershell
$lab = 'D:\ailab\TestData\KernAid-0.2.0\Roadmap\AV36'
.\tools\clamav\Test-ClamBundle.ps1 -Lab $lab
```

Lo script compila i sorgenti reali con il compilatore x64 di .NET
Framework in modalità C# 5. Esegue le verifiche di selezione e
interpretazione dei risultati, poi avvia i binari su file sintetici.
Il report `Checks-<id>\Results.json` registra le impronte del codice
e dei campioni prima e dopo la scansione. Deve risultare

- `clean` sul documento di testo benigno
- `incomplete` sull'archivio oltre il limite di ricorsione
- `clean 3 0 0` su tre documenti in una cartella con nomi Unicode
- `cancelled 0 0 0` annullando al primo aggiornamento dei contatori
- `incomplete 3 4 1` dopo aver aggiunto una giunzione circolare, un file
  con attributo offline, un nome riservato, un file oltre 64 MiB e un
  file vuoto
- `unavailable` con firma distaccata modificata
- `unavailable` con eseguibile alterato

I tre numeri sono file analizzati, elementi esclusi o incompleti e file
vuoti. Tutte le prove operano su documenti sintetici. Il controllo della
cartella esercita lo stesso motore usato sulle unità fisse. La verifica
dell'intero volume richiede un sistema sacrificabile separato e va registrata
a parte. Non lanciare la scansione dei dischi del computer dell'operatore.

La prova modifica solo copie di lavoro nel nuovo percorso Checks.
Ogni esecuzione conserva report e materiale di prova. Richiede spazio
per la copia dei componenti e per la directory temporanea locale NTFS.

Per una verifica autorizzata anche in rete aggiungere `-UpdateCheck`.
Il test usa una copia senza bytecode, verifica il blocco offline,
richiama FreshClam e ripete la scansione senza rete. Eseguire questa
variante solo quando necessario per rispettare i limiti del servizio.
L'esito non certifica la capacità di rilevare malware, la scansione di
un intero sistema, le prestazioni su supporti fisici o il funzionamento
con diritti amministrativi. Il processo deve restare non elevato.

## Materiale di accompagnamento

Affiancare ad Antivirus una cartella Sources con
[REDISTRIBUTION.md](REDISTRIBUTION.md), l'archivio ufficiale dei
sorgenti, le due firme distaccate e la chiave pubblica indicati in quel
documento. Per la versione verificata conservare anche queste impronte
SHA-256 e controllare le firme come indicato da Talos.

| File | SHA-256 |
| --- | --- |
| cisco-talos.gpg | `5BFCA75F112F04B89CD992F5F925018E8DFC28E0E7F6E33F6A4C33ED9E29D911` |
| clamav-1.5.5.tar.gz.sig | `78D28AB2A2EA5B1B8FD51DD0EECAA9A6334E88FBC8BC24E43132A0A8884791E2` |
| clamav-1.5.5.win.x64.zip.sig | `C416E8CC1F6587537D49DBC4151446731A02CACFDF5957D9E119B0F00FBC43FA` |
