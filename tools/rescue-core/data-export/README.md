# Esportazione selettiva su immagini sintetiche

Prototipo di laboratorio separato dalla build Rescue. Usa solo dati inventati e immagini archivio USTAR in memoria. L'esecuzione di queste prove lascia invariato il blocco delle riparazioni nell'app quando un tecnico richiede prima una copia.

## Esecuzione isolata

Dalla radice del repository, con Python 3.13 e la sola libreria standard, esegui in PowerShell

```powershell
py -V:Astral/CPython3.13.12 -B tools/rescue-core/data-export/test_fixture_export.py
```

Su Windows il test di rilettura crea una directory temporanea esclusiva in `D:\ailab\KernAid-RC12-Lab\tmp`. Prima controlla che il percorso esista e che non contenga reparse point. Crea i tre archivi sintetici con apertura esclusiva, scarica i buffer, li riapre e verifica i contenuti. La directory viene rimossa a fine prova. Su altri sistemi il test di rilettura da disco risulta saltato. Le altre prove operano sui byte in memoria.

Il caso di riferimento seleziona PDF e foto, include un file di zero byte, conserva i percorsi relativi e scarta sei file fuori ambito. Con questi dati si ottengono 3 file, 133 410 byte logici e 143 360 byte di archivio, compresi intestazioni, manifesto e allineamento. SHA-256 dell'archivio di prova `6ab3ac17253a7e748ea78fa9f4602691de9cd3db4c17d632683e6ae49d110815`.

## Contratto del prototipo

1. `Trial(source, target, categories)` accetta immagini immutabili con identificatori sintetici distinti e una tupla di categorie esplicite tra `pdf`, `foto`, `video`, `documenti`, `audio`, `archivi` e `posta`. Seleziona per estensione soltanto nelle cartelle standard dei profili locali. La destinazione deve essere completamente vuota.
2. `trial.review` riporta file, dimensioni, digest, esclusioni, spazio richiesto, rischi, precondizioni, copia iniziale, verifica e annullamento. I nomi rimangono nel piano locale e nel manifesto dell'archivio sintetico.
3. `trial.apply(trial.review, source, target)` simula la conferma locale dello stesso piano. Consuma un solo tentativo anche in caso di errore. Ricontrolla entrambe le immagini e la capienza. Il candidato resta privato fino alla verifica di tutti i byte selezionati.
4. `verify(plan, image)` rilegge l'archivio e confronta nomi, dimensioni e SHA-256 con il piano. I test confrontano anche i byte originali usando il lettore USTAR della libreria standard. L'esito aggregato include il digest dell'intera immagine.
5. `trial.rollback(current)` restituisce l'immagine iniziale trattenuta in memoria solo se lo stato corrisponde esattamente all'esito verificato. L'immagine sorgente rimane intatta.

Le prove coprono collisioni di nomi e cartelle, collegamenti simbolici e fisici, file speciali, percorsi ostili, destinazioni già occupate, immagine cambiata, contenuto o manifesto alterati, spazio insufficiente a preventivo e durante la scrittura, interruzione, concorrenza sulla stessa conferma e rifiuto del ripristino su uno stato estraneo.

## Limiti

Ogni immagine è limitata a 16 MiB e 2 048 voci, manifesto compreso. Il lettore riconosce soltanto la variante USTAR canonica delle prove. La quota e l'errore di spazio esaurito sono simulati. Lo stato della transazione e i riferimenti di approvazione vivono esclusivamente in memoria. Gli identificativi sintetici non attestano l'identità di supporti fisici.

Il manifesto è in chiaro. I dati dei clienti sono fuori ambito. Mancano ancora un supporto distinto verificato e protetto, una registrazione durevole della transazione, prove di perdita di alimentazione, lettura da NTFS e ripristino effettivo su una seconda destinazione di laboratorio. Il prototipo non espone comandi al modello, non monta volumi e non integra alcun gestore di scrittura in Rescue.
