# Windows P91 sulla chiavetta Rescue RC10

Apri `KernAid.exe` dal volume visibile in Windows come utente standard.
La [guida RC10](../tools/rescue-core/INIZIA-QUI-RC10.html) descrive i due percorsi.
Se avvii il PC dalla chiavetta, si apre Rescue Linux. Il programma P91 richiede
una sessione Windows x64 con .NET Framework 4.8.

## Componenti

- Il launcher `0.3.0.91`, l’interfaccia e il componente di manutenzione hanno firme separate per BISP&D S.R.L. e marche temporali verificate. L’intera immagine non ha una firma Authenticode.
- L’edizione **Laboratorio-PRIVATO** contiene il profilo GemRouter di test. Chi controlla il supporto o la macchina può riutilizzarlo. Conserva questa edizione in laboratorio. L’edizione **Senza-chiave** richiede un profilo autorizzato per il consulto remoto.
- Il programma iniziale resta senza elevazione. Controlla la risorsa incorporata, convalida i singoli file e mantiene aperti i componenti dell'applicazione. Al processo della GUI può trasmettere il profilo tramite ingresso standard ereditato. Un archivio privato rimane leggibile da chi possiede il file. Non viene estratto un file di credenziali accanto alla GUI.
- Su supporto USB riconosciuto e scrivibile viene preparata una cartella nascosta identificata dall'archivio. I componenti originali vengono ricontrollati a ogni riutilizzo. I dati modificabili, come le preferenze e gli aggiornamenti delle firme, sono verificati dai rispettivi lettori. Su disco interno o senza cache utilizzabile in scrittura, il programma può usare una cartella privata temporanea su NTFS. Le preferenze si salvano solo su USB riconosciuta. La pulizia rimuove solo gli oggetti temporanei originali verificabili. File aggiunti, modificati o rimasti dopo un'interruzione possono richiedere verifica.
- ClamAV è incluso nell’app. Consulta la [guida alla scansione Windows](windows-clamav.md) per i criteri di quarantena e il recupero dei file.

## Costruzione e verifiche

1. Preparare una nuova cartella P91 protetta con la coppia firmata, gli input privati autorizzati, i componenti ClamAV e i sorgenti già verificati. `tools/portable-single/Build-Single.ps1` invoca la validazione della distribuzione ZIP, senza accettare archivi arbitrari da firmare. Richiede Folder, ArtifactSigningProfile e ArtifactSigningDlib. Solo la prova privata usa PrivateTesting. Conservare materiale di firma, profilo privato e prodotti fuori dal repository.
2. `tools/portable-single/Verify-Single.ps1` confronta l'unica risorsa gestita con l'archivio di riferimento, controlla il profilo di firma e le risorse grafiche senza eseguire il programma. `tools/portable-single/tests/Verify-Storage.ps1` usa solo file di prova nel laboratorio.
3. [rc10.py](../tools/rescue-core/rc10.py) prepara il supporto combinato. Per le verifiche di laboratorio consulta il [protocollo Hyper-V](../tools/windows-lab/README.md). Il [verbale RC10 D3](RESCUE_AI_RC10.md) riporta i digest delle due immagini e i risultati del controllo dell’eseguibile dalla catena FAT.

## Esiti delle prove sul programma P91

- 309 controlli locali dell'app, quattro gruppi di prove sull'estrazione, venti controlli del formato USB e otto gruppi in Hyper-V. La prova online ha usato il componente P91 firmato e tre casi sintetici con GemRouter. Non equivale alla risoluzione di tre guasti reali.
- In Windows 11, avvio di ciascun EXE dal VHD con la rete scollegata. Confermati lo stato del profilo privato e la richiesta di configurazione nell'edizione senza chiave. ClamAV 1.5.5 ha controllato un file di testo noto in nove secondi con le firme daily 28225. Questa prova non misura la capacità di rilevamento o di quarantena.
- La VM espone un disco SCSI virtuale. Per collaudare un supporto USB reale su fisso e portatile usa la [scheda di qualifica](windows-usb-qualification-it.md).
