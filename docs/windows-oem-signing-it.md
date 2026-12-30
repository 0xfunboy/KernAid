# KernAid Windows · Collaudo OEM e firma

**Solo su un PC sacrificabile del laboratorio.** Le prove in VM non qualificano il cambio del driver sulla periferica reale. Registra il risultato nella [scheda di qualifica](windows-usb-qualification-it.md).

Per cominciare bastano il modello del PC e della periferica, la versione
del driver installato e il percorso locale del pacchetto aggiornato.
I test possono partire da una sola periferica.
La firma del programma KernAid e la firma del driver OEM sono distinte.

## Cosa preparare in laboratorio

- [ ] Un PC Windows x64 con .NET Framework 4.8, alimentazione stabile,
  nessun dato cliente e nessun riavvio pendente. Verificare prima che il
  supporto di recupero si avvii e possa leggere un'immagine completa del PC
  conservata separatamente.
- [ ] Una periferica di riserva, ad esempio una webcam, con driver firmato
  esportabile già installato come `oemN.inf`. Scegliere una sola periferica
  presente con quell'ID hardware. Escludere firmware, dischi e rete in uso.
  Per una verifica preliminare aprire **Gestione dispositivi** → doppio
  clic sulla periferica → **Driver** per annotare fornitore e versione.
  In **Dettagli** scegliere **Nome INF** e [**ID hardware**](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hardware-ids). Se la webcam
  usa il driver generico `usbvideo.inf`, scegliere un'altra periferica,
  per esempio una scheda audio USB con driver del produttore.
- [ ] Una versione più recente per lo stesso ID, dal produttore. Estrarre
  il pacchetto completo con un solo INF e il catalogo originale in una
  cartella dedicata sul disco NTFS locale del PC di prova. Preservare la
  [firma del driver](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-signing).
  In alternativa usare una singola offerta idonea di **Windows Update** con
  licenza già accettata.

## Firma della versione da collaudare

La cartella `D:\ailab\KernAid-0.3.0-P15-Firmata` contiene sei file.
`KernAid.exe` e `KernAid.Maintenance.exe` sono firmati da **BISP&D S.R.L.**
tramite [Microsoft Artifact Signing](https://learn.microsoft.com/en-us/azure/artifact-signing/how-to-signing-integrations)
con marca temporale Microsoft. La copia firmata P15-S1 si avvia in
diagnosi locale, senza la chiave GemRouter di prova. La cartella privata
P15 resta separata.

Nella VM Windows 11 isolata sono state aperte l'applicazione e la finestra
**Manutenzione** dal DVD virtuale. Questa prova di avvio è registrata in
`D:\ailab\Reports\KernAid-Signed-P15-S1.json`. Restano da verificare su
hardware la copia USB, UAC standard e il ciclo completo di intervento.

Per controllare la cartella da PowerShell 7.2 o successivo, usare il profilo
pubblico approvato conservato sulla postazione di firma, separato dai file
da verificare. Dalla radice del progetto eseguire i comandi seguenti.

```powershell
$policy = 'D:\ailab\TestData\KernAid-0.2.0\Roadmap\KernAid-Signing\publisher.json'
$folder = 'D:\ailab\KernAid-0.3.0-P15-Firmata'
& .\apps\portable-windows\verify-package.ps1 -Profile SignedCandidate -Folder $folder -ArtifactSigningProfile $policy
& .\apps\portable-windows\tests\SignedPackageTests.ps1 -Folder $folder -ArtifactSigningProfile $policy
```

- [ ] Copiare l'intera cartella verificata sulla chiavetta. Ripetere
  `verify-package.ps1` con `-Folder` impostato sulla copia USB. In caso
  di errore fermarsi. Tenere `Gemrouter.private` fuori dal pacchetto.
- Per una **nuova build** usare una directory di uscita vuota, Azure CLI
  con sessione autorizzata, SignTool x64 del Windows SDK, .NET 10 e
  `$lib` impostato sul percorso della libreria Microsoft x64
  `Azure.CodeSigning.Dlib.dll`. Usare `.\apps\portable-windows\build.ps1 -MaintenanceCandidate -ArtifactSigningProfile $policy -ArtifactSigningDlib $lib`.
  La build firma prima Manutenzione, ne incorpora l'impronta SHA-256
  nell'applicazione e infine firma quest'ultima. Ripetere le verifiche
  sui nuovi file. La modalità `-PrivateTesting` è incompatibile con la firma.
- La firma locale con `-SigningThumbprint` e la verifica con
  `-ExpectedSigner` rimangono disponibili per certificati approvati
  nello store Windows. Non servono per P15-S1.

## Prova dalla chiavetta

- [ ] Annotare build Windows, modello, ID, versioni, origine e hash dei
  pacchetti. Provare la periferica prima dell'intervento. Avviare
  `KernAid.exe` senza elevazione → **Manutenzione**. Verificare il rifiuto
  UAC, poi riaprire e autorizzare il componente locale.
- [ ] **Pacchetto INF** → percorso completo dell'INF locale → **Prepara e
  verifica**. Controllare [l'esportazione del driver originale](https://learn.microsoft.com/it-it/windows-hardware/drivers/devtest/pnputil-command-syntax),
  destinazione, rischi, prerequisiti e piano di recupero. Solo allora
  scegliere **Approva e applica**.
- [ ] Riavviare manualmente se richiesto. In **Ripristino** usare **Rileggi e
  verifica** se disponibile. Controllare versione, stato PnP e funzionamento
  reale. Scegliere **Ripristina**, confermare e ripetere i controlli sul
  driver originale. Windows può conservare il pacchetto più recente.
- [ ] Registrare separatamente ripristino manuale, automatico dopo errore
  e ripresa dopo interruzione. In caso di conflitto fermarsi, conservare
  `%ProgramFiles%\KernAid Maintenance` e seguire la [guida di recupero](../apps/portable-windows/maintenance/PROVA.txt).
