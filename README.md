# KernAid

KernAid aiuta il tecnico a diagnosticare un guasto, controllare le prove e verificare l’esito di una riparazione. La stessa chiavetta x64 offre due percorsi.

| Situazione | Come iniziare | Cosa puoi verificare |
| --- | --- | --- |
| Windows si avvia | Apri **KernAid.exe** dal volume USB come utente normale. Per P91 serve .NET Framework 4.8. | Stato dei servizi, rete, Windows Update, driver, salvataggi e scansioni ClamAV. |
| Windows non si avvia | Avvia **Rescue RC8** dalla chiavetta. Premi **F3**, descrivi il problema e seleziona il volume. | File di avvio sulla EFI, installazione NTFS accessibile, blocchi in `hosts` e scansioni in lettura. |

**RC8 B3 e Windows P91 sono versioni di laboratorio.** Usa macchine di prova ripristinabili e una copia indipendente del disco. La versione 1.0 richiede ancora [verifiche su hardware reale](docs/CURRENT_STATUS.md).

[Guida del tecnico](tools/rescue-core/INIZIA-QUI-RC8.html) · [Risultati e impronte SHA-256](docs/RESCUE_AI_RC8.md) · [Indice della documentazione](docs/PROJECT_MAP.md)

## Preparare la chiavetta

1. Scegli l’immagine raw x64 da 1 GiB. La versione **Senza-chiave** permette la diagnosi in Rescue. **Laboratorio-PRIVATO** abilita i piani offline supportati e contiene un profilo GemRouter di test riutilizzabile da chi accede al supporto. Tienila in laboratorio.
2. Confronta lo SHA-256 del file `.img` con quello della stessa edizione nel [verbale RC8 B3](docs/RESCUE_AI_RC8.md). Usa una chiavetta dedicata e verifica con attenzione l’unità selezionata. **La scrittura cancella il contenuto della chiavetta.**
3. Seleziona l’immagine in Rufus, premi **Avvia** e, se compare la scelta, seleziona **Immagine DD**. L’eseguibile Windows è già incluso. Non occorre copiare altre cartelle.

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
