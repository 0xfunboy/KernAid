# KernAid

KernAid aiuta il tecnico a diagnosticare un guasto, controllare le prove e verificare l’esito di una riparazione. La stessa chiavetta x64 offre due percorsi.

| Situazione | Come iniziare | Cosa puoi verificare |
| --- | --- | --- |
| Windows si avvia | Apri **KernAid.exe** dal volume USB come utente normale. Per P91 serve .NET Framework 4.8. | Stato dei servizi, rete, Windows Update, driver, salvataggi e scansioni ClamAV. |
| Windows non si avvia | Avvia **Rescue RC11** dalla chiavetta. Premi **F3**, descrivi il problema e seleziona il volume. | File di avvio sulla EFI, installazione NTFS accessibile, stampa e ricerca, configurazione di rete, WinHTTP, blocchi in `hosts` e scansioni in lettura. |

**RC11 E3 e Windows P91 sono versioni di laboratorio.** Usa macchine di prova ripristinabili e una copia indipendente del disco. La versione 1.0 richiede ancora [verifiche su hardware reale](docs/CURRENT_STATUS.md).

[Guida del tecnico](tools/rescue-core/INIZIA-QUI-RC11.html) · [Risultati e impronte SHA-256](docs/RESCUE_AI_RC11.md) · [Indice della documentazione](docs/PROJECT_MAP.md)

## Preparare la chiavetta

1. Scegli l’immagine raw x64 da 1 GiB. La versione **Senza-chiave** permette la diagnosi in Rescue. **Laboratorio-PRIVATO** abilita i piani offline supportati e contiene un profilo GemRouter di test riutilizzabile da chi accede al supporto. Tienila in laboratorio.
2. Confronta lo SHA-256 del file `.img` con quello della stessa edizione nel [verbale RC11 E3](docs/RESCUE_AI_RC11.md). Usa una chiavetta dedicata e verifica con attenzione l’unità selezionata. **La scrittura cancella il contenuto della chiavetta.**
3. Seleziona l’immagine in Rufus, premi **Avvia** e, se compare la scelta, seleziona **Immagine DD**. L’eseguibile Windows è già incluso. Non occorre copiare altre cartelle.

## Rete e Windows Update dalla chat Linux

Premi **F3**, scrivi **«Non va la rete e Windows Update»** e scegli la partizione NTFS di Windows. La vista congiunta è in sola lettura. Le schede registrate possono riferirsi anche a periferiche scollegate. Per verificare la connessione serve Windows avviato.

Sul disco di laboratorio usa una richiesta per volta, **«Ripara scheda Ethernet di Windows»** oppure **«Ripara proxy WinHTTP di Windows Update»**. Dopo il consulto facoltativo con **G**, scollega la rete per replicare il collaudo. **P** mostra il piano e **S** conferma. Prima di avviare Windows puoi tornare indietro con **U** sullo stesso volume, in ordine inverso.

La scrittura richiede l'edizione privata e una corrispondenza con il profilo di prova. Il caso Ethernet riguarda la scheda sintetica Hyper-V. Il caso WinHTTP riguarda un preciso proxy locale su entrambe le viste del registro. Le altre configurazioni restano in diagnosi. Vedi [casi provati e limiti](docs/RESCUE_AI_RC11.md).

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
