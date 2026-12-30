# ClamAV 1.5.5 per Windows x64 · Sorgenti e licenze

Questa cartella documenta il pacchetto di prova interno di KernAid.
Il tecnico conserva il supporto. Prima di darne copia a clienti o
distributori, completare i controlli in fondo a questo documento.

## Provenienza

Il [rilascio ufficiale](https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.5)
contiene gli archivi verificati per questo pacchetto. Le impronte SHA-256 sono

- `clamav-1.5.5.tar.gz` (sorgenti inclusi qui)
  `90284644e5568732c15fc4f4312fd0f09ac14c14e5b29fba3909d4da4e281b1e`
- `clamav-1.5.5.win.x64.zip` (archivio di origine dei binari)
  `90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4`

Le firme OpenPGP originali degli archivi sono i file `.sig`. Prima di
importare la chiave pubblica `cisco-talos.gpg` in un portachiavi di
verifica, confrontare l'impronta con la
[documentazione Talos](https://docs.clamav.net/faq/faq-upgrade.html).
Per questa versione è `5BADCA2665EF59DCF8A23D8B707F0DB480836771`.
La firma dello ZIP si verifica sull'archivio originale integro. I
componenti necessari a KernAid sono un sottoinsieme estratto dallo ZIP,
con estensione aggiuntiva `.bin` e contenuto invariato. Il client verifica
le singole impronte prima dell'uso. Non collega le librerie nel proprio
processo. Usa le interfacce a riga di comando dei programmi originali.

## Controlli prima di distribuire copie a terzi

- Conservare `Antivirus/Licenses`, avvisi di copyright, esclusioni di
  garanzia e condizioni originali. ClamAV è pubblicato sotto
  [GNU GPL versione 2](https://spdx.org/licenses/GPL-2.0-only.html).
  Per il supporto fisico verificare che ai binari sia abbinato il
  sorgente completo corrispondente, inclusi moduli interessati e script di
  compilazione e installazione come previsto dalla sezione 3(a), oppure
  applicare un'altra opzione ammessa dalla sezione 3. L'archivio fornito
  qui contiene i sorgenti ufficiali di ClamAV. La completezza per ogni
  dipendenza dello specifico pacchetto Windows resta da accertare.
- Verificare anche le condizioni di ogni componente di terzi e il diritto
  di includerne i binari. Consultare `Antivirus/Licenses/README.md`,
  `COPYING.unrar` per i moduli separati UnRAR a licenza limitata e le
  [condizioni Microsoft dei runtime Visual C++](https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files).
- Il pacchetto di laboratorio include le
  [definizioni firmate di Talos](https://docs.clamav.net/manual/Signatures.html).
  Non è stata confermata l'autorizzazione alla loro ridistribuzione.
  Per i supporti esterni predisporre la cartella Definitions vuota e
  consentire al destinatario di scaricare i dati tramite
  [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html)
  con accesso alla rete e supporto scrivibile.
