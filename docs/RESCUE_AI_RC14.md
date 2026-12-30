# KernAid Rescue RC14 H1 e Windows P95

30 dicembre 2026 · x64 · collaudo di laboratorio

La chiavetta avvia Rescue e contiene l’eseguibile Windows portatile con ClamAV. La firma BISP&D S.R.L. e la marca temporale dei due launcher sono valide. La rilettura delle catene FAT ha confermato la corrispondenza con i launcher firmati. Le immagini da 1 GiB sono distinte.

| File | SHA-256 |
| --- | --- |
| KernAid-USB-PRIVATE-RC14-P95-x64.img | `9e40234ba5bef8239e951b202b03e9440588ad594c778c1090f939fff544a09a` |
| KernAid-USB-RC14-P95-x64.img | `44a8b28623e14264440eae2e1ce57f0b77c21456d20c05ccc87e4705856b5b00` |
| KernAid.exe privato 0.3.0.95 | `076f29f4288a0c4dd6d89b7e2a2f18f01ed23455bf886aa14e0fd07ad56f10cb` |
| KernAid.exe senza chiave 0.3.0.95 | `77d07d3e1f3a45905b7fd0aaec5d6f9f39a4385127e18a89e0a02bc3928a4d63` |

La variante privata contiene il profilo GemRouter di prova. Chiunque abbia la chiavetta può riutilizzarlo. Custodirla in laboratorio. La versione senza chiave permette la diagnosi in Rescue. La rilettura di entrambe le immagini ha verificato firmware di avvio, layout, agent, bundle ClamAV, definizioni, dipendenze NTFS e separazione delle operazioni di scrittura.

## Riparazione da Windows avviato

Dalla chiavetta apri **KernAid.exe** e scrivi **«Ripara Windows con DISM e SFC»**. Per controllare senza intervenire chiedi una verifica. Scegli il piano nativo solo se Windows si avvia e il disco è stabile. La destinazione del backup richiede un disco esterno dedicato diverso dalla chiavetta e dal disco di sistema. Prepara la chiave BitLocker fuori dal PC. Verifica prima di iniziare che WinRE offra il recupero da immagine.

Il piano distingue verifica, danno confermato ed esito incerto. Se ci sono danni, prepara una copia di Windows e dei volumi critici con Backup di Windows e VSS. Controlla versione, inventario e contenuto dei VHDX prima di consentire la manutenzione. Ripete la diagnosi prima di ogni intervento. Il modello non sceglie unità, eseguibili o parametri. L'approvazione è legata al piano locale. Un programma che si interrompe durante la scrittura lascia un intervento da esaminare, senza ritentarlo automaticamente.

Per DISM è possibile usare i componenti locali o un DVD o una ISO montata con una sorgente WIM corrispondente. Windows Update resta escluso dalla riparazione. Se richiesto, riavvia a mano, sblocca il disco e riapri Integrità con lo stesso account. In caso di errore conserva la copia. Il ritorno all'immagine da WinRE richiede la selezione del tecnico e può sovrascrivere cambiamenti successivi. La verifica della copia non garantisce un ripristino avviabile.

## Prove Windows

Il banco parte dal checkpoint 06 di Windows 11 Enterprise Evaluation x64 italiano, build 26300.9457. Mancano una risorsa di Mappa caratteri in System32 e una di Pulizia disco in WinSxS. Le prove sono circoscritte alla VM di laboratorio senza scheda di rete collegata. L'esecuzione usa il componente di manutenzione firmato della P95 privata attraverso il runner dedicato. Il runner verifica il piano e richiama lo stesso motore usato dal pulsante di approvazione. La prova non include l'intero percorso grafico da una chiavetta fisica.

Sul banco Hyper-V il disco aggiuntivo da 126 GiB viene esposto come SAS. L'identificazione ammette la coppia di dischi virtuali Microsoft verificata nel guest, mantenendo distinte le identità del disco di Windows e della destinazione. Il volume di backup è NTFS, BitLocker attivo, con la chiave di recupero custodita separatamente. I dischi virtuali risiedono sullo stesso supporto fisico. Questa configurazione serve a provare il programma e non protegge da un guasto del disco fisico.

Il primo controllo in laboratorio cercava il parametro `G:` nel piano. Il programma lega il backup all'identificativo stabile del volume. La prova è stata corretta per risolverlo attraverso Windows e per confrontare l'intera operazione prima dell'approvazione. La prima esecuzione non ha prodotto scritture di riparazione.

La seconda ha selezionato l'indice 1 del DVD EnterpriseEval it-IT e ha scritto tre VHDX su G. Il catalogo riporta la versione `12/30/2026-13:08`. L'immagine del volume di sistema occupa 16.359.882.752 byte. Entrambi gli strumenti hanno rilevato un danno prima della riparazione. I due comandi sono terminati con codice 0 e le successive verifiche hanno indicato stato sano. KernAid ha emesso la ricevuta 89505, in attesa di riavvio. Le due risorse confrontate con le rispettive copie sane hanno le seguenti impronte.

| File ripristinato | SHA-256 |
| --- | --- |
| `charmap.exe.mui` in System32 | `38e0ce94344094b1c6608e41148acd5f4cb54c7572896527ea5fc79f3145bc55` |
| `cleanmgr.exe.mui` in WinSxS | `2086678b2db1ef601eb1b2e0bb409ce10247b2314780ae6bbdb352ab0786cc6b` |

Dopo lo spegnimento regolare, Windows è ripartito con una nuova sessione di avvio e le stesse due impronte corrette. Il banco ha sbloccato BitLocker con la password di recupero custodita separatamente. La P95 ha verificato l'immagine associata, ha ripetuto i controlli DISM e SFC e ha registrato `Verified` con ricevuta **89506**. Entrambi i controlli hanno restituito stato sano e codice 0.

## Recupero e ritorno allo stato guasto

Nel guest il banco ha montato in sola lettura il VHDX di Windows creato prima delle riparazioni. La copia contiene i due guasti originari. Le due risorse integre di riferimento, recuperate in una cartella nuova, coincidono con le impronte della tabella. Lo SHA-256 del VHDX è rimasto `427be4c6c6e8477e94d5aa34e38a7e530b2fdec76514eabf5d92e5cf70a31f27` prima e dopo l'estrazione. Il banco ha usato gli strumenti di Windows per questa prova. Il recupero dei due file non è un pulsante dell'app.

Il motore ha respinto il disco di Windows come destinazione, una seconda copia sul disco già usato con spazio residuo insufficiente e la ripresa della pratica già verificata. L'ambiente di ripristino Windows risultava abilitato.

Il checkpoint 08 conserva Windows riparato. Tornando al checkpoint 06 e avviando Windows sono ricomparsi entrambi i guasti, con le risorse di riferimento ancora integre. Per questo singolo avvio la VM ha usato 3 GiB di RAM. Il banco è poi tornato al checkpoint 05, spento e con 8 GiB. La prova dimostra l'annullamento tramite Hyper-V. **Il ripristino integrale dell'immagine con WinRE e il successivo avvio su un altro disco restano da qualificare.**

## Prove Rescue

Clippy è passato per entrambe le configurazioni. In QEMU hanno superato le prove 143 test dell'edizione standard e 156 della configurazione privata. La prova UEFI della chat sull'immagine privata ha consultato GemRouter e Microsoft Learn. L'assistente ha ottenuto tre misure locali su driver, carico e TCP e due riferimenti dopo una correzione della risposta. Il monitor ha registrato zero byte scritti sul supporto.

Sull'installazione Windows con i due guasti, la domanda «ripara i file di sistema con sfc e dism» ha aperto il selettore NTFS in Rescue. Sono stati letti tre componenti su quattro e i registri CBS e DISM. Il consulto GemRouter ha raccolto misure su avvio, driver, rete e carico. La schermata locale e quella successiva al consulto mostrano il percorso verso P95. La prova non ha chiamato SFC o DISM da Linux. QEMU ha registrato zero byte scritti sia sull'USB sia sul disco. L'impronta SHA-256 del VHDX prima e dopo è identica.

## Prove da completare

- Verificare su PC fisici x64 il percorso dalla chat, l'elevazione, il funzionamento da USB e il ripristino su un disco dedicato. Iniziare su macchine di prova con copia indipendente. Fermarsi davanti a volumi inattesi o problemi hardware.
- Verificare altre build, Windows 10, dispositivi OEM, casi senza sorgente locale, riavvio richiesto a metà del piano, copia interrotta e recupero dopo perdita di alimentazione.
- L'avvio Linux offre il controllo offline dei componenti e dei registri. La riparazione nativa con SFC e DISM richiede Windows in esecuzione. La chiavetta non include un WinRE Microsoft.
- Prima della produzione servono prove su supporti fisici, la verifica delle condizioni di ridistribuzione e credenziali operative distinte dal profilo privato di test.

## Riproduzione

Le istruzioni per la prova vincolata al banco sono nel README di `tools/windows-lab/rc12-integrity`. Il master si crea con `tools/rescue-core/rc14.py`. Verificare le immagini con `rc14_media.py` usando le due impronte indipendenti della tabella. Per ripetere la prova della chat su un nuovo overlay usare `rc14_review.py --build H1 --attempt 2 --sha256` seguito dall'impronta privata. La guida offline per il tecnico è `INIZIA-QUI.html` nella cartella della distribuzione. Per la diagnosi sul disco Windows della prova, con la VM spenta e il disco autonomo scollegato, usare `rc14_integrity.py` con gli stessi parametri e il blocco esclusivo del laboratorio.
