# Prove di riparazione Windows dalla chat Linux

**1–2 gennaio 2027 · Windows 11 Enterprise Evaluation x64 build 26300 · banco virtuale privato**

Il laboratorio ha una nuova installazione. L’accesso PowerShell Direct usa il profilo protetto di questa installazione e non richiede l’apertura del desktop. La macchina di prova è KernAid-LAB. Il banco si chiama RC24 nei comandi di prova. La chiavetta pubblicata per il collaudo resta RC23 R2 con il client Windows P97.

## Condizioni di partenza

Il banco ha verificato la configurazione iniziale, salvato due backup protetti in Windows, introdotto i quattro guasti e riletto lo stato. I servizi erano quelli reali di Windows. Le misure di rete sono della scheda virtuale Hyper-V.

| Componente | Prima del guasto | Con guasto |
|---|---|---|
| Spooler | Automatico, avviato | Disabilitato, fermo |
| Windows Search | Automatico ritardato, avviato | Disabilitato, fermo |
| Ethernet | Scheda abilitata, codice 0 | Disabilitata, codice 22 |
| WinHTTP | Diretto | Proxy locale senza servizio in ascolto |

La richiesta in chat era «Ripara la stampa, la ricerca di Windows, la rete e Windows Update». Il banco ha selezionato il volume, richiesto il piano e consultato GemRouter. Le prove usano il collegamento Wi-Fi virtuale per il consulto, poi tolgono la rete. Le operazioni usano esclusivamente i gestori privati per Windows offline.

## RC23 R2

La sequenza ha incluso riparazione con consulto su WPA2, rollback senza rete e seconda riparazione con consulto su WPA3. Il controllo indipendente ha confermato il ripristino dei byte iniziali dei registri coinvolti e l’assenza di operazioni in sospeso. I test su due avvii di Windows sono descritti nello [stato del progetto](CURRENT_STATUS.md). Il disco di questa prova è diverso da quello della precedente serie di interruzioni.

Nella R2 il consulto poteva usare informazioni sulla sessione Linux mentre il piano locale riguardava Windows. Il test dimostra l’esecuzione locale. Non dimostra che l’AI avesse esaminato puntualmente i quattro guasti.

## RC23 R7 di sviluppo

La copia di prova parte dal rollback della R2. Le revisioni intermedie hanno evidenziato dubbi del modello sulle configurazioni intenzionali e risposte strutturate non valide. La R7 separa le misure locali, le dichiarazioni del tecnico e l’eventuale revisione assistita. La risposta strutturata è limitata a una valutazione per componente. Un campo mancante, doppio o estraneo impedisce di utilizzare il parere.

Il secondo consulto ha richiesto il riesame. Il banco, nel ruolo di tecnico, ha confrontato le sei ricevute di Windows con i guasti che aveva introdotto. Ha aperto l’esame manuale con **M** e confermato una sola volta il piano riletto con **S**. La decisione è attribuita al tecnico. Il percorso automatico si era fermato.

La rilettura indipendente ha verificato i quattro passaggi in ordine, con un byte cambiato per ciascun servizio, un byte per la scheda e 39 byte su quattro settori per WinHTTP. Le scritture complessive includono il registro di ripristino. Le immagini intermedie sono state rimosse e la ricostruzione delle prove dai verbali è stata ricontrollata.

### Risultati R7 dopo due avvii di Windows

Hyper-V ha avviato due volte la copia riparata da R7. Il controllo ha confrontato gli orari di avvio e le ricevute di Windows con i rilievi precedenti al guasto. Ha verificato entrambi i backup del guest a ogni avvio.

| Prova | Primo avvio | Secondo avvio |
|---|---|---|
| Stampa | Spooler avviato, PDF di una pagina con grafica verificata, coda vuota | Nuovo PDF con impronta diversa, grafica verificata, coda vuota |
| Ricerca | Avvio automatico ritardato e documento trovato nell’indice | Avvio automatico ritardato e documento ritrovato |
| Ethernet e WinHTTP | Codice 0 e connessione diretta | Codice 0 e connessione diretta |
| Windows Update | Ricerca sospesa prima di interrogare il catalogo per manutenzione in sospeso | 5 aggiornamenti software in 48,606 secondi, zero avvisi |

La seconda finestra di rete è durata 52,704 secondi. Il controllo ha verificato la disconnessione in entrambi i tentativi. La prova finale ha riletto le ricevute offline, online e dopo la disconnessione, verificando il legame con la stessa riparazione R7. Il file `Update-d56ecaa48dee4a4785ad4f7a1806b5b3-Result.json` in `Banco\Trials\Review\Prove` ha SHA-256 `5014bcce28f9426bf6466ecd5c43dae4f38e9118ef34ed517dca7ad75be2c63b`.

La prova riguarda la stampa PDF e la ricerca di aggiornamenti. L’installazione degli aggiornamenti, la stampa su carta, le schede fisiche e le interruzioni durante il backup restano da qualificare. Il rollback completo riguarda la R2. La R7 è stata verificata sul percorso assistito, senza tagli di alimentazione.

Al termine abbiamo arrestato Windows, ricollegato il disco di lavoro del banco verificandone l’impronta e rimosso la copia temporanea R7. Restano le ricevute, l’immagine di sviluppo, il disco di lavoro e la copia pulita in sola lettura.

## Impronte SHA-256 prima del primo avvio Windows

| Oggetto | Impronta |
|---|---|
| Immagine privata RC23 R2 | `51836d24b93070e0a7f3310588ba894663383eb97cefd8df1cd8760e0ea03740` |
| Serie R2 del banco RC24 | `b717c173477c90115a4f7b18a8dcbdc14ecc8cf9e9c82c8b422e0fee612c8392` |
| Copia al termine del rollback R2 | `bbf0db4b57b74b175150ad6ce25f5a7dd0e8529fbea969dd7874a4aa2fed32b5` |
| Immagine privata RC23 R7 | `959d83e9580ba6b1d7470b8d4fe72042571496c973773781a6558b16a436b394` |
| Verbale after-r7.json | `9ce453118fca715adec6a9f2eec2f5395bc8f95d09bd32134ce3d74eb207bff6` |
| Copia riparata da R7 | `535d4aad8fa9e7705a92cf5e754e1360d6c8024a0d94ad253411807116b1b771` |

L’avvio Windows cambia l’impronta del disco. Usare il [protocollo del banco](../tools/windows-lab/rc21-checks/README.md) per collegare le prove offline ai test funzionali successivi. La firma BISP&D del launcher Windows non firma l’immagine USB. Il profilo di test e i gestori sperimentali impediscono di distribuire questa immagine come 1.0.
