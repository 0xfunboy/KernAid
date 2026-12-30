# RC17 · Prova GPU e memoria video

## Uso sul banco

1. Avvia la chiavetta con la voce **Diagnostica GPU Intel / AMD**. L'avvio normale resta disponibile se un driver cambia modalità video o il display rimane nero.
2. Lascia inserita la chiavetta. Apri **Hardware** con **F6**, poi premi **G**. Il test parte con **Invio**. Per interromperlo usa **Esc**.
3. Annota l'identificativo PCI, il tipo di GPU, i MiB provati e il conteggio degli errori. Su sistemi ibridi viene provata una sola GPU, con priorità alla discreta compatibile.
4. Se rilevi dati discordanti ripeti una volta a freddo e controlla raffreddamento, alimentazione e driver. Un errore da solo non identifica un componente da sostituire.

| Esito seriale `KERNAID_GPU_TEST state=` | Significato |
| --- | --- |
| `pass` | Una GPU discreta ha completato i quattro confronti sul campione. |
| `partial` | La GPU integrata ha completato i confronti. La VRAM dedicata resta da verificare. |
| `failed` | Dati discordanti o prova non convalidabile. La schermata distingue i due casi. |
| `unsupported` | Mancano dispositivo, strumenti compatibili o memoria. |
| `timeout` o `cancelled` | Prova incompleta. Nessun giudizio sull'integrità della scheda. |

## Cosa viene provato

Il programma Vulkan assegna da 8 a 128 MiB su memoria `DEVICE_LOCAL`, entro un ottavo dell'heap, e usa un secondo buffer coerente per rileggere i dati in blocchi da 4 MiB. Uno shader di calcolo scrive ogni parola da 32 bit. Le quattro passate usano `0xAAAAAAAA`, `0x55555555`, una sequenza calcolata dall'indirizzo e la sequenza inversa. La CPU ricalcola ogni valore separatamente. Ogni trasferimento attende una barriera e una fence. Il limite per la singola attesa è di 5 secondi, l'allarme del processo scatta a 70 secondi e il supervisore interviene a 75 secondi.

La copertura riguarda solo il campione allocato dal driver. Vulkan non certifica la residenza fisica di ogni pagina. Una GPU integrata può usare la RAM di sistema. La prova non copre il resto della memoria, il pannello, tutte le schede di un sistema ibrido o la stabilità sotto carico prolungato. Un blocco del kernel o del dispositivo può richiedere un riavvio anche con il limite di tempo del processo.

## Configurazione e limiti

- Percorsi previsti per Intel `i915` con Mesa ANV e AMD `amdgpu` con Mesa RADV. Servono un nodo DRM di rendering e una coda Vulkan di calcolo. Questa build esclude NVIDIA, Intel `xe`, GPU virtuali e rendering CPU.
- Solo l'opzione di avvio `kernaid.gpu` carica i moduli dedicati, prima dell'apertura del framebuffer. Nessun cambio di driver in una sessione grafica già avviata.
- Gli strumenti GPU occupano 370 400 234 byte in 788 file nella RC17. Il caricatore richiede anche 512 MiB disponibili di margine e verifica in RAM ciascun digest del manifesto incluso nell'initramfs. I firmware sono caricati dal kernel in modo volatile. Nessuna scrittura sui dischi del cliente né aggiornamento persistente del firmware.
- Il processo riceve solo i due percorsi ICD inclusi nel pacchetto, senza parametri liberi. Dopo la creazione del dispositivo rinuncia ai privilegi di root. La GUI considera valido solo il formato `KA_VK_1` completo con esito del processo coerente. Lo stato software di laboratorio non può produrre un successo nella GUI.

## Riproduzione delle prove isolate

Con gli strumenti di build del laboratorio, usa Python e le dipendenze di Rescue. I file Debian e relativi SHA-256 sono in [debian.lock.json](../tools/rescue-core/rc17_gpu/debian.lock.json). I pacchetti provengono dalla cache RC6 e da `D:\ailab\KernAid-RC17-Lab\GPU`. [rc17_gpu_build.py](../tools/rescue-core/rc17_gpu_build.py) verifica Zig e QEMU, compila lo shader con glslang nel kernel di Rescue e rigenera l'eseguibile. [rc17_gpu.py](../tools/rescue-core/rc17_gpu.py) vincola il digest dell'eseguibile, verifica i file Debian, le dipendenze ELF e l'ordine dei moduli. Le licenze Debian sono incluse in `/run/kernaid-gpu/doc` dopo la preparazione. Il copyright del kernel è nel filesystem di base.

```powershell
python -B tools/rescue-core/rc17_gpu_build.py --self-test
```

QEMU TCG usa 1 280 MiB di RAM, senza rete, dischi o accesso alla GPU fisica. Le prove sulla RC17 hanno usato il kernel Debian 6.12.117.

- La build di distribuzione ha rifiutato il dispositivo CPU Lavapipe con codice 20.
- La variante confinata al laboratorio ha verificato quattro passaggi su 1 MiB via Lavapipe con zero difformità e codice 42. Una seconda variante con inversione di un singolo bit in lettura ha contato una difformità e restituito 22. Entrambe emettono `KA_CPU_ONLY`. Nessuna delle varianti né Lavapipe entra nell'immagine.
- Il caricamento dei 18 moduli inclusi, tra cui `i915` e `amdgpu`, è riuscito. Il probe con le librerie Intel e AMD ha restituito 20 sulla VGA standard di QEMU.

I file di supporto dipendono anche dalla revisione della scheda. Il pacchetto ufficiale AMD incluso copre 638 file di firmware AMD. Il modulo dichiara anche 21 nomi assenti in quel pacchetto, alcuni facoltativi. Una scheda che richieda uno di questi file può restare indisponibile. Evita di dedurre la compatibilità dal solo nome del produttore.

### Qualifica fisica ancora necessaria

Verificare il passaggio al driver grafico, la visibilità della GUI e l'uscita dalla prova su una GPU Intel integrata e su una discreta AMD compatibile. Provare anche Esc durante l'esecuzione e il successivo avvio normale. Per ogni macchina raccogliere modello, identificativo PCI, modalità di avvio e fotografia dell'esito. Le prove QEMU convalidano il percorso software e il rifiuto del dispositivo non idoneo. La copertura di schede e VRAM reali resta aperta.
