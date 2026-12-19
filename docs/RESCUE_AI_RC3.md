# KernAid Rescue AI 0.1.0-rc.3

**Private workshop image, 19 December 2026.** The x86-64 image boots into
a graphical dashboard in RAM. The private edition includes the authorized
Gemrouter test credential. Keep both the ISO and the USB stick private.
This build performs diagnosis only. It has no production repair handler.

## Prova su fisso e portatile

1. Controlla lo SHA-256 con il file accanto alla ISO. In Rufus scegli la
   chiavetta di prova, seleziona la ISO e premi **Avvia**. Se compare la
   scelta fra ISO e DD, usa **Scrivi in modalità Immagine DD**. La scrittura
   cancella il contenuto della chiavetta selezionata.
2. Avvia la USB mantenendo le impostazioni del firmware della prova RC2.
   Lascia selezionato **KernAid grafico**. Prova il primo avvio anche senza
   cavo Ethernet. Controlla che la panoramica mostri memoria e dischi.
3. Prova **F2** per i volumi e **F4** per rete e driver. Collega il cavo
   e verifica se compare **DHCP attivo**. Sul portatile tieni a portata
   un mouse USB. La tastiera permette di usare la GUI anche senza mouse.
   **Esc** torna alla panoramica. **R** ripete la scansione.
4. **F3** apre l'assistente. Il riepilogo è visibile prima dell'invio.
   Premi **Esc** per annullare oppure conferma solo se intendi trasmettere
   i dati indicati. Evita dati personali. Il DHCP da solo non garantisce
   che il servizio AI sia raggiungibile. La rete supportata è Ethernet.
5. Con **F10** passa alla console testuale con una nuova scansione.
   Per rientrare nella GUI riavvia dalla USB. Se lo schermo resta nero
   scegli al riavvio la seconda voce **Emergenza - testo senza rete**.
   La terza **Console testuale con rete** riprende il percorso RC2.
   La quarta aggiunge video compatibile e attesa USB. La quinta mostra
   i messaggi di avvio.
6. Per segnalare problemi indica modello, voce scelta, ultima schermata,
   risposta di tastiera e mouse e stato della rete. Oscura eventuali
   dati personali e numeri di serie nelle foto.

## Boot and diagnosis

The [RC2](RESCUE_AI_RC2.md) signed Debian 6.12.117 kernel, separate
driver workers, Ethernet manager and bounded inventory remain in place.
The initial menu selects graphics after four seconds. Only the first
entry requests a framebuffer. The Rust application draws directly to it
with Inter fonts. It uses evdev for input and shares read-only volume
checks, evidence selection and the provider consent flow with the console.
The image includes 160 kernel modules and 39 Ethernet firmware files.

An unusable framebuffer, failed GUI startup or exit returns control to
the text path. PID 1 allows 20 seconds for the first paint after launching
the GUI. This timer excludes firmware, bootloader and kernel startup.
F10 starts a fresh console session. Emergency mode skips network module
loading and DHCP. A stalled kernel or an unsupported video or USB
controller can still prevent interaction. The GUI has no Wi-Fi setup.
NTFS checks are limited. No installed volume is mounted for diagnosis.

## Qualification

The private ISO is 67,108,864 bytes. Its SHA-256 is
`3bce7b913db11517cef2fed0adcc8212b9c983f36d3c51d76a210433f3de343b`.
The keyless ISO has SHA-256
`3509ff0f99f9e93fdf6af9a8085dffde543f60b31f6e918e7945a9cdce4f77a2`.
The kernels match the pinned installer kernel. All common regular files
in the two RAM images match byte for byte. Only the private RAM image
contains the test credential.

All 16 QEMU TCG boots below used the exact private ISO. Fourteen used
USB storage and two used optical media.

| Firmware | GUI then F10 | Emergency text | Networked text | Automatic text without VGA |
|---|---:|---:|---:|---:|
| BIOS | 3 | 1 | 1 | 1 |
| UEFI | 3 | 1 | 1 | 0 |
| UEFI Secure Boot | 2 | 1 | 1 | 1 |

* Eight graphical boots checked framebuffer output, navigation to the
  driver panel, a repaint and a keyboard response after F10. Four used
  a USB tablet to click the panel. QEMU displayed 1024×768 under BIOS
  and 1280×800 under UEFI. The BIOS run without VGA took about 45 seconds
  to reach the console. The Secure Boot run without VGA took 16 seconds.
* Fifteen disposable disk runs recorded positive reads, zero bytes written
  via QMP and an unchanged SHA-256. One run had no disk or network device.
  Coverage included SATA, NVMe, virtio, healthy and damaged ext4 and
  NTFS. One synthetic GPT disk used EFI and reserved partition entries
  followed by two NTFS volumes, resembling the owner's RC2 layout.
* Cases included a missing link, missing lease, two adapters, Ethernet
  link loss and recovery, and USB Ethernet removal and reinsertion.
  QEMU reported USB descriptor warnings on the emulated adapter. Both
  device disappearance and a fresh lease were observed. Seven AI previews
  were cancelled. No live provider request was made for RC3.
* Separate diskless tests suspended the Ethernet insertion worker and
  simulated a stuck disk inventory. The GUI and console both opened the
  driver panel and rejected a second inventory request while busy.
  A manager test covered failover. The Linux library passed 43 Rust
  tests and the Rescue binary passed 17.

Physical desktop, laptop, touchpad, actual network adapters and firmware
remain to be checked. OVMF Secure Boot coverage does not authenticate
the custom RAM image. Verify the ISO digest before flashing.

## Reproduction

Use the [RC1 build prerequisites and private handling instructions](RESCUE_AI_RC1.md).
The default build creates a keyless image. Exercise each boot path with
the locked kernel and QEMU on PATH.

```sh
python3 tools/rescue-core/build.py
python3 -m unittest discover -s tools/rescue-core/tests -v
iso=target/core/KernAid-Rescue-AI-0.1.0-rc.3-amd64.iso
python3 tools/rescue-core/smoke.py --iso "$iso" --media usb --mode all --gui-mouse --usb-keyboard --network dhcp --nic-model e1000e --preview-ai
python3 tools/rescue-core/smoke.py --iso "$iso" --media usb --mode secure --gui --network replug --nic-model usb-net
python3 tools/rescue-core/smoke.py --iso "$iso" --media usb --mode all --network nonet
python3 tools/rescue-core/smoke.py --iso "$iso" --media usb --mode all --network dhcp
python3 tools/rescue-core/smoke.py --iso "$iso" --media usb --mode bios --auto-fallback
```

Supply a matching OVMF directory with `--ovmf-dir` where needed. Use
`--fixture` only with disposable image files. Use `--rc2` when testing
the earlier image whose first entry boots directly to text.
