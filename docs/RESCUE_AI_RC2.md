# KernAid Rescue AI 0.1.0-rc.2

**Private workshop image, 15 December 2026.** This x86-64 console runs in RAM.
The private ISO includes the authorized Gemrouter test credential. Keep the
image and any written USB under the operator's control. Do not share either.
There is no production repair handler in this build.

## Prova su PC

1. Verifica lo SHA-256 della ISO rispetto al file accanto. Scrivi l'immagine
   con Rufus in modalità DD su una chiavetta sacrificabile. La scrittura
   cancella la chiavetta selezionata. Non cambiare le impostazioni del disco
   o di Secure Boot per la prima prova.
2. Avvia **Diagnosi assistita**. Prova anche con il cavo scollegato.
   Quando compare la console, premi **D** e **Invio** per controllare i driver.
   Premi Invio per tornare. La rete si aggiorna automaticamente.
3. Collega il cavo. **DHCP attivo** indica che è stata accettata una
   configurazione IPv4. La raggiungibilità del servizio AI va verificata
   separatamente. **C** e **Invio** rinnovano la rete e provano la prossima
   porta disponibile. Per la diagnosi AI premi Invio, controlla il riepilogo
   e conferma con **S** solo se vuoi inviarlo. Non inserire dati personali.
4. Se l'avvio si ferma, fotografa l'ultima schermata e scegli la seconda
   voce **Emergenza - salta i driver di rete** al riavvio. Questa modalità
   offre i controlli locali senza Ethernet o AI. Per problemi video o USB
   prova la terza voce. La quarta mostra i messaggi del kernel.
5. Con **R** e **Invio** ripeti la scansione dopo aver collegato un disco.
   La scansione azzera i risultati e il sintomo precedente. Per segnalare
   un problema indica il modello del PC, la voce scelta e l'ultima fase
   raggiunta. Oscura numeri di serie, chiavi e dati personali nelle foto.

## Boot changes and boundaries

The old graphical flow waited for the network wizard. RC1 removed that
dependency from the console, but PID 1 still inserted every NIC module
synchronously. Without a physical log the actual failure on the two PCs
remains unknown. RC2 keeps Debian's signed 6.12.117 kernel and boot files.

* Input, storage and network module lists have independent dependency
  closures. Each worker allows four seconds per insertion and stops after
  three outstanding uninterruptible children. PID 1 allows a short settling
  period for storage, never waiting on network completion. The emergency
  menu skips the network list and DHCP manager entirely. Built-in kernel
  networking remains present.
* Only CPU and memory are read from procfs at startup. Firmware observation
  has a one-second budget. A single disk worker protects the menu from a
  stuck inventory, SMART tool or filesystem check. An eight-second scan
  timeout suppresses volume actions. A busy worker cannot accumulate retries.
  The serial channel drops diagnostics if it cannot keep up.
* The image contains 152 kernel modules and 39 Ethernet firmware files for
  Realtek and Broadcom families. The builder checks selected module names,
  dependencies, firmware and locked Debian package hashes. Firmware licensing
  notices are in the RAM image under /usr/share/doc. Presence of files does
  not establish physical support.
* The manager bounds link operations and supervises DHCP clients and hooks.
  It moves past unusable offers and disconnected links. Only a verified
  configuration publishes readiness. One client at a time owns the route
  and resolver. There is no Wi-Fi configurator in this console.
* A kernel-wide deadlock, broken firmware, or a wholly unsupported USB
  controller can still prevent operation. Secure Boot in OVMF does not
  authenticate the entire custom RAM image. Check the image digest.

## Qualification

The private ISO is 67,108,864 bytes. Its SHA-256 is
`0d3203e5a7db70e35d7478b89933fe818cef69247f648376bf0ee1f1b0c0345c`.
The separately built keyless ISO has SHA-256
`3b02a2a487042877861e0be89f4833b87893258185bbdbe811ffa26c98c7a789`.
All common RAM files matched byte for byte.

The following 20 QEMU TCG runs used the exact private ISO. Each required
keyboard input, an updated console marker, opening the driver panel and
returning. All 19 runs with a target required nonzero reads, zero bytes
written in QMP and unchanged SHA-256. One run had no target disk.

| Firmware | USB | Optical | Selected cases |
|---|---:|---:|---|
| BIOS | 6 | 1 | No DHCP, two NICs, emergency menu, USB adapter removal, MBR SATA, 256 MiB |
| UEFI | 4 | 2 | No cable, no NIC or target, emergency menu, USB adapter removal, NVMe |
| UEFI Secure Boot | 6 | 1 | Link loss and renewal, emergency menu, GPT NVMe, SATA, dual NIC |

Eight emulated NIC models were exercised across these runs. They were e1000,
e1000e, igb, rtl8139, virtio-net-pci, vmxnet3, pcnet and usb-net.
QEMU's USB NIC did not propagate a simulated cable disconnect. The USB
regression now removes and reinserts the device and checks that DHCP returns.
Five boots disabled PS/2 to exercise USB keyboard input. Three entered the AI
preview and explicitly declined transmission. No new live provider request
was made. The [RC1 live result](RESCUE_AI_RC1.md) belongs to that earlier ISO.

Separate diskless tests injected a 120-second delay in place of e1000e
insertion. The RC1 control produced no ready marker during a 15-second
observation. RC2 opened and closed the driver panel even with the whole
network driver worker suspended, including its watchdog. Another case
simultaneously blocked lsblk and verified that rescan did not start a second
request. The manager test stalled link setup, carrier, cleanup and renewal.
These tests model stalled processes, not a frozen kernel.

The Rust console and Linux library passed 5 and 43 tests respectively.
The separate graphical Desk source has an eight-second discovery deadline
and immediate access to local checks. The assistant bounds adapter discovery
at five seconds. Desk passed 95 tests and its build checks. The assistant
passed 29 tests in a Linux guest. No graphical ISO was built or booted for
RC2. Physical firmware, controllers, keyboard, video and the reported
desktop and laptop remain to be tested.

## Reproduction

Use the [RC1 build prerequisites and private handling instructions](RESCUE_AI_RC1.md).
The default builder creates a keyless image. With the default local cache
and QEMU on PATH, run the focused tests after building.

```sh
python3 tools/rescue-core/build.py
python3 -m unittest discover -s tools/rescue-core/tests -v
iso=target/core/KernAid-Rescue-AI-0.1.0-rc.2-amd64.iso
python3 tools/rescue-core/smoke.py --iso "$iso" --media usb --mode all --network nonet --nic-model e1000
python3 tools/rescue-core/smoke.py --iso "$iso" --media usb --mode secure --network replug --nic-model e1000e --usb-keyboard --preview-ai
python3 tools/rescue-core/smoke.py --iso "$iso" --media usb --mode bios --network failover --nic-model virtio-net-pci
```

Supply a matching OVMF directory with `--ovmf-dir` where needed. Use
`--fixture` only with disposable local image files. Use `--network replug`
for the USB NIC. The harness requires DHCP requests on the isolated link
in the failover case. Only the separate `--live-ai` mode confirms sending
a synthetic question.
