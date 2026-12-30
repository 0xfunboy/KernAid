# Windows maintenance for KernAid P95

**Use disposable Windows x64 systems.** The signed maintenance executable
ships inside the [P95 launcher](../README.md).
See the [operator guide](PROVA.txt) for preparation and recovery, the
[lab protocol](../../../tools/windows-lab/README.md#interruzione-e-ripristino)
for interruption tests and the [qualification record](../../../docs/CURRENT_STATUS.md)
for release limits. The service tests do not qualify physical OEM driver updates.

## Windows integrity

### Portable repair on running Windows

Open **Manutenzione → Integrità** from the USB app. A request in chat can
also open the review for **SFC**, **DISM** or **DISM e poi SFC**. Each
review requires the technician to select the backup disk, read the
measured plan and approve it locally. The Full Auto service pipe accepts
none of these scopes. A launch argument can select a view only.

1. Prepare an independent test image and check that Windows recovery
   media offers **Ripristino immagine del sistema**. Keep the PC on mains
   power. Leave 8 GiB free on the Windows volume. Finish pending Windows
   updates and restarts first.
2. Attach a separate blank fixed USB disk with GPT, a dedicated NTFS
   volume and BitLocker enabled and unlocked. Keep its recovery password
   separately. The available space must cover the entire system disk
   capacity plus the larger of 10% or 8 GiB. Keep the KernAid USB drive
   separate. An isolated Hyper-V test can use a dedicated second virtual
   SCSI disk with volume label `KERNAIDIMAGE`. Both virtual disks may
   depend on the same host storage.
3. Enter the backup volume letter. For DISM, optionally supply the letter
   of a trusted Windows DVD or mounted installation ISO. KernAid requires
   an unspanned `sources\install.wim` on UDF and exactly one matching
   Windows x64 client index by edition, language, build and revision.
   Verify the media origin and the WIM SHA-256 shown in the plan.
   Without a DVD, DISM uses local resources. Both cases use
   `/LimitAccess /NoRestart`.
4. Choose **Controlla e prepara il piano**. DISM runs `/ScanHealth` and
   SFC runs `/verifyonly` for the requested scopes. An inconclusive,
   unsupported or clean initial result cannot start a repair.
   **Approvo il backup e la riparazione** authorizes the reviewed plan
   once, within ten minutes. A fresh Windows image must pass catalog,
   volume, receipt and VHDX checks before servicing. Reusing an old
   image for another job is forbidden.
5. The broker repeats each probe before the corresponding write. Only
   damage seen both during review and at execution permits
   `DISM /RestoreHealth` or `SFC /scannow`. The combined plan shares one
   verified image and checks DISM before proceeding to SFC. A new fault
   outside the reviewed findings stops work. If DISM has already resolved
   the SFC finding, the broker skips the redundant write.
6. Follow the result in the maintenance window. For **Riavvio richiesto**,
   restart from the Windows Start menu, unlock the same backup disk and
   reopen **Manutenzione → Integrità** with the same account. Under
   **Riprendi o ripristina** enter its current letter. KernAid revalidates
   the image and repeats the requested probes after a changed boot
   identity. Check the original symptom even after a verified result.

### Interruption and rollback

The administrator process holds the operation lock across review and
execution. It stores a restricted local ledger under
`KernAid Maintenance\IntegrityRepairs` in Program Files. Each published
record uses protected ACLs, machine DPAPI and a hash of the previous
boundary. The image receipt separately requires the original user.
The broker records the image identity, exact reviewed plan and pending
step before running a servicing command. Neither a timeout nor a
power loss permits a replay. Retain the image and any incomplete records.
Windows can continue servicing after a timeout. Wait for it to finish
before powering down.

If the result is uncertain or the readback fails, reopen **Riprendi o
ripristina** to verify the original image and read the recovery details.
Save newer data separately. Start Windows recovery media and use
**Risoluzione dei problemi → Opzioni avanzate → Ripristino immagine del
sistema** where available. Unlock the backup and match the original PC,
image version and destination disk. Stop on any mismatch. Full image
restore can overwrite newer changes. Only the technician may initiate
it in Windows recovery. KernAid never rewrites an entire disk
automatically. A restored system can predate the final local image
receipt. Verify boot, data and applications separately.

Manual view selectors are `--review-integrity-backup`,
`--review-integrity-dism`, `--review-integrity-sfc` and
`--review-integrity-both`. A pending ledger takes precedence over a new
request. Status codes use bases 89300 for SFC, 89400 for DISM and 89500 for
both, plus 1 for a clean probe, 2 for refusal, 3 for uncertainty, 4 for
recovery required, 5 for restart pending or 6 for verified after restart.
An exit code grants no authority. See the [image guide](../../../docs/windows-integrity-images.md)
and [qualification record](../../../docs/CURRENT_STATUS.md) for test limits.

### Separate P94 lab controller

The previous controlled build uses `KERNAID_INTEGRITY_PRIVATE` with
a separately signed pair. Both executables pin the public key for
the lab controller. The P95 portable image workflow runs independently.

The [P94 controller](../../../tools/windows-lab/rc12-integrity/README.md)
requires the dedicated offline KernAid-LAB guest, a measured full parent
VHDX, evidence of successful boot and checkpoint recovery, a powered-off
checkpoint and a direct differencing disk. It checks the signed pair
against the protected release reference and holds both files open.
The host runs the actual unelevated app in a controlled session.
The app submits one request through `Prompt`, `Submit` and `Begin`. The
controller uses an authenticated PowerShell Direct session to load the
matching signed maintenance assembly in the guest. The guest verifies the
transfer digest, VM identity, Windows build, volume and network isolation.
The provider profile stays on the host. A model cannot supply an operation,
arguments, target, source or approval.

| Scope | Read-only probe | Eligible servicing operation |
|---|---|---|
| Protected files | SFC `/verifyonly` | SFC `/scannow` using local Windows resources |
| Component store | DISM `/Online /Cleanup-Image /ScanHealth` | DISM `/Online /Cleanup-Image /RestoreHealth` with a pinned WIM, `/LimitAccess` and `/NoRestart` |

Both operations target the running Windows 11 Enterprise Evaluation x64
guest. DISM accepts only the matching Italian 26300.9457 installation
image at index 1. The controller checks the ISO digest and the broker
checks the WIM on the guest DVD. The guest remains disconnected.
This path cannot service an offline Windows volume from Linux.

The controller binds the one-use signed plan to the request, live session,
case, checkpoint, backup evidence, operation, binaries and measured finding.
The broker rechecks under the exclusive lock. Only confirmed repairable
damage permits a write. It seals the plan and pending record with restricted
ACLs and current-user DPAPI before servicing. Windows controls any
replacement of protected files. The recovery unit is the entire VM branch.

After `AwaitingColdBoot` or `RestartRequired`, boot the guest again and use
`Resume` for the same case. The broker requires a changed boot identity
and matching records before repeating the probe. `Verified` refers only
to that probe. With `Interrupted`, `RecoveryRequired`, missing evidence
or an ambiguous state, preserve the branch and stop further servicing.
Let any running Windows operation finish before shutting down.

The [rollback procedure](../../../tools/windows-lab/rc12-integrity/README.md)
requires the VM to be off and all affected cases to be accounted for.
The normal path preserves the differencing disk and verifies its hash and
chain before restoring the original checkpoint. For a verified rollback
trial, `-RetainSnapshot` can preserve the branch in a second local checkpoint.
Both states then depend on the same storage and parent. Keep an independent
backup. `RestoredOffline` still requires a boot and functional verification.

## Approval and execution

KernAid.exe runs unelevated. The operator can open Manutenzione from the
sidebar or after a relevant diagnostic result. The launcher checks its
embedded SHA-256 reference against the sibling executable before requesting
UAC. The reference links two build artifacts. Authenticating the publisher
of both executables still requires a trusted distribution and code signing.

KernAid.Maintenance.exe has its own entry point with no chat, provider or
shell adapter. With no arguments it opens local history. A pending
transaction or interrupted journal blocks new work. No model response is
an approval.

The Full Auto entry accepts a local rendezvous identifier and a process ID.
No plan, operation, command, credential or arbitrary target can be passed
on the command line. The GUI checks the embedded broker hash and the PID
of its own elevated child. The broker checks the local pipe server PID,
process lifetime, session, sibling paths and the two locked executables.
It calls WinVerifyTrust with cache-only URL retrieval and compares the
verified leaf certificates. Authorization fails closed on a mismatch.
UAC remains under Windows control. The broker never reads USB preferences.

One scope byte selects one of six service checks or two connectivity
checks. The broker validates fresh evidence and creates the exact plan.
The GUI can return one matching scope and plan digest during the active
request. Full Auto uses that binding instead of a separate confirmation
window. The same lock, journal, recheck, verified backup and transaction
engine handle the write. Before applying, an authorization failure returns
79005 for an untrusted connection or the operation base plus 5 for a
failed exchange. Drivers, system images, undo, deletion, history and
arbitrary commands cannot be selected through this channel.

Manual launches can also use one fixed view selector.

* `--review-resume-search` inspects only a cleanly stopped WSearch. The
  automatic path requires an explicit restart request and fresh service and
  storage observations. The signed administrative program does its own SCM
  checks, including the dedicated process profile, dependency state, exit
  code 0 and absence of an active dependent. A separate local confirmation
  and sealed plan are required. The receipt range is 84000 plus the result
  code. A stop restores service availability state only. It cannot rewind
  indexing work. The chat tests the local index with a read-only query
  after starting Search. A known file still needs a functional check.
* `--review-resume-audio` and `--review-resume-spooler` handle an explicit
  request to resume a cleanly stopped automatic Audiosrv or Spooler.
  Their receipts use bases 85000 and 86000. Each review binds its own
  target, clean prior state and origin. They share the plan and journal
  checks described above. An interrupted start without an attributable
  process remains unverified even if a technician archives it.
* `--review-audio`, `--review-scanner` and `--review-search` inspect
  Audiosrv, StiSvc and WSearch respectively. Only the matching service is
  available in that window. Eligible services display the full plan in
  memory. Cancellation leaves no ready plan. After one local approval the
  component rechecks the service and history, seals the reviewed plan
  and verifies the backup before applying through the transaction engine.
  The consent deadline includes the time spent sealing the plan.
* `--review-driver-cache` opens cached offers. `--review-driver-online`
  requires local permission to search Windows Update. In both cases the
  operator selects the device and authorizes preparation, then reviews
  and approves the exact installation plan.

Local approval binds the plan digest, journal head and direction. It
expires in two minutes and is consumed once. Plans expire for application
after 15 minutes. History and rollback remain available from the general
console.

Guided service receipts use a dedicated exit-code range per view
(81000 through 86000 in steps of 1000, plus the action status). The component rereads
the signed-off plan and journal before reporting an action. The parent
rejects unrelated ranges and generic codes as proof of the requested
service operation. An exit code carries no permission. A verified start
still requires a functional check of the original symptom.

### windows.service.start.v1

For general repair, Service Control Manager must report a known failure on an automatic service
in its own process. Profiles cover Audiosrv, StiSvc and WSearch. The service
configuration, expected binaries, account, dependencies and current status
must match. Shared hosts, manual or disabled services, deliberate stops and
active dependents are ineligible. Some Windows installations will have no
eligible services.

The sealed record preserves the stopped state, failure evidence and
configuration fingerprint. A successful start captures the service process
identity including creation time. Recovery requests an ordinary stop only
for that same instance if still eligible. It cannot undo work already done
by the service or recreate a historical failure code. No startup setting is
changed. The external service manager can change state between observations.

The explicit print review covers one local Microsoft Print to PDF queue
with PORTPROMPT, winprint and the expected Windows x64 providers, monitors
and print processor. It requires the standard spoolsv.exe service under
LocalSystem with RPCSS and HTTP running. The spooler must have its own
process. Only this profile accepts the optional interactive-service bit.
The [default spool folder](https://learn.microsoft.com/en-us/troubleshoot/windows-server/printing/troubleshoot-printing-scenarios)
must be empty without redirections or a custom printer path. The probe
never calls print APIs while the service is stopped. While running it
requires one local [PRINTER_INFO_2](https://learn.microsoft.com/en-us/windows/win32/printdocs/printer-info-2)
with zero jobs from [EnumPrintersW](https://learn.microsoft.com/en-us/windows/win32/printdocs/enumprinters)
within four seconds, including immediately before an ordinary rollback.
The backup binds the prior state to a fingerprint of that profile. No
jobs or files are read, cleared or restored. Windows can still accept
new jobs between observations, so close submitting apps before the test.
This operation verifies the service and queue state. Test printing
separately after the trial. Other queues require manual investigation.

An unacknowledged stop with SCM error 1061 has a separate receipt, 76.
It requires the original process handle to signal with exit code zero,
stable clean-stop observations with unchanged configuration, a fresh
backup check and a final observation. The journal stores `StopObserved1061`.
The interface reports the unconfirmed command. No second stop is sent.

### windows.driver.update.v1

1. Select an eligible present device. The installed driver must be signed
   and exportable as an OEM INF. Allowed classes are media, display, monitor,
   printer, camera, image, Bluetooth and disconnected physical network
   adapters. System, storage, firmware and boot classes are excluded. Bind
   only one direct hardware ID with no competing present match.
2. Select a dedicated local NTFS package with one INF, or a single Windows
   Update offer with its license already accepted. A new search precedes
   downloading a selected offer. Pin the ID, revision and metadata. Accept
   extracted files or a single validated CAB from
   [CopyFromCache](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdate-copyfromcache).
   The CAB path performs a bounded preflight and extraction through
   [SetupIterateCabinetW](https://learn.microsoft.com/en-us/windows/win32/api/setupapi/nf-setupapi-setupiteratecabinetw).
3. Export the installed driver with the system copy of
   [PnPUtil](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/pnputil-command-syntax)
   and the exact published INF. Check the original INF and catalog against
   the driver store. Verify both private package trees, signatures, class,
   device node and version. Require a strictly newer version.
4. After approval, persist publication intent and use
   [SetupCopyOEMInfW](https://learn.microsoft.com/en-us/windows/win32/api/setupapi/nf-setupapi-setupcopyoeminfw).
   Recheck the exported backup, candidate, live hardware, network and
   pending reboot state. Record binding intent immediately before
   [DiInstallDevice](https://learn.microsoft.com/en-us/windows/win32/api/newdev/nf-newdev-diinstalldevice)
   with the selected device and driver node. A failure during publication
   gives no authority to undo an external change.
5. Verify the signed installed INF and catalog, instance, version and PnP
   status. An attributable failed change can trigger automatic recovery.
   Unknown state is preserved. Manual rollback requires new approval,
   the verified export and a live match to the recorded new package.
   The original download is unnecessary for recovery. The new package can
   remain in the driver store and Windows may offer it again. A restored
   driver may still have the original fault. Check actual device function.

## Durable recovery

One exclusive writer holds the operation lock. The system NTFS volume
retains protected work under `Program Files\KernAid Maintenance`. Transactions
contain the plan, backups and linked events. Checkpoints keep a second copy
of each event. Local-machine DPAPI and restricted ACLs protect the records.
The backup payloads rely on filesystem permissions. Missing, changed or
inconsistent evidence blocks the operation. This design assumes a trusted
Windows installation and administrators.

A requested restart is manual. The history check compares Windows boot
identity before accepting post-reboot evidence. An interrupted driver bind
or restore also needs a fresh boot for reconciliation. Reopening never writes
to a device. Preserve conflicted records for manual inspection. Checkpoints
on the same volume cannot recover a lost volume or a system that fails to
boot. Prepare an independent image before a real lab trial.

An observed outside replacement revokes the ownership token on the journal
head. The history retains the earlier token. A later installation of the
same package cannot revive authority to roll back that replacement. A
candidate that still belongs to this transaction can remain eligible for
approved rollback after a health failure. This distinction depends on the
states actually observed. Changes between two readings or absent from an
old journal cannot be reconstructed.

## Reproducible isolated tests

Run in PowerShell 7.2 or newer from the repository root on x64 Windows
with .NET Framework 4.8. No administrative launch, network or test profile
is needed.

```powershell
.\apps\portable-windows\build.ps1
.\apps\portable-windows\verify-package.ps1 -Folder .\target\portable-windows
.\apps\portable-windows\verify.ps1
.\apps\portable-windows\build.ps1 -MaintenanceCandidate
.\apps\portable-windows\tests\DistributionTests.ps1
```

The isolated tests use real temporary files, DPAPI, actual CAB extraction, a child
process terminated after recording intent, and offscreen WPF rendering.
The target, service operations, update session, reboot and driver binding
are simulated. The package check inspects PE headers, requested privileges,
assembly version, resources and digests. The launch guard runs in a test
executable against disposable copies without starting the maintenance app.

The [lab controller](../../../tools/windows-lab/README.md)
also runs a read-only native test on the dedicated Hyper-V guest. It
checks the supported service profiles, corroborates an observed state through
WMI, reads present devices, and checks one signed device through SetupAPI.
It rejects incorrect class and hardware identifiers and rechecks the
original identity. No administrator approval or device change occurs in
that test. The durable transaction tests use disposable fixtures.

## Remaining release qualification

| Trial | Evidence still required |
|---|---|
| Disposable Windows systems | Clean start from removable storage, UAC, startup as standard user, permission refusals, service start and same-instance stop on supported Windows versions |
| Physical test devices | OEM export, signed INF and Windows Update acquisition, device function before and after the change, explicit and automatic rollback |
| Fault injection on disposable systems | Network loss, storage exhaustion, outside device change, interruption before and after each durable write, required reboots, recovery from independent image |
| Distribution | Trusted signing, timestamp verification, clean packaging, private profile exclusion, independent diagnostic accuracy and support review |

For credential-free candidates, configure [Azure Artifact Signing](../../../docs/windows-oem-signing-it.md)
or use `-SigningThumbprint` with a local certificate.
The build signs the maintenance binary before pinning
its digest and signing the agent using the Windows SDK
[SignTool](https://learn.microsoft.com/en-us/windows/desktop/seccrypto/signtool).
Verify with `verify-package.ps1 -Profile SignedCandidate`, the folder and
`-ArtifactSigningProfile` for the tested Azure path or `-ExpectedSigner`
for a locally provisioned certificate. The example builds above
are unsigned and do not qualify for release.
