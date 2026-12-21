# Windows maintenance candidate 0.2.0

**Disposable Windows x64 only.** The current binaries are unsigned. The
[operator guide](PROVA.txt) describes local preparation, recovery and limits.
The [qualification record](../../../docs/CURRENT_STATUS.md) identifies the
binaries exercised. No real repair has been qualified.

## Approval and execution

KernAid.exe runs unelevated. The operator can open Manutenzione from the
sidebar or after a relevant diagnostic result. The launcher checks its
embedded SHA-256 reference against the sibling executable before requesting
UAC. The reference links two build artifacts. Authenticating the publisher
of both executables still requires a trusted distribution and code signing.

KernAid.Maintenance.exe has its own entry point, accepts no arguments and
contains no chat, provider or shell adapter. It opens local history. The
operator chooses a target and authorizes preparation. A separate confirmation
is bound to the exact plan, journal head and direction. It expires in two
minutes and is consumed once. Plans expire for application after 15 minutes.
History and rollback remain available. No model response is an approval.

### windows.service.start.v1

Service Control Manager must report a known failure on an automatic service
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

The tests use real temporary files, DPAPI, actual CAB extraction, a child
process terminated after recording intent, and offscreen WPF rendering.
The target, service operations, update session, reboot and driver binding
are simulated. The package check inspects PE headers, requested privileges,
assembly version, resources and digests. The launch guard runs in a test
executable against disposable copies without starting the maintenance app.

## Remaining release qualification

| Trial | Evidence still required |
|---|---|
| Disposable Windows systems | Clean start from removable storage, UAC, startup as standard user, permission refusals, service start and same-instance stop on supported Windows versions |
| Physical test devices | OEM export, signed INF and Windows Update acquisition, device function before and after the change, explicit and automatic rollback |
| Fault injection on disposable systems | Network loss, storage exhaustion, outside device change, interruption before and after each durable write, required reboots, recovery from independent image |
| Distribution | Trusted signing, timestamp verification, clean packaging, private profile exclusion, independent diagnostic accuracy and support review |

For an approved signing identity the build exposes `-SigningThumbprint`
for credential-free builds. It signs the maintenance binary before pinning
its digest and signing the agent using the Windows SDK
[SignTool](https://learn.microsoft.com/en-us/windows/desktop/seccrypto/signtool).
Verify with `verify-package.ps1 -Profile SignedCandidate`, the folder and
`-ExpectedSigner`. This signing route is untested. The example builds above
are unsigned and do not qualify for release.
