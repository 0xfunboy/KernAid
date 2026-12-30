# KernAid Agent for Windows

**P96 · 0.3.0.96 · Windows x64 · private lab evaluation**

Open the P96 single-file `KernAid.exe` directly from trusted removable media
as a standard user on a disposable machine with .NET Framework 4.8.
The [single-file launcher](../../tools/portable-single/Launcher.cs) checks
the embedded package and prepares its components. The signed GUI and
[maintenance process](maintenance/README.md) run separately. Windows
controls elevation. See [P96 packaging and verification](../../tools/windows-lab/rc12-integrity/Build-P96.ps1)
and the [Italian operator guide](LEGGIMI.txt).

The keyless edition requires an authorized profile for remote analysis.
Keep the preconfigured test edition on trusted lab machines. Anyone with
access to the private executable may be able to reuse its test credential.
Never publish the private folder, archive, image or executable.

## Reading a result

The short answer uses local observations. For crashes and antivirus, the
provider may rank a fixed menu of follow-up checks. Windows Security Center
health and the availability of the portable ClamAV scanner are separate facts.
Headings are styled in a read-only document. The body is always literal text.

An eligible recent result may offer a local draft in an empty composer.
Tab or a click inserts editable text. Escape dismisses the preview. Neither
sends a request. Submission rechecks the context. Editing cancels the link
to the scan or online driver search and sends a normal question instead.
Maintenance still goes through the existing typed plan and backup checks.

In the signed maintenance edition, Full Auto can also isolate locally confirmed
findings from a folder the operator selected. A complete verified sweep,
current signatures, the signed pair and a single-use ticket for each file
are required. The unelevated operation uses an encrypted per-user journal
and rechecks the content, permissions and identity before a same-volume
move. Review and restore from Quarantena with the original Windows account.
See the [Windows ClamAV guide](../../docs/windows-clamav.md) for eligibility, limits and recovery.

## Work modes

The edition with Maintenance starts in **Full Auto**. **Diagnosi** collects
evidence and produces reports and remains the only mode in the read-only
edition. **Assistita** supports manual selection of steps. **Full Auto**
processes up to four distinct symptom areas in one job and summarizes the
outstanding actions. The operator can open the corresponding administrative
review for a stopped audio or image acquisition service, or inspect a driver
offer in the local cache. Online offers are separate. After a successful
change or rollback from a targeted review, the app repeats local measurements
of the symptom without a new provider call. The console exit status describes
its last operation. It cannot certify which device or service was changed.
Full Auto uses a single-use local handshake with an elevated, pinned,
signed sibling for eligible service, Ethernet and WinHTTP plans. A fresh
technician request is required. Neither the planner nor saved preferences
can authorize a change. Manual workflows and optional review remain available.

The agent also handles short affirmative follow-ups for one recent failed
service in the same open job. Only the local service catalog identity
carries over. A new measurement and authorization bound to the exact plan
are required. The Windows service catalog includes Audio, Image Acquisition
and Search. A stopped service alone is insufficient to start one.
The same eligibility check supplies the reason when an automatic
service or driver review is blocked. After a matched service result,
the app rechecks the other diagnostic topics in the job locally,
without repeating copies, online searches, model requests or writes.
An interrupted measurement preserves the preceding maintenance result.
See the [chat lab protocol](../../tools/windows-lab/README.md) for the
separate temporary-service build and its limits.

GemRouter proposes ordered scopes and a data selection from
the current question before observations are collected. A local validator
rejects unrecognized actions and paths. Review never delegates authority.
The maintenance candidate offers a local copy by extension, full folder
or application export from one explicitly selected NTFS directory to a
separate removable NTFS USB drive. A copy requires its own approved manifest
and destination. The local program picker never sends installed labels
to the router. A program backup requires a coherent native export and
the technician's separate confirmation of an actual restore test.
Paths, hashes and bytes remain local. The destination contains plain files
and a plain text journal. Keep the originals and treat an incomplete copy
as unverified. The diagnostics build excludes the copy engine. See
[release criteria](../../docs/windows-usb-qualification-it.md) for limitations and
[Birdesk proposal](../../docs/windows-birdesk-proposal-it.md) for future work.

## Session flow

1. A local topic resolver chooses a minimum set of relevant observations.
   The twelve Windows collectors cover the running OS, present devices, installed
   drivers, recent updates, network configuration, events, disk space, CPU and
   memory, selected services, physical storage, reliability history and boot times.
   The boot reader checks bounded event windows for bugchecks and boot durations.
   It does not open crash dumps. Print and audio cases distinguish the
   spooler, image acquisition and Windows Audio states. Unknown service
   states stay out of before/after counts. The driver workflow inspects the local
   Windows Update cache. A separate control asks the operator before any live
   Windows Update lookup.
2. Each host tool runs in a child instance of the same executable with a fixed
   ID and a deadline. Up to three may run concurrently. No PowerShell or
   model-provided commands, URLs or file paths are executed. Timeouts and
   unreadable data remain inconclusive. The operator can inspect local
   observations, repeat a check, compare available counters or save a new
   summary report. A failure to read a source cannot establish improvement.
3. Seventeen embedded guides include dated Microsoft, Debian and Apple references.
   The six workshop topics cover display faults, data preservation, Windows
   reset, protection status, Office and mail, and printing. Their complete
   checklists are available locally and in the reviewed model context.
   Microsoft Learn queries are initially selected. They send a fixed topic or validated error or KB
   code. Selected titles and short excerpts are treated as external input.
   The cache lives in memory. Linux and macOS questions are advisory only.
4. With a profile, GemRouter automatically receives the current question,
   typed measurements and references. The local filter is partial. Keep
   personal data and secrets out of the question. Privacy can request a
   single review per job in any mode. Local-only disables provider use,
   web, online update searches and signature updates from chat. Session
   settings include System (default), Light and Dark. Maintenance follows
   Windows. On a verified USB drive, non-secret preferences persist in
   KernAid.preferenze.v1 alongside the executable. Session credentials
   are never written. Invalid settings default to local-only diagnosis.
   Device names, driver versions, hardware IDs and raw event text from the
   collectors are excluded. The initial local diagnosis works without a key.
5. In extended mode the local planner may assign up to two concurrent
   specialist requests. Each receives its own approved observation subset
   and a disjoint list of candidate readers. Each response can nominate
   at most three unused tool IDs. The coordinator receives their measured
   results under the same privacy policy. A review covers the job including
   later aggregate observations. The previous chat question is excluded.
   Rejection applies for that entire job. Free text from specialists is
   discarded. The final model call has no tools. The standard budget is
   four logical requests and two batches per topic. Extended mode allows six requests
   and up to four batches, including specialist requests and format retries.
   A free-text work order can also use one initial interpretation request.
   Repeated invalid proposals or an inconclusive additional batch stop
   further tool selection. The verifier runs independently on local facts. All
   reported references must match a field and its value in the current
   evidence ledger, including a reference to a primary source. The UI
   renders the observed summaries locally. A model's interpretation and
   proposed next steps still require human review. Valid references alone
   cannot establish that an inference is correct.

Network assessments require a current network measurement or its explicit
unavailability. The local finding stays visible before any AI assessment.
A configured interface must have an address, gateway and DNS on the same
adapter. Only a fresh, successful Learn query establishes reachability of
that particular service. The technician should retest the reported service.

For a complete device survey reporting faults or available packages, a
stopped spooler, or sustained resource pressure, the agent ranks eligible
checks. The client calculates the citations and wording from that snapshot
and rejects free-form responses. A package count cannot identify the device
with the fault. The code labels come from the same table used by the local
inventory. See Microsoft Learn for [code 28](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/cm-prob-failed-install)
and [code 12](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/cm-prob-normal-conflict).

The client requests `gemini-4-helium` and JSON output. The GemRouter
application profile controls backend selection. There is no client-side
race. Each topic has a shared 90-second provider budget, including
retries and overlapping calls counted once. Each specialist gets up to
20 seconds. Local observations and operator review consume none of that
time. Expiry propagates cancellation to the HTTP request and late answers
are discarded. Local findings remain available. A 502, 503 or
504 before model output allows one delayed retry with jitter when the
requested wait is at most five seconds. A 429 pauses requests according to
`Retry-After`. The process permits two concurrent attempts and 30 starts
per rolling minute. The case view exposes filtered technical request metadata
in memory. If the client rejects an answer, the view also shows the step
and a local reason. A format retry uses fixed guidance for that reason
within the shared budget. The client never replays the rejected content.
The exported diagnostic report omits these traces and chat text.

The portable workflow uses its own partial observations and the safety
boundaries of [Windows P0](../../packs/windows/README.md). It does not emit
the full eleven-document Resident contract, signed evidence or repair plans.
The diagnostic executable has no production mutation handler. Opening a Windows
panel leaves any change under the operator's control.

### Driver evidence

The Windows Update Agent [search interface](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-search)
queries visible, uninstalled drivers through the configured service.
Diagnostic searches do not accept licenses, download or install packages.
The [offer hardware ID](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iwindowsdriverupdate-get_driverhardwareid)
is compared locally with hardware and compatible IDs from
[present devices](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-pnpentity).
An unambiguous exact hardware match can display the installed driver version.
A compatible ID, ambiguity, no match and incomplete inventories are distinct
outcomes. Raw join keys stay in the worker. A direct match alone cannot
establish that a package is preferable or safe to install.

## Workshop cases

The [Italian lab guide](../../docs/windows-lab-knowledge.md) describes the
three initial cases and how the anonymous workshop counts were computed.
The laptop or PC must remain the same for every comparison. The first
measurable fault remains the reference after inconclusive attempts.

* A network recovery needs a single identifiable adapter, a working address,
  gateway and DNS, and a fresh HTTPS result from Microsoft Learn. A response
  from that origin says nothing about a particular customer application.
* Performance checks compare five intervals, reporting sustained load at
  90% or more for at least four. A reduction needs comparable durations,
  both peaks below 85% and at least a ten point drop in the average for
  each previously saturated resource. A storage warning stops additional
  model investigation and prevents technical closure.
* Driver checks correlate faults, installed version availability and offer
  targets. The same affected PnP instances must still be present without
  errors. A missing device, new fault or newly disabled device blocks success.
  For a named class, a fault must have affected that class initially.
  The class must be present in both final inventories. A cleared error on
  an unrelated graphics device cannot resolve a network driver complaint.
  The operator can confirm actual function only on the latest measurement
  within 15 minutes. A maintenance process status is advisory and invalidates
  earlier verification. Only the privileged journal records the operation.

Saving a practice is optional. The .kac format holds up to ten sets of
validated counters, pseudonymous identity material and unresolved reference
samples. Windows DPAPI binds it to this user and machine. Loading invalidates
execution status and requires a fresh measurement. The technician and
customer reports are plaintext projections without chat, credentials,
hardware identifiers, provider traces or raw logs.

The optional photo control passes a local PNG or JPEG to a separate process.
Only bounded KB and hexadecimal error codes are returned for manual selection.
If the native and second scales yield no valid code, the worker also tests
60% and 40% of the original dimensions. Large letters can lose their KB
prefix in OCR. The worker accepts only complete identifiers from the
recognizer and discards other text. Verify the digits against the image.
The photo never reaches a provider. The local OCR engine may be unavailable
in a portable application. Manual input remains available. This is separate
from remote Vision support.

## Build and verification

Run the following from the repository root in PowerShell on Windows x64.
Compilation needs the .NET Framework 4.8 compiler and Windows 10 or 11 SDK
metadata for the optional local OCR reader. Client PCs do not need the SDK.
The ordinary build reads no credential. Build outputs live under
`target/portable-windows` and test outputs under `target/portable-qa`.

```powershell
.\apps\portable-windows\build.ps1
.\apps\portable-windows\verify.ps1
.\apps\portable-windows\verify.ps1 -HostChecks -SearchChecks
```

The default tests use synthetic observations, offline guides, offscreen WPF,
temporary journals and payloads, and simulated Windows service and device
operations. See [the isolated test procedure](maintenance/README.md) for
coverage and the separate packaging check.
`-HostChecks` reads current Windows state and the local update cache,
then exercises WPF navigation, comparison and cancellation. `-SearchChecks`
contacts Microsoft Learn using public diagnostic queries. `-LiveSynthetic`
opts into Gemrouter calls for driver triage and network recovery with
synthetic observations only. Combining
`-LiveSynthetic` with `-SearchChecks` also exercises an update-error case
using live documentation results. These switches do not enable a live
Windows Update scan. `PackageTests.cs` tests the packaged application in a
separate application domain with its private profile, declining the AI preview.

### Private handling

The [P96 release job](../../tools/windows-lab/rc12-integrity/Build-P96.ps1)
builds and signs two distinct pairs and their launchers. Both maintenance
editions support technician review of a local integrity plan. Only the
controlled private pair contains the pinned public key and guest controller
code. Adding a provider profile cannot enable that controller. Keep its
signing key on the lab host.

The owner separately authorized a preconfigured Windows test folder.
Use `build.ps1 -PrivateTesting -OutDir <new-local-path>` with
`KERNAID_PRIVATE_GEMROUTER_KEY_FILE` pointing to the existing external
profile. The build restricts the new folder on NTFS and copies the same
binary as the ordinary build. This folder build keeps the profile separate. The private single-file launcher embeds the profile.
Never upload, commit or attach the private folder or any file containing
the credential. The profile is readable on purpose across test machines.
USB filesystems may discard the source permissions. Anyone controlling
the medium or a destination PC can reuse the key. Use trusted PCs only.

## Rescue handoff and servicing

Open **Pratica → Da Rescue** to inspect local backup and journal evidence. Compare the KA references with the technician report recorded in Rescue. A matching backup alone cannot prove that the current registry or a network service works. Run the separate network check on the installed machine. The reader shows inaccessible evidence without requesting elevation.

### Windows system files and component store

Run the portable Windows app on a disposable PC that can start Windows.
This path services the running installation. A PC that cannot start needs
a separate rescue environment. For eligible requests, privacy settings
may allow GemRouter to receive the question, selected scope and a disk
check flag. Its only role is to prioritize up to two predefined precautions.
Local review remains available if the consultation times out or fails validation.

| Technician request | Local review |
| --- | --- |
| Ripara i file di sistema con SFC. | Protected Windows files |
| Ripara l’archivio dei componenti con DISM. | Component store |
| Ripara Windows con DISM e SFC, con backup e rollback. | DISM first, then SFC, with one new image |
| Controlla SFC e DISM. | Choose a read-only check, backup or recovery in Manutenzione |

**Diagnosi** collects local observations. **Assistita** and **Chiedi conferma**
offer a button to open the plan. **Full Auto** may open a specific plan
directly for a fresh, explicit request with healthy storage and a verified
signed pair. A separate data copy takes priority. Windows controls elevation.
The technician still selects the physical destination and approves the
exact plan in the maintenance process. The model cannot select a disk, pass
arguments, approve a replacement or trigger a restore.

1. Prepare Windows x64 with Windows Backup available, boot and system
   volumes on the same internal GPT disk, at least 8 GiB free on the system
   volume and no pending restart. Check that WinRE and bootable recovery
   media are available. Keep the machine on stable power.
2. Use a separate, empty, fixed USB disk with a single NTFS data partition
   on GPT. BitLocker must have completed encryption with protection active.
   Unlock the disk and keep its recovery password separately. Allow free
   space equal to the Windows disk capacity plus the larger of 10% and
   8 GiB. Keep a separate copy of other data volumes. A lab Hyper-V guest
   can use a dedicated second virtual SCSI or SAS disk labelled `KERNAIDIMAGE`
   under the same backup constraints.
3. Enter only the backup drive letter. DISM can use local files or a
   matching original UDF Windows DVD with `sources\install.wim`. Edition,
   install language, build and revision must match. This flow excludes
   Windows Update. Review the measured damage before approving the plan.
   KernAid checks the EFI and Windows catalog entries, compares the volume
   and VHDX counts and hashes each image before servicing confirmed damage.
   Backup errors identify the failed phase and Windows exit code when available.
4. Image validation, repair verification and boot testing are separate.
   When asked, restart Windows, reconnect and unlock the same
   backup disk, and use **Riprendi o ripristina** with the same account.
   DISM exit 3010 stops the combined plan before SFC. Resume runs only
   the requested checks. An inconclusive post-boot check can be repeated
   without replaying either repair. Retest the original symptom.
   The technical report records the local notice. The case stays open
   pending the functional check.

If work is interrupted or verification fails, preserve the disk, inspect
the maintenance journal and verify the original image. **Rollback is manual
in WinRE.** Save any subsequent changes separately before restoring. Full
image recovery can overwrite newer files on restored volumes. See the
[image and recovery guide](../../docs/windows-integrity-images.md).

**P95 and P96 recovery trials.** On an Italian Windows 11 build 26300.9457
VM, the signed P96 chat completed a combined assisted repair, including
a new boot and both integrity checks. The final J2 single executable
repeated this trial from a virtual copy of the USB image. Native WinRE
recovered EFI and `C:` from the P95, first P96 and J2 encrypted backups,
without repartitioning. After each boot, hash comparisons confirmed both
original faults had returned. See the [RC15 report](../../docs/RESCUE_AI_RC15.md)
for the portable build and outstanding physical tests.

### Isolated lab controller

The [P94 controller](../../tools/windows-lab/rc12-integrity/README.md)
accepts one explicit repair request at a time for the isolated Windows 11
guest. For example, “Ripara i file di sistema con SFC.” selects protected
files and “Ripara l'archivio componenti di Windows con DISM.” selects the
component store. The latter requires the verified local Windows DVD.
Both requests enter the signed app's chat submission path. Optional
GemRouter analysis can rank validation checks. Only the local controller
and broker can authorize and carry out the selected repair.

Read `NoChange` together with the recorded finding. `AwaitingColdBoot`
and `RestartRequired` both require a separate boot and verification of the
same case. `Verified` records the post-boot integrity check for that scope.
Retest the original symptom separately. For recovery requirements and
interrupted cases, see [maintenance safeguards](maintenance/README.md#windows-integrity).

## Release boundary

Check the timestamped signatures on the P96 launcher, agent and maintenance
executable before testing. The signatures identify the Windows build. Production release
still requires [physical USB qualification](../../docs/windows-usb-qualification-it.md),
[OEM driver and rollback trials](../../docs/windows-oem-signing-it.md),
testing with standard accounts and managed update policies, independent
diagnostic checks, and operational credentials separate from the test profile.
