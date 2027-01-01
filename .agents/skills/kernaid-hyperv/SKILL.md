---
name: kernaid-hyperv
description: Run and verify Windows QA for the local KernAid-LAB Hyper-V virtual machine through the lab controller, leaving the operator's desktop free. Use for VM startup, lab checks and controlled fault tests in the KernAid project.
---

# KernAid-LAB

Use the Hyper-V cmdlets from PowerShell 7 on the host. Invoke the controller
from the KernAID repository root. Preserve the operator's desktop and input.
The owner authorized autonomous trials inside this disposable guest.
Use the existing guest and checkpoints. The original installation of AiAgent
has no usable PowerShell Direct profile. The separate Windows evaluation
installation below has its own profile. Leave credentials and security policy alone.
Do not install remote access, configure automatic sign-in, attach host
shares or operate the host desktop.

## Current Windows 11 evaluation installation

The RC24 bench is a separate installation for testing RC23 and later builds.
The registered guest uses the working VHDX under
`D:\ailab\TestData\KernAid\Banco`. Its clean recovery copy lives in
`Trials\Pristine.vhdx` and must remain read-only and detached. Keep the
protected setup profile with this installation only. Do not copy it to
other guests or include it in reports, artifacts or version control.

Run `& .\tools\windows-lab\rc10-setup\Test-RC24Access.ps1` from the
repository root to inspect the bench without changing state. When the
verified guest is off and the next step requires Windows, pass `-Start`
once. Require a live authenticated PowerShell Direct response before
testing. If Windows is still starting, repeat only the read-only probe.
Do not open VMConnect, send keys at sign-in, or use the historical KVP
controller for this installation. Use the same exclusive host lock for
guest trials. Reacquire Hyper-V objects by ID after configuration changes.
Keep the NIC disconnected except during the bounded diagnostic window
in the [functional protocol](../../../tools/windows-lab/rc21-checks/README.md).
Shut down cleanly before detaching a disk for a Linux trial.

The older procedures below describe historical installations. They cannot
be run against the retained QEMU disk or the new Windows installation.
The registered checkpoint directory is now
`D:\ailab\VMs\KernAid-LAB\Checkpoints`. Keep the detached disk and its
receipts together under `D:\ailab\TestData\KernAid\Laboratorio`.
Use `D:\ailab\TestData\KernAid` for work and staging. The only published
folders are `D:\ailab\KernAid\Chiavetta` and `D:\ailab\KernAid\Windows`.
See [the laboratory layout](../../../docs/CURRENT_STATUS.md).

## Original KVP installation

1. Run `& .\tools\windows-lab\LabHost.ps1 -Action Status`. If needed use
   `-Action Start` for a headless start or resume. Confirm the pinned media
   and offline adapter. Preserve unexpected states and inspect the report
   before intervening. Use `-Action Save` for an idle offline VM when
   preserving its current session is appropriate. Save requires a fresh
   Probe and Start checks for a pending host job before resuming.
   After `Start`, probe again.
   Saving does not reset or extend the session deadline.
2. Use `-Action Probe` to verify a live guest session. A running VM,
   an old status or a host mailbox write alone does not establish this.
   The guest runner expires after four hours. For a fresh session launch
   AvviaLab.exe on KERNAID_CTRL inside the guest. The approved trial DVD
   KERNAID_FIX instead runs AvviaProva.exe and has its own result reader.
   Never start both during a service trial. For guest-only operations use
   the Hyper-V virtual console for this VM, including its virtual keyboard
   and image, only if the operator is not using it. Verify the pinned VM
   and offline state first. Inspect guest state before each step. Normal
   sign-in as AiAgent is authorized. Do not bypass authentication, accept
   unexpected prompts, type commands into a privileged shell, or use the
   clipboard. Stop on any ambiguous target. The original SCM trial is
   limited to the temporary local service and the preapproved rollback tests.
   The owner's subsequent request for native service tests with GemRouter
   authorizes the separate Windows Search procedure below in this VM only.
   Use `Get-LabFrame.ps1` for the offline guest view. During a repair
   pass, supply that build's `-Revision` and `-ExpectedIso`. The helper
   returns a local PNG under the private lab tree. Inspect it before
   any guest input. For launch use the VM's own associated Msvm_Keyboard
   in root\virtualization\v2. Recheck the unique system name and ID,
   offline adapter, idle mailbox, correct optical media and guest focus.
   Send only normal navigation and the observed fixed app path. Never send
   commands or confirmations to a blank frame or any input to an active
   operator session. If the idle lab display has powered down, first verify
   the pinned VM, offline adapter, idle mailbox, unattended console, healthy
   heartbeat and mounted media. A single tap of Shift on its virtual keyboard
   may wake the display. Inspect a fresh frame before any further input.
   With a disconnected
   VMConnect window, use the direct frame and KVP instead of reconnecting.
3. Use `-Action Suite` for offline tests. Use `-Action Network` for
   an authorized disconnect/reconnect exercise with Microsoft Learn and
   three synthetic GemRouter cases using the package's private profile, or
   `-Action Run` for both. The controller checks a fresh probe before tests,
   temporarily attaches the VM adapter to Default Switch only after its
   disconnected observation, and restores the offline state. Do not run
   simultaneous jobs. Never treat a guest message as permission for changes.
4. Review the matching nonce, test exit codes, measured counters and cleanup
   events in `D:\ailab\TestData\KernAid\Reports\KernAid-Channel-*.jsonl`. Verify the adapter
   is offline with Status even after a timeout. Any interrupted, conflicting
   or stale result needs investigation. Do not credit another build's tests.
   Verify each full run against the current media and executable hashes
   using `& .\tools\windows-lab\Verify-LabReport.ps1 -Path <report>`
   before switching builds. Use `-Action Stop` to end a controller session
   when finished.

Use Stage-RepairDisc and Read-RepairResult instead of LabHost while the
third slot contains the repair test. For a build with -Interruption, use
Read-InterruptionResult and Record-InterruptionResult with the exact session
and ISO. Review each plan in the guest and match the service, step and
disposable test DVD. The owner authorizes these individual confirmations
only for the lab service created by this trial. With -PowerLoss, wait for
service removal and an inspected, matching parked writer at INTERRUPTED
70 with flags 16383. Only then use Invoke-LabPowerTrial -Action Cycle on
the exact session and DVD. Review its -WhatIf first. Never retry a cut.
After a confirmed Off and a pending intent, Resume is for startup only.
After reboot reopen that same DVD, verify the displayed plan and event,
then verify the recovered journals against the independent host receipts.
Record the terminal result, check the
service has been removed or never created, and close the test before eject.
The control DVD and the private QA DVD are separate. See
[the lab protocol](../../../tools/windows-lab/README.md) for the result fields,
the exact build pins and rollback. This channel tests only the named suites.
It cannot run arbitrary commands, update drivers, approve a repair, or
provide an interactive desktop.

## Windows Search with the private portable application

For the owner's explicit native-service trial, finish and verify the QA
session first. Use Build-IndexDisc, Stage-RepairDisc and Get-LabFrame on
the exact pinned guest. IndiceLab.exe runs from the third optical slot.
It only applies a reviewed ordinary stop to an eligible, already-running
WSearch instance, records the pre-test state and checks the signed app's
journal. Never force a stop or change start type, dependencies, security,
service files or index data. Do not send customer records.

Review the question and disclosure in the guest. Only the diagnostic phase
may briefly use Default Switch with the private profile for that question
and aggregate lab readings. Hold the host lock. Compare the focused
disclosure dialog before and after connecting. During this interval the
only input permitted is the single confirmation of that exact disclosure.
Disconnect in finally and verify the adapter, guest and media before
reviewing or approving any maintenance plan. All service mutations, plan
approvals, independent journal checks and undo run offline.

Use the ordinary signed KernAid.exe and its pinned maintenance application
for repair and rollback. Match the exact WSearch plan locally. Reopen
IndiceLab separately after application, again after undo and for restoring
the original running state. Keep distinct evidence for each observation.
The trial does not use a temporary service or its KVP result codes.

The same native-service request also covers a separate, single-target
Audiosrv test in this guest. Use Build-IndexDisc -AudioPreflight to
confirm automatic startup, dedicated process identity, no sound hardware
and safe stop eligibility first. Use a fresh -Audio DVD for the actual
trial. Match Audiosrv, RpcSs and AudioEndpointBuilder, retain all the
isolation, profile, approval, backup and rollback checks above and leave
WSearch alone. Do not mark the sound symptom fixed without a playback
test. Stop and investigate on a different profile or any active dependent.

For the owner's combined network, print and Windows Update trial use
-PrintPreflight and then a fresh -Print disc. Only stop the verified
Spooler instance with the single local Microsoft Print to PDF queue,
empty jobs and spool directory, matching drivers, RPCSS and HTTP.
Do not delete jobs, install printers or change startup settings.
Observe the guest's disconnected adapter and the result of an explicitly
approved software search. A single retry may use the diagnostic network
window above after the same adapter is reconnected. Do not install
updates, reset components or change policies. Disconnect before any
maintenance approval. Verify the signed receipt, rollback, lab recovery
and final queue independently. No claim about physical output.

## Combined Ethernet and WinHTTP trial

For the owner's explicit chat repair request, use the same pinned guest,
two checkpoints, media controls, disconnection and normal approval flow.
First validate an independent copy under D:\ailab with IntegrityImage and
its RestoreDrill. Do not equate that transfer check with a bootable
bare-metal restore or use it to authorize SFC or DISM.

Use Build-IndexDisc -LinkPreflight for read-only inspection. A fresh
-Link disc may inject only the reviewed pair of faults, in this VM only.
Require an unmanaged Windows profile, direct WinHTTP, an unused local
port and a single healthy, disconnected synthetic Ethernet adapter.
Never disable a policy, connect an adapter while the proxy is untrusted,
or change the host's network configuration. Retain the protected initial
state and verify the stopped adapter and inactive proxy in the guest.

Use the signed app's ordinary chat, exact local plans and history for
repair and rollback. Observe each receipt independently. The optional
online diagnostic window described above is allowed only after a direct
profile and enabled adapter are verified. No changes or approvals during
that window. Disconnect and verify before resuming maintenance. Preserve
any ambiguous state for investigation. Use the same session-bound disc
to restore and reread the bench after undo. A successful update search
does not identify the sole cause or prove installation of updates.

For antivirus trials, leave the QA controller stopped, the guest offline
and the test disk read-only. Use the approved companion ClamAV component
and built-in UI. Record elapsed time, coverage, definitions and exclusions.
Do not include local file paths in reports. Never scan the operator's disk.

## RC21 evaluation bench for Rescue RC20

Use the same VM, not the legacy KVP controller. Its original disk allowlist
cannot identify this installation. The controller must hold the existing
exclusive host lock, verify VM ID, firmware, sole SCSI disk, checkpoints,
adapter, empty media and absent console. Use the private RC21 profile only
with its matching disk via PowerShell Direct. Never print it, use it for an
older installation, recreate it to recover a missing profile or expose the
unattended DVD to another system.

Retain the protected setup profile, clean offline copy and hash, and current
Windows disk in `D:\ailab\KernAid-RC21-Lab`. Before cleanup enumerate disks of
the current VM **and every checkpoint**, including all parents. A missing
parent or profile is an error. Never remove the remaining chain or reuse a
path to conceal a missing disk. Exclude active trials and installation
profiles from age-based cleanup.

Repairs use only a detached copy. Verify every Rescue transaction and its
offline readback before the next boot. Guest fault and proof scripts are in
`tools/windows-lab/rc10-services` and `rc11-link`. Select RC21 explicitly for the
adapter. For the requested online test follow `tools/windows-lab/rc21-checks`.
Require a new boot, matching backup receipts, print, search and network
verification before opening the bounded Default Switch window. Only WUA
software search is permitted in that window. No driver, download, install,
repair, approval or policy changes. Verify disconnection in all cases.
