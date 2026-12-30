# KernAid Desk support matrix

These observations concern the diagnosis-only Desk preview. The
[portable Windows agent](../KERNAID_USB_P91.md) and [Rescue RC8](../RESCUE_AI_RC8.md)
use separate distributions. None of the Desk targets has a completed
physical installation and runtime qualification.

## Packaging and runtime scope

| Platform | Packages | Checks performed on hosted runners |
| --- | --- | --- |
| Linux x86-64 | AppImage, DEB, RPM | Native bootstrap and normalized snapshot through Tauri IPC |
| Windows x86-64 | MSI, NSIS | Native bootstrap, bundled offline WebView2 runtime and credential boundary |
| macOS Apple silicon | APP, DMG | Native bootstrap and macOS P0 source probe |
| macOS Intel x86-64 | APP, DMG | Cross-build and package exclusions only |

All four package checks excluded the separate repair UI and credential
companion. Recheck each packaged build before relying on these results.

No Windows ARM, Linux ARM or 32-bit Desk artifact is currently produced. The
rolling `windows-latest` and `macos-latest` runner labels are build environments,
not a declaration that every corresponding OS release is supported. Minimum
Windows, Linux distribution and macOS version ranges remain unqualified until
they are pinned and backed by installation/runtime evidence.

## Linux storage-health boundary

Linux Resident and Rescue now share one read-only SMART/NVMe collector. It
reports only normalized `disk-N` references, overall health, critical warning,
media errors, temperature, spare and wear when the device exposes them. Its
closed states are `healthy`, `degraded`, `failing`, `unsupported` and
`permission-unavailable`; missing tools or permissions never become a healthy
result. Failing and degraded states recommend backup and physical replacement,
not a software repair.

The Rescue profile contains `smartmontools` and `nvme-cli`; Resident degrades
gracefully when either is absent. Fixture/unit evidence covers healthy,
failing, malformed and unavailable responses. Physical SATA, USB bridge and
NVMe compatibility is still **not qualified**, so this is an implemented
engineering-preview capability rather than a production support claim.

## Linux filesystem-health boundary

Linux Resident and Rescue share a fixed read-only filesystem checker for ext4
and NTFS. Resident can inspect only its mounted root and therefore reports a
clean check as `degraded` until it is repeated offline. Rescue revalidates the
selected normalized target and checks only an unmounted block device. No
filesystem is mounted or changed; ext4 uses `e2fsck -f -n` and NTFS uses
`ntfsfix -n` (no action). Results are limited to `healthy`, `degraded`,
`repair-required`, or `unsupported`, with fixed next actions and no file names,
device paths, tool output, or user content.

The Rescue image packages both fixed tools and has a readiness contract for
the normalized collector. Unit/static evidence covers normalized healthy,
repair-required, unavailable, malformed, and identity-bound paths. Physical
filesystem and power-loss matrices are still **not qualified**.

The private Repair candidate additionally contains one R3 ext4 preen action.
It is restricted to an unmounted, descriptor-bound selected target, requires a
distinct authenticated Vault evidence record and typed single-use approval,
and keeps `e2fsck` plus raw block authority inside the root helper. Its e2undo
stream is same-boot only and is not a full backup or power-loss-safe rollback;
ambiguous state stops for manual reconciliation. This candidate is **not
qualified, promoted, or present in stable images**. NTFS remains read-only.

## Current product boundary

- Offline deterministic diagnosis is the default path. Production Resident
  builds expose no host mutation handler.
- Windows, Linux and macOS installers are not code-signed; macOS packages are
  not notarized.
- The Windows bundle embeds the WebView2 offline installer. Workflow run
  `33330140025` proves successful MSI and NSIS packaging and an isolated native
  bootstrap with that configuration; it does not prove installation or first
  launch on representative hardware.
- All four platform jobs in workflow run `33330140025` attempt 1 passed the
  packaged-output gates that reject repair UI and the separately distributed
  credential companion from the diagnosis-only Desk artifacts.
- Optional Resident OpenAI, Anthropic and Gemini setup uses the separately
  distributed native credential companion documented in the operator guide.
  Anthropic/Gemini have not been qualified against live vendor accounts; their
  buttons remain disabled until the matching OS-keyring credential exists.

Use [Current status](../CURRENT_STATUS.md) for the overall product boundary and
the [operator guide](../operator-guide.md#diagnose-a-running-operating-system)
for the engineering-preview installation procedure.
