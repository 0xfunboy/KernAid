# KernAid Rescue AI 0.1.0-rc.1

**Private workshop test, 15 December 2026.** This audit covers the path from firmware to a consented model response, the desktop inspector, and the repair boundary. The release base was `e9a714f`. No public release, device catalog change, production repair or Fleet rollout is included.

## What to test first

Use a non-customer x86-64 PC, a disposable USB drive and Ethernet with DHCP. Verify the SHA-256 sidecar before copying the hybrid ISO in raw/DD mode. This overwrites the selected USB. A private-testing medium contains the project test credential. Keep the image and USB under the operator's control. Do not upload, distribute or leave them with a customer.

1. Boot the USB in the machine's usual firmware mode. The menu automatically starts **Diagnosi assistita** after four seconds. The second entry uses basic video and allows extra time for USB. The third shows kernel messages.
2. Check that the CPU, RAM, boot mode and storage correspond to the bench machine. A missing SMART result is inconclusive. A failing drive calls for data preservation before intensive tests.
3. Press **Enter** to describe the problem. Review the data and confirm with **S** then **Enter**. A numbered volume followed by **Enter** runs a local read-only check. Ask again to include that result. **R** refreshes discovery and clears the previous symptom and results.
4. Record machine and controller model, firmware mode, Secure Boot, keyboard, video, DHCP, detected volumes, selected test and whether the answer fits the evidence. Report unknown results as unknown. Do not include identifiers, keys or customer material.

The model cannot start commands or write to a disk. Suggestions for work outside KernAid require operator judgment. The console keeps only the last symptom and current check results in RAM. It does not provide signed reports, persistent chat, Wi-Fi setup, unlocking, target mounts, or automated repair.

## Engineering audit

| Area | Finding and change | Remaining work |
| --- | --- | --- |
| Boot | The desktop previously depended on graphics, login, provisioning and service startup. The RAM console reuses the Debian 13 installer image's signed kernel and boot files, replaces the installer ramdisk and both menus, and loads signed storage, input and Ethernet modules. | Validate real firmware, vendor USB controllers, Intel VMD, multiple GPUs and keyboard layouts. Secure Boot in a VM does not authenticate the complete custom ramdisk. Verify the ISO digest independently. |
| Desktop live media | Generic live-boot discovery could mount a non-live filesystem before the inspector. The full image now looks only for the labeled ISO9660 medium and checks the live UUID. Added slow USB boot without first-boot provisioning. | Raw USB and optical paths only. The full graphical image has a separate build and qualification process. |
| AI | Desk opens the AI panel while discovery proceeds. It binds consent to target, provider and exact summary for one request. The console uses the Gemrouter profile from the existing assistant, one fixed HTTPS destination and a non-root curl process. Only the approved summary and entered symptoms leave the guest. | The console uses Ethernet and a single configured profile. No automatic provider fallback. Check model quality over real faults. The model's prose remains untrusted. |
| Hardware | Corrected temperature-only false passes, ATA pending and uncorrectable sectors, contradicting SMART sources, and the 0/0 NVMe reserve ambiguity observed in QEMU. The latter is inconclusive without an independent alarm. | Health passthrough varies by bridge and controller. Absence of an alarm cannot establish physical health. |
| Filesystems | Core sets and verifies transient kernel read-only flags, checks disk sequence and topology, and reuses the descriptor-bound Rust ext4 and NTFS checks. Mixed e2fsck failures no longer imply a definite repair. | NTFS no-action checks are limited. Encryption, arrays and unsupported filesystems stay closed. ESP detection is a partition hint, not a boot-file or BCD inspection. |
| Desktop inspection | Preserved canonical nested evidence, rejected ambiguous identities including hidden clones, reduced redundant work during authorization, and bounded hung startup probes. | Separate boot mounts still limit the normalized Linux root snapshot. A separate ESP can lead to partial results. The console checks volumes independently. |
| Repair | Shared fstab policy, stricter UUID and consumer validation, refreshed physical and selection evidence after approval, and refreshed fstab before a crypttab change. An opt-in RAM exercise runs the existing disposable fixture implementation. | No production writer in this ISO. Full authenticated Vault, interrupted transaction, replug, physical separation and reboot recovery tests remain open. The older repair workflow also selects ext4 and resolver features outside the current authorized pair. Do not promote that workflow as RC1. |
| Windows and Fleet | Corrected missing or failed CIM BitLocker results being cast to an unlocked or decrypted state. Verified the projection with synthetic data. | Windows event collection above 4,096 entries can block a complete report. Fleet ClaimPending can retain a stale signature after an outage before first server receipt. Neither Fleet delivery nor every platform installer was requalified. |
| Release | The compact builder pins input hashes, verifies target modules and distinguishes private, keyless and fixture artifacts. | No trusted-catalog entry. Keep private media out of repository and public artifacts. A mirror refresh can require revalidating and updating the Debian lock. |

## Evidence from this build

The private image is 67,108,864 bytes. Its SHA-256 is
`85a2440f0eecf48611980a94ae32bddc05f99dabd4045d9b8d5a9655cbac6ba6`.
These 11 QEMU TCG boots used that exact image. The default guest had 512 MiB RAM.
Each of the ten attached-disk tests required actual reads, zero bytes written
and an unchanged image hash. The empty guest tested discovery without a target.

| Firmware | Medium and fixture | Result |
|---|---|---|
| BIOS, UEFI, UEFI Secure Boot | USB, VirtIO ext4 | 3 passed, filesystem check completed |
| BIOS, UEFI, UEFI Secure Boot | Optical, NVMe NTFS | 3 passed, limited check completed |
| BIOS and UEFI Secure Boot | USB, MBR NTFS and GPT NVMe NTFS respectively | 2 passed, correct partition available |
| BIOS, 256 MiB RAM | USB, ext4 with corrupt allocation bitmap | Repair required |
| UEFI | Optical without target disk | Console reached |
| UEFI Secure Boot | USB, damaged ext4, Ethernet, real Gemrouter request | Repair required, structured model answer in 64.8 seconds including boot |

The final model test used a synthetic symptom and a disposable drive. Gemini
identified the filesystem error as a possible cause and left device health
undetermined. Its response recommended working on a copy. The console builds
the list of eligible checks locally and drops invented or already completed
actions. Free-form advice is displayed as opinion only.

In separate images the keyless profile detected the same ext4 fault, and the
RAM-only lab verified backup, repair and byte-identical rollback in all three
USB boot modes. Neither result qualifies physical target repair.

Regression checks included 86 broker, 94 Linux pack, 2 console, 35 Windows pack,
91 Desk and 26 assistant tests. The Linux Python suites covered 105 inspection,
392 image-tool, 122 media and 20 release tests. The Python results combine
repeated runs after adding missing guest utilities. Desk passed the TypeScript,
ESLint, Vite and stable-bundle checks. Rust formatting and targeted Clippy
passed. The graphical ISO, macOS hardware, Fleet end-to-end rollout and the
complete repository-wide CI matrix were not exercised in this pass.

## Reproduce the build

Use Python 3.12, Rust 1.88.0 and the Linux musl target. No root build, Linux loop devices, Node runtime or graphical stack are required for this console.

```sh
python3 -m pip install -r tools/rescue-core/requirements.txt
rustup target add x86_64-unknown-linux-musl
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-Clink-self-contained=yes -Clinker-flavor=ld.lld"
python3 tools/rescue-core/build.py
```

The normal image prompts for the Gemrouter key with echo off. For a local private test use `--private-testing --out <new-private-directory>` with `KERNAID_PRIVATE_GEMROUTER_KEY_FILE` pointing to the approved external key file and a restricted directory outside the checkout. Use a private umask on POSIX. Only encrypted artifacts may cross the private distribution boundary described in [the private ISO runbook](runbooks/private-test-iso.md). Never commit or attach a private ISO to a workflow.

## QEMU regression

Use QEMU x86-64, a matching OVMF code/variables pair and disposable regular-file fixtures. The harness stages copies in a temporary directory, compares SHA-256 and checks QMP block read and write counts. Its default network is disconnected. Example on Linux with a fresh temporary ext4 volume:

```sh
work=$(mktemp -d)
truncate -s 32M "$work/fixture.img"
mkfs.ext4 -q -F "$work/fixture.img"
python3 tools/rescue-core/smoke.py \
  --iso target/core/KernAid-Rescue-AI-0.1.0-rc.1-amd64.iso \
  --fixture "$work/fixture.img" --mode all --media all
```

For NTFS pass `--fs ntfs --disk nvme` with a disposable NTFS image. For a deliberately damaged synthetic ext4 volume use `--expect repair-required`. The explicit `--live-ai` switch enables a single real request on one selected firmware and medium with synthetic evidence. It requires the private image. Never use customer content as a fixture. The opt-in `--lab` flag on both builder and smoke exercises the isolated fstab fixture in RAM with separate repair and rollback confirmations. It cannot select an installed target.
