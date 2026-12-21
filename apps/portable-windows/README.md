# KernAid Agent for Windows

Private engineering preview 0.2.0, 21 December 2026. Runs on the current Windows
installation from a folder, including removable storage. The small WPF
executable targets x64 and uses the installed .NET Framework 4.8. Start
`KernAid.exe` as a standard user. The [Italian guide](LEGGIMI.txt) travels
with the application. This is a separate Windows profile. The Rescue RC3
image and the Resident Desk release profile are unchanged.

The default profile is diagnosis-only. The optional [Windows maintenance
candidate](maintenance/README.md) adds an operator-controlled local window
for service recovery and one-device driver updates. It can change Windows
and is restricted to disposable test environments. The chat has no access to
the administrative interface. See the [Italian test guide](maintenance/PROVA.txt).

## Session flow

1. A local topic resolver chooses a minimum set of relevant observations.
   The nine Windows collectors cover the running OS, present devices, installed
   drivers, recent updates, network configuration, events, disk space, CPU and
   memory, and selected services. The driver workflow also inspects the local
   Windows Update cache. A separate control asks the operator before any live
   Windows Update lookup.
2. Each host tool runs in a child instance of the same executable with a fixed
   ID and a deadline. Up to three may run concurrently. No PowerShell or
   model-provided commands, URLs or file paths are executed. Timeouts and
   unreadable data remain inconclusive. The operator can inspect local
   observations, repeat a check, compare available counters or save a new
   summary report. A failure to read a source cannot establish improvement.
3. Eleven embedded guides include dated Microsoft, Debian and Apple references.
   Optional Microsoft Learn queries send a fixed topic or validated error or KB
   code. Selected titles and short excerpts are treated as external input.
   The cache lives in memory. Linux and macOS questions are advisory only.
4. The consent preview includes the question, optional context from the
   preceding approved turn on the same topic, typed measurements and guide
   references. Only the fixed Gemrouter profile receives this data. A local
   filter can catch some secrets, but the operator should read the preview.
   Device names, driver versions, hardware IDs and raw event text from the
   collectors are excluded. The initial local diagnosis works without a key.
5. The planning model can ask for more local evidence from a bounded list.
   Each batch accepts at most three unused tool IDs. Further observations
   require another preview before disclosure. The final model call has no
   tools. The overall limit of four calls includes format retries. All
   reported references must match a field and its value in the current
   evidence ledger, including a reference to a primary source. The UI
   renders the observed summaries locally. A model's interpretation and
   proposed next steps still require human review. Valid references alone
   cannot establish that an inference is correct.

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
outcomes. The join keys stay in the worker. A direct match alone cannot
establish that a package is preferable or safe to install.

## Build and verification

Run the following from the repository root in PowerShell on Windows x64.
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
opts into Gemrouter calls with synthetic observations only. Combining
`-LiveSynthetic` with `-SearchChecks` also exercises an update-error case
using live documentation results. These switches do not enable a live
Windows Update scan. `PackageTests.cs` tests the packaged application in a
separate application domain with its private profile, declining the AI preview.

### Private handling

The owner separately authorized a preconfigured Windows test folder.
Use `build.ps1 -PrivateTesting -OutDir <new-local-path>` with
`KERNAID_PRIVATE_GEMROUTER_KEY_FILE` pointing to the existing external
profile. The build restricts the new folder on NTFS and copies the same
binary as the ordinary build. The executable checksum excludes the profile.
Never upload, commit or attach the private folder or any file containing
the credential. The profile is readable on purpose across test machines.
USB filesystems may discard the source permissions. Anyone controlling
the medium or a destination PC can reuse the key. Use trusted PCs only.

## Release boundary

This preview is unsigned. Qualification still requires testing from actual
removable media on multiple Windows versions, including constrained
standard-user environments and managed update policies, live update
catalog comparisons, independent evaluation of diagnosis accuracy,
and a production credential and signing process. The portable test key
is unsuitable for public distribution. The Windows candidate still needs
independent validation on disposable systems, including interrupted update
and rollback, before release.
