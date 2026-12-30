# Licensing for KernAid

[License text](LICENSE) · [Markdown copy](LICENSE.md) · [Project documentation](docs/PROJECT_MAP.md)

## Scope

The [0xfunboy Non-Commercial License, version 1.1](LICENSE.md) applies to original material that 0xfunboy owns or is authorized to license on those terms. It permits non-commercial use and requires separate written permission for commercial use.

## Third-party material and earlier grants

It does not replace licenses attached to third-party code, assets, models, or data. Earlier grants and explicit file-level or package-level licenses remain in effect. The presence of the non-commercial text does not relicense an entire upstream project or restrict material already available under a separate license.

Model weights, datasets, external APIs, and separately licensed dependencies require their own applicable permissions.

## Rescue evaluation media

The repository contains test procedures and digest references. The private laboratory images, provider profile, Windows registry data, evaluation media and extracted Microsoft binaries are excluded from source releases. The USB assembly process keeps the applicable source packages and a dependency manifest alongside the images. Review the distribution terms for the selected components before sharing a build.

Both RC10 images include the [NTFS-3G system compression plugin v1.1](https://github.com/ebiggers/ntfs-3g-system-compression/releases/tag/v1.1) for reading WOF-compressed files. Its upstream README specifies GPL version 2 or later. The initramfs includes the original sources, notices, license, configuration and build notes in `/usr/share/doc/ntfs-3g-system-compression/`. The lab folder also carries the source archives and recipe in `Sorgenti/WOF/`. The [build lock](tools/rescue-core/rc10_wof.lock.json) records the inputs.

## Commercial permission

Commercial permission for eligible 0xfunboy material can be requested through [the official profile](https://github.com/0xfunboy).
