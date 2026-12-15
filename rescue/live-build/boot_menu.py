"""Extend both trixie live-build menus with the same opt-in recovery path."""

import re
from pathlib import Path


COMPAT = "KernAid Rescue - Compatibility graphics"
RETRY = "KernAid Rescue - Slow USB (skip Vault setup)"


def retry_entry(menu: str, *, bios: bool) -> str:
    # Clone live-build's paths, including GRUB's versioned kernel and initrd.
    # Keep one default and fail the build on ambiguous or unexpected templates.
    pattern = (
        rf"^label live-amd64-failsafe\n\s*menu label {COMPAT}\n"
        r"\s*linux\s+\S+\n\s*initrd\s+\S+\n\s*append[ \t]+(?P<args>[^\n]+)$"
        if bios else
        rf'^menuentry "{COMPAT}" \{{\n\s*linux\s+\S+[ \t]+(?P<args>[^\n]+)\n'
        r"\s*initrd\s+\S+\n\}"
    )
    entries = list(re.finditer(pattern, menu, re.MULTILINE))
    if len(entries) != 1 or RETRY in menu:
        raise ValueError("expected one compatible live-build entry")
    entry = entries[0]
    tokens = entry["args"].split()
    required = (
        "boot=live", "noroot", "noresume", "nopersistence", "systemd.swap=0",
        "systemd.gpt_auto=0", "raid=noautodetect", "nomodeset", "kernaid.graphics=compat",
    )
    if not all(tokens.count(token) == 1 for token in required):
        raise ValueError("incomplete compatibility boot policy")
    # Delay before the standard search loop. live-media-timeout consumes
    # iterations of that loop instead of extending it on Debian trixie.
    omit = {"quiet", "loglevel=5", "console=tty0"}
    args = [token for token in tokens if token not in omit and not token.startswith("kernaid.repair=")]
    args.extend((
        "rootdelay=8", "console=tty0", "systemd.show_status=yes",
        "systemd.mask=kernaid-rescue-firstboot.service",
    ))
    retry = entry[0].replace(COMPAT, RETRY).replace(entry["args"], " ".join(args))
    if bios:
        retry = retry.replace("label live-amd64-failsafe", "label kernaid-slow-usb")
    return menu[:entry.end()] + "\n\n" + retry + menu[entry.end():]


if __name__ == "__main__":
    for path, is_bios in (("binary/isolinux/live.cfg", True), ("binary/boot/grub/grub.cfg", False)):
        file = Path(path)
        file.write_text(retry_entry(file.read_text(encoding="utf-8"), bios=is_bios), encoding="utf-8")
