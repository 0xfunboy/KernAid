#!/bin/sh
# live-boot loads components in filename order. Replace its generic search:
# probing an installed ext4 root with a plain 'ro' mount can replay its journal.
# Debian's Live() still owns the retry loop and squashfs/overlay setup.
find_livefs()
{
    local medium
    medium=/dev/disk/by-label/KERNAID_RESCUE
    if [ ! -b "$medium" ]; then
        # Allow asynchronous udev enumeration. On systems without the label
        # link, retry a metadata-only lookup every five iterations.
        [ "$(($1 % 5))" -eq 4 ] || return 1
        medium="$(blkid -c /dev/null -l -t LABEL=KERNAID_RESCUE -o device)" || return 1
    fi
    [ "$(blkid -p -s TYPE -o value "$medium")" = iso9660 ] || return 1
    [ "$(blkid -p -s LABEL -o value "$medium")" = KERNAID_RESCUE ] || return 1
    mount -t iso9660 -o ro,noatime,nodev,nosuid "$medium" "$mountpoint" || return 1
    if [ -f "$mountpoint/live/filesystem.squashfs" ] && matches_uuid "$mountpoint"; then
        printf '%s\n' "$mountpoint"
        return 0
    fi
    umount "$mountpoint"
    return 1
}
