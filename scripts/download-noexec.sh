#!/usr/bin/env bash
# Print OS-level "download directory is not executable" setup steps.
#
# This script changes nothing by itself. It prints the commands for the
# operator to review and run. That matters: a wrong mount can break a login
# session, and this project never elevates privileges on its own.
#
# Usage: scripts/download-noexec.sh [DIRECTORY]
set -euo pipefail

dir="${1:-$HOME/Downloads}"

case "$(uname -s)" in
  Linux)
    cat <<EOF
Linux: bind-mount the directory with noexec.

  sudo mount --bind "$dir" "$dir"
  sudo mount -o remount,bind,noexec,nosuid "$dir"

Persist it in /etc/fstab (replace the UUID with the one from \`findmnt -no UUID -T "$dir"\`):

  UUID=<uuid>  $dir  ext4  bind,noexec,nosuid  0  0

Check the result:

  findmnt -no OPTIONS -T "$dir"

Limits: the user can copy a file to another path and run it there. noexec
stops accidental double-clicks and simple persistence, not a determined user.
EOF
    ;;
  Darwin)
    cat <<EOF
macOS: there is no per-directory noexec option for a home folder.

Closest options, in order of strength:

1. Keep downloads on a separate APFS volume mounted with noexec, for example:

     diskutil apfs addVolume disk1 APFS SecuritaiDownloads
     sudo mount -u -o noexec /Volumes/SecuritaiDownloads

2. Use the quarantine store: \`securitai agent run --contain ...\` copies
   flagged files out of the download folder and leaves a notice.

3. Use \`securitai contain file <path>\` to remove execute permission from one
   file. This is reversible and is not a kernel block.

Limits: files can still run from inside an application bundle or from memory.
EOF
    ;;
  *)
    echo "unsupported platform: $(uname -s)" >&2
    exit 1
    ;;
esac
