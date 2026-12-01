#!/usr/bin/env bash
# Securitai Security uninstaller.
#
# Removes the installed binary only. Detection data, quarantine copies and
# licences are intentionally left in place; pass --purge to remove the data
# directory as well (this deletes evidence).
set -euo pipefail

PREFIX="${SECURITAI_PREFIX:-$HOME/.local/bin}"
DATA_DIR="${SECURITAI_HOME:-$HOME/Library/Application Support/Securitai Security}"

rm -f "$PREFIX/securitai"
echo "removed $PREFIX/securitai"

if [ "${1:-}" = "--purge" ]; then
  echo "purging data directory $DATA_DIR (detections, quarantine copies, licences)"
  rm -rf "$DATA_DIR"
  echo "data directory removed"
else
  echo "data kept at: $DATA_DIR"
  echo "pass --purge to delete it (this removes detections and quarantined files)"
fi
