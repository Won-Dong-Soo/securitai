#!/bin/bash
# Root-side runner for the narrow Securitai maintenance endpoint.
# It accepts only fixed operations and never evaluates client-supplied shell.
set -euo pipefail

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C.UTF-8
export DEBIAN_FRONTEND=noninteractive
umask 027

if [ "$(id -u)" -ne 0 ]; then
  echo "securitai-maintenance: runner must run as root" >&2
  exit 77
fi
if [ "$#" -ne 1 ]; then
  echo "usage: securitai-maint-run status|check|upgrade" >&2
  exit 64
fi
op="$1"
case "$op" in
  status|check|upgrade) ;;
  *)
    echo "securitai-maintenance: allowed operations: status, check, upgrade" >&2
    exit 64
    ;;
esac

exec 9>/run/securitai-maintenance.lock
if ! flock -n 9; then
  echo "securitai-maintenance: another maintenance operation is already running" >&2
  exit 75
fi

LOG=/var/log/securitai-maintenance.log
log() {
  printf '%s host=%s op=%s %s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(hostname)" "$op" "$*" >>"$LOG" 2>/dev/null || true
}
trap 'rc=$?; log "exit=$rc"' EXIT
log "start user=${SUDO_USER:-unknown}"

case "$op" in
  status)
    # Read-only status and package count. No package lists or packages change.
    . /etc/os-release 2>/dev/null || true
    echo "host=$(hostname)"
    echo "os=${PRETTY_NAME:-unknown}"
    omv_version="$(dpkg-query -W -f='${Version}' openmediavault 2>/dev/null || true)"
    echo "omv=${omv_version:-unknown}"
    echo "kernel=$(uname -r)"
    if [ -f /var/run/reboot-required ]; then
      echo "reboot_required=yes"
    else
      echo "reboot_required=no"
    fi
    upgradable="$(apt list --upgradable 2>/dev/null | sed '1d' || true)"
    count="$(printf '%s\n' "$upgradable" | grep -c . || true)"
    echo "upgradable_count=$count"
    printf '%s\n' "$upgradable" | head -n 60 || true
    ;;
  check)
    # Refresh metadata from the configured Debian/OMV repositories and print
    # a simulation only. No package is installed or removed.
    echo "Refreshing package lists (signed repositories only)..."
    apt-get update
    echo "--- simulated upgrade ---"
    apt-get --simulate \
      -o APT::Get::AllowUnauthenticated=false \
      -o DPkg::Options::=--force-confold \
      dist-upgrade
    ;;
  upgrade)
    # Official OMV upgrade flow, but without --allow-unauthenticated.
    export OMV_UPGRADE_APT_ARGS="--yes --allow-downgrades --allow-change-held-packages --fix-missing --fix-broken --auto-remove --option DPkg::Options::=--force-confold"
    echo "Starting OMV upgrade (signed repositories only)..."
    /usr/sbin/omv-upgrade
    ;;
esac
