#!/bin/sh
# Fixed forced command for the locked Securitai maintenance SSH account.
# Only status, check and upgrade are forwarded to the root runner.
set -eu

cmd="${SSH_ORIGINAL_COMMAND:-}"
case "$cmd" in
  status|check|upgrade) ;;
  *)
    echo "securitai-maintenance: allowed operations: status, check, upgrade" >&2
    exit 64
    ;;
esac

exec /usr/bin/sudo -n /usr/local/libexec/securitai-maint-run "$cmd"
