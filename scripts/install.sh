#!/usr/bin/env bash
# Seruritai Security installer.
#
# Builds the release binary and installs it into a per-user prefix. It does not
# use sudo, does not modify system directories, and does not start a background
# service on its own.
set -euo pipefail

PREFIX="${SECURITAI_PREFIX:-$HOME/.local/bin}"
DATA_DIR="${SECURITAI_HOME:-$HOME/Library/Application Support/Seruritai Security}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "== Seruritai installer =="
echo "repository : $REPO_ROOT"
echo "binary dir : $PREFIX"
echo "data dir   : $DATA_DIR"

command -v cargo >/dev/null 2>&1 || {
  echo "error: cargo is not installed (Rust 1.82+ required)" >&2
  exit 1
}

cd "$REPO_ROOT"
echo "building release binary…"
cargo build --release -p securitai-cli

mkdir -p "$PREFIX"
install -m 0755 target/release/seruritai "$PREFIX/seruritai"
mkdir -p "$DATA_DIR";

echo
echo "installed: $PREFIX/seruritai"
"$PREFIX/seruritai" --version

case ":$PATH:" in
  *":$PREFIX:"*) ;;
  *)
    echo
    echo "note: $PREFIX is not on PATH. Add this to your shell profile:"
    echo "  export PATH=\"$PREFIX:\$PATH\""
    ;;
esac

cat <<'NEXT'

next steps:
  seruritai status                     # installation state (observe mode)
  seruritai agent run --duration 300   # watch files + processes (records only)
  seruritai dashboard run              # read-only loopback dashboard
  seruritai diagnostics                # integrity, audit chain, gaps

OS-level blocking is not part of this build: it needs the Apple-granted
com.apple.developer.endpoint-security.client entitlement and a notarised
system extension. `seruritai status` always prints what is not implemented.
NEXT
