#!/bin/sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)"
HOST="$(rustc -vV | sed -n 's/^host: //p')"
mkdir -p "$ROOT/apps/desktop/src-tauri/binaries"
cargo build -p securitai-cli --manifest-path "$ROOT/Cargo.toml"
case "$HOST" in
  *windows*) EXE=".exe" ;;
  *) EXE="" ;;
esac
cp "$ROOT/target/debug/securitai$EXE" "$ROOT/apps/desktop/src-tauri/binaries/securitai-$HOST$EXE"
