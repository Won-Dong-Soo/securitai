#!/usr/bin/env bash
# Local/CI release gates for Securitai.
#
# The platform-specific checks that need Apple/Windows signing infrastructure
# are intentionally not run here; see docs/RELEASE_VERIFICATION.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "==> format check"
cargo fmt --all -- --check

echo "==> workspace check (all targets)"
cargo check --workspace --all-targets

echo "==> engine runtime tests"
cargo test -p securitai-runtime --lib

echo "==> integration tests"
cargo test -p securitai-tests --test integration_pipeline --test zeroday_ops

echo "==> proxy zero-day operations tests"
cargo test -p securitai-proxy --test zeroday_ops

echo "==> dashboard tests"
cargo test -p securitai-dashboard --lib

echo "==> CLI gates (redteam + mutation fuzz + backup/restore)"
cargo build -q -p securitai-cli
BIN="$ROOT/target/debug/securitai"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/securitai-ci-XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
DB="$TMP/ci.db"

"$BIN" --db "$DB" events ingest examples/events/mixed-batch.json >/dev/null
"$BIN" --db "$DB" zeroday redteam --json >"$TMP/redteam.json"
"$BIN" --db "$DB" zeroday fuzz --iterations 64 --seed 20261224 --min-recall 0.70 --fail-on-benign-block >"$TMP/fuzz.txt"
"$BIN" --db "$DB" zeroday backup --out "$TMP/backup.db" >/dev/null
"$BIN" zeroday restore "$TMP/backup.db" --to "$TMP/restored.db" --confirm >/dev/null
"$BIN" --db "$TMP/restored.db" status --json >/dev/null

printf 'CI gates passed: redteam, mutation fuzz (recall >= 0.70, zero benign restriction), backup/restore.\n'
