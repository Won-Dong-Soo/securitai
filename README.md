# Securitai

<div align="center">

### Local security engine with on-device intelligence

Deterministic rules, compact embedded models and an auditable policy pipeline for file, process, HTTP, TCP, DNS and SMB events.

[Overview](#overview) · [Quick Start](#quick-start) · [Features](#features) · [Usage](#usage) · [Architecture](#architecture) · [Limitations](#security-model-and-limitations) · [Verification](#verification-and-performance)

</div>

---

## Overview

Securitai is a local-first security engine. It normalises endpoint, web and network activity into one event schema, then runs a **rules → AI → risk → policy** pipeline over every event. The result is stored in SQLite with a hash-chained audit log and can be inspected from the CLI or dashboard.

| Decision | Meaning | Gateway behaviour |
|---|---|---|
| `allow` | No risk signal | Forward and record |
| `allow_and_log` | Low risk, worth watching | Forward and record; the reputation gate counts it |
| `hold` | Needs review or more inspection | Forward and mark as held |
| `block` | Policy says stop | HTTP 403, TCP connection close, DNS NXDOMAIN; endpoints record it and can contain the file if enabled |

The project follows five rules:

- **Local by default.** Events, models, source context and audit data stay on the machine.
- **Rules are the guardrail.** Models add context, but they abstain rather than guess.
- **Observe first.** Endpoints only record by default. Gateways support `--observe`.
- **Evidence before block.** Models, imported signals and source flow cannot create a block alone.
- **No invented results.** Missing metrics stay `n/a`; limits are documented next to features.

> **Status: pre-1.0, local validation.** The Phase 0–9 pipeline and the zero-day operations layer are implemented, but this is not a production security product. Read [Security model and limitations](#security-model-and-limitations) before you enable enforcement.

---

## Quick Start

Requirements: Rust 1.82 or newer, macOS/Linux or Windows with MSVC. SQLite and all models are embedded; no external AI service is used.

```bash
git clone https://github.com/Won-Dong-Soo/securitai.git
cd securitai
cargo build --release -p securitai-cli

# Use a temporary database for a demo
./target/release/securitai --db /tmp/securitai-demo/demo.db status
./target/release/securitai --db /tmp/securitai-demo/demo.db scan README.md
./target/release/securitai --db /tmp/securitai-demo/demo.db \
  events ingest examples/events/mixed-batch.json

# Inspect what was recorded
./target/release/securitai --db /tmp/securitai-demo/demo.db events list --limit 10
./target/release/securitai --db /tmp/securitai-demo/demo.db rules list
```

To install the binary under `~/.local/bin` without sudo:

```bash
./scripts/install.sh
```

For a first traffic test, run the HTTP proxy in observe mode. It records blocks but forwards every request:

```bash
securitai proxy run --listen 127.0.0.1:8787 --mode reverse \
  --upstream 127.0.0.1:8080 --observe
```

See [Installation](#installation) for requirements and custom paths.

---

## How It Works

```mermaid
flowchart LR
    A[File, process, HTTP, TCP, DNS and SMB events] --> B[Normalise and validate]
    B --> C[Rule engine: 51 built-in rules + user rules]
    B --> D[On-device models: HTTP, TCP, SMB, zero-day, NEXUS]
    C --> E[Risk aggregation]
    D --> E
    E --> F[Policy: allow / allow_and_log / hold / block]
    F --> G[SQLite events, detections and audit chain]
    F --> H[CLI, dashboard and decision replay]
    F --> I[HTTP / TCP / DNS / SMB gateways]
    F --> J[Opt-in containment and vault]
```

- **Rules** are JSON data, not code. They cannot run commands, and field paths use an allowlist.
- **AI** runs offline. A model that cannot interpret an input abstains, and rules still apply.
- **Risk** does not average scores. The strongest weighted signal dominates, corroborating signals add a bounded bonus, and a failed analyser raises uncertainty.
- **Policy** maps risk and confidence to one decision. The explicit block gate can promote a `hold` only when its evidence rules are met.
- **Storage** records the event, redacted payload, decision, replay fingerprint and audit entry. Schema version is **v5**.

### Detection layers

| Layer | Role |
|---|---|
| Deterministic rules | Known patterns, exploit stages and protocol signatures |
| Semantic AI | Payload text and protocol meaning |
| Structural AI | Parser features and event structure |
| Source context | Local route → sink knowledge and canary routes |
| Risk and policy | Consolidation into one decision |
| Operations layer | Triage, evidence review, approval, response and recovery |

---

## Features

### Detection

- **51 built-in rules:** 14 non-HTTP (10 general + 4 exploit-stage invariant), 31 HTTP and 6 SMB. User rules use the same JSON format.
- **Bundled models:** all weights ship inside the binary. NEXUS ONNX bundles load from `models/nexus`.
- **Zero-day stage model:** scores six stages — `reachability`, `trigger`, `execution`, `persistence`, `impact` and `normal` — across file, process, HTTP, network, DNS and behaviour events.
- **Local source context:** `proxy run --app-source <file-or-dir>` maps routes to risky sinks (`sql`, `command`, `file`, `template`, `deserialize`) and canary paths. Source files never leave the machine.
- **Offline enrichment:** CycloneDX SBOM, attack surface inventory, virtual patches and advisory matching all work without network access.

| Model | Analysis |
|---|---|
| `ai-http-semantic` | HTTP payload semantics (2–5 character n-grams, logistic regression) |
| `ai-tcp-semantic` | Plaintext client-to-server TCP payloads |
| `ai-smb-structural` | SMB parser features only; never raw file bodies |
| `ai-zeroday` | Six-stage hybrid model: sparse n-gram + dense 167-feature MLP, 1.6 MiB, hold-only |
| `nexus` bundle | A–F ONNX models for binary, flow, log and HTTP sequence analysis |

**Zero-day model limits.** `ai-zeroday` is a compact statistical model (~120k parameters), not a large language model. Its reliability is capped at 0.55, so a model-only hit can hold (risk 55) but cannot block. On the fixed benchmark (7,322 items), benign false positives were 3 of 2,250 (0.13%), seen synthetic attacks 100% (2,300), unseen synthetic families 100% (800), and two unseen CAPEC HTTP families 83.55% (772). See [models/README.md](models/README.md) for details.

**Source-context limits.** Route and flow extraction is heuristic: sinks are associated at file level and routes are found by pattern, not a full AST/CFG proof. A source-only hit contributes risk 100 with reliability capped at 0.50, so it can hold (risk 50) but cannot block unless the explicit block gate accepts it as one of its evidence classes. Auto-discovery failure is a warning; an explicit invalid path stops start-up.

### Triage, review and the block gate

- **Three-colour review queue.** `zeroday triage` classifies recent decisions as observe, review or deterministic. Each item shows whether it is block-ready, lacks evidence, or was promoted by the block gate.
- **Judgment cards.** `zeroday card <detection_id>` combines event, evidence, rules, audit, source grounding, analyst labels and `block_readiness`.
- **Analyst labels.** `confirmed_threat`, `false_positive` and `needs_more_info` are stored locally with an audit entry. They do not change rules, models or decisions.
- **Dashboard review tab.** `dashboard run` serves a loopback dashboard with the review queue, judgment cards and feedback API (`GET /api/triage`, `GET /api/judgment/<id>`, `POST /api/feedback`).

**Explicit corroborated block gate.** By default, every model, source-flow, canary, circuit-breaker and imported-signal contribution stays in the hold band. `zeroday block-gate` is an opt-in policy gate. `enable` requires two distinct local accounts plus the configured Argon2id passphrase factor, increments the policy version and audits the change. When enabled, a `hold` becomes `block` only when all of these are true:

1. The base decision is still `hold` and no analysis failure occurred.
2. No HTTP direction or advanced-policy ceiling caps the event below `block`.
3. At least two independent evidence classes are present.
4. At least one is a deterministic anchor: a matched rule, a complete four-stage `download → execute → persist → exfil` behaviour chain, or a source canary route.
5. Aggregate risk and confidence reach `--min-risk` / `--min-confidence` (defaults `60.0` / `0.70`; confidence cannot be below the policy block floor).

`imported_signal`, `source_flow` and `model_signal` are corroborators only and can never satisfy the gate alone. Promotions add a `block-gate:` reason, a `block_gate.promote` audit entry and a `BlockGateReport`. `disable` returns the install to hold-only behaviour. This is a local policy control, not OS kernel enforcement, and dynamic evidence is not reconstructed by offline replay. See [examples/policy-block-gate.json](examples/policy-block-gate.json) and [docs/ZERODAY_ROADMAP.md](docs/ZERODAY_ROADMAP.md).

### Gateways and traffic enforcement

- **HTTP proxy** (`proxy run`): reverse or forward proxy with `--observe`, opt-in TLS interception (`--mitm-host`), body inspection, shadow virtual patches and local canary decoys.
- **TCP gateway** (`tcp run`): enforces by default and closes blocked flows. It inspects plaintext only; binary and encrypted protocols abstain.
- **SMB gateway:** opt-in with `--smb`. Encrypted SMB3 frames are counted as opaque, and file bodies are not inspected.
- **Fleet download hold:** `proxy run --hold-downloads` hashes complete HTTP response bodies up to `--hold-max-mb` (default 64 MiB). A body whose hash is on the fleet blocklist is saved to the encrypted vault and answered with 403. Event streams, upgrades and oversized bodies are forwarded. `Content-Encoding: gzip` bodies are hashed as received. In `--observe` mode the proxy counts `downloads_would_hold` and forwards the response.

HTTPS interception is opt-in only. The CA is never installed or trusted automatically, and only hosts passed to `--mitm-host` are decrypted. Only traffic that passes through a gateway is inspected.

### Endpoint containment and encrypted vault

`agent run --contain` copies a flagged file into the quarantine store. This is a time-buying measure, not a kernel block:

- The copy is verified against its SHA-256 before it counts as stored.
- The original stays in place unless `--contain-remove-original` is set.
- A moved file leaves a `*.securitai-quarantined.json` notice with its hash and restore command.
- Every action, including dry runs, enters the containment journal.
- `contain release <ID> --by <account> --second <account> --reason <why>` requires two different local accounts and records them.
- Running agents release expired actions every 30 seconds; `contain expire` does the same for one-shot runs.
- A repeat watch can contain an executable after it runs too often in a window.
- Containment policies can be loaded from a file with `--contain-policy`. See [examples/containment-policy.json](examples/containment-policy.json) and [scripts/download-noexec.sh](scripts/download-noexec.sh) (prints OS-level steps to make a download directory non-executable; changes nothing itself).

**Vault keys.** Copies are sealed with AES-256-GCM. In **passphrase mode** (`SECURITAI_VAULT_PASSPHRASE`), each copy gets a random salt and an Argon2id-derived key (`SQV2` header), and no key file is written. In **stored-key mode** (default), the key is 32 random bytes stored as `0600` in `vault-key` inside the quarantine directory, or supplied as 64 hex characters in `SECURITAI_VAULT_KEY` (`SQV1` header). `SECURITAI_VAULT_ENCRYPTION=off` stores plaintext copies. Files above 128 MiB are copied unencrypted because AES-GCM needs the whole body in memory. Older plaintext and `SQV1` copies remain readable.

A root-owned vault daemon is not included. Without it, stored-key mode protects copies from casual readers, not from the same user, malware running as that user, or anyone who copies the whole directory. Check `0700` on the vault directory and use a dedicated user or full-disk encryption for a stronger boundary.

### Zero-day operations layer

The 25 operations capabilities extend the engine without weakening its hold-first rules. Full status and limits are in [docs/ZERODAY_ROADMAP.md](docs/ZERODAY_ROADMAP.md).

| Area | Capabilities | Primary commands |
|---|---|---|
| Source map and canaries | Route/sink map, route priorities, tainted-flow evidence, canary routes, salt rotation, local decoy 404 | `zeroday map`, `proxy run --serve-canary --rotate-canary-salt` |
| Behaviour and drift | Persistent `download → execute → persist → exfil` circuit breaker (15-minute window), sparse/dense drift monitor | Built into the engine; `zeroday drift` |
| Virtual patches | TTL patches, dry-run patch lab, live-traffic shadow evaluation with optional scope/client filter | `patch add/lab/renew/remove/expire`, `proxy run --shadow-patch` |
| Exposure and advisories | Patch-expiry alerts, offline CVE/VEX advisory feed with digest/HMAC, freshness and `not_affected` checks | `zeroday exposure --advisory-feed` |
| Privacy-preserving signals | HMAC-signed, expiring hash-only bundles; `--min-hits`; preview/apply split; signed revocation list; seen-digest dedupe | `zeroday signals export/import/publish/fetch/revoke` |
| Approval and break-glass | Dual local accounts + optional Argon2id passphrase for patch, policy, renewal and playbook actions; single-use, time-limited break-glass token with post-review | `zeroday approval`, `patch --by/--second`, `patch break-glass-issue/remove/list/review` |
| Response and resilience | Dry-run or approved virtual-patch/hosts-block playbooks with rollback; deterministic read-only mutation fuzzing; red-team harness; survival modes; offline backup/restore | `zeroday playbook`, `zeroday fuzz`, `zeroday redteam`, `zeroday survival`, `zeroday backup/restore` |

Signal bundles and advisory feeds move through local files or directories only. There is no online CVE lookup, central signal server or automatic model/policy change.

### Platform and observability

- **Audit and replay:** hash-chained `audit_logs`, decision fingerprints, `decision replay`, and `decision counterfactual` for matched-rule explanations.
- **Benchmark gates:** `bench reproduce` and `bench gate` evaluate a labelled corpus and fail when recall or false-positive budgets are not met.
- **Dashboard and tail:** `dashboard run` (loopback, bearer token), `dashboard tail --alerts-only`, and fleet export/import/merge.
- **Attack surface scan:** `surface scan` reads metadata only and lists installers, executables, scripts, macro documents, archives and execute-bit mismatches. It never deletes or blocks a file.
- **Offline SBOM:** `sbom` emits CycloneDX 1.5 JSON from the `Cargo.lock` embedded at build time. It is an inventory, not a vulnerability verdict.
- **Privileged hosts block:** `privileged hosts-block <domain...>` writes a marked, reversible `0.0.0.0` block into the hosts file and requires administrator rights. This is DNS-level blocking only, not a firewall; it cannot stop literal-IP connections, and Windows support is not implemented.
- **Recovery metrics:** `zeroday posture` reports event-to-decision time, block-to-containment time and the age of the oldest unreleased containment. Missing samples stay `n/a`.

---

## Usage

Global flags: `--db <PATH>`, `--json`, `--models <DIR>`, `--no-ai` and `--ai-only`. Run `securitai --help` or `securitai <command> --help` for all options. The default database path is under macOS Application Support.

### Observe and review

```bash
# Observe local files and process table
securitai agent run --watch ~/Downloads --duration 60

# Rules and event inspection
securitai rules test examples/events/suspicious-process.json
securitai events list --limit 10
securitai dashboard tail --alerts-only

# Zero-day posture, self-check and triage
securitai zeroday posture
securitai zeroday self-check
securitai zeroday triage --limit 20
securitai zeroday card <detection_id>
securitai zeroday feedback set <detection_id> --label confirmed_threat --analyst alice

# Loopback dashboard
securitai dashboard run --listen 127.0.0.1:8788
```

### Traffic inspection

```bash
# Reverse proxy in observe mode
securitai proxy run --listen 127.0.0.1:8787 --mode reverse \
  --upstream 127.0.0.1:8080 --observe

# Observe mode with local application source context
securitai proxy run --listen 127.0.0.1:8787 --mode reverse \
  --upstream 127.0.0.1:8080 --app-source ~/src/my-app

# Shadow virtual patch and local canary decoy
securitai proxy run --listen 127.0.0.1:8787 --mode reverse \
  --upstream 127.0.0.1:8080 --shadow-patch candidate-rule.json \
  --shadow-scope /api/ --shadow-client 127.0.0.1 \
  --serve-canary --rotate-canary-salt

# Plaintext TCP gateway (enforces by default)
securitai tcp run --listen 127.0.0.1:9000 --upstream 127.0.0.1:6379
```

### Containment, fleet and recovery

```bash
# Dry-run containment first
securitai agent run --watch ~/Downloads --duration 120 \
  --contain --contain-dry-run --contain-path ~/Downloads

# Apply containment with a policy file
securitai agent run --watch ~/Downloads \
  --contain-policy examples/containment-policy.json

securitai contain list
securitai contain release <ID> --by "$USER" --second <second-account> \
  --reason "signed vendor installer"
securitai contain expire

# Share blocked hashes between hosts (counters and hashes only)
securitai fleet export --out fleet-a.json
securitai fleet import fleet-a.json
```

### Zero-day operations and policy

```bash
# Source map, exposure and drift
securitai zeroday map --app-source ~/src/my-app
securitai zeroday exposure --app-source ~/src/my-app
securitai zeroday drift
securitai zeroday redteam
securitai zeroday survival

# Configure dual-control passphrase (optional factor)
SECURITAI_APPROVAL_PASSPHRASE=... securitai zeroday approval set-passphrase
securitai zeroday approval status

# Explicit block gate: off by default
securitai zeroday block-gate status
securitai zeroday block-gate enable --min-evidence 2 --min-risk 60 \
  --min-confidence 0.70 --by alice --second bob
securitai zeroday block-gate disable --by alice --second bob

# TTL virtual patch with approval
securitai patch add candidate-rule.json --ttl-hours 24 --by alice --second bob
securitai patch lab candidate-rule.json --events 200
securitai patch list
securitai patch expire

# Emergency break-glass removal (administrator token, post-review required)
securitai patch break-glass-issue <rule_id> --operator root --reason "emergency"
securitai patch break-glass-review <token_id> --reviewer bob --note "reviewed"

# Playbooks, fuzzing and backup
securitai zeroday playbook run-patch candidate-rule.json --by alice --second bob --dry-run
securitai zeroday fuzz --iterations 64 --seed 20261224 \
  --min-recall 0.70 --fail-on-benign-block
securitai zeroday backup --out backup.db
securitai zeroday restore backup.db --to restored.db --confirm

# Signed hash-only signal feed
securitai zeroday signals publish --out-dir feed --days 7 --key key.bin --min-hits 2
securitai zeroday signals fetch --dir feed --key key.bin --apply

# Read-only platform tools
securitai surface scan --path ~/Downloads --limit 200
securitai sbom --out sbom.json
securitai privileged status
securitai privileged hosts-block malware.example --dry-run

# One-shot maintenance launcher outside the inspection gateway
# (creates no listener, tunnel, scheduled task or background service)
# Generate a dedicated client key, then register its public key on the NAS:
#   ssh-keygen -t ed25519 -N "" -C "securitai-maint@$(hostname -s)" \
#     -f ~/.ssh/securitai-maint_ed25519
#   /root/securitai/scripts/install-maintenance-endpoint.sh /path/to/key.pub
securitai set_admin_path mac --host 10.8.0.1 --user securitai-maint \
  --identity ~/.ssh/securitai-maint_ed25519
"$HOME/Library/Application Support/Securitai/admin-path/securitai-maintenance" status
```

#### Maintenance admin path

`securitai set_admin_path <win|linux|mac> --host <host>` writes only a
one-shot launcher for the selected client OS. It never starts a tunnel, opens
an admin port, registers a scheduled task or creates a background service.
The launcher sends exactly one of three fixed operations over SSH to the locked
`securitai-maint` account. The server-side forced command and root runner
accept only `status`, `check` and `upgrade` and reject everything else;
forwarding, agent forwarding, X11 and PTY requests are disabled.

Prepare the server side on the protected Linux host with
`scripts/install-maintenance-endpoint.sh <public-key-file>` and a dedicated
client key. The installer creates the locked account, installs the forced
command and root runner, writes the sudo allowlist, registers the public key
and reloads SSH. It changes no Securitai rule, gateway or firewall setting.
The optional `--dry-run` prints the launcher for any OS.

Launcher paths:

- macOS: `~/Library/Application Support/Securitai/admin-path/securitai-maintenance`
- Linux: `~/.local/bin/securitai-maintenance`
- Windows: `C:\ProgramData\Securitai\AdminPath\securitai-maintenance.cmd`

Launcher operations:

- `status` prints host, OS, OMV version, kernel, reboot flag and upgradable packages (read-only).
- `check` refreshes repository metadata and simulates a dist-upgrade without installing packages.
- `upgrade` runs `/usr/sbin/omv-upgrade` with signed repositories only; `--allow-unauthenticated` is removed.

Verified on the NAS test setup (Debian 13, OMV 8.11.0-3): `status` reported 3 upgradable packages; `upgrade` exited 0 and upgraded `libcpupower1`, `linux-cpupower` and `linux-libc-dev` to `6.12.124-1`; the next `status` reported `upgradable_count=0`. Arbitrary commands, command chaining and empty commands returned exit 64, PTY requests returned 255, and SSH forwarding was rejected with `administratively prohibited`. After the dedicated client key was installed, the old test key was removed and rejected. Securitai HTTP/SMB gateways stayed active with the same 403 and forwarding behavior.

Examples: `examples/rules/custom-block.json`, `examples/containment-policy.json`, `examples/policy-block-gate.json` and `examples/events/mixed-batch.json`.

---

## Architecture

```mermaid
flowchart TD
    A[Adapters: file, network, agents] --> B[Event validation and queue]
    B --> C[Rules]
    B --> D[AI analyzers]
    C --> E[Risk aggregation]
    D --> E
    E --> F[Policy and optional block gate]
    F --> G[Storage: events, detections, audit, schema v5]
    F --> H[CLI and dashboard]
    F --> I[HTTP / TCP / DNS / SMB enforcement]
```

`engine/runtime` is the only composition root. Rules, AI, policy, storage and event handling are separate crates. Zero-day operations modules (`triage`, `block_gate`, `circuit`, `exposure`, `signals`, `breakglass`, `playbooks`, `advisory`, `fuzzing`, `shadow_patch`, `survival`, and related modules) live in `engine/runtime` and use the same decision path.

| Layer | Main crates |
|---|---|
| Domain and schema | `engine/core`, `engine/event` |
| Detection | `engine/rules`, `engine/risk`, `engine/ai`, `engine/nexus` |
| Decision | `engine/policy`, `engine/runtime` |
| State | `engine/storage`, `engine/context`, `engine/throttle` |
| Traffic inspection | `web-module/middleware`, `web-module/proxy` |
| Observation | `adapters/file`, `adapters/network`, `agents/*` |
| Applications | `apps/cli`, `apps/cli-spec`, `apps/dashboard`, `apps/desktop` |
| Licensing and update | `licensing`, `update` |

---

## Installation

### Requirements

- Rust 1.82 or newer (verified with rustc 1.98.1)
- macOS, Linux or Windows with MSVC
- No external AI service. Inference is fully local.
- SQLite is compiled in through `rusqlite`; no system package is needed.
- Bun is needed only for the optional desktop app.

### Build from source

```bash
cargo build --release -p securitai-cli
# binary: target/release/securitai
```

### Install the binary

```bash
./scripts/install.sh      # builds, then copies to ~/.local/bin/securitai
./scripts/uninstall.sh    # removes the binary, keeps data
```

The installer uses no sudo and writes no system directories. Set `SECURITAI_PREFIX` to change the install path.

---

## Security model and limitations

Securitai is an evolving project. Observe-only endpoint mode is not a replacement for a firewall, endpoint protection or any other established control.

**Endpoint and containment**

- **Detection is not prevention.** A recorded decision does not stop an action on the endpoint. Pre-execution blocking needs the macOS Endpoint Security entitlement, a notarised system extension and root.
- **Containment is not a boundary and has a race.** It runs with the user's permissions, only file writes qualify, and a process is never stopped or moved. A running process keeps its open image, and a file can execute before the copy completes. The user can restore the file.
- **Quarantine is opt-in.** It runs only with `--contain` and does not scan files for new malware.
- **The vault key is not a boundary in stored-key mode.** The key belongs to the same user. Passphrase mode removes the key at rest, but the process environment and memory are still readable by that user. A privileged root daemon is not implemented.
- **TTL release needs a running agent.** `agent run` (or the user LaunchAgent) expires due actions every 30 seconds. A one-shot run must use `contain expire`; nothing expires while no agent runs.
- **Approval is a local-account check, not identity proof.** `--by` and `--second` must resolve to two different accounts on this host. This does not prove who typed them when two people share one login, and it has no per-user MFA. The shared Argon2id passphrase is an additional factor, not identity.

**Network and gateways**

- **No system-wide network filter.** Only traffic through the DNS, HTTP, TCP or SMB gateway paths is inspected. macOS Network Extension and memory-mitigation enforcement are not implemented and appear as gaps.
- **HTTPS needs opt-in interception.** Only hosts passed to `--mitm-host` are decrypted; the CA is never installed or trusted automatically.
- **TCP inspection is plaintext only.** TLS and binary protocols are not decoded; the AI abstains on those chunks.
- **SMB inspection is opt-in.** Pass `--smb`. Encrypted SMB3 frames are opaque, and file bodies are not inspected.
- **Download hold is narrow.** It needs `--hold-downloads`, a complete body and a hash already on the fleet blocklist. Event streams, upgrades and oversized bodies are forwarded. Gzip bodies are hashed as received.
- **Virtual patch expiry is not instant.** Expired patches are removed at engine start-up, every 30 seconds while `agent run` is active, and with `patch expire`. A long-running proxy or TCP gateway keeps the rule until it restarts or `patch expire` runs.
- **Hosts blocking is DNS-level and needs an administrator.** `privileged hosts-block` edits a marked block in the Unix hosts file. It cannot stop literal-IP connections, is not a firewall, and has no Windows implementation.
- **Block gate is a local policy control.** It is disabled by default, requires dual approval to enable, and only promotes a hold when independent evidence and a deterministic anchor exist. It is not kernel enforcement.

**Analysis, data and releases**

- **AI can be wrong.** Models can produce false positives and false negatives. The zero-day model is statistical and held-out CAPEC recall was 83.55%; its reliability is capped so it cannot block alone. Measure your own traffic with `--observe`.
- **Source analysis is heuristic.** Sinks are associated at file level and route extraction is pattern-based; unsupported languages and dynamic routing do not match. Auto-discovery failure is a warning.
- **Attack surface scan is advice.** It only reads metadata and lists risky file types and execute-bit mismatches.
- **The SBOM lists build-time crates only.** It does not enumerate other software on the host, and advisory matching needs an operator-supplied offline feed.
- **Signals and advisories are local files.** There is no online CVE lookup, central signal server, automatic model replacement or automatic policy change.
- **Dynamic evidence is not replayed.** Offline replay does not reconstruct canary, circuit, imported-signal, source-flow or model inputs; it reports analyzer differences instead.
- **Database encryption is not implemented.** Sensitive values are redacted before storage. Vault bodies have their own AES-256-GCM layer.
- **Benchmarks use synthetic corpora.** They do not guarantee results on real networks.
- **Development keys are in this build.** Licences and update manifests use development keys. Release builds must set `SECURITAI_LICENSE_PUBKEY` and `SECURITAI_UPDATE_PUBKEY`.
- **Some platform checks are unverified.** The Windows CLI cross-builds but has not run on a Windows host. The macOS desktop app was built but not signed, notarised or visually tested. Endpoint Security/Network Extension entitlements and notarisation cannot be verified on a normal user host.
- **Signed OS components are missing for some controls.** Pre-execution blocking, system-wide network filtering and memory mitigations (W^X, CFI, PAC, ASLR) remain unavailable gaps reported by `privileged status` and `zeroday posture`.

---

## Verification and performance

Verified on this host (details in [docs/RELEASE_VERIFICATION.md](docs/RELEASE_VERIFICATION.md)):

| Check | Result |
|---|---|
| `bash scripts/ci-gates.sh` | Passes format, workspace check, runtime/integration/proxy-ops/dashboard tests, redteam, mutation fuzz and backup/restore |
| Runtime library | 93 passed |
| Integration pipeline + zero-day ops | 33 + 10 passed |
| Proxy | 41 passed, 1 ignored |
| Policy + enforcement | 26 + 24 passed |
| Rules + security + performance | 51 + 5 + 13 passed |
| Dashboard | 8 passed |

Measured results from self-generated corpora:

| Evaluation | Attack detection | False positives |
|---|---:|---:|
| HTTP proxy, 10,000 requests | 7,000 / 7,000 | 0 / 3,000 |
| HTTP semantic model, held-out | 1,660 / 1,665 (99.70%) | 0 / 3,178 |

The HTTP proxy run had p50 81.4 ms and p95 154.4 ms. These figures come from a self-generated corpus and local hardware; they are not an independent benchmark and do not prove attack prevention in a live network.

A release microbenchmark of 100 benign HTTP events with a temporary SQLite database improved from a median of **71.9 ms to 14.6 ms** (about **4.9×**) after hot-path caching, single-pass rule evaluation and one-transaction event/detection/fingerprint persistence. This is a single-host microbenchmark, not a production throughput guarantee.

---

## Roadmap

Implemented:

- [x] Rule-based detection
- [x] On-device semantic AI for HTTP and TCP; structural AI for SMB
- [x] NEXUS A–F ONNX bundles
- [x] Observe-only endpoint monitoring and event logging with audit chain
- [x] HTTP, TCP and SMB gateways with opt-in enforcement
- [x] Decision replay, counterfactual analysis and benchmark gates
- [x] Client reputation gate for request floods
- [x] Opt-in endpoint containment with journal, tombstone, dry run and TTL release
- [x] Fleet hash sharing and proxy download hold
- [x] AES-256-GCM vault encryption and Argon2id passphrase mode
- [x] Two-account approval and automatic TTL release
- [x] Chunked and large download hold
- [x] Zero-day invariant posture, self-check, surface scan, TTL patches, offline SBOM and privileged hosts block
- [x] Three-colour triage queue, judgment cards and analyst labels
- [x] Source API map, tainted-flow evidence and canary routes
- [x] Virtual-patch lab and live shadow evaluation
- [x] Behaviour circuit breaker and hybrid drift monitor
- [x] Explicit corroborated block gate with dual-control enable/disable
- [x] Signed, expiring hash-only signal bundles with revocation
- [x] Dual-control approval, elevated break-glass removal and response playbooks
- [x] Read-only red-team harness, mutation fuzzing and survival budget
- [x] Offline backup and restore with integrity and audit verification

Planned or externally blocked:

- [ ] Privileged vault daemon (root, signed and notarised)
- [ ] MFA-backed dual approval
- [ ] Detection accuracy and false-positive evaluation on real traffic
- [ ] Expanded protocol analysis (TLS/binary beyond opt-in decryption)
- [ ] Controlled enforcement architecture for endpoints
- [ ] Advanced monitoring, reporting and external CI workflow integration

---

## Contributing

Contributions and technical discussions are welcome. Before you open a pull request:

1. Describe the proposed change and its motivation.
2. Explain the expected impact and security implications.
3. Include test or benchmark results.
4. Run the checks:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --no-deps
cargo test --workspace
```

Security changes must prioritise correctness, reliability and transparency. Do not weaken the hold-first rules or test assertions to make a change pass.

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — module dependencies, pipeline, risk and policy formulas
- [docs/EVENT_SCHEMA.md](docs/EVENT_SCHEMA.md) — event envelope and required fields
- [docs/RULES.md](docs/RULES.md) — rule format, operators and integrity
- [docs/API.md](docs/API.md) — Rust API, CLI and dashboard HTTP API
- [docs/PHASES.md](docs/PHASES.md) — Phase 0–9 status
- [docs/ZERODAY_ROADMAP.md](docs/ZERODAY_ROADMAP.md) — zero-day operations status and limits
- [docs/RELEASE_VERIFICATION.md](docs/RELEASE_VERIFICATION.md) — verified CI gates and externally blocked platform checks
- [models/README.md](models/README.md) — model files, serving paths and metrics

---

## License

Proprietary. The workspace declares `license = "Proprietary"` in `Cargo.toml`, and this repository grants no open-source licence. Premium features need a signed licence; check it with `securitai license status`.

---

<div align="center">

**Securitai**

*Local intelligence. Controlled security.*

</div>
