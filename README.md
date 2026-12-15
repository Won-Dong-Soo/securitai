# Securitai

<div align="center">

### Local security engine with on-device intelligence

Deterministic rules and bundled AI models for file, process, HTTP, TCP and DNS events.

[Overview](#overview) · [Features](#features) · [Architecture](#architecture) · [Installation](#installation) · [Usage](#usage) · [Roadmap](#roadmap)

</div>

---

## Overview

Securitai is a local-first security engine. It normalises endpoint, web and network activity into one event schema, then runs a **rules → risk → policy** pipeline over every event.

The engine combines deterministic security rules with small on-device models. Rules handle known patterns. The models add semantic and structural analysis. The risk layer combines both results, and the policy layer returns one decision: `allow`, `allow_and_log`, `hold` or `block`.

The project emphasises:

- Local execution and data control
- Deterministic detection logic
- AI-assisted semantic and structural analysis
- Observable and inspectable security decisions
- Controlled progression toward active enforcement

> **Status: pre-1.0, local validation.** The Phase 0–9 pipeline is implemented, but this is not a production security product. Endpoint decisions are recorded by default; opt-in containment can copy a flagged file into quarantine. The HTTP, TCP and DNS gateways can block traffic, so use `--observe` first and measure false positives.

## Features

### Hybrid Detection Engine

Combines 47 built-in rules with AI analysis. Rules are JSON data, not code. They cannot execute commands, and field paths are limited to an allowlist.

### AI-Assisted Network Analysis

The HTTP, TCP and SMB models are compiled into the binary. The NEXUS bundle loads from `models/nexus`. All inference runs offline; no external AI service is required.

| Model | Analysis |
|---|---|
| `ai-http-semantic` | HTTP payload semantics (2–5 character n-grams, logistic regression) |
| `ai-tcp-semantic` | Plaintext client-to-server TCP payloads |
| `ai-smb-structural` | SMB parser features only, never raw file bodies |
| `nexus` bundle | A–F ONNX models for binary, flow, log and HTTP sequence analysis |

### Local-First Processing

Events, models and audit data stay on the machine. The default store is SQLite, built with the bundled SQLite library.

### Observe-Only by Default on Endpoints

File and process observations are recorded and shown. This build does not stop a running process. Optional containment can copy a flagged file into quarantine (see below). Manual quarantine is also available with `quarantine add`.

### Gateway Enforcement

`proxy run` and `tcp run` inspect live traffic. They can block a request or close a flow. Both gateways support `--observe` to record decisions without blocking.

### Opt-in Endpoint Containment

The agent can copy a flagged file into the quarantine store. This is a time-buying measure, not a kernel block:

- the copy is verified against its SHA-256 before it counts as stored;
- the original stays in place unless `--contain-remove-original` is given;
- a moved file leaves a `*.securitai-quarantined.json` notice with its hash and restore command;
- every action goes into the containment journal, including dry runs;
- `contain release <ID> --by <account> --second <account> --reason <why>` restores the file, checks that both names are different local accounts (on Unix; the Windows build has no local account check yet), and records them;
- the running agent releases actions whose TTL has passed every 30 seconds; `contain expire` does the same for a one-shot run;
- the repeat watch contains an executable after it runs too often in a window;
- vault copies are sealed with AES-256-GCM.

```bash
# Dry run first: record what would be contained
securitai agent run --watch ~/Downloads --duration 120 \
  --contain --contain-dry-run --contain-path ~/Downloads

# Apply: copy and verify, keep the original
securitai agent run --watch ~/Downloads --contain \
  --contain-path ~/Downloads --contain-extension exe --contain-extension dmg

# Move the original and leave a notice in its place
securitai agent run --watch ~/Downloads --contain \
  --contain-path ~/Downloads --contain-remove-original

# Repeat watch: contain a binary after 5 runs in 10 minutes
securitai agent run --watch ~/Downloads --contain \
  --contain-path ~/Downloads --contain-repeats 5 \
  --contain-repeat-window 600

# Review, release or expire
securitai contain list
securitai contain release <ID> --by "$USER" --second <second-account> \
  --reason "signed vendor installer"
securitai contain expire

# Or load the whole policy from a file
securitai agent run --watch ~/Downloads \
  --contain-policy examples/containment-policy.json
```

A policy file can set `paths`, `extensions`, `max_size_bytes`, `trigger` (`block` or `hold`), `ttl_hours`, `repeat_executions`, `repeat_window_secs`, `dry_run` and `preserve_original`. See [examples/containment-policy.json](examples/containment-policy.json).

Only file writes (`file_created`, `file_modified`) qualify. A process is never stopped or moved. A hash imported with `fleet import` also triggers containment for a matching file, even when the event decision was `allow`. The repeat watch copies and can remove an executable after the policy threshold, whatever the per-event decision was. It is friction, not a block: the process keeps running from its already-open image, and the executable can finish before the copy.

### Encrypted Vault

Quarantine copies are sealed with AES-256-GCM. There are two key modes:

- **Passphrase mode:** set `SECURITAI_VAULT_PASSPHRASE`. Every copy gets a random salt and an Argon2id-derived key (`SQV2` header). No key file is written. The same passphrase must be set to restore the copy. A wrong or missing passphrase fails authentication.
- **Stored-key mode (default):** the key is 32 random bytes, stored as 64 hex characters in `vault-key` inside the quarantine directory with mode `0600`, or supplied as 64 hex characters in `SECURITAI_VAULT_KEY` (`SQV1` header).

Older plaintext copies still restore. Old `SQV1` copies still open in passphrase mode when `vault-key` or `SECURITAI_VAULT_KEY` is available. Set `SECURITAI_VAULT_ENCRYPTION=off` to store plaintext copies. Files larger than 128 MiB are copied unencrypted because AES-GCM needs the whole body in memory.

In stored-key mode the key belongs to the same user as the vault, so the key travels with the copies. Encryption protects a copied file from casual readers. It does **not** protect it from that user, from malware running as that user, or from anyone who can copy the whole directory. A passphrase removes the key at rest, but malware that reads the process environment or memory can still capture it.

The [noexec helper](scripts/download-noexec.sh) prints OS-level steps to make a download directory non-executable. It changes nothing by itself.

### Gateway Download Hold

`proxy run --hold-downloads` checks complete HTTP response bodies whose hash is on the fleet blocklist. A matching download is saved to the encrypted vault and answered with 403. The check is opt-in and hash-only: it does not scan for new malware at the gateway. Complete chunked bodies are decoded before hashing, and bodies are buffered up to `--hold-max-mb` (default 64 MiB). Event streams, protocol upgrades and bodies above the cap are forwarded without a hold decision. A body with `Content-Encoding: gzip` is hashed as received, so a browser that stores the decoded copy can differ from the stored hash. In `--observe` mode the gateway counts `downloads_would_hold` and still forwards the response.

```bash
# Reverse proxy that holds fleet-blocked downloads
securitai proxy run --listen 127.0.0.1:8787 --mode reverse \
  --upstream 127.0.0.1:8080 --hold-downloads

# Inspect what was held
securitai contain list
```

### Controlled Decisions

| Decision | Meaning | Gateway behaviour |
|---|---|---|
| `allow` | No risk signal | Forward and record |
| `allow_and_log` | Low risk, worth watching | Forward and record; the reputation gate counts it |
| `hold` | Needs review or more inspection | Forward and mark as held |
| `block` | Policy says stop | HTTP 403, TCP connection close, DNS NXDOMAIN; endpoints record it and can contain the file if enabled |

### Structured Event Logging

Every decision is stored in SQLite with a hash-chained audit log. You can inspect decisions in the dashboard, tail them in a terminal, replay them, or compare stored decisions with a candidate policy.

### Modular Architecture

Rules, AI analysis, event handling, storage and policy are separate crates. `engine/runtime` is the only composition root.

## Architecture

```mermaid
flowchart TD
    A[File, process, HTTP, TCP and DNS events] --> B[Normalise and validate]
    B --> C[Rule engine: 47 built-in plus user rules]
    B --> D[Local AI: HTTP, TCP and SMB models]
    C --> E[Risk aggregation]
    D --> E
    E --> F[Policy decision: allow, allow_and_log, hold or block]
    F --> G[SQLite audit log and hash chain]
    F --> H[Dashboard and terminal tail]
    F --> I[Gateway enforcement]
    F --> J[Opt-in containment and tombstone]
```

| Layer | Main crates |
|---|---|
| Domain and schema | `engine/core`, `engine/event` |
| Detection | `engine/rules`, `engine/risk`, `engine/ai`, `engine/nexus` |
| Decision | `engine/policy` |
| State | `engine/storage`, `engine/context`, `engine/throttle` |
| Traffic inspection | `web-module/middleware`, `web-module/proxy` |
| Observation | `adapters/file`, `adapters/network`, `agents/*` |
| Applications | `apps/cli`, `apps/dashboard`, `apps/desktop` |

## Detection Philosophy

| Layer | Responsibility |
|---|---|
| Rule engine | Deterministic detection of known patterns |
| Semantic AI | Contextual analysis of payload text |
| Structural AI | Protocol and structure analysis |
| Risk and policy | Consolidation into one decision |
| Event system | Logging, audit and inspection |

Rules and AI do different jobs. Rules are predictable and explainable. The models catch variants that no rule lists. AI is an analysis component, not an unquestionable source of truth: when a model cannot interpret an input, it abstains and the rules still apply.

## Development Status

<details>
<summary>Current implementation snapshot</summary>

- Phase 0–9 pipeline implemented
- 47 built-in rules: 10 non-HTTP, 31 HTTP, 6 SMB
- Bundled HTTP semantic, TCP semantic and SMB structural models
- NEXUS A–F ONNX bundle
- HTTP, TCP and SMB gateways with opt-in enforcement
- Opt-in endpoint containment with a journal, tombstone, dry run and TTL release
- Fleet hash sharing: a hash contained on one host blocks a scan on another
- SQLite storage with a hash-chained audit log
- Decision replay, counterfactual analysis and benchmark gates
- Loopback dashboard, terminal tail and fleet rollups

Measured results from a self-generated corpus:

| Evaluation | Attack detection | False positives |
|---|---:|---:|
| HTTP proxy, 10,000 requests | 7,000 / 7,000 | 0 / 3,000 |
| HTTP semantic model, held-out | 1,660 / 1,665 (99.70%) | 0 / 3,178 |

The HTTP proxy run had p50 81.4 ms and p95 154.4 ms. These figures come from a self-generated corpus and local hardware. They are not an independent benchmark, and they do not prove attack prevention in a live network.

</details>

## Installation

### Requirements

- Rust 1.82 or newer (verified with rustc 1.98.1)
- macOS, Linux or Windows with MSVC
- No external AI service and no Ollama setup. Inference is fully local.
- SQLite is compiled in through `rusqlite` and needs no system package
- Bun is needed only for the optional desktop app

### Build from Source

```bash
git clone https://github.com/Won-Dong-Soo/securitai.git
cd securitai
cargo build --release -p securitai-cli
```

The binary is written to:

```text
target/release/securitai
```

### Install the Binary

```bash
./scripts/install.sh      # builds, then copies to ~/.local/bin/securitai
./scripts/uninstall.sh    # removes the binary, keeps data
```

The installer uses no sudo and writes no system directories. Set `SECURITAI_PREFIX` to change the install path.

## Usage

The general detection workflow:

```mermaid
flowchart LR
    A[Event] --> B[Rule evaluation]
    B --> C[AI analysis]
    C --> D[Risk aggregation]
    D --> E[Policy decision]
    E --> F[Storage, dashboard, gateway]
```

All commands accept `--json`, `--db <PATH>`, `--models <DIR>`, `--no-ai` and `--ai-only`.

```bash
# Use a temporary database for a demo
securitai --db /tmp/securitai-demo/demo.db status
securitai --db /tmp/securitai-demo/demo.db scan README.md
securitai --db /tmp/securitai-demo/demo.db events ingest examples/events/mixed-batch.json

# Rules, decisions and logs
securitai rules list
securitai rules test examples/events/suspicious-process.json
securitai events list --limit 10
securitai dashboard tail --alerts-only

# Observe this machine: files and process table
securitai agent run --watch ~/Downloads --duration 60

# Reverse proxy in observe mode: record blocks, forward every request
securitai proxy run --listen 127.0.0.1:8787 --mode reverse \
  --upstream 127.0.0.1:8080 --observe

# Plaintext TCP gateway: enforce by default, close blocked flows
securitai tcp run --listen 127.0.0.1:9000 --upstream 127.0.0.1:6379

# Opt-in containment: dry run, then review the journal
securitai agent run --watch ~/Downloads --duration 120 \
  --contain --contain-dry-run --contain-path ~/Downloads
securitai contain list

# Share blocked hashes between hosts (counters and hashes only)
securitai fleet export --out fleet-a.json
securitai fleet import fleet-a.json

# Dashboard on loopback with a bearer token
securitai dashboard run --listen 127.0.0.1:8788
```

Run `securitai --help` for the full command list. The default database path is under macOS Application Support. Pass `--db` to choose another location.

### Deferred: Privileged Vault Daemon

A root-owned vault daemon is not in this build. It cannot be built or verified safely from a normal user session:

- it needs a privileged helper plus an install step (`launchd` on macOS, `systemd` on Linux);
- macOS needs a Developer ID signature, notarisation and a hardened runtime; an ad-hoc binary cannot register a privileged helper;
- the install flow asks an administrator for approval, and an agent must not trigger that prompt;
- without those pieces, a test would only cover a non-root stub, not the real trust boundary.

Verifiable alternatives that work today: keep the vault in a directory owned by a dedicated user, enable FileVault (or full-disk encryption), check `0700` on the directory and `0600` on the key, and use `SECURITAI_VAULT_PASSPHRASE` so no key file is written. The containment journal and release flow are unchanged by a future daemon, so its protocol can be tested as a normal user first and installed later with a signed package.

## Security Limitations

Securitai is an evolving project. Observe-only endpoint mode is not a replacement for a firewall, endpoint protection or any other established control.

- **Detection is not prevention.** A recorded decision does not stop an action on the endpoint.
- **Containment is not a boundary.** It runs with the user's permissions. The user can restore the file, and a process that is already running is not stopped.
- **Containment has a race.** The agent acts after the file event. A file can execute before the copy completes.
- **Download hold is narrow.** It needs `--hold-downloads`, a complete body and a hash that is already on the fleet blocklist. Event streams, upgrades and bodies above `--hold-max-mb` are forwarded. The gateway does not scan new files.
- **The vault key is not a boundary in stored-key mode.** The key belongs to the same user, and a privileged root daemon is not implemented. Passphrase mode (`SECURITAI_VAULT_PASSPHRASE`) removes the key at rest, but the process environment and memory are still readable by the same user. A separate user or full-disk encryption is the stronger control.
- **Approval is a local-account check, not an identity check.** `contain release` now requires `--by` and `--second` to resolve to two different accounts on this host, and stores those names and uids in the audit chain. It still cannot tell who typed the names when two people share one login, and it has no MFA.
- **TTL release needs a running agent.** `agent run` (or the user LaunchAgent) expires due actions every 30 seconds. A one-shot run must use `contain expire`; nothing expires while no agent runs.
- **AI can be wrong.** Models can produce false positives and false negatives. Measure your own traffic with `--observe` first.
- **Pre-execution blocking is not implemented.** It needs the macOS endpoint security entitlement, a notarised system extension and root.
- **Quarantine is copy-based and opt-in.** It runs only with `--contain`, and only for a block decision or a fleet hash match; it does not scan files for new malware.
- **No system-wide network filter.** Only traffic that passes through the DNS proxy, HTTP proxy or TCP gateway is inspected.
- **HTTPS needs opt-in interception.** Only hosts given to `--mitm-host` are decrypted. The CA is never installed or trusted automatically.
- **TCP inspection is plaintext only.** TLS and binary protocols are not decoded; the AI abstains on those chunks.
- **SMB inspection is opt-in.** Pass `--smb`. Encrypted SMB3 frames are counted as opaque and file bodies are not inspected.
- **Benchmarks use synthetic corpora.** They do not guarantee results on real networks.
- **Development keys are in this build.** Licences and update manifests are signed with development keys. Release builds must set `SECURITAI_LICENSE_PUBKEY` and `SECURITAI_UPDATE_PUBKEY`.
- **Database encryption is not implemented.** Sensitive keys are redacted before storage.
- **Windows runtime is not verified.** The CLI cross-builds for `x86_64-pc-windows-msvc`, but it was not run on a Windows host. The macOS desktop app was built, but not signed, notarised or run through a visual test.

## Roadmap

- [x] Rule-based detection
- [x] AI semantic analysis for HTTP and TCP
- [x] AI structural analysis for SMB
- [x] NEXUS A–F ONNX bundles
- [x] Observe-only endpoint monitoring
- [x] Event logging with audit chain
- [x] HTTP, TCP and SMB gateways with enforcement
- [x] Decision replay and counterfactual analysis
- [x] Benchmark reproduction and false-positive gate
- [x] Client reputation gate for request floods
- [x] Opt-in endpoint containment with journal and tombstone
- [x] Dry-run containment and TTL release
- [x] Fleet hash sharing
- [x] Proxy download hold for fleet-blocked bodies
- [x] AES-256-GCM vault encryption
- [x] Passphrase-derived vault key (Argon2id)
- [x] Two-account release approval on the local host
- [x] Automatic TTL release while the agent runs
- [x] Chunked and large download hold (up to `--hold-max-mb`)
- [ ] Privileged vault daemon (root, signed and notarised)
- [ ] MFA-backed dual approval
- [ ] Detection accuracy evaluation on real traffic
- [ ] False-positive reduction on real traffic
- [ ] Expanded protocol analysis
- [ ] Controlled enforcement architecture for endpoints
- [ ] Advanced monitoring and reporting

## Contributing

Contributions and technical discussions are welcome.

Before you submit a change:

1. Describe the proposed change.
2. Explain the motivation and expected impact.
3. Include test or benchmark results.
4. Identify security implications.

Run these checks before you open a pull request:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --no-deps
cargo test --workspace
```

Security changes must prioritise correctness, reliability and transparency.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — module dependencies, pipeline, risk and policy formulas
- [docs/EVENT_SCHEMA.md](docs/EVENT_SCHEMA.md) — event envelope and required fields
- [docs/RULES.md](docs/RULES.md) — rule format, operators and integrity
- [docs/API.md](docs/API.md) — Rust API, CLI and dashboard HTTP API
- [docs/PHASES.md](docs/PHASES.md) — Phase 0–9 status
- [models/README.md](models/README.md) — model files, serving paths and metrics

## License

Proprietary. The workspace declares `license = "Proprietary"` in `Cargo.toml`, and this repository grants no open-source licence. Premium features need a signed licence; check it with `securitai license status`.

---

<div align="center">

**Securitai**

*Local intelligence. Controlled security.*

</div>
