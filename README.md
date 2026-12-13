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

> **Status: pre-1.0, local validation.** The Phase 0–9 pipeline is implemented, but this is not a production security product. Endpoint decisions are recorded only. The HTTP, TCP and DNS gateways can block traffic, so use `--observe` first and measure false positives.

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

File and process observations are recorded and shown. This build does not stop a process or remove a file automatically. Manual quarantine is available with `quarantine add`.

### Gateway Enforcement

`proxy run` and `tcp run` inspect live traffic. They can block a request or close a flow. Both gateways support `--observe` to record decisions without blocking.

### Controlled Decisions

| Decision | Meaning | Gateway behaviour |
|---|---|---|
| `allow` | No risk signal | Forward and record |
| `allow_and_log` | Low risk, worth watching | Forward and record; the reputation gate counts it |
| `hold` | Needs review or more inspection | Forward and mark as held |
| `block` | Policy says stop | HTTP 403, TCP connection close, DNS NXDOMAIN |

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

# Dashboard on loopback with a bearer token
securitai dashboard run --listen 127.0.0.1:8788
```

Run `securitai --help` for the full command list. The default database path is under macOS Application Support. Pass `--db` to choose another location.

## Security Limitations

Securitai is an evolving project. Observe-only endpoint mode is not a replacement for a firewall, endpoint protection or any other established control.

- **Detection is not prevention.** A recorded decision does not stop an action on the endpoint.
- **AI can be wrong.** Models can produce false positives and false negatives. Measure your own traffic with `--observe` first.
- **Pre-execution blocking is not implemented.** It needs the macOS endpoint security entitlement, a notarised system extension and root.
- **Automatic quarantine is not implemented.** Only manual `quarantine add` exists.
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
