# ULPF V2 — Universal Log Pre-processing Framework

**Release candidate: 2.0.0rc1** · Team LOGUNIFYER · Smart India Hackathon 2026 / SIH26156 (team problem-statement reference)

ULPF is an offline-capable security log translation layer. It converts heterogeneous UTF-8 logs into a shared event representation while retaining original evidence, deterministic source attribution, and field-level provenance. It complements SIEM and analytics tools; it is not a SIEM, attack detector, or incident-response platform.

**Start here:** [Release runbook](docs/development/V2_RELEASE_RUNBOOK.md) · [Architecture](docs/architecture/V2_RELEASE_ARCHITECTURE.md) · [QA evidence](reports/v2_release_qa.md) · [Judge demonstration](docs/demo/V2_JUDGE_KIT.md) · [Competitor study](docs/development/V2_COMPETITIVE_COMPARISON.md)

> This branch is separate from the preserved V1 minor-project version. V2 is a release candidate, not a production-certified product. The historical README and design are available at [the V1 baseline](https://github.com/Vishwajeet805/ULPF-Universal-Log-Preprocessing-Framework/tree/dcd7df7e79548ebfd01c97c5710a1242e810c38b).

## What is implemented

| Capability | Implementation |
|---|---|
| Source adapters | FortiGate, Cisco ASA, Palo Alto, CEF, RFC 5424 Syslog, AWS VPC Flow Logs, LEEF, RFC 3164 Syslog, Suricata EVE; representative fixture variants |
| Evidence | Raw UTF-8 receipt, original uploaded file bytes and frame offsets, SHA-256, source/detection evidence and field provenance |
| Reliable processing | Atomic receipt/terminal writes, durable local SQLite jobs, idempotency, worker recovery/replay; bounded queues |
| Interoperability | Internal UES; validated **selected** ECS and OCSF network-event projections; local NDJSON / SIEM spool and cursor delivery |
| Unknown formats | Quarantine; offline template mining, suggested mappings, held-out fixture checks and explicit human approval |
| Live telemetry | Opt-in UDP/TCP Syslog, mutual TLS option, append-only UTF-8 file tail; local export spools |
| Forensics | HMAC-SHA256 receipt chain, verification, independently retained signed checkpoints; retention review and legal holds without deletion |
| Security & operations | Optional offline RBAC, request limits, local-host guard in portable launcher, plugin versioning, explorer, inspector, export |
| Distribution | Windows x64 portable candidate including CPython and runtime libraries; package-derived SBOM and detached Ed25519 release manifest |

```mermaid
flowchart LR
  A[Paste / file / live input] --> B[Raw receipts + SHA-256]
  B --> C[Durable queue or synchronous core]
  C --> D{Known source?}
  D -->|Yes| E[Versioned parser + YAML mapping]
  E --> F[Validate UES + provenance]
  F --> G[SQLite + forensic seals]
  D -->|No / invalid| H[Quarantine]
  H --> I[Offline template discovery]
  I --> J[Human review + fixture validation]
  J --> E
  G --> K[Explorer / Inspector]
  G --> L[NDJSON / ECS / OCSF / SIEM outbox]
```

## Run locally (Python 3.12 recommended)

Use a fresh checkout and a separate data folder. Do not run V2 against the college demonstration database or its original plugin workspace. Python 3.15 is not supported by this candidate's dependency setup.

Windows Command Prompt:

```cmd
git clone --branch release/v2.0 https://github.com/Vishwajeet805/ULPF-Universal-Log-Preprocessing-Framework.git ULPF-V2
cd ULPF-V2
py -3.12 -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python -m pytest -q
set "ULPF_DATA_DIR=%USERPROFILE%\ULPF-V2-Source-Data"
set "ULPF_LOCAL_HOST_GUARD=1"
python -m uvicorn ulpf.api:app --host 127.0.0.1 --port 8000
```

Linux/macOS: create the venv with `python3.12 -m venv .venv`, activate with `source .venv/bin/activate`, install/test as above, and use:

```sh
ULPF_DATA_DIR="$HOME/.local/share/ulpf-v2-source" ULPF_LOCAL_HOST_GUARD=1 \
python -m uvicorn ulpf.api:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. Optional RBAC is documented in the [security model and Phase 6 implementation](docs/development/V2_PHASE_6_SECURITY_FORENSICS.md). For shared machines, configure RBAC; loopback binding is not authentication.

## Portable Windows candidate

Use the exact reviewed Windows CI artifact from the repository's Actions tab. Verify the outer downloaded artifact and detached ZIP/SBOM proof against the independently recorded signer fingerprint before extraction. The CI key is ephemeral, not publisher authentication. Then extract the inner ZIP in a new folder and double-click `START_ULPF.cmd`; `STOP_ULPF.cmd` stops it gracefully. Default data is now `%LOCALAPPDATA%\ULPF-V2\data`, distinct from V1. See [offline setup](docs/deployment/OFFLINE_WINDOWS.md) and [release runbook](docs/development/V2_RELEASE_RUNBOOK.md).

## Reproduce evidence

```sh
python -m pytest -q
python scripts/final_validation_v2.py --events 1000 --runs 3
python scripts/phase7_rehearsal.py
python scripts/live_collectors_smoke.py
python scripts/queue_smoke.py
python scripts/interop_smoke.py
python scripts/onboarding_smoke.py
```

The [Phase 7 report](reports/v2_phase7_qa.md) covers 90 synthetic semantic positives across nine adapters, ten negative cases, sealed 1k/10k local benchmarks and research-only external corpus regression. The [release QA](reports/v2_release_qa.md) records the comparable V1/V2 benchmark on identical input. These are prototype measurements; no throughput, compliance, or threat-detection guarantee is made.

## Boundaries

- Supported adapters and schema projections cover documented representative formats/classes; not all vendors, firmware releases, all ECS/OCSF classes, or certification.
- HMAC evidence is tamper-evident under protected-key assumptions, not tamper-proof. Save checkpoints independently. Verification has a bounded scan of 50,000 seals; larger chains and rotation need further engineering.
- SQLite and local workers are the verified runtime. Hosted Vercel is an ephemeral demonstration with no durable workers/collectors/forensic service; do not use it for sensitive logs.
- Plugins are trusted Python code, not sandboxed. Do not install unreviewed third-party parser code. Rule-based onboarding requires review.
- Physical air-gap operation on the exact final package, independent signer custody, vulnerability/license assessment, independent holdout and production-scale load testing require explicit final sign-off. No external cloud/AI API is needed in the normal local preprocessing path.

## Project and documentation

[Documentation index](docs/README.md) · [Original SIH proposal and team materials in the V1 baseline](https://github.com/Vishwajeet805/ULPF-Universal-Log-Preprocessing-Framework/tree/dcd7df7e79548ebfd01c97c5710a1242e810c38b) · [Consolidated Phase 7 PR](https://github.com/Vishwajeet805/ULPF-Universal-Log-Preprocessing-Framework/pull/10)

ULPF was developed collaboratively by Team LOGUNIFYER: Aditya Jain, Shaurya Dubey, Pawani Sanghi, Vishwajeet Singh, Shourya Rai and Ramanjee Mishra (historical SIH project attribution). Review upstream dependency and data licenses before distributing or reusing code. Public GitHub availability alone is not a reuse license.
