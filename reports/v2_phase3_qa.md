# ULPF V2 Phase 3 — Implementation and QA report

**Scope:** Parser coverage, ECS/OCSF-aligned interoperability, canonical and projection validation.  
**Feature branch:** `feature/v2-schema-interoperability`  
**Base:** `feature/v2-async-ingestion` at `f3d60f4f3537cfbca1372251bcde6f540811852b`  
**Disposition:** Core/API regression PASS. Browser, remote CI and Windows offline package verification pending; do not merge the stable release.

## 1. Implementation

- Nine built-in adapters (five previous plus AWS VPC v2 default flow logs, IBM LEEF 1/2, RFC3164 structured network profile, Suricata EVE JSON alert with explicit final verdict). Coverage claim is limited to the documented source profiles and synthetic corpus.
- CEF parser 1.1.0: escaped header/extension values and duplicate/header field collision refusal.
- Equal top-confidence sources quarantined as AMBIGUOUS_SOURCE with raw receipt and attempt report.
- Strict typed UES v0.1 validation during ingestion (IDs, typed non-truncating casts, IP/port/time/confidence, raw SHA-256); local Draft 2020-12 schema + model validation of persisted UES at Inspector and export boundaries.
- Versioned ECS 8.17.0 and OCSF 1.3.0 aligned network-decision projections with separately checked-in subset schemas, cross-field checks, original raw evidence, parser/mapping versions, trace, extensions, and independent raw receipt comparison.
- Export API validates all requested records before returning NDJSON, rejects unsupported projection with 422; single-event preview + profile metadata API; original UES export retained. Explorer export buttons and reproducible nine-source sample.

## 2. Test results

Environment: isolated Linux workspace; Python 3.12.16, SQLite 3.55.0; FastAPI 0.128.2, Pydantic 2.13.4, PyYAML 6.0.3, jsonschema 4.26.0. Final local suite: **163 passed, 1 warning in 23.46s** (baseline 110 tests; 53 new parametrized cases; warning is Starlette/AnyIO alias deprecation).

| Gate | Observed result |
|---|---|
| Existing Phase 1/2 and historical regressions | PASS — previous 110 cases retained (registry count expectations updated for nine built-ins) |
| Nine adapter ALLOW/DENY matrix | PASS — 18/18 UES validated, expected parser/action, original hash, both projections and trace |
| Malformed/unsupported input | PASS — 15 targeted negative cases preserved and quarantined; includes missing timezone, contradictory/duplicate attributes, invalid IP/ports, missing final Suricata verdict and invalid JSON |
| CEF escape + collision; equal-confidence ambiguity | PASS |
| Invalid UES / target projection | PASS — type, IP, range, timestamp, identity/action consistency, raw SHA, no extra field, hash mismatch; non-truncating integer cast |
| Inspector revalidation / independent receipt mismatch | PASS |
| HTTP queue and interoperability | PASS — 19 jobs; 18 stored, 1 quarantined; 18 raw integrity checks; 18 ECS and 18 OCSF records, each 9 ALLOW + 9 DENY |
| Incomplete network UES | PASS — 422 for whole ECS/OCSF export; all 19 UES events retained after adding incomplete event |
| Existing real HTTP queue restart | PASS — persisted jobs, exact file bytes, restart drain, idempotency conflict, inspector and export |
| JS syntax and HTML/API route delivery | PASS — node --check and real HTTP links served |
| Browser smoke / download / layout | BLOCKED locally — /usr/bin/chromium wrapper exists but actual /usr/lib/chromium/chromium executable is missing. Extended Playwright script is wired to CI; not recorded as PASS. |
| GitHub Actions | PENDING — must pass before merge |
| Windows offline distributable / real anonymized telemetry / external SIEM | NOT RUN — not claimed validated |

Evidence: [HTTP interoperability JSON](v2_phase3_http_smoke.json), [queue regression JSON](v2_phase3_queue_regression.json), [benchmark JSON](v2_phase3_benchmark.json), [test source](../tests/test_v2_schema_interoperability.py), [synthetic dataset](../datasets/v2_phase3_network_decisions.log).

## 3. Performance regression check

Identical legacy synthetic corpus and same host, fresh SQLite DB per run, 500 events × 3 runs, batch 100. Core ingestion only.

| Metric | Phase 2 base | Phase 3 |
|---|---:|---:|
| Median events/sec | 1,863.49 | 1,529.23 |
| Stored per run | 500 | 500 |
| Quarantined per run | 0 | 0 |
| Pending per run | 0 | 0 |

Phase 3 median is approximately **17.94% slower** than this short Phase 2 control. Additional detection rules, stricter validation and receipt hashing are deliberate overhead. An earlier generic schema interpreter on every ingestion caused a much larger regression; final implementation uses strict typed ingestion validation and independently validates persisted events against JSON Schema at inspection/export. Do not treat shared-compute synthetic throughput as a production capacity or Windows benchmark. Repeat with larger, diverse/anonymized corpora, realistic event rates and a controlled host before making scale claims.

## 4. Reproduction

From a clean separate V2 workspace (Windows uses `py` below; Linux uses `python`):
```cmd
py -m pip install -r requirements.txt
py -m pytest -q
py scripts/interop_smoke.py
py scripts/queue_smoke.py
node --check ulpf/static/app.js
py -m pip install playwright==1.62.0
py -m playwright install chromium
py scripts/browser_smoke.py
py scripts/benchmark_v2.py --events 500 --batch-size 100 --runs 3
```

## 5. Limits and merge gate

These are **ULPF local network-decision profiles aligned to ECS/OCSF, not full official schema conformance, all-source compatibility or external SIEM integration**. Unsupported event classes, action taxonomy, incomplete endpoints, nonstandard source layouts and ambiguous detection are deliberately rejected or quarantine-preserved. See [profile documentation](../docs/development/V2_PHASE_3_SCHEMA_INTEROPERABILITY.md) for semantics and official source links. The UI links use whole-store exports capped at the first 1,000 events; individual event previews remain available. A new Windows offline build must include jsonschema and dependencies. Keep original minor-project release unchanged; review PR chain from Phase 1 then Phase 2 then Phase 3 and require green remote CI/Playwright before merging. The raw SHA is an integrity check, not an immutable evidence ledger.
