# V2 Phase 1 — Performance & Evidence Foundation

Status: feature branch; review before merging into develop/v2. Stable minor-project release and main are not modified. Baseline: dcd7df7e79548ebfd01c97c5710a1242e810c38b.

## Changes

- Validate the complete accepted request before any receipt is committed. One atomic receipt transaction stores raw events and, for actual file uploads, the original byte body plus event-frame offsets.
- Raw receipts are committed **before** detection, parsing, mapping or schema validation. Terminal normalized/quarantine outcomes and receipt statuses commit atomically in chunks of up to 128 events. No change to SQLite journal/synchronous settings.
- A failed receipt transaction rolls back the whole receipt. A failed terminal chunk leaves that chunk and subsequent receipts pending; earlier committed chunks survive. No result is acknowledged as stored until its terminal transaction commits.
- New additive SQLite tables: `raw_files` and `file_event_frames`. Existing rows/UES fields remain compatible. Uploaded UTF-8 files retain exact CRLF, blank lines, Unicode and trailing bytes even when event framing excludes whitespace-only lines. Offsets are zero-based, half-open byte intervals; `frame_end_byte` includes a line separator where present.
- Original file download, SHA-256 validation and linked frame metadata in the Inspector. UI uses the selected File body, rather than sending a newline-normalized textarea. Editing the preview switches to text ingestion. CLI also submits original file bytes.
- File uploads keep the existing array response and add `X-ULPF-File-ID`. Existing event/raw APIs add file-evidence metadata only for linked receipts. Overview adds pending count.

## Evidence API (existing operator guard applies)

| Method | Path | Purpose |
|---|---|---|
| POST | /api/v1/ingest/file?split_lines=true | Accept UTF-8 body; return existing results plus file ID header |
| GET | /api/v1/evidence/files | List receipts (metadata) |
| GET | /api/v1/evidence/files/{file_id} | File digest, integrity, byte length, status counts |
| GET | /api/v1/evidence/files/{file_id}/frames?limit=100&offset=0 | Ordered raw receipt IDs and byte ranges |
| GET | /api/v1/evidence/files/{file_id}/content | Exact file attachment; 409 if digest check fails |
| GET | /api/v1/evidence/pending | Metadata for nonterminal receipts, including legacy intermediate statuses |

## Reproducible benchmark

Same host, Python 3.12.16, SQLite 3.55.0, pinned requirements, synthetic five-adapter corpus, three fresh databases per condition and 500 events per run. Both versions use SQLite DELETE journal and synchronous=FULL. Core-engine timing excludes HTTP, network and DB initialization; includes receipt, parse, normalization and terminal writes. Every run verified 500 stored/raw events and zero quarantine/pending. The batch latency values in JSON are **per call**, not per event.

| Metric | V1 median events/s | Phase 1 median events/s | Speedup |
|---|---:|---:|---:|
| Serial (batch 1) | 402.27 | 485.97 | 1.21x |
| Batch 100 | 391.02 | 2225.56 | 5.69x |

Raw results: [v2_phase1_benchmark.json](../../reports/v2_phase1_benchmark.json).

Reproduce from the candidate repo root using a separate baseline checkout and the same Python environment:
```bash
python scripts/benchmark_v2.py --repo-root /path/to/baseline --events 500 --batch-size 100 --runs 3
python scripts/benchmark_v2.py --repo-root . --events 500 --batch-size 100 --runs 3
# Repeat with --batch-size 1 for serial comparison.
python -m pytest -q
node --check ulpf/static/app.js
python scripts/browser_smoke.py
```

Local tests: 79 baseline tests passed; 92 candidate tests passed (one existing AnyIO deprecation warning). Node syntax check passed. Browser smoke test extended for file-byte round trip and edited-preview behavior. Local browser could not launch because the environment's Chromium executable was absent; browser/CI validation must pass before merge.

## Boundaries and next phase

- Accepted UTF-8 bodies only; existing file/event/batch limits still apply. Not an arbitrary binary or streaming log collector. Paste inputs preserve submitted text, not original external file bytes. Existing legacy receipts cannot reconstruct missing file delimiters.
- Same content submitted twice intentionally creates separate occurrence receipts. SHA-256 detects mismatches against the stored digest; it is not tamper-proof against a privileged writer who can change both content and digest.
- Pending receipts are visible, but automatic replay, request idempotency, durable asynchronous queue and retry policy are not implemented yet. Design Phase 2 to assign durable jobs/claims, use explicit client idempotency keys scoped by operator/source with request-body hash, preserve receipt identity, and version the processing attempt by parser/mapping/schema. Define retries and leases; do not deduplicate distinct real-world occurrences by content hash alone.
- SQLite remains a local prototype store. Production throughput, long-running load, WAL/queue/worker tuning, security hardening and external immutable anchoring need additional validation. File vault adds storage overhead.
- Run V2 with a separate database and plugin workspace (e.g. ULPF_DB_PATH and ULPF_PLUGIN_DIR); do not point an experimental runtime at the college demo's data. Back up before migrating any existing database.
