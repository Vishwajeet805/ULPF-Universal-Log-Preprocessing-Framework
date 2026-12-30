# ULPF V2 Phase 2 — Reliable asynchronous ingestion

**Status:** implementation and automated core/API validation complete on feature/v2-async-ingestion; browser and remote CI gate pending. Stacked on Phase 1 Windows fix commit `d41ecd3beb6fbcd37c3eb620bd4eddb3132177b7`, not on the stable college release.

## Architecture and guarantees

```
POST /api/v2/queue/batch or /file   (optional Idempotency-Key)
    │  validate whole request + configured limits
    ▼
SQLite transaction: original file (if any) + raw receipts + request + jobs
    │  commit → HTTP 202 + request ID / Location
    ▼
Persistent jobs: PENDING → RUNNING (lease + token + attempt)
    │                        │
    │               transient failure / expired lease
    │                        ▼
    │                   RETRY → RUNNING
    │                        └────────→ DEAD (attempt limit)
    ▼
Atomic outcome + raw terminal status + queue completion
    ├─ STORED → normalized events / Inspector / export
    └─ QUARANTINED → review / onboarding / explicit replay
```

- One job per event occurrence, grouped by request. All submitted raw receipts and jobs are accepted together or rolled back together. File framing and exact UTF-8 upload preservation from Phase 1 remain intact.
- Optional **Idempotency-Key** scoped to this single-operator database. Same key and same canonical request digest returns the existing request; changed body, source type or split option returns HTTP 409. Without a key, identical occurrences are intentionally distinct. Capacity checked under the same transaction; 429 with Retry-After when full.
- Local worker threads claim bounded batches under a SQLite write transaction. Each claim has a finite wall-clock lease and unique fencing token; expired leases can be reclaimed on the next poll. Stale workers cannot commit outcomes. A result and its raw status and queue completion share one transaction.
- Transient preparation/storage failures retry with bounded exponential backoff; default three total attempts per generation. Expired final attempts go DEAD. Raw SHA-256 mismatch goes DEAD immediately (replay refused until reviewed). Parser/validation failures are quarantined as before rather than endlessly retried.
- Explicit replay of DEAD or previously quarantined **async** jobs uses the original raw ID, increments generation, resets attempts, archives any previous quarantine in ingest_replays, and retains all processing attempts. Successful STORED jobs are not replayed. Quarantine count reflects current outcomes, not historical attempts.
- Attempt history records worker, generation, attempt, start/end/outcome/error code and stored-event parser/mapping/schema versions. Replay uses current registry configuration; does not pin a historical plugin version.
- SQLite remains DELETE journal / FULL synchronous by default. No required Redis, Kafka, cloud or network service. Existing synchronous v1 API and CLI remain compatible. Local worker startup/shutdown uses FastAPI lifespan. The hosted ephemeral Vercel demo explicitly rejects async submission with 503 instead of promising durability.
- Existing UI gains Queue lines in background, a Queue navigation view, status counts, recent requests/progress, paginated job detail, replay and stored-event Inspect. Original synchronous controls remain.

## Local configuration and API

Use a separate V2 database and plugin workspace. Never point the experimental runtime at the college demonstration data.

Environment variables:
- ULPF_QUEUE_WORKERS: default 2, range 0–8. Zero accepts persistent jobs but does not process until workers are enabled on restart.
- ULPF_QUEUE_CLAIM_SIZE: default 32, range 1–128.
- ULPF_QUEUE_MAX_ATTEMPTS: default 3, range 1–10.
- ULPF_QUEUE_MAX_ACTIVE: default 50000, range 1–1000000.
- Default lease 60s, retry base 1s, idle poll 250ms (configurable in code/tests).
- Existing request-body limits and operator authentication apply. Run on localhost or configure the existing operator guard and HTTPS; do not expose sensitive logs publicly.

| Endpoint | Method | Purpose |
|---|---|---|
| /api/v2/queue/batch | POST | JSON payloads array, 202 |
| /api/v2/queue/file?split_lines=true | POST | Exact UTF-8 file body, 202 and file ID |
| /api/v2/queue/stats | GET | Queue counts and live workers in this process |
| /api/v2/queue/requests | GET | Paginated latest requests |
| /api/v2/queue/requests/{request_id} | GET | Request state and counts |
| /api/v2/queue/requests/{request_id}/jobs | GET | Paginated jobs, result / reason / event ID |
| /api/v2/queue/jobs/{job_id}/attempts | GET | Attempt timeline |
| /api/v2/queue/jobs/{job_id}/replays | GET | Prior replay/quarantine history |
| /api/v2/queue/jobs/{job_id}/replay | POST | Explicit retry of dead/quarantined occurrence |

Examples (local shell, synthetic data):
```bash
curl -X POST http://127.0.0.1:8000/api/v2/queue/batch \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: demo-001' \
  -d '{"payloads":["unknown synthetic log"]}'
```
The response acknowledges durable receipt, not successful normalization. Poll the response Location. Request COMPLETED_WITH_FAILURES indicates at least one DEAD job; COMPLETED includes expected quarantine as a separate outcome count.

## QA evidence

- **110 pytest tests passed** on clean Phase 2 source under Python 3.12.16, pinned dependencies, 1 existing AnyIO deprecation warning. Includes 93 Phase 1 regressions + 17 Phase 2 tests. Covered transaction rollback and capacity, concurrent idempotency, lease expiry/fencing, actual subprocess crash, exponential retry, terminal rollback, integrity mismatch, four concurrent workers, persisted replay after real parser onboarding, authentication/body bounds, serverless refusal, worker lifecycle.
- **Real HTTP smoke PASS**: start with zero workers, submit 10 known and 2 file-framed events, preserve all 12 raw receipts, restart with 2 workers, 11 stored / 1 quarantined, exact file recovered, idempotency survives restart, conflict rejected, Inspector SHA-256 verified, zero active jobs, valid NDJSON. [Smoke report](../../reports/v2_phase2_http_smoke.json).
- Node syntax check and Python script compile pass. Browser smoke expanded to queue submission, live job status, inspector and seven screens across two viewports. Chromium unavailable in the execution environment (official download blocked); do not claim a browser pass. GitHub Actions includes both HTTP and browser tests; wait for remote result before merging.
- [Queue benchmark](../../reports/v2_phase2_queue_benchmark.json): 3 fresh SQLite databases, 500 sanitized synthetic events per run, two worker threads, queue poll 50ms for this benchmark only. Median acceptance **25.268 ms** (durable commit), median completion **524.757 ms**, median end-to-end throughput **952.82 events/s**. Every run stored 500; 0 dead, quarantine or pending. Completion includes polling granularity and queue durability overhead. Core local test, not HTTP latency, production capacity, or a direct speedup over Phase 1.

Reproduce in a clean checkout with pinned requirements:
```bash
python -m pytest -q
node --check ulpf/static/app.js
python scripts/queue_smoke.py
python scripts/benchmark_queue.py --events 500 --workers 2 --runs 3
python -m playwright install chromium
python scripts/browser_smoke.py
```
If manual onboarding has changed the source plugin directory, use a fresh Git worktree for the tests; the packaged five-adapter baseline is intentional. Do not remove user-created plugins to make tests pass.

## Limitations and merge gate

- At-least-once processing attempts, **one committed terminal result per receipt**, not guaranteed exactly-once execution of plugin code. Fencing prevents stale database writes, not arbitrary external side effects. Plugins are trusted local deterministic code, not sandboxed.
- Fixed lease, no lease-renewal heartbeat or hard parser execution timeout. A very slow or hung parser can occupy a thread; its job may be reclaimed/retried after lease expiry by another worker, or on restart. Sustained production load and multi-host distribution not validated. One local service with multiple worker threads is the intended deployment; cross-process parser configuration refresh and external queues are later work.
- Recovery applies to queued jobs. Old synchronous pending receipts stay discoverable but are not automatically adopted while synchronous processing might still be in flight. A future explicit migration/recovery workflow may handle them.
- Queue and attempt records are retained; retention/compaction, authenticated multi-user tenancy, tamper-proof anchoring and immutable operational audit storage are later work. SHA checks compare against stored hashes, not external anchors.
- No merge to develop/v2 until Phase 1 is merged and Phase 2 CI/review is satisfied. Main and stable release remain untouched.
