# ULPF V2 Phase 5 QA report

**Date:** 2026-12-31 · **Branch:** feature/v2-live-collectors-siem · **Base:** Phase 4 (b37cae3d94836b0e62a397a6c9c3d5ae62e924d9).
**Local acceptance:** PASS. Remote PR browser and Windows package gates must be verified on the exact feature commit before merge.

| Gate | Result |
|---|---|
| Full regression | 202 passed; one pre-existing AnyIO deprecation warning; 23.17 s local run |
| Phase 5 dedicated tests | 14 passed; TCP framing fragmentation and malformed bounds, actual TCP/UDP socket delivery, backpressure and drops, file checkpoint restart/rotation/atomic failure, sequence migration, schema/integrity gates, retry-safe spool, HEC mock accept/reject/retry |
| Real loopback HTTP + TCP stress | PASS; [machine evidence](v2_phase5_live_smoke.json) |
| Queue replay/receipt regression | PASS; [evidence](v2_phase5_queue_regression.json) |
| UES/ECS/OCSF regression | PASS; [evidence](v2_phase5_interop_regression.json) |
| Phase 4 intelligent onboarding regression | PASS; [evidence](v2_phase5_onboarding_regression.json) |
| JS syntax | PASS |
| Browser workflow | Extended real TCP collector start, receive, receipt, stop plus local SIEM pull/spool; 16 desktop/mobile viewport checks; actual remote CI result required |
| Windows package | Extended portable UDP ingestion, queue completion, local SIEM spool and restart cursor persistence; actual Windows PR result required |
| HEC HTTP destination | Mock local receiver only; actual commercial SIEM indexing not tested |

## Synthetic stress measurement

Two real loopback TCP clients sent 2,000 supported Syslog messages; 128-job active queue cap and two workers. Measured from send start through completion, not just raw receipt.

| Metric | Observed |
|---|---:|
| TCP events accepted and completed | 2,000 |
| End-to-end duration | 4.243 s |
| End-to-end throughput | 471.38 events/s |
| Backpressure wait observations | 55 |
| Rejected TCP frames / dead jobs | 0 / 0 |
| Additional RFC 6587 octet / UDP / file events | 1 / 1 / 2 |
| Unique cursor events / verified raw hashes | 2,004 / 2,004 |
| File restart duplicate | 0 |
| Local spool ECS / OCSF / HEC event envelopes | 10 / 10 / 10 |

This is a repeated **synthetic loopback workload on one test host**, not a production capacity, packet-loss or vendor comparison claim. Backpressure waits are observations, not unique rejected events. UDP network/kernel losses cannot be observed by the app. Delimiters are transport framing, and no end-to-end network exactly-once claim is made. Local HEC mock tests show HTTP response acceptance and retry semantics, not actual indexing.

## Scope and safety

- Opt-in listeners, loopback default, specific non-loopback address requires explicit administrator environment setting. Plain Syslog lacks authentication/TLS; use trusted isolated network or authenticated relay.
- Append-only file checkpoints join queue transaction. Rotation/truncation/replaced or malformed files fail closed; explicit reset may duplicate records. Anchor checking is not adversarial file integrity monitoring.
- Queue bounded, TCP read backpressure, UDP application drops reported. No sender-level ACK; incomplete frames or unaccepted data may be lost on disconnect or crash. Live listeners require manual restart.
- SIEM cursor sequence is stable per database. Local outbox writes are atomic with DB-backed pending content; local spool cursor does not claim remote indexing. Optional HEC sender explicitly reads local source and sends to an authorized TLS destination using environment token. HTTP acceptance only, at-least-once (duplicates possible on crash after acceptance).
- No external destination was configured or contacted during testing. Browser and package verification depend on actual GitHub CI. Independent new-PC test needed for the new candidate even if Phase 4 already passed.

See [operator and development guide](../docs/development/V2_PHASE_5_LIVE_COLLECTORS_SIEM.md) for reproducible commands and limitations. No merge performed.
