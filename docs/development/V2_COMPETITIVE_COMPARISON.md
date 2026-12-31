# Competitor lessons — Phase 0 to V2 RC1

**Method:** Consolidates the earlier Phase 0 pinned source/README research, not a fresh competitor execution or public ranking. Phase 0 found 76 candidate repositories, reviewed 19 readable READMEs with selected code/tests and identified licenses where possible. Repositories may be related forks. No competitor benchmark was independently reproduced, no SIH placement or winner asserted. Verify licenses and current commits before direct reuse. This release uses ULPF's own implementation, not copied competitor modules.

| Prior reference (pinned commit) | Lesson observed in Phase 0 | ULPF V2 implementation/evidence | Remaining gap |
|---|---|---|---|
| [YUVRAJ-SINGH-3178/ULPF](https://github.com/YUVRAJ-SINGH-3178/ULPF/tree/caa6a600c26d29d325d003964dee4fdb9d40533a) (Apache-2.0) | Durable outbox, replay, failure tests | Durable jobs, lease/retry, idempotency and cursor spool; Phase 2/5 reports | Broker-backed multi-node recovery and external sink acknowledgement |
| [GhostX1407/LogSetu](https://github.com/GhostX1407/LogSetu/tree/f111e109c02aeb679db5d3eb553875f45d89c6b7) (MIT) | Hash chain, signed output, drift tracking | HMAC receipt seals and independent checkpoint; Ed25519 package proof; template discovery | Automated drift monitoring, independent immutable anchor and publisher key custody |
| [adityaaman-2120/EKAM](https://github.com/adityaaman-2120/EKAM/tree/d401940a061b5c983f738e12cef960963db2541c) (license not identified) | Bounded queue, OCSF, replay and signed ledger design | Queue, selected OCSF/ECS mappings and forensic ledger; validation/regression | Wider schema coverage, queue saturation tests on distributed deployment |
| [Ixotic27/TraceWeave](https://github.com/Ixotic27/TraceWeave/tree/596a652bbd5bbd11821cb41231312651f0e9a740) (license not identified) | Schema evolution, review-driven replay | Versioned registry, human-approved onboarding and fixture validation | Review time/independent unseen template benchmark; historical reprocessing strategy |
| [harshwardhan1507/SIH26156-mergeconflicts](https://github.com/harshwardhan1507/SIH26156-mergeconflicts/tree/71078cab529ea031b06e862300c47c8bcbbc7897) (MIT) | Raw-byte storage, pool and syslog listener | UTF-8 file vault + frame offsets, local workers, TCP/UDP/mTLS/file tail | Arbitrary binary envelopes, process sandbox, segmented vault |
| [deepghogare/final_sih_submission_ulpf](https://github.com/deepghogare/final_sih_submission_ulpf/tree/e05c2eed02e63d84dbe8798331ee493f63b7e926) (MIT) | Stream listeners and semantic alias review | Opt-in collectors, offline mapping candidates and human review | Kafka integration and backpressure across hosts |
| [Itipatidar04/layaRustparser](https://github.com/Itipatidar04/layaRustparser/tree/50c2ee7ceb4ac52f01526e461107b26e841765ff) (Apache-2.0) | Native parser/cache, protected semantic distinctions | Deterministic classification, separate parser-only and sealed core benchmarks | Profile before adding native code; compare identical workloads |
| [team-vertexx/lipi](https://github.com/team-vertexx/lipi/tree/d20842abf621278c97c9e28c9b02459c1b47a2dd) (Apache-2.0) | Byte offsets and zero-copy parser concept | Original file bytes/frames and per-field source names | Exact per-field byte spans and zero-copy performance are not claimed |

## What to demonstrate instead of asserting "best"

- Transparent evidence: compare original event/file bytes, trace source/mapping, demonstrate quarantine and independently retained checkpoint.
- Reliable offline workflow: queue and restart, reviewed onboarding, nine representative adapters, selected validated schema exports, local SIEM spools.
- Evidence-backed engineering: show the same-input V1/V2 benchmark, exact test scope, actual CI and known limitations. Do not compare our sealed-core throughput with peers' parser-only headline numbers.
- Caution: the lightweight SQLite design provides a portable demo, not an enterprise-scale broker or fully sandboxed plugin runtime. Security claims depend on protected keys, trusted parser code and configuration.

## Future differentiation after RC acceptance

Prioritize independent format holdout and drift evaluation, authenticated multi-host transport and robust backpressure, ledger segmentation/rotation with external anchors, wider schema compatibility and trusted distribution. A licensed competitor component may be considered only after quality/security, attribution and license review; absent or ambiguous license means no direct code reuse without permission.

Evidence: [Phase 1](V2_PHASE_1_FOUNDATION.md), [Phase 2](V2_PHASE_2_DURABLE_QUEUE.md), [Phase 3](V2_PHASE_3_SCHEMA_INTEROPERABILITY.md), [Phase 4](V2_PHASE_4_INTELLIGENT_ONBOARDING.md), [Phase 5](V2_PHASE_5_LIVE_COLLECTORS_SIEM.md), [Phase 6](V2_PHASE_6_SECURITY_FORENSICS.md), [Phase 7](V2_PHASE_7_FINAL_VALIDATION.md).
