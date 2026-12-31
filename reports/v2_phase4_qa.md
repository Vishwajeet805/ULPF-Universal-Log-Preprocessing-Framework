# ULPF V2 Phase 4 QA report

**Date:** 2026-12-31 · **Target:** feature/v2-intelligent-onboarding · **Base:** Phase 3 (eeff47c776309e8ae048e36c3827b31f0bf65b58).

**Local acceptance:** PASS for automated Python, actual HTTP and dataset gates described below. GitHub Actions browser/Windows packaging acceptance must be checked on the exact feature commit; it is not inferred from local HTTP tests. No merge or production-readiness claim.

## Automated regression and acceptance

| Gate | Evidence / result |
|---|---|
| Full Python suite | 188 passed, one pre-existing AnyIO deprecation warning (20.74s local run). |
| New Phase 4 suite | 25 passed: strict JSON/KV parsing, nested paths, duplicate/ambiguous fields, text discovery, mixed formats, mapping conflicts, approval fingerprint and persisted review, JSON typed failures, registry collisions, negatives, restart, live ingestion, UES/projections and API bounds. |
| JS syntax | `node --check ulpf/static/app.js`: PASS. |
| Real HTTP new onboarding | PASS. [Machine-readable result](v2_phase4_http_smoke.json). 3/3 training, 2/2 holdout, 2/2 negatives, 18/18 built-in controls. Nine plugins before approval and ten afterward. Two positive events stored, two negative events quarantined, two verified raw hashes, two valid ECS and two valid OCSF projections. Wrong fingerprint rejected. |
| Existing queue | PASS. [Regression evidence](v2_phase4_queue_regression.json). |
| Existing schema interoperability | PASS. [Regression evidence](v2_phase4_interop_regression.json). |
| Browser UI | Extended Playwright workflow covers discovery, validation, explicit saved-candidate approval and ingestion, plus existing 14 desktop/mobile viewport checks. Local browser runtime unavailable; actual GitHub CI result required. |
| Windows offline packaging | Existing package CI runs on PR. Actual result required. |

## Real-world research dataset validation (Loghub)

Full pinned labeled 2k datasets from [Loghub](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033); 4,000 total records. Unlabeled single-pass mining on Content, with EventId used strictly for grouping evaluation.

| Dataset | Reference / discovered groups | Pairwise precision | Pairwise recall | Pairwise F1 | Exact grouping accuracy | Purity |
|---|---:|---:|---:|---:|---:|---:|
| OpenSSH | 27 / 23 | 99.6589% | 100% | 99.8291% | 73.30% | 99.60% |
| Apache | 6 / 6 | 100% | 100% | 100% | 100% | 100% |

Exact grouping counts each record only if its predicted cluster has exactly the same membership as its complete reference cluster. Pairwise F1 is dominated by large clusters and cannot substitute for exact grouping. OpenSSH's four fewer discovered groups show overmerging; this is a genuine limitation, not 99.83% end-to-end parsing accuracy.

The same two original raw log files (4,000 messages, different evaluation of the same records) were ingested through the real file pipeline with the approved synthetic Phase 4 parser active. **4,000/4,000 raw-event SHA-256 and frame integrity matches; 2/2 original files byte-exact; 4,000/4,000 UNKNOWN_SOURCE quarantines; zero incorrectly normalized events.** These unsupported logs are not firewall action ground truth, so this is negative-source safety/evidence preservation, not positive real-world UES semantic accuracy.

[Aggregate metrics with raw and labeled file SHA-256 digests](phase4-loghub-metrics.json). Reproduction: `python scripts/evaluate_templates.py --dataset-dir PATH --raw-safety`. Raw datasets and label contents not included in repo; academic/research-use conditions apply. Reference: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, **Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics**, ISSRE 2023.

## Release gate and limitations

- No automatic registration; candidate approval is an explicit local operation with exact fingerprint, fixture and registry revalidation.
- Current support is structured JSON/KV, explicit identity and network allow/deny semantics, not arbitrary source or ML-powered parsing. Text template discovery is not a parser generator.
- Static controls and provided holdout are finite. Production-scale or broad source-generalization claims are not established; more real positively labeled network-decision logs are needed.
- Check the actual feature-branch CI before merging. Preserve stable minor-project release unchanged. See [developer and operator guide](../docs/development/V2_PHASE_4_INTELLIGENT_ONBOARDING.md) for storage, security, crash-window and research limitations.
