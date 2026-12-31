# ULPF V2 release candidate (2.0.0rc1) — QA and release audit

## Scope & provenance

- Integrated base: `94184fc5aa4f597b2b7bc20e9dc236ad8f92cfb2` (Phase 7). Prior Linux push and PR gates and Windows PR gates passed. Operator reported the prior candidate checklist complete; not independently observed. Branch `release/v2.0` is a direct descendant with its own revised candidate gates. Stable V1 remains separate; no merge to main or deployment.
- Targeted code review of portable launcher/runtime paths, authorization and origin/body guards, route role checks, trusted plugin loading, evidence chain and verify bounds, signing scope, Windows staging, dependencies, metadata and CI workflows. This is a source review plus tests, **not** an independent penetration test, exhaustive formal verification, CVE audit or license compliance certification.
- Data preservation: original V1 default folder never implicitly opened by RC1. Package uses `%LOCALAPPDATA%\ULPF-V2\data`; override is deliberate. Optional existing custom key/RBAC configuration must not be shared inadvertently.
- No new key material, real logs, private corpus files or generated SQLite databases committed. Existing TLS test fixtures are not package runtime credentials; package staging does not include tests.

## Findings & disposition

| Finding | Release action | Evidence / residual risk |
|---|---|---|
| Shared default Windows data path could open the original minor-project workspace | Separate V2-only directory in launcher, document intentional overrides | Unit test and Windows CI sentinel test; explicit override can still select old data, so don't do so |
| Unauthenticated loopback app accepted arbitrary Host header | Enable outer TrustedHostMiddleware for portable launcher and opt-in source mode; allow only 127.0.0.1/localhost | Local read/write rejection test, Windows actual bundle test; not full network security, RBAC required on shared machines |
| Version mismatch between app/metadata/Phase 7 SBOM | Set 2.0.0rc1 in package and API health, populate SBOM from pyproject; align dev requirement | Version consistency and staged SBOM test; runtime health `phase=6` remains intentional |
| Existing Windows workflow did not build on release branch push | Add explicit release/v2.0 push trigger; exact commit in detached manifest | Windows CI package/verify/restart gate must pass for this commit |
| Prior V1/V2 comparison did not measure later sealing overhead | Opt-in sealed benchmark initializes full storage metadata and verifies every seal outside timing | Same-input 3-run comparison and small automated regression |
| Trust of CI ephemeral key / dependencies | Keep candidate separate from owner signature; publish risk and verification instructions | Owner-controlled signing and review of exact SBOM/advisories remain pending |
| Bounded ledger verification, in-process trusted plugins, local SQLite, hosted ephemeral state | Explicit limitations, no new enterprise claims | Further isolation, external anchors, larger scale and independent evaluation pending |

## Reproducible V1 vs RC1 core benchmark

Local isolated checkouts on the same Linux executor: Python 3.12.16, SQLite 3.55.0, reported 9 logical CPUs, identical installed FastAPI/Pydantic/PyYAML, SQLite DELETE journal and synchronous=FULL. Five-adapter synthetic `datasets/judge_demo.log` (10 non-empty records, repeated deterministically); SHA-256 `162c5027e3e763e35ab4c2b3983aa395d3a0cbaeebbe9e3ec50725ebfb1c9c17`. Baseline pinned `dcd7df7e79548ebfd01c97c5710a1242e810c38b`; pipeline, storage, registry, mapper and corpus local blobs rechecked against remote. 500 events/run, batch 100, three runs per version, fresh separate DB per run. V2 includes HMAC seals in timed core; full scan is performed after timed ingest. V1 lacks forensic ledger. No HTTP, network, queue worker timing or production capacity claim.

| Metric | V1 | V2 RC1 (sealed) |
|---|---:|---:|
| Median events/s | 182.17 | 1,424.46 |
| Median of batch p95 (100 events) | 637.325 ms | 78.667 ms |
| Total events stored across 3 runs | 1,500 | 1,500 |
| Unexpected quarantine/pending | 0 | 0 |
| Total verified seals | Not available | 3,000 |
| Seal mismatches | Not available | 0 |

Approximately **7.82×** median throughput on this same-host repeated workload with V2 sealing enabled. Small, sequential runs may vary with load and should not be extrapolated. Prior Windows measurements and parser-only results are separate workloads.

Raw JSON: [V1](v2_release_v1_benchmark.json), [V2](v2_release_v2_benchmark.json). Reproduce from RC checkout (clone baseline separately and check out pinned SHA):

```sh
python scripts/benchmark_v2.py --repo-root /path/to/v1-checkout --events 500 --batch-size 100 --runs 3
python scripts/benchmark_v2.py --repo-root . --events 500 --batch-size 100 --runs 3 --seal
```

## Previous Phase 7 validation carried forward

[Full Phase 7 QA](v2_phase7_qa.md): 90/90 synthetic semantic positives across nine adapters, 10/10 unknown negatives quarantined; 33,000 repeated synthetic records across six fresh databases and 66,000 complete seals without mismatches; previously evaluated 4,000 Loghub records raw-preserved and quarantined, with zero seal mismatches. Parser-only benchmark and local live stress are different scopes. No new independent held-out vendor corpus was acquired for RC1.

## RC local and remote gate status

- Local full regression: **236 passed**, 1 pre-existing AnyIO deprecation warning, 57.96 seconds. Five RC-specific tests for isolated V2 data, host policy, metadata, non-portable compatibility and sealed benchmark.
- Python compilation and JavaScript syntax: PASS.
- [Guarded rehearsal](v2_release_rehearsal.json): three complete ASGI runs; zero attempted outbound Python sockets/DNS; restart/checkpoint and NDJSON PASS. Not a physical air gap.
- [Live collectors](v2_release_live_smoke.json): 2,004 unique cursor records with 2,004 correct raw hashes, 4,120 seals fully verified with zero mismatches, no dead jobs; 463.28 events/s for the single loopback TCP stress tier (not comparable to core benchmark).
- [Queue smoke](v2_release_queue_smoke.json): restart recovery, idempotency/conflict and exact file PASS.
- [Interoperability](v2_release_interop_smoke.json): 18 known, one quarantined, nine ALLOW and nine DENY in each selected projection; unsupported projection refused without losing UES data.
- [Onboarding](v2_release_onboarding_smoke.json): training 3/3, held-back fixtures 2/2, negative 2/2, built-in control 18/18; human approval, fingerprint mismatch rejected.
- Linux browser regression and the actual Windows packaging, signed manifest/SBOM, extracted-bundle version, default-folder sentinel and host-guard tests must pass on the **pushed release commit**. CI status and artifact are reviewed on Actions after commit; this report cannot claim those before the jobs run.
- Final owner-controlled release signing, exact revised candidate physical clean-PC/air-gap acceptance, independent security/advisory/license review and large production-scale evaluation are pending. CI candidate signature is not equivalent to trusted publisher signing. Do not publish or merge into V1/main as part of this step.

See [release runbook](../docs/development/V2_RELEASE_RUNBOOK.md) for acceptance, signing and rollback.
