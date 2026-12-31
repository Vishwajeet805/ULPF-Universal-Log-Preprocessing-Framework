# Phase 7 final validation — QA evidence

**Base:** Phase 6 commit `730312fc1532ebc60c28f3e1f3155347187de9be` (user reported independent manual checklist complete). **Branch:** feature/v2-final-validation. No merge to minor-project stable branch.

## Local gates

- **231/231 pytest tests passed**, 1 existing AnyIO deprecation warning, 34.30s. Ten additional tests cover release-proof verification, archive/SBOM/manifest/signature tampering, wrong signer/fingerprint, installed metadata inventory, non-overwrite, fixed synthetic semantics and sealed benchmark.
- [1k benchmark & synthetic validation](v2_phase7_benchmark_1k.json) and [10k benchmark](v2_phase7_benchmark_10k.json): 90/90 positives correct across nine adapters, 10/10 unknowns quarantined, no raw mismatches. All six measured runs stored all 33,000 total repeated synthetic events across fresh databases (6,000 + 60,000 = 66,000 seals, zero mismatches).
- [External dataset regression](v2_phase7_external_corpus.json): 2,000 Loghub OpenSSH and 2,000 Apache records, original files byte-exact, 4,000 unsupported records safely quarantined, 12,004 seals fully verified with no mismatches. Clustering pairwise F1 0.998291 and 1.0 respectively; exact group accuracy 73.3% and 100%. Clustering is not semantic normalization; these are previously evaluated research corpora, not newly held-out formats.
- [Three outbound-guarded demo rehearsals](v2_phase7_rehearsal.json): PASS, zero attempted outbound Python socket/DNS calls, evidence hold and verified checkpoint after restart, NDJSON exports preserved.
- [Live collector regression](v2_phase7_live_smoke.json): 2,004 unique cursor events and matching raw hashes (2,000 loopback TCP stress + 4 TCP/octet, UDP and file-tail); 4,120 seals, zero mismatches, zero dead jobs; 351.59 events/sec within single TCP stress run.
- JavaScript syntax, Python compilation PASS.
- Windows actual build/SBOM/signed candidate/restart test and Linux browser are remote CI gates on exact branch commit. Record actual run status in PR, not as a local claim.

## Benchmark (same host, repeated synthetic records, three runs each)

| Tier | 1k events per run | 10k events per run |
|---|---:|---:|
| Median pre-resolved parser-only events/sec | 37,430.07 | 32,332.86 |
| Median sealed-core events/sec | 1,639.85 | 1,478.16 |
| Median of run batch p95 latencies (100 events) | 69.253 ms | 129.045 ms |
| Median of run batch p99 latencies (100 events) | 70.212 ms | 152.387 ms |
| Per-run full seal scan | 2,000 | 20,000 |
| Seal mismatches | 0 | 0 |

Environment in JSON reports: Python 3.12.16, SQLite 3.55.0, Linux, 9 reported logical CPUs. Performance is a host-specific controlled prototype result, not a deployment estimate. Parser-only excludes detection, mapping, schema and storage. Sealed core includes all of those and seal generation. Complete verification is separately timed. The live collector smoke is a different tier and has its own workload, not a direct performance comparison.

## Release limitations

CI ephemeral signatures demonstrate detached Ed25519 verification, not authenticated publisher identity. The final owner must hold an encrypted signing key, independently communicate the fingerprint, review the SBOM and sign on a trusted host. No real external signing key or Authenticode certificate was provisioned. Physical air gap verification on a new Windows PC, fresh independent external vendor holdout, 100k single-database benchmark, complete system/CVE inventory and production scale remain unverified. No raw research-only logs or key material are committed. See [release guide](../docs/development/V2_PHASE_7_FINAL_VALIDATION.md).
