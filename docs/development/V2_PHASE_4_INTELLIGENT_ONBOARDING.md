# V2 Phase 4 — Intelligent parser onboarding and real-world evaluation

Phase 4 builds on Phase 3's nine adapters and versioned UES, ECS and OCSF projections. This is an experimental V2 feature branch, not an update to the stable minor-project release. No cloud API, LLM, arbitrary generated code, external service, auto-training job or automatic parser activation is required.

## Operator workflow

1. Open **Unknown / Onboarding → Intelligent parser onboarding**. Load the bundled fictional demo or provide at least two distinct training log messages, each on its own line.
2. Discover recurring templates and inspect exact field aliases, observed support, typed-validation support, conflicts, and candidate identity fields. JSON object leaves and strict key=value logs are grouped by key shape; text uses typed masks and bounded same-length similarity. Text templates are exploratory only.
3. Choose a stable named identity discriminator and edit the source-to-UES mapping. Require explicit time with timezone, ALLOW/DENY action, source and destination IPs. Optional transport, ports, application, observer name can be mapped. Unconsumed parsed fields remain extensions.
4. Supply independent holdout samples and at least two distinct negative controls, including a near miss with the same required field shape and a different discriminator. Semantic duplicates across sets are rejected. Validate against all positives, supplied negatives, 18 bundled controls, and current registry detectors (including disabled ones).
5. Inspect canonical normalization and field-level trace, exact signature, YAML-equivalent mapping configuration, and UES/ECS/OCSF validation results. Saving the validated specification creates a local SQLite candidate, not a parser.
6. Load the saved immutable review and explicitly approve its SHA-256 specification fingerprint. The service revalidates the current fixture and registry gates, copies the trusted structured parser implementation, writes manifest/detection/mappings/fixtures, reloads the local registry and records approval. Subsequent live ingestion validates the same types before normalization, and mismatched data follows the existing evidence-preserving quarantine path.

A candidate remains separate from the old single-log draft flow. A structured discriminator may not be submitted via that old flow.

## API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/v2/onboarding/demo | Bundled fictional input sets |
| POST | /api/v2/onboarding/discover | Samples, template assignments, suggestions and confidence evidence |
| POST | /api/v2/onboarding/candidates/preview | Stateless full validation |
| POST | /api/v2/onboarding/candidates | Save a validated draft (201) |
| GET | /api/v2/onboarding/candidates | List saved candidate metadata |
| GET | /api/v2/onboarding/candidates/{candidate_id} | Read exact saved review |
| POST | /api/v2/onboarding/candidates/{candidate_id}/approve | Explicit boolean true + matching fingerprint; revalidate and register |

Use existing local operator protection and request limits. Sample text may contain sensitive material; discovery is read-only, but saved local reviews and registered positive fixtures contain raw sample content. Sanitize data before saving or sharing. Hosted ephemeral runtime does not permit candidate persistence or approval. Approval is not a substitute for authenticated multi-user RBAC or immutable audit anchoring.

## Reproduce QA

From the project root:

```bash
python -m pip install -r requirements.txt
python -m pytest -q
python scripts/onboarding_smoke.py
python scripts/queue_smoke.py
python scripts/interop_smoke.py
python -m pip install playwright==1.62.0
python -m playwright install chromium
python scripts/browser_smoke.py
```

Real-world research evaluation uses Loghub, pinned at commit [dd61d0952749ee7963bde24220d1be5ede023033](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033). Respect the [Loghub license](https://github.com/logpai/loghub/blob/dd61d0952749ee7963bde24220d1be5ede023033/LICENSE); it is academic/research data, not automatically licensed for commercial redistribution. Retain its notice and cite the original project and paper. Download these four files separately into a local research-only directory outside this repository:

- [OpenSSH structured labels](https://github.com/logpai/loghub/blob/dd61d0952749ee7963bde24220d1be5ede023033/OpenSSH/OpenSSH_2k.log_structured.csv)
- [OpenSSH raw logs](https://github.com/logpai/loghub/blob/dd61d0952749ee7963bde24220d1be5ede023033/OpenSSH/OpenSSH_2k.log)
- [Apache structured labels](https://github.com/logpai/loghub/blob/dd61d0952749ee7963bde24220d1be5ede023033/Apache/Apache_2k.log_structured.csv)
- [Apache raw logs](https://github.com/logpai/loghub/blob/dd61d0952749ee7963bde24220d1be5ede023033/Apache/Apache_2k.log)

```bash
python scripts/evaluate_templates.py --dataset-dir /path/to/research-logs --raw-safety
```

All files are SHA-256 pinned; only aggregate measurements are committed. The discovery algorithm sees only the Content column, never the reference EventId or reference template; labels are used only to score grouping. Raw validation separately feeds the original files through the real pipeline with the approved fictional parser active and validates every receipt, offset, SHA-256 and exact file bytes. These are unsupported application/authentication logs, not ground truth firewall decision data; quarantine is the correct result rather than fictitious normalization.

## Limitations and next research

- This is explainable rule-based discovery and authoring, not a trained ML model. Scores reflect empirical typed alias support, not calibrated probabilities. Stable identity is an exact string, not cryptographic source authentication.
- Text mining is order-dependent and bounded; it can overmerge or split groups. It is not automatic extraction of executable free-text parsers. OpenSSH's exact-grouping metric exposes merged rare templates despite high pairwise F1. No optimization tuned to these label sets.
- Candidate approval supports strict JSON/KV network decisions only. Authentication, web, multiline, syslog semantic classes and unknown field meaning need dedicated reviewed adapters and schema extensions. A user can map a correctly typed field to a semantically wrong target; independent human review is essential.
- Revalidation protects the sample sets/current registry, not all future logs or arbitrary distribution shift. A filesystem write and the SQLite review status are separate persistence domains; a crash between them may leave a registered plugin with stale draft status, requiring local operator reconciliation (duplicate registration remains blocked).
- The prior stable release and existing plugin registry remain unchanged until an explicit experimental branch merge.

Reference: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics. ISSRE, 2023.; [dataset project and citation](https://github.com/logpai/loghub).
