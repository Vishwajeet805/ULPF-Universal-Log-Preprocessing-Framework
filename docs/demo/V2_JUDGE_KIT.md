# SIH judge demonstration kit — ULPF V2 RC1

Use reviewed portable Windows candidate, a new offline data directory and synthetic logs. Never demo with sensitive real customer logs or claim a scenario is a verified real attack. Present ULPF as a preprocessing layer, not a SIEM. Time plan is a guide (8–10 minutes including transitions).

## Narrative and live evidence

| Time | Presenter | Explain / show |
|---|---|---|
| 0:00–1:15 | Vishwajeet | Problem: firewall/cloud/Syslog records do not speak one event language. Introduce deterministic translation and original evidence preservation. |
| 1:15–2:40 | Shaurya | Architecture diagram: receipt before parsing; known source route, unknown quarantine, review-assisted new parser; standardized output. |
| 2:40–5:30 | Vishwajeet | Start local portable app (already disconnected). Ingest ten mixed records; filter five DENY. Open Inspector, show raw, parsed, standardized, trace and digest. Upload original UTF-8 file; show evidence frame/download. |
| 5:30–6:45 | Shaurya | Show quarantine sample and human-reviewed onboarding workflow; explain queue and local cursor-based export. |
| 6:45–8:00 | Vishwajeet | Verify ledger, save checkpoint, show retention hold and NDJSON export. Explain that the integrity guarantee assumes the protected key/independent checkpoint. |
| 8:00–9:30 | Ramanjee | Testing: nine representative adapters, 90/90 synthetic semantic cases and ten negatives, compare identical V1/V2 measurements, transparent limitations. End with roadmap and questions. |

If the exact package passes fresh-PC acceptance, show external signed hash proof and package SBOM before startup. Never disclose private passwords, keys or real raw telemetry. If live demo fails, use previously verified screenshots/evidence and explain the failure; do not fabricate a live result.

## Evidence cards to copy to presentation

- Source scope: 9 representative source adapters; not every vendor.
- Phase 7 semantic validation: 90/90 synthetic positives, 10/10 negatives quarantined.
- Phase 7 performance: 1,478.16 events/s median sealed core for three 10k-event runs, fresh DB per run; 60,000 seals total verified, zero mismatches. 1k/10k results together represent 33,000 synthetic records across six runs. This is not live production throughput.
- Phase 7 research regression: 4,000 unsupported OpenSSH/Apache records preserved, safely quarantined, not normalized; template clustering pairwise F1 is distinct from semantic accuracy.
- Use [release QA](../../reports/v2_release_qa.md) for the final comparable five-adapter workload and exact test results. CI signatures are candidate-integrity proofs, not trusted publisher identity.

## Likely questions

**Why not just Logstash/Fluent Bit?** Those are broad mature pipeline/collection tools. Our targeted demo emphasizes original evidence, deterministic/reviewed field mappings, source attribution and offline portable operation. We complement established tools and do not claim to outperform them.

**What makes it lossless?** For accepted UTF-8 file uploads, original bytes are retained and event frame offsets link to the raw data. Paste preserves submitted text. Normalization alone is not a reversible representation; original evidence is retained separately.

**Is the schema OCSF or ECS compliant?** UES is internal. Selected network-event projections validated against our versioned projection profiles; this is not full-spec certification.

**What if source detection is uncertain?** Quarantine, preserve the input, propose candidate templates/mappings offline and require human review/fixture checks. No automatic cloud call or blind activation.

**Can a privileged attacker tamper?** Forensic HMAC seals detect database-only modifications under key custody and anchored-prefix assumptions. Key theft, unanchored rollback and compromised code are not covered.

**Can it process millions of logs per second?** No such claim. We measured bounded local synthetic workloads, not enterprise performance. Broker deployment, ledger rotation, larger independent datasets and production controls remain next milestones.

**Is a signature shipped?** The CI artifact uses an ephemeral Ed25519 key against the signed manifest; trusted release signing requires the owner's independently authenticated key. A package-contained key isn't enough.
