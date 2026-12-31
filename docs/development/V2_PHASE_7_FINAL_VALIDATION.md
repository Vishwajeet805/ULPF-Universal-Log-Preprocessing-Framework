# V2 Phase 7 — Final validation and release candidate

Built from Phase 6 exact tested head 730312fc1532ebc60c28f3e1f3155347187de9be. Phase 6 manual checklist was reported complete by the operator. This is a stacked candidate; no changes to the stable minor-project branch. Phase number in the runtime health endpoint remains 6 because Phase 7 adds validation and release engineering, not a new runtime API.

## Reproduce validation (Python 3.12)

```sh
python -m pip install -r requirements.txt
python -m pytest -q
python scripts/final_validation_v2.py --events 1000 --runs 3 --output reports/local_1k.json
python scripts/final_validation_v2.py --events 10000 --runs 3 --output reports/local_10k.json
python scripts/live_collectors_smoke.py
python scripts/phase7_rehearsal.py
```

The fixed semantic corpus varies addresses in 18 known-format network decision templates. Five variants per template exercise 9 adapters, both decision actions, IPv4 and an IPv6 case. Ten unrelated synthetic inputs test fail-closed quarantine. Expected adapter, allow/deny and source/destination values are fixed before parsing. This is metamorphic synthetic validation, not a blind independent production corpus. Benchmark separates pre-resolved parser execution from full sealed core processing; transport smoke measures real loopback delivery separately. Fresh databases per run, 100 events per batch; every accepted receipt is reconciled and fully sealed. The 50,000-seal verification cap bounds the single-database benchmark to 20,000 events. 100k sustained test, RAM sampling and production network-scale capacity remain unverified.

External Loghub academic-research datasets are locally reproduced using the pinned version and hashes described in Phase 4; no restricted raw corpus is redistributed. Template clustering metrics use source labels only for scoring; quarantine tests cover unsupported sources, not semantic normalization of those sources. This is a regression against previously used external data, not a fresh independent holdout.

Three in-process ASGI rehearsals block Python socket connection and DNS calls, ingest/filter, retain unknown evidence, create a hold, verify a signed checkpoint with fresh app after restart and export NDJSON. This does not simulate OS-level disconnection, native library egress or a physical air gap; verify the final portable package on the disconnected target PC.

## Release proof and SBOM

The Windows build generates a CycloneDX 1.5-shaped installed-distribution inventory from the exact staged runtime wheels, along with CPython's version. The SBOM is embedded in the ZIP and copied externally. Metadata licenses are declarations, not reviewed license compliance, dependency graph, CVE assessment, or a full system inventory. All actual runtime wheel versions are captured; bit-for-bit reproducibility of upstream download and transitive resolution is not asserted.

The candidate artifact includes the ZIP, SHA256SUMS.txt, ULPF-SBOM.cdx.json, ULPF-RELEASE-MANIFEST.json, detached ULPF-RELEASE-MANIFEST.sig and ULPF-SIGNING-PUBLIC.pem. Ed25519 signs a canonical manifest binding SHA-256 and byte lengths of the ZIP and SBOM to the exact checked-out Git commit (on PR runs this is the GitHub synthetic merge commit). Build tests verify that signed manifest and the extracted SBOM. A CI ephemeral key proves integrity relative to that key **only**; a key supplied in the same download is not an independent trust root. This is not a certificate-authority-backed publisher signature or Authenticode signature.

For trusted final signing, use a protected owner-controlled encrypted Ed25519 private key on an offline signing host:

```sh
python scripts/release_proof.py generate-key --private /secure/ulpf-release-key.pem --public /secure/ulpf-release-public.pem
```

Record the displayed public-key fingerprint independently. Copy the already reviewed candidate ZIP and external SBOM only into a new empty directory; do not reuse ephemeral proof files. Sign using the verified checkout commit (not an arbitrary branch label):

```sh
python scripts/release_proof.py sign --directory /secure/reviewed-candidate --private /secure/ulpf-release-key.pem --commit EXACT_40_CHARACTER_GIT_SHA
python scripts/release_proof.py verify --directory /secure/reviewed-candidate --public /secure/ulpf-release-public.pem --fingerprint INDEPENDENTLY_RECORDED_64_HEX_SHA256
```

The signing CLI prompts for private-key password, avoids silent overwrites, and private keys are never shipped or committed. Use filesystem ACLs and independent key custody; verify before extraction. No real trusted signer key was provisioned by Phase 7. Build/release key use is a separate approval. The release verifier requires the build/dev dependency cryptography; the bundled server doesn't need it.

## Final rehearsal checklist / rollback

1. Extract verified ZIP to a new folder, not over Phase 6. Back up database **and original forensic key** stopped and store independently; use a fresh ULPF_DATA_DIR for the demo.
2. Turn network off on the target Windows machine. Start bundled runtime; ingest synthetic mixed dataset; verify nine adapters are visible, 10 stored with 5 DENY; inspect raw and provenance.
3. Demonstrate unknown quarantine, review-assisted onboarding, queue/live collector locally, full ledger and signed checkpoint, retention hold/release, NDJSON export and restart persistence. Do not claim automated threat response.
4. Re-enable network only after rehearsal. Keep Phase 6 and candidate intact. Roll back by stopping the candidate, restoring the backed-up matching database/key if necessary and launching the previously verified Phase 6 installation. Never delete/recreate the forensic key to bypass verification.
5. Do not merge or publish the candidate as a trusted final release before user review and approval.
