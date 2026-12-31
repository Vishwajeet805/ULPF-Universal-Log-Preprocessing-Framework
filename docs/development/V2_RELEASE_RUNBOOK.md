# ULPF V2.0 RC1 — release and acceptance runbook

**Baseline:** integrated Phase 7 head `94184fc5aa4f597b2b7bc20e9dc236ad8f92cfb2`. Phase 1–7 changes are stacked into this ancestry. V1 remains at its historical protected baseline; no merge into main or deployment is part of this release candidate. Prior Phase 7 manual checklist was reported complete by the operator; this revised RC needs its own acceptance.

## Candidate gates

1. Review the exact branch commit, [release QA](../../reports/v2_release_qa.md), [architecture](../architecture/V2_RELEASE_ARCHITECTURE.md), [competitor study](V2_COMPETITIVE_COMPARISON.md) and all linked source evidence.
2. GitHub Actions push run on release HEAD must pass Linux validation and Windows x64 packaging. In the Windows artifact verify SHA256SUMS.txt (inner archive), detached manifest/key fingerprint, SBOM/ZIP equality, exact source commit and bundled runtime smoke results. Download the outer artifact only from the reviewed run. No signing private key belongs in the archive.
3. Verify the portable package on a different, clean Windows x64 machine, with networking disabled. See checklist below. An in-process Python socket guard is not a physical air-gap certification.
4. Review actual SBOM for component versions, security advisories, licenses and upstream download trust. The SBOM is an installed-distribution inventory, not a comprehensive CVE/licensing audit. The embedded CPython build is pinned to 3.12.10; its maintenance and advisories must be reviewed before any production use.
5. Owner signs only the reviewed ZIP and SBOM on an independently trusted machine. Record trusted public key fingerprint separately. No trusted publisher signature or public final tag is issued by this RC build.
6. After explicit maintainer approval record release/tag, trusted manifest fingerprint, checksum and release notes. Do not label RC as production-certified. No stable branch merge is necessary for a release pinned to the release branch.

## Clean-PC acceptance checklist

- [ ] Download candidate artifact from exact successful Windows job. Compare the outer artifact SHA-256 to the GitHub digest and verify the inner archive against the signed proof and separately recorded fingerprint.
- [ ] Extract the inner ZIP into a **new** directory. Ensure no inherited `ULPF_DATA_DIR`, `ULPF_FORENSIC_KEY_FILE` or `ULPF_RBAC_FILE` points to old data/private configuration. Use a fresh default V2 folder or intentionally choose a new one; do not remove existing folders. Keep V1 installed and unchanged.
- [ ] Turn off internet/network adapters; verify startup using START_ULPF.cmd with no preinstalled Python/Git/Node required. Open provided local URL; health should report release version 2.0.0rc1, 9 adapters, forensic ledger, durable local queue and local host guard enabled.
- [ ] Process the mixed synthetic judge-demo batch; verify ten stored events and five DENY events. Inspect original raw, parsed, normalized, trace and SHA-256.
- [ ] Upload a UTF-8 test file with CRLF and blank lines; verify downloaded original bytes and frame offsets, not only parsed lines.
- [ ] Ingest an unsupported sample. Confirm quarantine; use intelligent discovery and explicit mapping approval with separate fixture checks; never auto-activate.
- [ ] Test queue request idempotency/replay and opt-in local file tail or loopback collector; verify local outbox cursor, no external SIEM required. Test optional local RBAC with separate non-admin roles; never expose the unauthenticated demo on a shared network.
- [ ] Verify forensic chain, save checkpoint **outside** mutable working data, test retention hold/release and local NDJSON export. No destructive tampering on real evidence.
- [ ] Stop with STOP_ULPF.cmd, restart; verify events, custom parser, outbox/cursors and checkpoint. Ensure old V1 data stayed unchanged.
- [ ] Record PC/OS, network-disconnect method, exact artifact digest, version, final results and any exception. Reconnect only after stopping the offline demonstration.

## Owner-controlled signing (never send a private key/password)

On your trusted signing PC, from a verified source checkout using Python 3.12 and installed build/dev dependencies, first make an empty protected folder outside the repo. In Windows CMD, choose a private folder and create a dedicated output directory; do not use the repo, cloud sync, or the portable ZIP.

```cmd
mkdir "%USERPROFILE%\ULPF-Release-Private"
mkdir "%USERPROFILE%\ULPF-Reviewed-Artifacts"
python scripts\release_proof.py generate-key --private "%USERPROFILE%\ULPF-Release-Private\release-key.pem" --public "%USERPROFILE%\ULPF-Release-Private\release-public.pem"
```

Choose a strong unique passphrase when prompted; store the protected key and passphrase separately. Apply restrictive filesystem permissions and an encrypted backup. Record the public fingerprint independently. The directory should not already contain a key. If a prior owner key exists, use it rather than replacing it.

Copy **only** the verified inner archive and matching external SBOM to the empty reviewed-artifacts directory. The following signs the exact checked-out commit identified in the CI's verified manifest. Replace placeholders with independently checked values, including the actual release branch SHA (push build rather than PR synthetic merge).

```cmd
python scripts\release_proof.py sign --directory "%USERPROFILE%\ULPF-Reviewed-Artifacts" --private "%USERPROFILE%\ULPF-Release-Private\release-key.pem" --commit EXACT_40_HEX_GIT_SHA
python scripts\release_proof.py verify --directory "%USERPROFILE%\ULPF-Reviewed-Artifacts" --public "%USERPROFILE%\ULPF-Release-Private\release-public.pem" --fingerprint INDEPENDENT_64_HEX_PUBLIC_KEY_FINGERPRINT
```

Share the public fingerprint via an authenticated channel; include manifest, signature, public key, archive and SBOM in the eventual release. The verification tool and expected public fingerprint must themselves be trusted. This is a detached Ed25519 project-level proof, not OS Authenticode or an independent CA's endorsement.

## Rollback

Stop V2 gracefully. Back up its database, forensic key, custom plugins, outbox and checkpoints (key and independent checkpoint secured separately). Do not point V1 at V2 data or V2 at original V1 data; do not intentionally regenerate the key on a failure. Reopen the separate original V1 installation with its original database. If V2 must be rolled back, restore matching stopped backup and launch its previously verified package, explicitly selecting that backup directory. Keep separate archived evidence.
