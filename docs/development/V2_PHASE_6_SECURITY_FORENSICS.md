# Phase 6 — Security & forensic assurance

Stacked on Phase 5, independent from the stable minor-project version.

## Security controls and setup

The default remains an **unauthenticated localhost prototype**. Configure an
offline account directory to enable multi-role access. From the source checkout:

```powershell
py scripts/manage_users.py security-private/users.json owner admin
py scripts/manage_users.py security-private/users.json investigator analyst
py scripts/manage_users.py security-private/users.json reviewer auditor
py scripts/manage_users.py security-private/users.json collector ingestor
$env:ULPF_RBAC_FILE = (Resolve-Path security-private/users.json).Path
$env:ULPF_REQUIRE_AUTH = "1"
py -m uvicorn ulpf.api:app --host 127.0.0.1 --port 8000
```

The utility prompts (no password on command line), hashes with per-user random
salt and 600,000 PBKDF2-HMAC-SHA256 rounds, and atomically replaces the directory.
Protect this directory with filesystem permissions; changes require restart.
Existing legacy operator password mode is supported when no directory is configured.
The directory takes precedence over legacy credentials. Invalid directories or
missing/mismatched forensic keys prevent startup. Basic credentials must be transported
over HTTPS outside trusted localhost, with appropriate reverse-proxy controls.

| Role | Allowed operations |
|---|---|
| Admin | All routes, parser/collector controls, retention policy/holds |
| Analyst | Investigation, evidence, export, ingestion; not administrative changes |
| Auditor | Read investigation/evidence/audit, verify ledger/checkpoint and retention review |
| Ingestor | Submit batches/files/paste, own session endpoint; no evidence browsing |

API permissions are authoritative; non-admin users may see controls that return
403 in legacy screens. The Security panel disables unavailable controls.
Authenticated mutations have pre-dispatch and result audit records; denied
authenticated access is audited without logging the submitted payload or password.
Audit result and business action are not one cross-resource transaction; a crash
between them can leave an intent without an outcome. Per-IP unsuccessful RBAC
credential attempts are rate-limited in-process; this is not a distributed identity
provider or an account lockout service. Same-host browser-origin checks block
cross-origin writes. Health remains unauthenticated.

## Forensic receipts

Persistent startup generates a 32-byte HMAC key beside the database (or at
`ULPF_FORENSIC_KEY_FILE`, which must be a unique path for this database). The key is
not inside SQLite. Atomic SQLite INSERT triggers seal exact raw payload, uploaded
bytes, frame offsets, normalized records, quarantine results, audit records, queue
request identity and collector receipts; lifecycle state is checked separately for
terminal consistency. Selected receipt verification is displayed in the inspector.
Existing records are sealed as **MIGRATED** baselines; new inserts are **CAPTURED**.

The Security screen verifies the chained MACs, source rows and missing entries,
and downloads signed checkpoints. Verify an earlier externally retained checkpoint
to detect rollback/truncation even if the remaining database is internally valid.
Keep independently retained checkpoints, the original key and offline DB backups
under separate access controls. Stop the process before copying SQLite and its
matching key; restore them together. No key regeneration or silent re-baselining
is allowed when metadata/key are mismatched. A scan is bounded at 50,000 seals;
PARTIAL is not PASS, and full verification is required for checkpoints/archives.
This HMAC scheme is **tamper-evident**, not tamper-proof, digital non-repudiation,
or blockchain. A compromised application/key holder can forge MACs; unanchored
whole-prefix rollback is not detectable. Keep the application account, database,
and keys protected; do not publish keys or evidence. Operational SQLite integrity
is not full database tamper detection.

## Retention policy / holds

Admin sets 1–3650 days, creates/releases holds against raw or uploaded-file IDs.
Review returns eligible terminal standalone raw IDs, active holds, and age cutoff.
Hold changes and policy changes atomically append audit records. Archive downloads
a bounded JSON package with raw, normalized/quarantine records and their seals, with
a keyed manifest signature. The selection and verification use a maintenance
transaction; avoid large scans during heavy ingestion. File-linked evidence is
excluded from archive selection (whole-file retention requires a later archive
workflow). **No purge or automatic deletion** exists. Holds are review controls,
not a certified WORM/legal hold system; privileged local changes remain a risk.

## Mutual TLS syslog

Set `ULPF_TLS_CERT` (PEM server certificate), `ULPF_TLS_KEY` (private key),
`ULPF_TLS_CA` (PEM trust CA for clients). Start a network collector with
`kind=tls`, `framing=octet`, loopback and port 0 or a chosen port. TLS 1.2+
with required verified client certificates; no plaintext fallback. RFC-style
octet-counted framing is supported, client certificate SHA-256 fingerprint is
recorded in durable source receipts. Invalid/no-client-cert handshakes fail before
acceptance. Private keys are never returned by API. Remote binds still require
explicit opt-in; use trusted per-device certs and manage rotation/revocation
externally. Plain TCP/UDP remains an explicit legacy option. Test certificates
and keys under tests/fixtures are public synthetic fixtures and must **never** be
deployed.

## API

- GET /api/v3/security/session
- GET /api/v3/forensics/status, /verify, /checkpoint
- POST /api/v3/forensics/checkpoint/verify (downloaded envelope)
- GET /api/v3/retention/policy, /review, /archive
- POST /api/v3/retention/policy, /hold (release=true releases hold)

Temporary hosted demos do not enable the persistent ledger, retention or live
collectors. The release candidate is not production security certification.
