# ULPF V2 Phase 6 QA

**Date:** 2026-12-31 · **Branch:** feature/v2-security-forensics · **Base:** Phase 5 verified commit `5e670011e77fc5b20e6943b734b0133edd27e43a`.

**Local acceptance:** PASS (API, security, regression and real loopback transports). Remote browser and Windows packaging verification are required on the exact proposed commit before merge.

| Gate | Result |
|---|---|
| Full regression | **221 passed**, 1 pre-existing AnyIO deprecation warning, 41.42s |
| New Phase 6 cases | **19 passed** including all 4 role boundaries, no legacy bypass, denied access audit, malformed role directory, raw/normalized/quarantine/audit/frame tampering, missing seal, transaction rollback, missing/wrong key, metadata loss, migrated receipt origin, partial scans, checkpoint rollback/signature failure, terminal state inconsistency, inspector receipt verification, cross-origin write rejection, holds/release/signed archive, actual mutually authenticated TLS and rejected no-client-cert |
| Existing queue recovery | PASS — [evidence](v2_phase6_queue_regression.json) |
| Existing interoperability | PASS — [evidence](v2_phase6_interop_regression.json) |
| Existing onboarding | PASS — [evidence](v2_phase6_onboarding_regression.json) |
| Real HTTP/TCP stress + ledger verification | PASS — [evidence](v2_phase6_live_sealed_smoke.json) |
| Javascript syntax / Python compilation | PASS |
| Browser UI | Security panel, complete ledger verification, signed checkpoint download and 18 desktop/mobile viewports added to browser smoke. Local Chromium binary unavailable; remote CI required. |
| Windows package | Added persistent ledger and retention checks to package smoke, including restart. Remote Windows CI required. |

## Real synthetic workload

- 2 TCP clients, 2,000 synthetic syslog events, queue cap of 128 active jobs.
- 4 additional events from TCP octet, UDP and file-tail paths; **2,004** unique cursor events and matching raw hashes.
- **4,120** HMAC receipt seals scanned; **0** mismatches; complete verification PASS.
- **5.25 seconds**, 380.97 events/s; 69 backpressure waits, zero rejected TCP frames and zero dead jobs.
- Three local spool exports (ECS, OCSF and Splunk HEC envelope), 10 events each.
- This is a single local synthetic measurement, not a production throughput, capacity or delivery guarantee.

## Remaining limits

The HMAC model detects database-only manipulation; key compromise and unanchored prefix rollback are outside its guarantees. External checkpoints must be independently preserved, and migrated data proves only the migration baseline. Full scans/checkpoints are capped at 50,000 seals; no distributed identity, KMS, WORM storage, compliance certification, production TLS PKI or remote SIEM indexing was tested. Retention never purges, and file-linked evidence is excluded from standalone archive selection. Local authentication remains opt-in for compatibility. CI on Linux and Windows and independent new-PC acceptance must pass before promotion. No stable minor-project branch was modified.

See [implementation guide](../docs/development/V2_PHASE_6_SECURITY_FORENSICS.md).

### Initial Windows CI follow-up

Initial Windows run: 220 passed, one mTLS loopback acceptance test failed after the client closed immediately on send. Follow-up disables session tickets and reuses neither the failed client context nor immediate unacknowledged close; the test observes rejection and durable acceptance independently. Windows rerun must pass. Linux browser and push/PR validation had passed on the initial commit.
