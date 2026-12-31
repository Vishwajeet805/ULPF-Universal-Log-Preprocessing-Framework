# Prototype security model (historical Phase 4 controls with V2 notes)

Implemented controls:

- exact raw payload preservation with SHA-256 integrity hash;
- payload/file/batch byte and count limits from environment variables;
- UTF-8-only file ingestion;
- plugin path traversal/symlink escape rejection and plugin file size limits;
- YAML safe loading and plugin contract validation;
- raw logs rendered with escaped/text-only browser sinks;
- onboarding suggestions never auto-activate;
- runtime plugin state changes and onboarding draft creation are audited;
- secrets/configuration are supplied through environment variables;
- unknown and malformed data fail closed into quarantine.

The prototype contains no API that executes uploaded log contents or arbitrary onboarding code.

## V2 release candidate

See [V2 architecture trust boundaries](V2_RELEASE_ARCHITECTURE.md), [security and forensic controls](../development/V2_PHASE_6_SECURITY_FORENSICS.md) and [release acceptance gates](../development/V2_RELEASE_RUNBOOK.md). Portable startup isolates V2 data and restricts HTTP Host to loopback names. Optional RBAC is not automatic; trusted Python plugins execute in-process, and HMAC checkpoint verification requires protected key custody. Do not use on shared or network-reachable hosts without configuration.
