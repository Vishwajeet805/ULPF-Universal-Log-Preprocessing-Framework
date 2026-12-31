# ULPF 2.0 release candidate — system architecture

**Runtime:** FastAPI + deterministic Python adapters + SQLite + static HTML/CSS/JS. The diagram reflects the actual release branch and separates synchronous and asynchronous paths.

```mermaid
flowchart TB
  subgraph I[Input boundary]
    P[Paste / batch / UTF-8 file]
    L[Opt-in Syslog UDP / TCP / mTLS and file tail]
  end
  P --> G[API request limits + optional RBAC]
  L --> Q
  G --> R[Atomic raw receipt and file vault]
  R --> S[Synchronous core]
  R --> Q[SQLite durable jobs]
  Q --> W[Lease / retry / replay worker]
  S --> D[Deterministic source detection]
  W --> D
  D -->|Unknown / ambiguous / malformed| K[Quarantine + original evidence]
  D -->|Known| M[Versioned parser + YAML mapping]
  M --> V[UES validation + field provenance]
  V -->|Invalid| K
  V -->|Valid| N[Normalized SQLite events]
  R & K & N --> F[HMAC forensic seals]
  K --> O[Template discovery + suggested mapping]
  O --> H[Human approval and fixture checks]
  H --> M
  N --> E[Explorer / Inspector]
  N --> X[UES / ECS / OCSF projections]
  X --> B[Local NDJSON / cursor / SIEM spool]
  F --> A[Full verification and independently retained checkpoint]
```

The live and queued paths durably persist receipts before processing. SQL transactions bind terminal state changes to stored results; each receipt is a distinct occurrence, while idempotency keys govern repeated requests. Delivery is not an exactly-once external SIEM guarantee. UDP remains best-effort.

## Evidence relationships

```mermaid
erDiagram
  RAW_FILES ||--o{ FILE_EVENT_FRAMES : contains
  RAW_EVENTS ||--o| FILE_EVENT_FRAMES : links
  RAW_EVENTS ||--o| NORMALIZED_EVENTS : produces
  RAW_EVENTS ||--o| QUARANTINE : may_enter
  INGEST_REQUESTS ||--o{ INGEST_JOBS : schedules
  RAW_EVENTS ||--o{ INGEST_JOBS : processes
  INGEST_JOBS ||--o{ INGEST_ATTEMPTS : records
  RAW_EVENTS ||--o{ FORENSIC_SEALS : receipt_seals
  NORMALIZED_EVENTS ||--o{ FORENSIC_SEALS : terminal_seals
  RAW_FILES ||--o{ FORENSIC_SEALS : file_seals
```

Conceptual ER view (not an exhaustive DDL or SQL foreign-key map). Forensic seals have typed record identifiers; they are not generic foreign keys to every table. Every retained file frame can be traced to its event receipt. A terminal outcome is normalized **or** quarantine, never both for valid state. A pending event can have neither.

## Trust and deployment boundaries

- Portable server: loopback IPv4, local host guard; data default isolated from V1, no network collector starts automatically. Browser's local origin restrictions are not substitute for RBAC.
- For shared or networked use: configure RBAC, operator-owned credentials, TLS reverse proxy, appropriate host allowlist, filesystem ACLs and protected backups. Network collector mTLS needs deployment-specific certificates.
- Forensics: HMAC seals protect immutable receipt/terminal/audit contents under secret-key custody. Independently retain signed checkpoint and the original database key; privileged code/key compromise and unanchored rollback are outside this guarantee. Release signatures are separate Ed25519 proofs for ZIP/SBOM.
- Plugins run trusted local Python. Do not execute unreviewed plugin code; YAML guidance and approving generated adapters are review workflows, not a sandbox.
- Hosted demo has temporary storage and does not run durable workers, collectors or the local forensic service. The Windows build is the demo target.

More detail: [Phase 2 queue](../development/V2_PHASE_2_DURABLE_QUEUE.md), [Phase 5 collectors](../development/V2_PHASE_5_LIVE_COLLECTORS_SIEM.md), [Phase 6 security](../development/V2_PHASE_6_SECURITY_FORENSICS.md), [Phase 7 validation](../development/V2_PHASE_7_FINAL_VALIDATION.md).
