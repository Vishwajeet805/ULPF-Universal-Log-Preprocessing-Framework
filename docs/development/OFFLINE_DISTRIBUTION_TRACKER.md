# Offline distribution development tracker

Date: 2026-12-28 | Owner: Vishwajeet Singh | Feature branch: feature/offline-runtime-distribution

## Phase 1 — Verified baseline

- Primary: `Vishwajeet805/ULPF-Universal-Log-Preprocessing-Framework`, main, `c1dcec7be733db01cba424039ad3ab0c9094e69b`.
- Live: `logunifyer-ulpf.vercel.app`, READY, historical repository `Shaurya926/ULPF-Final-Prototype`, main, `69ec3397a9a7ce8ce341a35c8fc9312a8aa4451b`.
- Both repositories cloned and compared. Actual runtime files differ: API, registry, pipeline, security, storage, onboarding, errors and frontend assets. The primary repository contains additional hardening and regression tests.
- Exact pinned requirements installed in Python 3.12.16. `python -m pytest -q`: 75 passed in 7.25 seconds; `node --check ulpf/static/app.js`: passed.
- Architecture: FastAPI app, SQLite raw/normalized/quarantine/draft/audit storage, deterministic detection and plugin mapping, Pydantic UniversalEvent validation, SHA-256 fingerprints, field trace provenance, local static UI. Plugin version snapshots and controlled generic parser registration exist. Trusted local plugin Python is executed by design; network onboarding generates fixed parser source rather than accepting user code.
- Runtime issue: Vercel SQLite defaults to /tmp while plugin root defaults to packaged directory; registry creates files and stages directories. Packaged source may be read-only. Runtime-only SQLite is not shared across instances.

## Phase 2 — Live observations

Cloud Browser, synthetic demo data only. No deployment configuration or production source changed.

- Dashboard loaded, five built-ins shown.
- Malformed synthetic FortiGate-like input quarantined with MAPPINGERROR.
- Canonical five-vendor batch: 10 stored, zero quarantined.
- Unknown fixture: UNKNOWN_SOURCE quarantine; visible in onboarding.
- Analyze: four candidate fields. Preview: Ready for review, normalized event shown.
- Draft saved with explicit confirmation (auto-activated false), but subsequent registry screen listed no drafts waiting.
- This is direct evidence of missing state after a successful save; cross-instance routing or reset is consistent with the observation, but not proven. Exact registration failure on production was not reached.
- Browser extension emitted metadata warnings unrelated to ULPF. Browser resource timing inspection was unavailable; no HTTP status claim is made for draft listing.
- Fresh runtime log query for the production deployment, 30-minute window: no logs returned.
- Fixture test, registration and registered parser processing on production remain unverified because the draft was unavailable.

## Phase 3–4 — Implementation candidate

- `ulpf/runtime.py`: shared runtime policy, persistent portable data, deployment-scoped temporary data, atomic seeding of missing trusted built-in parsers without overwriting existing ones.
- `ulpf/api.py`: health mode and temporary state metadata; hosted missing-draft errors; hosted full-draft test and explicit register-and-verify endpoint. Existing rules/fixture validation, operator auth and generated parser code remain in force.
- `ulpf/static/*`: hosted warning, in-memory last draft fallback, explicit registration and same-request proof. The fallback does not persist in browser storage; reload discards it. Another runtime can still have different events or parsers.
- Runtime demo remains single-operator, synthetic data only. No shared durable online database introduced.
- Pending: preview deployment, live production integration, cross-instance UI verification.

## Phase 5–6 — Windows candidate

- `packaging/windows/`: embedded-runtime launcher entry point, start/stop CMD wrappers, runtime dependencies and README.
- `scripts/build_windows.py`: builds offline ZIP with official CPython embed runtime, runtime wheels, source, assets, datasets, schemas, docs, dependency license metadata, SHA-256 checksum.
- `scripts/test_windows_package.py`: Windows packaged restart, registration persistence, occupied port, Unicode path, duplicate startup and shutdown smoke test.
- `.github/workflows/windows-offline.yml`: CI build and verification before uploading candidate artifact.
- Windows code is syntax-checked on Linux only. The actual Windows ZIP and runner results are not yet verified. Clean Windows machine without Python and physically disconnected network are separate manual gates.
- App data is outside the release folder by default in %LOCALAPPDATA%/ULPF/data. This preserves upgrades. ULPF_DATA_DIR can override it.

## Phase 7–9 — Gates

- Regression tests and source review: see final test evidence below.
- Windows CI, real clean machine and air-gap testing: pending.
- Vercel preview: pending. Do not change production connection until owner approves an integration strategy.
- Final release assets and published release: pending. Do not claim candidate is a verified release.
- No merge or production promotion authorized.

## Remaining known limitations

- Serverless state is not durable or reliably shared across requests; same-request demo proves only the current instance.
- Local runtime parser toggles are intentionally process-local, as documented.
- The bundled dependency manifest pins top-level packages, but transitive resolution and the CPython download are not fully reproducible byte-for-byte. Add a reviewed dependency hash lock before a final release.
- Existing project has no root license file at audited commit; confirm distribution licensing before publishing.
- No complete SIEM, automated threat detection, or untrusted parser-code sandbox is claimed.

## Current test evidence

- `python -m pytest -q`: 79 passed in 9.04 seconds (Python 3.12.16, Linux).
- `node --check ulpf/static/app.js`: passed.
- `python -m compileall -q packaging/windows scripts/build_windows.py scripts/test_windows_package.py`: passed.
- Added tests: portable restart persistence; hosted auth, writable seeding and simulated reset; read-only packaged directory and non-overwrite; hosted stateless test and registration security validation.
- Two initial implementation test failures were fixed: unsupported TestClient constructor auth argument, and seeded files inheriting read-only directory permissions.
- Browser smoke: not completed; Playwright Chromium binary absent, system Chromium wrapper missing its binary, and browser download returned HTTP 403. Live browser observations above are from the actual production website, not a preview of this branch.
- Windows CI and actual offline package are unverified; no production change made.

## CI and preview follow-up

- Draft PR #3 created, feature branch commit 72204f6d50586e4727b00542ca6f140a441b19f2; local and remote trees matched.
- Ubuntu CI passed. Windows CI installed dependencies, passed tests, built bundled ZIP and passed runtime imports. Smoke reached localhost health and parser registration, but duplicate instance start failed with PermissionError reading the already-locked byte. Fixed launcher to acquire byte-range lock without reading it; rerun required.
- Preview deployment dpl_6hJyW8rfBTMSMfSef1ULWyZJMAet reached READY. Deployed runtime files from candidate source, no production alias assigned. Preview URL: https://logunifyer-ulpf-acds24t6i-shaurya926s-projects.vercel.app/.

## Verified candidate handoff

- Windows lock fix: commit dc368b4a5c67fe55677839401783f2f7afdac423. Windows workflow [52355820250](https://github.com/Vishwajeet805/ULPF-Universal-Log-Preprocessing-Framework/actions/runs/52355820250) succeeded. Extracted packaged runtime confirmed localhost health, custom parser registration, duplicate-launch protection, port conflict, Unicode/space paths, controlled shutdown and restart persistence. CI uses a Windows runner with Python installed for building; the smoke explicitly uses bundled python.exe and does not prove a fresh-machine physical air gap.
- Artifact 18075721347 downloaded; outer SHA-256 matched GitHub metadata. Inner ZIP tested with no corrupt entries, 1,081 entries, 17,063,883 bytes. Inner SHA-256: c108acce37d8230feec947c08734b56eccd54004cba826c0dc5a4b84f3135155. Contains the standalone runtime, launchers, source, built-ins and license notices.
- Browser CI commit 510bdf7ffffefaa2ae4c6f07e38564aa899a8b2c: [Ubuntu workflow 52356018610](https://github.com/Vishwajeet805/ULPF-Universal-Log-Preprocessing-Framework/actions/runs/52356018610) passed full browser onboarding/registration/re-ingestion, event inspector, versions navigation, all six screens at 1440px and 390px with no document overflow, no page errors, and no failed requests. Windows workflow [52356018581](https://github.com/Vishwajeet805/ULPF-Universal-Log-Preprocessing-Framework/actions/runs/52356018581) also succeeded. The downloaded earlier candidate contains the same runtime/launcher implementation; only CI/browser test code changed afterward.
- Preview health: HTTP 200 with five built-in parsers, runtime_mode=vercel-demo, temporary_state=true. Protected API HTTP 503 with "Set ULPF_OPERATOR_PASSWORD before hosted use." Authentication is intentionally retained. Configure a preview-only operator password securely and rebuild preview before authenticated smoke tests.
- Release candidate and judge user guide prepared; final publishing, production repository connection and merge await approval. The production URL remains on historical commit 69ec339.
