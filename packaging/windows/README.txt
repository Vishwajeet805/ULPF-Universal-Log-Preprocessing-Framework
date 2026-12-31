ULPF V2 Release Candidate — Windows x64
==========================

1. Extract the entire ZIP into a normal user-writable folder.
2. Double-click START_ULPF.cmd. A local browser tab opens automatically.
3. Use the dashboard; no Python, Node, Git, or internet connection is needed.
4. Double-click STOP_ULPF.cmd for graceful shutdown or press Ctrl+C in the launcher window.

Your local database and custom parsers live in %LOCALAPPDATA%\ULPF-V2\data.
This is distinct from V1. Do not point V2 at the original minor-project data.
Keep this folder for V2 upgrades. Back up the database, key and plugins while stopped.
New versions must be extracted into a separate directory; do not overwrite a running copy.
To use a different writable data location, set ULPF_DATA_DIR before starting.

The server binds only to 127.0.0.1 and rejects non-local HTTP Host headers. If port 8000 is occupied, it chooses a free port.
Use synthetic demo datasets. Local access alone is not multi-user isolation.
The terminal window is the running application; closing it abruptly is not recommended.
If startup fails, check the error shown in that window and ensure the entire ZIP was extracted.

Phase 5: Open Live Collectors / SIEM to start an opt-in TCP/UDP listener
or monitor a UTF-8 append-only file. Default listener bind is localhost.
Create files in the input directory shown in the dashboard. File checkpoints
persist; rotation/truncation requires an explicit reset. Stop listeners before
shutdown. Use the SIEM outbox for local ECS/OCSF/UES/HEC-formatted files.
No external SIEM is contacted automatically. Plain Syslog is not encrypted.

See app/docs for technical details. Hosted demonstrations are temporary; this
offline build keeps parser registrations and data on disk.

This package remains a release candidate after CI verification. Owner-controlled
signing and clean-PC acceptance precede final publication.

Phase 6 security and forensics:
The persistent database automatically creates a matching .forensic.key.
Back up the database AND its original key while ULPF is stopped. Store the key
under restricted Windows ACLs, separately from routine database copies.
Do not delete or regenerate the key; a mismatch causes startup to fail.
Use Security / Forensics to verify receipts and save signed checkpoints to an
independent protected location. Retention review/holds never delete evidence.

Optional RBAC: before launching, create the private user directory from CMD:
  runtime\python.exe app\scripts\manage_users.py "%LOCALAPPDATA%\ULPF-V2\users.json" admin admin
  set "ULPF_RBAC_FILE=%LOCALAPPDATA%\ULPF-V2\users.json"
  START_ULPF.cmd
Use distinct users and roles admin, analyst, auditor or ingestor. Restart after
account changes. Without a directory or operator password, this remains an
unauthenticated local prototype. Use HTTPS for remote API access. Mutual TLS
collector requires ULPF_TLS_CERT, ULPF_TLS_KEY and ULPF_TLS_CA set to real
deployment certificates/keys; never use test fixtures.

Phase 7 release proof:
The candidate artifact includes a detached Ed25519 signed manifest, SBOM and public key.
Verify the ZIP and SBOM before extraction using the separately trusted verifier and
independently authenticated key fingerprint. CI's ephemeral signature is not a trusted
publisher signature. See app/docs/development/V2_PHASE_7_FINAL_VALIDATION.md.
