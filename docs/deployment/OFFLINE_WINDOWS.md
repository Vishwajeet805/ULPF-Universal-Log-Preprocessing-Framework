# Windows offline distribution

Release candidates target Windows x64. Use the GitHub Actions **Windows offline candidate** workflow to build and test a ZIP. Do not download unverified artifacts as a production release.

## User instructions

Extract the ZIP, double-click START_ULPF.cmd, and use the browser opened at localhost. Double-click STOP_ULPF.cmd to request a graceful stop. The bundled executable and all required runtime dependencies are included; network access is not required during normal use.

Data is saved to `%LOCALAPPDATA%\ULPF-V2\data` by default, including the SQLite database and custom parsers. This release intentionally uses a new V2-only directory; V1 retains its original data. Back up the database, original forensic key and plugins while ULPF is stopped. Extract upgrades to a different directory and retain the data directory; built-ins are seeded only when absent to preserve local changes. For a portable folder path, set ULPF_DATA_DIR before launch.

The launcher binds 127.0.0.1, rejects non-local HTTP Host headers, and chooses a free port if 8000 is occupied. It guards duplicate launches with an OS file lock. It does not need administrator rights.

## Build

On a Windows x64 machine with Python 3.12 and internet access:

    python -m pip install -r requirements.txt
    python -m pytest -q
    python scripts/build_windows.py
    python scripts/test_windows_package.py

Check dist/SHA256SUMS.txt against the ZIP before distributing it. A successful automated build is not a substitute for clean-machine manual testing with networking disabled.

## Judge demonstration

1. Launch the offline app.
2. Load sample batch; process non-empty lines. Expect ten normalized events.
3. Inspect a stored event to show raw evidence, SHA-256 and provenance.
4. Load an unknown fixture, ingest and confirm quarantine.
5. Analyze, validate mapping preview, save the draft, review detection rules, test a matching fixture and explicitly register.
6. Process the original unknown fixture again; verify the new parser selected.
7. Stop and relaunch; verify the custom parser remains registered.

Online demonstration: https://logunifyer-ulpf.vercel.app/ (current production remains on the historical repository until approved integration). Source: https://github.com/Vishwajeet805/ULPF-Universal-Log-Preprocessing-Framework/.
