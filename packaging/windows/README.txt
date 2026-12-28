ULPF Offline — Windows x64
==========================

1. Extract the entire ZIP into a normal user-writable folder.
2. Double-click START_ULPF.cmd. A local browser tab opens automatically.
3. Use the dashboard; no Python, Node, Git, or internet connection is needed.
4. Double-click STOP_ULPF.cmd for graceful shutdown or press Ctrl+C in the launcher window.

Your local database and custom parsers live in %LOCALAPPDATA%\ULPF\data.
Keep this folder when upgrading. Back it up while the service is stopped.
New versions must be extracted into a separate directory; do not overwrite a running copy.
To use a different writable data location, set ULPF_DATA_DIR before starting.

The server binds only to 127.0.0.1. If port 8000 is occupied, it chooses a free port.
Use synthetic demo datasets. Local access alone is not multi-user isolation.
The terminal window is the running application; closing it abruptly is not recommended.
If startup fails, check the error shown in that window and ensure the entire ZIP was extracted.

See app/docs for technical details. Hosted demonstrations are temporary; this
offline build keeps parser registrations and data on disk.

This package is a release candidate until the Windows verification gate passes.
