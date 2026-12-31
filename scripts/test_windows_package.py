"""Windows CI smoke test for the extracted bundled runtime (not manual air-gap testing)."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
SAMPLE = "timestamp=2026-08-26T17:00:00Z srcip=192.0.2.1 dstip=198.51.100.1 action=allow"


def request(url, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url + path, data, {"Content-Type":"application/json"})
    with OPENER.open(req, timeout=5) as response:
        return json.load(response)


def main():
    with tempfile.TemporaryDirectory(prefix="ULPF test ü ") as folder:
        root = Path(folder)
        with zipfile.ZipFile(ROOT / "dist" / "ULPF-Offline-Windows-x64.zip") as archive:
            archive.extractall(root)
        package = root / "ULPF-Offline-Windows-x64"
        data = root / "persistent data"
        env = dict(os.environ, ULPF_DATA_DIR=str(data))
        command = [str(package / "runtime" / "python.exe"), str(package / "launcher.py")]
        # Ensure default port is occupied while the packaged launcher starts.
        with socket.socket() as conflict:
            conflict.bind(("127.0.0.1", 8000))
            conflict.listen()
            for iteration in range(2):
                proc = subprocess.Popen(command + ["--no-browser"], cwd=package, env=env)
                try:
                    for _ in range(120):
                        try:
                            state = json.loads((data / "launcher.json").read_text())
                            url = state["url"]
                            health = request(url, "/health")
                            break
                        except (OSError, ValueError, KeyError):
                            if proc.poll() is not None:
                                raise RuntimeError("Packaged launcher exited before health check.")
                            time.sleep(.25)
                    else:
                        raise RuntimeError("Packaged launcher startup timed out.")
                    assert not url.endswith(":8000"), url
                    assert health["runtime_mode"] == "portable"
                    assert health["plugins"] == 9 + iteration
                    if iteration == 0:
                        body = dict(payload=SAMPLE, mappings={"timestamp":"@timestamp","srcip":"source.ip","dstip":"destination.ip","action":"event.action"}, vendor="Synthetic", product="Device", plugin_id="portable_test")
                        draft = request(url, "/api/v1/onboarding/drafts", body)
                        request(url, "/api/v1/onboarding/drafts/" + draft["draft_id"] + "/register", {})
                        subprocess.run(command + ["--no-browser"], env=env, check=True, timeout=10)
                    assert request(url, "/api/v1/ingest/paste", {"payload":SAMPLE})["plugin_id"] == "portable_test"
                    subprocess.run(command + ["--stop"], env=env, check=True, timeout=10)
                    assert proc.wait(timeout=15) == 0
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=10)
    print("Windows bundled runtime smoke and restart persistence passed.")


if __name__ == "__main__":
    main()
