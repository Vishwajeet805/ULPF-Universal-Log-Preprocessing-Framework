"""Windows CI smoke test for the extracted bundled runtime (not manual air-gap testing)."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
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
    from release_proof import verify_bundle, fingerprint, PUBLIC, SBOM
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    dist = ROOT / "dist"
    public = load_pem_public_key((dist / PUBLIC).read_bytes())
    proof = verify_bundle(dist, dist / PUBLIC, fingerprint(public))
    assert proof["status"] == "PASS"
    if os.getenv("GITHUB_SHA"):
        assert proof["source_commit"] == os.environ["GITHUB_SHA"]
    with tempfile.TemporaryDirectory(prefix="ULPF test ü ") as folder:
        root = Path(folder)
        with zipfile.ZipFile(ROOT / "dist" / "ULPF-Offline-Windows-x64.zip") as archive:
            archive.extractall(root)
        package = root / "ULPF-Offline-Windows-x64"
        assert (package / SBOM).read_bytes() == (dist / SBOM).read_bytes()
        assert json.loads((dist / SBOM).read_text())["metadata"]["component"]["version"] == "2.0.0rc1"
        # Exercise the default isolated V2 folder rather than an override.
        localappdata = root / "user profile"
        legacy = localappdata / "ULPF" / "data"
        legacy.mkdir(parents=True)
        marker = legacy / "v1-preserve.txt"
        marker.write_bytes(b"V1 must stay untouched")
        data = localappdata / "ULPF-V2" / "data"
        env = dict(os.environ, LOCALAPPDATA=str(localappdata))
        env.pop("ULPF_DATA_DIR", None)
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
                    assert health["version"] == "2.0.0rc1"
                    assert health["local_host_guard"] is True
                    try:
                        OPENER.open(urllib.request.Request(url + "/health", headers={"Host": "untrusted.invalid"}), timeout=5)
                    except urllib.error.HTTPError as exc:
                        assert exc.code == 400
                    else:
                        raise AssertionError("portable host guard did not reject untrusted hostname")
                    assert health["plugins"] == 9 + iteration
                    assert health["forensic_ledger"] is True
                    assert request(url,"/api/v3/forensics/verify")["status"]=="PASS"
                    assert request(url,"/api/v3/retention/policy")["automatic_deletion"] is False
                    if iteration == 0:
                        body = dict(payload=SAMPLE, mappings={"timestamp":"@timestamp","srcip":"source.ip","dstip":"destination.ip","action":"event.action"}, vendor="Synthetic", product="Device", plugin_id="portable_test")
                        draft = request(url, "/api/v1/onboarding/drafts", body)
                        request(url, "/api/v1/onboarding/drafts/" + draft["draft_id"] + "/register", {})
                        subprocess.run(command + ["--no-browser"], env=env, check=True, timeout=10)
                    assert request(url, "/api/v1/ingest/paste", {"payload":SAMPLE})["plugin_id"] == "portable_test"
                    if iteration == 0:
                        live=request(url,"/api/v2/collectors/network",{"collector_id":"portable_udp","kind":"udp","port":0})
                        raw=(package/"app"/"plugins"/"syslog"/"fixtures"/"allow.log").read_bytes().rstrip(b"\r\n")
                        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sender:
                            sender.sendto(raw,("127.0.0.1",live["port"]))
                        for _ in range(80):
                            health=request(url,"/api/v2/collectors")
                            if health["collectors"][0]["accepted"]==1:break
                            time.sleep(.2)
                        else:raise AssertionError("portable collector did not accept a datagram")
                        assert request(url,"/api/v2/collectors/portable_udp/stop",{})["state"]=="STOPPED"
                        for _ in range(80):
                            result=request(url,"/api/v2/queue/stats")
                            if result["counts"]["COMPLETED"]>=1:break
                            time.sleep(.2)
                        else:raise AssertionError("portable queue did not finish collector job")
                        output=request(url,"/api/v2/siem/spool/ues",{})
                        assert output["count"]>=1 and (data/"siem-outbox"/output["file"]).is_file()
                    else:
                        assert request(url,"/api/v2/siem/status")["spools"][0]["cursor"]>=1
                    subprocess.run(command + ["--stop"], env=env, check=True, timeout=10)
                    assert proc.wait(timeout=15) == 0
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=10)
        assert list(legacy.iterdir()) == [marker] and marker.read_bytes() == b"V1 must stay untouched"
    print("Windows bundled runtime smoke, V1 data isolation, local host guard and restart persistence passed.")


if __name__ == "__main__":
    main()
