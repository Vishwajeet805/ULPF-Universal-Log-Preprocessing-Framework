"""End-to-end HTTP check from discovery to human approval and live exports."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ulpf.interoperability import validate_ues, validate_projection


def main():
    spec = json.loads((ROOT / "datasets/v2_phase4_onboarding.json").read_text())
    with tempfile.TemporaryDirectory(prefix="ulpf-onboard-") as directory:
        tmp = Path(directory)
        shutil.copytree(ROOT / "plugins", tmp / "plugins", ignore=shutil.ignore_patterns("__pycache__"))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = os.environ | {"ULPF_DB_PATH": str(tmp / "smoke.db"), "ULPF_PLUGIN_DIR": str(tmp / "plugins")}
        for name in ("VERCEL", "ULPF_DATA_DIR", "ULPF_REQUIRE_AUTH", "ULPF_OPERATOR_PASSWORD"):
            env.pop(name, None)
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "ulpf.api:app", "--host", "127.0.0.1",
                                 "--port", str(port)], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=15) as c:
                for _ in range(80):
                    try:
                        if c.get("/health", timeout=.5).status_code == 200:
                            break
                    except httpx.HTTPError:
                        pass
                    time.sleep(.2)
                else:
                    raise RuntimeError("server did not become healthy")

                def check(response, code=200):
                    assert response.status_code == code, (response.status_code, response.text[:300])
                    return response

                count = len(check(c.get("/api/v1/plugins")).json())
                api = "/api/v2/onboarding"
                discovery = check(c.post(api+"/discover", json={"samples": spec["training"]})).json()
                assert discovery["suggested_mappings"] == spec["mappings"]
                review = check(c.post(api+"/candidates/preview", json=spec)).json()
                assert review["ready_for_review"]
                candidate = check(c.post(api+"/candidates", json=spec), 201).json()
                cid = candidate["candidate_id"]
                assert len(check(c.get("/api/v1/plugins")).json()) == count
                route = api+f"/candidates/{cid}/approve"
                check(c.post(route, json={"approved": True, "spec_fingerprint":"0"*64}), 409)
                check(c.post(route, json={"approved": True, "spec_fingerprint": review["spec_fingerprint"]}))
                assert len(check(c.get("/api/v1/plugins")).json()) == count+1
                rows = []
                for payload in spec["holdout"] + spec["negatives"]:
                    receipt = check(c.post("/api/v1/ingest/paste", json={"payload":payload})).json()
                    rows.append(receipt["status"])
                    if receipt["status"] == "STORED":
                        assert receipt["plugin_id"] == spec["plugin_id"]
                        event = check(c.get(f"/api/v1/events/{receipt['event_id']}")).json()
                        validate_ues(event)
                        assert event["raw"]["sha256"] == hashlib.sha256(payload.encode()).hexdigest()
                assert rows == ["STORED", "STORED", "QUARANTINED", "QUARANTINED"]
                exports = {}
                for target in ("ecs","ocsf"):
                    data = [json.loads(line) for line in check(c.get(f"/api/v2/export/{target}/ndjson")).text.splitlines()]
                    assert len(data) == 2
                    for item in data:
                        validate_projection(item,target)
                    exports[target] = len(data)
                assert check(c.get(api+f"/candidates/{cid}")).json()["status"] == "REGISTERED"
                assert "advanced-approve" in check(c.get("/")).text
                print(json.dumps({"status":"PASS","training_and_controls":review["groups"],
                                  "plugins_before_review":count,"plugins_after_approval":count+1,
                                  "live_receipts":rows,"validated_exports":exports,
                                  "raw_integrity_matches":2,"fingerprint_mismatch":"rejected",
                                  "browser_render":"not tested by HTTP smoke"}, indent=2))
        finally:
            proc.terminate()
            proc.wait(timeout=15)


if __name__ == "__main__":
    main()
