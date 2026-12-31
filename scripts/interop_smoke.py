"""Real HTTP run: nine-source queue, validated exports, raw receipt and failure semantics."""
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
from ulpf.interoperability import validate_projection, validate_ues


def main():
    with tempfile.TemporaryDirectory(prefix="ulpf-interop-") as directory:
        tmp = Path(directory)
        plugins = tmp / "plugins"
        shutil.copytree(ROOT / "plugins", plugins, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port = sock.getsockname()[1]
        env = os.environ | {"ULPF_DB_PATH":str(tmp/"interop.db"), "ULPF_PLUGIN_DIR":str(plugins), "ULPF_QUEUE_WORKERS":"2"}
        for key in ("VERCEL","ULPF_DATA_DIR","ULPF_REQUIRE_AUTH","ULPF_OPERATOR_PASSWORD"):
            env.pop(key,None)
        proc = subprocess.Popen([sys.executable,"-m","uvicorn","ulpf.api:app","--host","127.0.0.1","--port",str(port)],
                                cwd=ROOT,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}",timeout=20,trust_env=False) as client:
                def check(response, status=200):
                    assert response.status_code == status, (response.status_code,response.text[:300])
                    return response
                for _ in range(150):
                    if proc.poll() is not None:
                        raise RuntimeError("HTTP server exited")
                    try:
                        if client.get("/health").status_code==200:
                            break
                    except httpx.HTTPError:
                        pass
                    time.sleep(.1)
                else:
                    raise RuntimeError("HTTP server unavailable")
                assert check(client.get("/health")).json()["plugins"] == 9
                dataset = check(client.get("/api/v1/demo/datasets/phase3")).json()
                payloads = dataset["events"]
                assert len(payloads)==18
                request = check(client.post("/api/v2/queue/batch",json={"payloads":payloads+["unrecognized synthetic log"]}),202)
                location = request.headers["Location"]
                deadline=time.monotonic()+30
                while time.monotonic()<deadline:
                    state=check(client.get(location)).json()
                    if state["finished"]==19:
                        break
                    time.sleep(.1)
                assert state["stored"]==18 and state["quarantined"]==1, state
                ues = [json.loads(line) for line in check(client.get("/api/v1/export/ndjson")).text.splitlines()]
                assert len(ues)==18
                event_ids = {event["event_id"] for event in ues}
                by_raw = {event["raw"]["payload"]:event for event in ues}
                assert set(by_raw)==set(payloads)
                assert len({e["provenance"]["parser_id"] for e in ues})==9
                for event in ues:
                    validate_ues(event)
                    inspector=check(client.get(f"/api/v1/events/{event['event_id']}/inspect")).json()
                    assert inspector["validation"]["status"]=="PASS"
                    assert inspector["raw"]["integrity_ok"]
                exports={}
                for target in ("ecs","ocsf"):
                    response=check(client.get(f"/api/v2/export/{target}/ndjson"))
                    assert response.headers["content-type"].startswith("application/x-ndjson")
                    rows=[json.loads(line) for line in response.text.splitlines()]
                    assert len(rows)==18
                    counts={"ALLOW":0,"DENY":0}
                    ids=set()
                    for row in rows:
                        validate_projection(row,target)
                        evidence=row["ulpf"] if target=="ecs" else row["unmapped"]["ulpf"]
                        raw=row["event"]["original"] if target=="ecs" else row["raw_data"]
                        ids.add(evidence["event_id"])
                        counts[evidence["original_event"]["action"]]+=1
                        assert evidence["raw_sha256"]==hashlib.sha256(raw.encode()).hexdigest()
                        assert evidence["provenance"]==by_raw[raw]["provenance"]
                    assert ids==event_ids and counts=={"ALLOW":9,"DENY":9}
                    preview=check(client.get(f"/api/v2/events/{next(iter(ids))}/project/{target}")).json()
                    validate_projection(preview,target)
                    exports[target]={"events":len(rows),"action_counts":counts,"bytes":len(response.content)}
                # Legacy UES supports missing endpoints; strict projections reject them.
                cef=(ROOT/"plugins/cef/fixtures/allow.log").read_text().strip().replace("src=10.0.0.5 ","")
                receipt=check(client.post("/api/v1/ingest/paste",json={"payload":cef})).json()
                assert receipt["status"]=="STORED"
                for target in ("ecs","ocsf"):
                    rejection=check(client.get(f"/api/v2/export/{target}/ndjson"),422)
                    assert rejection.json()["detail"]["event_id"]==receipt["event_id"]
                    assert "application/x-ndjson" not in rejection.headers["content-type"]
                assert len(check(client.get("/api/v1/export/ndjson")).text.splitlines())==19
                ui=check(client.get("/")).text
                assert all(t in ui for t in ('data-dataset="phase3"','/api/v2/export/ecs/ndjson','/api/v2/export/ocsf/ndjson'))
                check(client.get("/static/app.js"))
                print(json.dumps({"status":"PASS","corpus_sha256":hashlib.sha256((ROOT/"datasets/v2_phase3_network_decisions.log").read_bytes()).hexdigest(),
                    "adapters":9,"queued":19,"stored":18,"quarantined":1,"raw_integrity_verified":18,
                    "exports":exports,"unsupported_projection":"422, whole export refused; 19 UES retained",
                    "ui_links":"served","browser_render":"not tested by HTTP smoke"},indent=2))
        finally:
            proc.terminate()
            proc.wait(timeout=15)


if __name__=="__main__":
    main()
