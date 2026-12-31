"""Offline real-HTTP queue acceptance/restart smoke test (no browser required)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT=Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory(prefix="ulpf-queue-smoke-") as directory:
        tmp=Path(directory)
        plugins=tmp/"plugins"
        shutil.copytree(ROOT/"plugins",plugins,ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        url=f"http://127.0.0.1:{port}"
        env=os.environ | {"ULPF_DB_PATH":str(tmp/"queue.db"),"ULPF_PLUGIN_DIR":str(plugins)}
        # Isolated local runtime, never use hosted credentials or external state.
        for key in ("VERCEL","ULPF_DATA_DIR","ULPF_REQUIRE_AUTH","ULPF_OPERATOR_PASSWORD"):
            env.pop(key,None)
        checks=[]
        with httpx.Client(base_url=url,trust_env=False,timeout=15) as client:
            def start(workers):
                process=subprocess.Popen([sys.executable,"-m","uvicorn","ulpf.api:app","--host","127.0.0.1","--port",str(port)],
                    cwd=ROOT,env=env|{"ULPF_QUEUE_WORKERS":str(workers)},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                for _ in range(150):
                    if process.poll() is not None:
                        raise RuntimeError("ULPF test server exited")
                    try:
                        if client.get("/health").status_code==200:
                            return process
                    except httpx.HTTPError:
                        pass
                    time.sleep(.1)
                process.terminate()
                process.wait(timeout=10)
                raise RuntimeError("ULPF test server did not start")

            def stop(proc):
                proc.terminate()
                proc.wait(timeout=15)

            def check(response,status=200):
                assert response.status_code==status,(response.status_code,response.text[:200])
                return response

            proc=start(0)
            try:
                assert check(client.get("/health")).json()["plugins"]==9
                assert check(client.get("/api/v2/queue/stats")).json()["live_workers"]==0
                demo=check(client.get("/api/v1/demo/datasets/mixed")).json()["events"]
                batch_body={"payloads":demo}
                queued=check(client.post("/api/v2/queue/batch",json=batch_body,headers={"Idempotency-Key":"smoke-batch"}),202)
                req=queued.headers["Location"]
                assert check(client.get(req)).json()["counts"]["PENDING"]==10
                data=(ROOT/"plugins"/"fortigate"/"fixtures"/"allow.log").read_bytes().rstrip(b"\r\n")+b"\r\n\r\nunknown\r\n"
                upload=check(client.post("/api/v2/queue/file",content=data,headers={"Idempotency-Key":"smoke-file"}),202)
                file_req=upload.headers["Location"]
                fid=upload.headers["X-ULPF-File-ID"]
                assert check(client.get(f"/api/v1/evidence/files/{fid}/content")).content==data
                assert check(client.get(f"/api/v1/evidence/files/{fid}")).json()["sha256"]==hashlib.sha256(data).hexdigest()
                assert check(client.get("/api/v1/overview")).json()["pending_events"]==12
                checks.append("202 acceptance, exact file receipt and 12 pending logs with workers stopped")
            finally:
                stop(proc)
            proc=start(2)
            try:
                deadline=time.monotonic()+20
                while time.monotonic()<deadline:
                    state=check(client.get(req)).json()
                    file_state=check(client.get(file_req)).json()
                    if state["finished"]==10 and file_state["finished"]==2:
                        break
                    time.sleep(.1)
                assert state["stored"]==10 and state["status"]=="COMPLETED"
                assert file_state["stored"]==file_state["quarantined"]==1
                checks.append("Restart drained persisted queue: 11 stored, 1 quarantined")
                retry=check(client.post("/api/v2/queue/batch",json=batch_body,headers={"Idempotency-Key":"smoke-batch"}),202)
                assert retry.json()["idempotency_reused"] and retry.json()["request_id"]==queued.json()["request_id"]
                assert check(client.post("/api/v2/queue/batch",json={"payloads":["different"]},headers={"Idempotency-Key":"smoke-batch"}),409)
                checks.append("Durable idempotency and conflicting-body rejection across restart")
                job=check(client.get(file_req+"/jobs")).json()[0]
                inspector=check(client.get(f"/api/v1/events/{job['event_id']}/inspect")).json()
                assert inspector["raw"]["file_evidence"]["file_id"]==fid and inspector["raw"]["integrity_ok"]
                assert check(client.get(f"/api/v1/evidence/files/{fid}/content")).content==data
                assert len(check(client.get("/api/v1/export/ndjson")).text.splitlines())==11
                assert check(client.get("/api/v2/queue/stats")).json()["active_jobs"]==0
                assert "screen-queue" in check(client.get("/")).text
                check(client.get("/static/app.js"))
                checks.append("Inspector integrity, exact file export, NDJSON and queue monitoring UI served")
                print(json.dumps({"status":"PASS","checks":checks},indent=2))
            finally:
                stop(proc)


if __name__=="__main__":
    main()
