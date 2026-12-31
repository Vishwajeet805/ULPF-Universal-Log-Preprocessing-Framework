"""Three fresh local demo rehearsals with Python outbound socket/DNS guard."""
from __future__ import annotations
import json, socket, sys, tempfile
from pathlib import Path
from unittest.mock import patch
from contextlib import ExitStack

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from fastapi.testclient import TestClient
from ulpf.api import create_app


def rehearsal(index):
    with tempfile.TemporaryDirectory(prefix="ulpf-v2-rehearsal-") as d:
        db=str(Path(d)/"rehearsal.db")
        app=create_app(db,str(ROOT/"plugins"))
        with TestClient(app) as c:
            assert c.get("/health").json()["offline_core"] is True
            logs=c.get("/api/v1/demo/datasets/mixed").json()["events"]
            stored=c.post("/api/v1/ingest/batch",json={"payloads":logs}).json()
            assert len(stored)==10 and all(r["status"]=="STORED" for r in stored)
            denies=c.get("/api/v1/events",params={"limit":100,"action":"DENY"}).json()
            assert len(denies)==5 and len({r["observer"]["vendor"] for r in denies})==5
            inspection=c.get(f'/api/v1/events/{stored[0]["event_id"]}/inspect').json()
            assert inspection["validation"]["status"]=="PASS" and inspection["raw"]["payload"]==logs[0]
            sample=(ROOT/"datasets/unknown/unknown_1.log").read_text(encoding="utf-8").strip()
            unknown=c.post("/api/v1/ingest/paste",json={"payload":sample}).json()
            assert unknown["status"]=="QUARANTINED"
            hold=c.post("/api/v3/retention/hold",json={"kind":"raw","record_id":unknown["raw_event_id"],"reason":"synthetic rehearsal"})
            assert hold.status_code==200
            anchor=c.get("/api/v3/forensics/checkpoint").json()
            assert c.post("/api/v3/forensics/checkpoint/verify",json=anchor).json()["status"]=="PASS"
            assert len(c.get("/api/v1/export/ndjson").text.splitlines())==10
        with TestClient(create_app(db,str(ROOT/"plugins"))) as c:
            assert c.post("/api/v3/forensics/checkpoint/verify",json=anchor).json()["status"]=="PASS"
            assert len(c.get("/api/v1/events",params={"limit":100}).json())==10
        return {"rehearsal":index,"known_stored":10,"deny_events":5,"unknown_quarantined":1,
                "evidence_hold":"PASS","signed_checkpoint_after_restart":"PASS","exports":10}


def main():
    attempts=[]
    def blocked(*a,**kw):
        attempts.append("blocked")
        raise RuntimeError("network access forbidden during rehearsal")
    # In-process ASGI transport and database; not OS firewall/physical air gap.
    with ExitStack() as stack:
        for name in ("connect","connect_ex"):
            stack.enter_context(patch.object(socket.socket,name,blocked))
        for name in ("create_connection","getaddrinfo","gethostbyname"):
            stack.enter_context(patch.object(socket,name,blocked))
        results=[rehearsal(i) for i in range(1,4)]
    if attempts:raise RuntimeError("unexpected outbound connection or DNS attempt")
    print(json.dumps({"status":"PASS","attempted_outbound_connections_or_dns":len(attempts),
                      "scope":"Python socket and DNS calls blocked; in-process ASGI, not physical network disconnection or subprocess sandbox.",
                      "rehearsals":results},indent=2))

if __name__=="__main__":main()
