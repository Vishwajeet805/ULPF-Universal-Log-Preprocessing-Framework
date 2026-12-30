from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from ulpf.api import create_app
from ulpf.pipeline import CoreEngine
from ulpf.queue import DurableQueue, QueueWorkers, QueueConfig, QueueConflict, QueueCapacity
from ulpf.registry import PluginRegistry
from ulpf.storage import SQLiteStore
from .conftest import ROOT, read_fixture


@pytest.fixture
def q(engine):
    return DurableQueue(engine.store,engine,QueueConfig(workers=0))


def test_atomic_submission_and_distinct_occurrences(q):
    payload=read_fixture("allow.log")
    first=q.submit_batch([payload,payload],key="once")
    duplicate=q.submit_batch([payload,payload],key="once")
    assert duplicate["request_id"]==first["request_id"] and duplicate["idempotency_reused"]
    assert q.store.count_raw_events()==2
    assert len({j["raw_event_id"] for j in q.jobs(first["request_id"])})==2
    separate=q.submit_batch([payload,payload])
    assert separate["request_id"]!=first["request_id"]
    assert q.store.count_raw_events()==4
    with pytest.raises(QueueConflict):
        q.submit_batch([payload],key="once")
    with pytest.raises(QueueConflict):
        q.submit_file(payload.encode(),key="once")
    assert q.store.count_raw_events()==4


def test_concurrent_idempotent_submission(q):
    payload=read_fixture("allow.log")
    with ThreadPoolExecutor(max_workers=6) as pool:
        receipts=list(pool.map(lambda _:q.submit_batch([payload]*4,key="parallel"),range(6)))
    assert len({r["request_id"] for r in receipts})==1
    assert sum(not r["idempotency_reused"] for r in receipts)==1
    assert q.store.count_raw_events()==4


def test_receipt_and_queue_atomic_rollback(q):
    with q.store._connect() as conn:
        conn.execute("""CREATE TRIGGER reject_queue BEFORE INSERT ON ingest_jobs
                     BEGIN SELECT RAISE(ABORT,'test queue failure'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        q.submit_file(b"unknown\r\n",key="failed")
    assert not q.requests() and q.store.count_raw_events()==0
    assert q.store.list_file_evidence()==[]


def test_capacity_idempotency_checked_before_limit(engine):
    q=DurableQueue(engine.store,engine,QueueConfig(workers=0,max_active_jobs=2))
    receipt=q.submit_batch(["unknown","unknown"],key="one")
    assert q.submit_batch(["unknown","unknown"],key="one")["request_id"]==receipt["request_id"]
    with pytest.raises(QueueCapacity):
        q.submit_batch(["unknown"])
    assert q.store.count_raw_events()==2


def test_file_preserved_and_linked(q):
    data=read_fixture("allow.log").encode()+b"\r\n\r\n"+b"unknown\n"
    receipt=q.submit_file(data,key="file")
    assert q.submit_file(data,key="file")["file_id"]==receipt["file_id"]
    assert q.store.read_file_evidence(receipt["file_id"])[1]==data
    worker=QueueWorkers(q)
    assert worker.run_once("test")==2
    summary=q.request(receipt["request_id"])
    assert summary["status"]=="COMPLETED" and summary["stored"]==summary["quarantined"]==1
    jobs=q.jobs(receipt["request_id"])
    assert jobs[0]["event_id"] and jobs[1]["quarantine_reason"]=="UNKNOWN_SOURCE"
    raw=q.store.get_raw(jobs[0]["raw_event_id"])
    assert raw["file_evidence"]["file_id"]==receipt["file_id"] and raw["file_evidence"]["integrity_ok"]
    assert q.history(jobs[0]["job_id"])[0]["schema_version"]=="0.1"


def test_lease_recovery_fences_stale_worker(engine):
    clock=[100.]
    config=QueueConfig(workers=0,lease_seconds=10)
    q=DurableQueue(engine.store,engine,config,clock=lambda:clock[0])
    receipt=q.submit_batch([read_fixture("allow.log")])
    old=q.claim("worker-a")[0]
    _,old_out=engine._prepare({"raw_event_id":old.raw_event_id,"payload":old.payload,"sha256":old.sha256})
    assert q.claim("worker-b")==[]
    clock[0]=111
    reopened=DurableQueue(SQLiteStore(engine.store.path),engine,config,clock=lambda:clock[0])
    new=reopened.claim("worker-b")[0]
    assert new.raw_event_id==old.raw_event_id and new.token!=old.token and new.attempt==2
    assert q.finish([(old,old_out)])==0
    assert q.fail([old],"STALE")==0
    _,out=engine._prepare({"raw_event_id":new.raw_event_id,"payload":new.payload,"sha256":new.sha256})
    assert reopened.finish([(new,out)])==1
    assert reopened.finish([(new,out)])==0
    assert reopened.request(receipt["request_id"])["stored"]==1
    hist=reopened.history(new.job_id)
    assert [r["outcome"] for r in hist]==["RETRY","STORED"]
    assert hist[0]["error_code"]=="LEASE_EXPIRED"


def test_expired_final_attempt_dead_and_replay(engine):
    clock=[1.]
    q=DurableQueue(engine.store,engine,QueueConfig(workers=0,max_attempts=1,lease_seconds=1),clock=lambda:clock[0])
    r=q.submit_batch([read_fixture("allow.log")])
    claim=q.claim("crashed")[0]
    clock[0]=3
    assert q.claim("replacement")==[]
    assert q.request(r["request_id"])["status"]=="COMPLETED_WITH_FAILURES"
    assert q.jobs(r["request_id"])[0]["last_error"]=="LEASE_EXPIRED"
    assert q.replay(claim.job_id)["generation"]==1
    assert QueueWorkers(q).run_once("replacement")==1
    assert q.request(r["request_id"])["stored"]==1
    assert q.store.count_raw_events()==1
    assert [a["generation"] for a in q.history(claim.job_id)]==[0,1]
    with pytest.raises(QueueConflict):
        q.replay(claim.job_id)


def test_processing_retry_with_backoff(engine,monkeypatch):
    now=[10.]
    q=DurableQueue(engine.store,engine,QueueConfig(workers=0,max_attempts=3,retry_seconds=2),clock=lambda:now[0])
    r=q.submit_batch([read_fixture("allow.log")])
    original=engine._prepare
    def fail(raw):
        raise RuntimeError("sensitive text not to be persisted")
    monkeypatch.setattr(engine,"_prepare",fail)
    worker=QueueWorkers(q)
    assert worker.run_once("a")==1
    job=q.jobs(r["request_id"])[0]
    assert job["status"]=="RETRY" and job["last_error"]=="PROCESSING_FAILURE"
    assert worker.run_once("a")==0
    now[0]=12
    assert worker.run_once("a")==1
    assert q.jobs(r["request_id"])[0]["attempts"]==2
    now[0]=15
    assert worker.run_once("a")==0
    monkeypatch.setattr(engine,"_prepare",original)
    now[0]=16
    assert worker.run_once("a")==1
    assert q.request(r["request_id"])["stored"]==1
    assert q.store.count_raw_events()==1
    assert "sensitive text" not in json.dumps(q.history(job["job_id"]))


def test_terminal_write_failure_is_atomic_and_recovers(engine):
    now=[1.]
    q=DurableQueue(engine.store,engine,QueueConfig(workers=0,retry_seconds=1),clock=lambda:now[0])
    r=q.submit_batch([read_fixture("allow.log")]*3)
    with q.store._connect() as c:
        c.execute("""CREATE TRIGGER fail_second BEFORE INSERT ON normalized_events WHEN
          (SELECT COUNT(*) FROM normalized_events)>=1 BEGIN SELECT RAISE(ABORT,'fault'); END""")
    assert QueueWorkers(q).run_once("worker")==3
    assert q.request(r["request_id"])["counts"]["RETRY"]==3
    assert q.store.overview()["parsed_events"]==0 and q.store.overview()["pending_events"]==3
    with q.store._connect() as c:
        c.execute("DROP TRIGGER fail_second")
    now[0]=2
    assert QueueWorkers(q).run_once("worker")==3
    assert q.request(r["request_id"])["stored"]==3 and q.store.count_raw_events()==3


def test_quarantine_replay_archives_previous_record(q):
    r=q.submit_batch(["unknown payload"])
    QueueWorkers(q).run_once("worker")
    j=q.jobs(r["request_id"])[0]
    assert j["result_status"]=="QUARANTINED"
    assert q.replay(j["job_id"])["status"]=="PENDING"
    assert q.store.overview()["unknown_failed"]==0
    with q.store._connect() as c:
        snap=json.loads(c.execute("SELECT quarantine_snapshot FROM ingest_replays").fetchone()[0])
    assert snap["raw_event_id"]==j["raw_event_id"] and snap["reason"]=="UNKNOWN_SOURCE"
    assert q.replays(j["job_id"])[0]["prior_quarantine"] == snap
    QueueWorkers(q).run_once("worker")
    assert q.store.count_raw_events()==1 and q.store.overview()["unknown_failed"]==1
    assert len(q.history(j["job_id"]))==2


def test_raw_integrity_failure_refuses_replay(q):
    r=q.submit_batch(["unknown payload"])
    with q.store._connect() as c:
        c.execute("UPDATE raw_events SET payload='modified'")
    QueueWorkers(q).run_once("worker")
    job=q.jobs(r["request_id"])[0]
    assert job["status"]=="DEAD" and job["last_error"]=="RAW_INTEGRITY_MISMATCH"
    with pytest.raises(QueueConflict):
        q.replay(job["job_id"])


def test_multiple_workers_no_duplicates(q):
    r=q.submit_batch([read_fixture("allow.log"),"unknown"]*75)
    def drain(worker):
        while QueueWorkers(q).run_once(worker):
            pass
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(drain,[f"worker-{i}" for i in range(4)]))
    summary=q.request(r["request_id"])
    assert (summary["stored"],summary["quarantined"],summary["finished"])==(75,75,150)
    jobs=q.jobs(r["request_id"],limit=200)
    assert len({j["raw_event_id"] for j in jobs})==150 and all(j["attempts"]==1 for j in jobs)
    assert q.store.count_raw_events()==150
    assert q.store.overview()["pending_events"]==0


def test_actual_subprocess_death_and_recovery(engine):
    now=[time.time()]
    q=DurableQueue(engine.store,engine,QueueConfig(workers=0,lease_seconds=1),clock=lambda:now[0])
    r=q.submit_batch([read_fixture("allow.log")])
    code="""import os,sys
from ulpf.queue import DurableQueue,QueueConfig
from ulpf.storage import SQLiteStore
from ulpf.registry import PluginRegistry
from ulpf.pipeline import CoreEngine
store=SQLiteStore(sys.argv[1]); engine=CoreEngine(store,PluginRegistry(sys.argv[2]))
q=DurableQueue(store,engine,QueueConfig(workers=0,lease_seconds=1))
assert len(q.claim('crash-process'))==1
os._exit(17)
"""
    result=subprocess.run([sys.executable,"-c",code,engine.store.path,str(ROOT/"plugins")],cwd=ROOT,timeout=30)
    assert result.returncode==17
    assert q.jobs(r["request_id"])[0]["status"]=="RUNNING"
    now[0]=time.time()+2
    assert QueueWorkers(q).run_once("recover")==1
    assert q.request(r["request_id"])["stored"]==1
    assert q.jobs(r["request_id"])[0]["attempts"]==2


def test_http_async_workers_lifecycle(tmp_path):
    app=create_app(str(tmp_path/"api.db"),str(ROOT/"plugins"))
    with TestClient(app) as c:
        assert c.get("/health").json()["durable_queue"]
        body={"payloads":[read_fixture("allow.log"),"unknown"]}
        res=c.post("/api/v2/queue/batch",json=body,headers={"Idempotency-Key":"http-shared"})
        assert res.status_code==202
        path=res.headers["Location"]
        receipt=res.json()
        again=c.post("/api/v2/queue/batch",json=body,headers={"Idempotency-Key":"http-shared"})
        assert again.json()["idempotency_reused"]
        assert again.json()["request_id"]==receipt["request_id"]
        assert c.post("/api/v2/queue/batch",json={"payloads":["other"]},
                      headers={"Idempotency-Key":"http-shared"}).status_code==409
        deadline=time.monotonic()+8
        while time.monotonic()<deadline:
            data=c.get(path).json()
            if data["finished"]==2: break
            time.sleep(.05)
        assert data["stored"]==data["quarantined"]==1
        assert c.get(path+"/jobs").status_code==200
        assert c.get("/api/v2/queue/stats").json()["live_workers"]==2
        assert c.get("/api/v2/queue/requests").json()[0]["request_id"]==receipt["request_id"]
        for url in ["/api/v2/queue/requests/missing","/api/v2/queue/requests/missing/jobs","/api/v2/queue/jobs/missing/attempts"]:
            assert c.get(url).status_code==404
        assert c.post("/api/v2/queue/jobs/missing/replay").status_code==404
    assert not app.state.queue_workers.threads


def test_http_queue_file_and_guard(tmp_path,monkeypatch):
    monkeypatch.setenv("ULPF_QUEUE_WORKERS","0")
    monkeypatch.setenv("ULPF_OPERATOR_PASSWORD","qa-password")
    monkeypatch.setenv("ULPF_MAX_FILE_BYTES","100")
    app=create_app(str(tmp_path/"auth.db"),str(ROOT/"plugins"))
    c=TestClient(app)
    url="/api/v2/queue/file"
    assert c.post(url,content=b"unknown").status_code==401
    c.auth=("operator","qa-password")
    assert c.post(url,content=b"a"*101).status_code==413
    assert c.post(url,content=b"unknown",headers={"sec-fetch-site":"cross-site"}).status_code==403
    assert c.post(url,content=b"\xff").status_code==400
    assert c.post(url,content=b"unknown",headers={"Idempotency-Key":"invalid key"}).status_code==400
    assert app.state.store.count_raw_events()==0
    res=c.post(url,content=b"unknown\r\n")
    assert res.status_code==202
    assert c.get(f"/api/v1/evidence/files/{res.headers['X-ULPF-File-ID']}/content").content==b"unknown\r\n"
    assert c.get(res.headers["Location"]).json()["status"]=="PENDING"


def test_serverless_queue_disabled(tmp_path,monkeypatch):
    monkeypatch.setenv("VERCEL","1")
    monkeypatch.setenv("ULPF_OPERATOR_PASSWORD","qa")
    app=create_app(str(tmp_path/"hosted.db"),str(ROOT/"plugins"))
    with TestClient(app) as c:
        c.auth=("operator","qa")
        assert not c.get("/health").json()["durable_queue"]
        assert c.post("/api/v2/queue/batch",json={"payloads":["unknown"]}).status_code==503
        assert c.post("/api/v1/ingest/paste",json={"payload":"unknown"}).status_code==200


def test_replay_after_new_parser_onboarding(tmp_path, monkeypatch):
    import shutil
    from .test_minor_project_regressions import SAMPLE, draft_body, register
    monkeypatch.setenv("ULPF_QUEUE_WORKERS","0")
    plugins=tmp_path/"plugins"
    shutil.copytree(ROOT/"plugins",plugins)
    app=create_app(str(tmp_path/"replay.db"),str(plugins))
    c=TestClient(app)
    res=c.post("/api/v2/queue/batch",json={"payloads":[SAMPLE]})
    assert res.status_code==202
    request_id=res.json()["request_id"]
    assert app.state.queue_workers.run_once("before-onboarding")==1
    jobs_url=f"/api/v2/queue/requests/{request_id}/jobs"
    first=c.get(jobs_url).json()[0]
    assert first["result_status"]=="QUARANTINED"
    added=register(c,draft_body())
    assert added.status_code==200, added.text
    assert c.post(f"/api/v2/queue/jobs/{first['job_id']}/replay").status_code==202
    assert app.state.queue_workers.run_once("after-onboarding")==1
    final=c.get(jobs_url).json()[0]
    assert final["result_status"]=="STORED" and final["raw_event_id"]==first["raw_event_id"]
    assert app.state.store.count_raw_events()==1
    assert c.get(f"/api/v1/events/{final['event_id']}").json()["provenance"]["parser_id"]=="new_device"
    assert c.get(f"/api/v2/queue/jobs/{first['job_id']}/replays").json()[0]["prior_quarantine"]["reason"]=="UNKNOWN_SOURCE"
    assert len(c.get(f"/api/v2/queue/jobs/{first['job_id']}/attempts").json())==2
