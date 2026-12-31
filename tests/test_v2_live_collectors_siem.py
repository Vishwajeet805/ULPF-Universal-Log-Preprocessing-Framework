from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import shutil
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from ulpf.api import create_app
from ulpf.collectors import CollectorManager, FrameError, TCPFramer
from ulpf.pipeline import CoreEngine
from ulpf.queue import DurableQueue, QueueConfig, QueueWorkers
from ulpf.registry import PluginRegistry
from ulpf.siem import SiemExport, ExportError
from ulpf.storage import SQLiteStore
from scripts.ship_splunk_hec import ship, endpoint

ROOT=Path(__file__).resolve().parents[1]
RAW=(ROOT/"plugins/syslog/fixtures/allow.log").read_bytes().rstrip(b"\r\n")
DENY=(ROOT/"plugins/syslog/fixtures/deny.log").read_bytes().rstrip(b"\r\n")


def wait_for(predicate,timeout=12):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        result=predicate()
        if result: return result
        time.sleep(.04)
    raise AssertionError("condition not reached")


@pytest.fixture
def env(tmp_path):
    plugins=tmp_path/"plugins";shutil.copytree(ROOT/"plugins",plugins)
    return tmp_path/"test.db",plugins


def app(env):
    return create_app(str(env[0]),str(env[1]))


def collector(c,name):
    return next(x for x in c.get("/api/v2/collectors").json()["collectors"] if x["collector_id"]==name)


def start(c,name,kind="tcp",framing="newline"):
    r=c.post("/api/v2/collectors/network",json={"collector_id":name,"kind":kind,"port":0,"framing":framing})
    assert r.status_code==201,r.text
    return r.json()["port"]


def send_tcp(port,*parts):
    with socket.create_connection(("127.0.0.1",port),timeout=4) as s:
        for part in parts:s.sendall(part)


def test_framer_fragmented_crlf():
    f=TCPFramer("newline",32)
    assert list(f.feed(b"abc\r"))==[]
    assert f.incomplete
    assert list(f.feed(b"\ndef\n"))==[b"abc",b"def"]
    assert not f.incomplete


def test_octet_unicode_and_split():
    f=TCPFramer("octet",32)
    raw="é中\n".encode()
    encoded=str(len(raw)).encode()+b" "+raw
    assert list(f.feed(encoded[:1]))==[]
    assert list(f.feed(encoded[1:4]))==[]
    assert list(f.feed(encoded[4:]+b"3 abc"))==[raw,b"abc"]
    assert not f.incomplete


@pytest.mark.parametrize("framing,frame",[("octet",b"0 "),("octet",b"99 bad"),("octet",b"x "),("newline",b"a"*34)])
def test_framer_invalid_bounds(framing,frame):
    with pytest.raises(FrameError):list(TCPFramer(framing,32).feed(frame))


def test_network_collectors_raw_evidence(env):
    a=app(env)
    with TestClient(a) as c:
        tcp=start(c,"tcp")
        send_tcp(tcp,RAW[:25],RAW[25:]+b"\r\n"+DENY+b"\ninterrupted")
        wait_for(lambda:collector(c,"tcp")["accepted"]==2)
        wait_for(lambda:collector(c,"tcp")["incomplete_frames"]==1)
        octet=start(c,"oct","tcp","octet")
        frame=str(len(RAW)).encode()+b" "+RAW
        send_tcp(octet,frame[:4],frame[4:]+b"0 invalid")
        wait_for(lambda:collector(c,"oct")["accepted"]==1)
        wait_for(lambda:collector(c,"oct")["rejected"]==1)
        udp=start(c,"udp","udp")
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.sendto(DENY,("127.0.0.1",udp))
            s.sendto(b"\xff",("127.0.0.1",udp))
        wait_for(lambda:collector(c,"udp")["accepted"]==1)
        wait_for(lambda:collector(c,"udp")["rejected"]==1)
        wait_for(lambda:c.get("/api/v2/siem/pull/ues").headers["X-ULPF-Count"]=="4")
        r=c.get("/api/v2/siem/pull/ues")
        assert all(e["raw"]["sha256"]==hashlib.sha256(e["raw"]["payload"].encode()).hexdigest() for e in map(json.loads,r.text.splitlines()))
        assert {x["kind"] for id in ("tcp","oct","udp") for x in c.get(f"/api/v2/collectors/{id}/receipts").json()}=={"tcp","udp"}
        assert c.post("/api/v2/collectors/tcp/stop").json()["state"]=="STOPPED"
        # No default network exposure.
        assert c.post("/api/v2/collectors/network",json={"collector_id":"bad","kind":"tcp","host":"0.0.0.0","port":0}).status_code==409
        assert c.post("/api/v2/collectors/network",json={"collector_id":"udp","kind":"udp","port":0}).status_code==409
    assert all(x["state"]=="STOPPED" for x in a.state.collectors.info()["collectors"])


def test_udp_drop_and_tcp_backpressure(env):
    db,plugins=env
    store=SQLiteStore(db);q=DurableQueue(store,CoreEngine(store,PluginRegistry(plugins)),QueueConfig(workers=0,max_active_jobs=1))
    m=CollectorManager(q,db.parent/"inputs")
    q.submit_batch([RAW.decode()])
    try:
        udp=m.start_network("udp","udp","127.0.0.1",0,"newline")["port"]
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(RAW,("127.0.0.1",udp))
        wait_for(lambda:m.items["udp"].snapshot()["udp_dropped"]==1)
        tcp=m.start_network("tcp","tcp","127.0.0.1",0,"newline")["port"]
        send_tcp(tcp,DENY+b"\n")
        wait_for(lambda:m.items["tcp"].snapshot()["backpressure"]>0)
        assert m.items["tcp"].snapshot()["accepted"]==0
        worker=QueueWorkers(q)
        assert worker.run_once("test")==1
        wait_for(lambda:m.items["tcp"].snapshot()["accepted"]==1)
        assert store.count_raw_events()==2
    finally:m.stop_all()


def test_file_checkpoint_restart_partial_and_rotation(env):
    db,_=env
    root=db.parent/"collector-inputs";root.mkdir()
    path=root/"firewall.log";path.write_bytes(RAW+b"\n"+DENY[:10])
    with TestClient(app(env)) as c:
        r=c.post("/api/v2/collectors/file",json={"collector_id":"tail","path":"firewall.log"})
        assert r.status_code==201,r.text
        wait_for(lambda:collector(c,"tail")["offset"]==len(RAW)+1)
        assert collector(c,"tail")["accepted"]==1
        with path.open("ab") as f:f.write(DENY[10:]+b"\r\n")
        end=path.stat().st_size
        wait_for(lambda:collector(c,"tail")["offset"]==end)
        assert collector(c,"tail")["accepted"]==2
        assert c.post("/api/v2/collectors/tail/stop").json()["state"]=="STOPPED"
    with TestClient(app(env)) as c:
        r=c.post("/api/v2/collectors/file",json={"collector_id":"tail","path":"firewall.log"})
        assert r.status_code==201,r.text
        assert r.json()["offset"]==end
        with path.open("ab") as f:f.write(RAW+b"\n")
        wait_for(lambda:collector(c,"tail")["accepted"]==1)
        assert len(c.get("/api/v2/collectors/tail/receipts").json())>=2
        path.write_bytes(b"changed\n")
        wait_for(lambda:collector(c,"tail")["state"]=="ERROR")
        assert c.post("/api/v2/collectors/file",json={"collector_id":"tail","path":"firewall.log"}).status_code==409
        assert c.post("/api/v2/collectors/file",json={"collector_id":"bad","path":"../test.db"}).status_code==409
        assert c.post("/api/v2/collectors/file",json={"collector_id":"tail","path":"firewall.log","reset_checkpoint":True}).status_code==201
        wait_for(lambda:collector(c,"tail")["accepted"]==1)
        wait_for(lambda:c.get("/api/v2/queue/stats").json()["active_jobs"]==0)
        assert app(env).state.store.count_raw_events()==4


def test_file_checkpoint_atomic_on_database_error(env):
    db,plugins=env;store=SQLiteStore(db);q=DurableQueue(store,CoreEngine(store,PluginRegistry(plugins)),QueueConfig(workers=0))
    root=db.parent/"inputs";root.mkdir();(root/"test.log").write_bytes(RAW+b"\n")
    m=CollectorManager(q,root)
    with store._connect() as conn:
        conn.execute("CREATE TRIGGER break_checkpoint BEFORE UPDATE ON collector_checkpoints BEGIN SELECT RAISE(ABORT,'fault'); END")
    try:
        m.start_file("test","test.log")
        wait_for(lambda:m.items["test"].snapshot()["state"]=="ERROR")
        assert store.count_raw_events()==0
        with store._connect() as conn:
            assert conn.execute("SELECT byte_offset FROM collector_checkpoints").fetchone()[0]==0
            conn.execute("DROP TRIGGER break_checkpoint")
        m.start_file("test","test.log")
        wait_for(lambda:m.items["test"].snapshot()["accepted"]==1)
        assert store.count_raw_events()==1
    finally:m.stop_all()


def test_file_capacity_retries_without_advancing(env):
    db,plugins=env;store=SQLiteStore(db);q=DurableQueue(store,CoreEngine(store,PluginRegistry(plugins)),QueueConfig(workers=0,max_active_jobs=1))
    root=db.parent/"inputs";root.mkdir();(root/"test.log").write_bytes(RAW+b"\n")
    q.submit_batch([DENY.decode()])
    m=CollectorManager(q,root)
    try:
        m.start_file("test","test.log")
        wait_for(lambda:m.items["test"].snapshot()["backpressure"]>0)
        assert m.items["test"].snapshot()["offset"]==0
        QueueWorkers(q).run_once("test")
        wait_for(lambda:m.items["test"].snapshot()["accepted"]==1)
        assert m.items["test"].snapshot()["offset"]==len(RAW)+1
    finally:m.stop_all()


def test_siem_stable_cursor_migration_and_integrity(env):
    db,plugins=env;store=SQLiteStore(db);engine=CoreEngine(store,PluginRegistry(plugins))
    engine.process(RAW.decode());engine.process(DENY.decode())
    siem=SiemExport(store,db.parent/"out")
    first=siem.page("ecs",0,1);assert first["count"]==1 and first["has_more"]
    engine.process(RAW.decode())
    second=siem.page("ecs",first["next_cursor"],100)
    assert second["count"]==2 and not second["has_more"]
    assert siem.page("ecs",second["next_cursor"],100)["count"]==0
    assert siem.page("ocsf",0,100)["count"]==3
    hec=siem.page("splunk_hec",0,100)
    assert all("event" in json.loads(line) for line in hec["body"].splitlines())
    new=SiemExport(store,db.parent/"out");assert new.page("ecs",0,100)["next_cursor"]==second["next_cursor"]
    with store._connect() as conn:conn.execute("UPDATE raw_events SET sha256=?",( "0"*64,))
    with pytest.raises(ExportError):new.page("ues",0,100)
    with pytest.raises(ExportError):new.spool("ecs")


def test_spool_crash_recovery_and_cursor(env,monkeypatch):
    db,plugins=env;store=SQLiteStore(db);engine=CoreEngine(store,PluginRegistry(plugins));engine.process(RAW.decode())
    root=db.parent/"out";siem=SiemExport(store,root)
    import ulpf.siem as module
    original=module.os.replace
    def broken(*args):raise OSError("simulated write failure")
    monkeypatch.setattr(module.os,"replace",broken)
    with pytest.raises(OSError):siem.spool("splunk_hec")
    pending=siem.status()["spools"][0];assert pending["cursor"]==0 and pending["pending_next"]==1
    engine.process(DENY.decode())
    monkeypatch.setattr(module.os,"replace",original)
    recovered=SiemExport(store,root).spool("splunk_hec")
    assert recovered["file"]==pending["pending_name"] and recovered["count"]==1
    assert hashlib.sha256((root/recovered["file"]).read_bytes()).hexdigest()==recovered["sha256"]
    next_batch=siem.spool("splunk_hec");assert next_batch["count"]==1 and next_batch["cursor"]==2
    assert siem.spool("splunk_hec")["count"]==0


def test_hec_sender_ack_retry_and_no_remote_plaintext(tmp_path):
    state={"fail":True,"received":[]}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            after="after=1" in self.path
            body=b"" if after else b'{"event":{"event_id":"evt_demo"}}\n'
            self.send_response(200);self.send_header("X-ULPF-Next-Cursor","1")
            self.send_header("X-ULPF-Count","0" if after else "1")
            self.send_header("X-ULPF-Has-More","false");self.end_headers();self.wfile.write(body)
        def do_POST(self):
            data=self.rfile.read(int(self.headers["Content-Length"]))
            state["received"].append(data)
            assert self.headers["Authorization"]=="Splunk mock-token"
            self.send_response(200);self.end_headers();self.wfile.write(json.dumps({"code":1 if state["fail"] else 0}).encode())
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    base=f"http://127.0.0.1:{server.server_port}";cursor=tmp_path/"cursor.json"
    try:
        with pytest.raises(ValueError):ship(base,base+"/services/collector/event","mock-token",cursor)
        assert not cursor.exists()
        state["fail"]=False
        assert ship(base,base+"/services/collector/event","mock-token",cursor)["cursor"]==1
        assert state["received"][0]==state["received"][1]
        assert ship(base,base+"/services/collector/event","mock-token",cursor)["http_accepted_events"]==0
        with pytest.raises(ValueError):endpoint("http://example.test/services/collector/event")
    finally:server.shutdown();server.server_close();thread.join()
