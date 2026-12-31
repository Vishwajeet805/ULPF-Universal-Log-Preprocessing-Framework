from pathlib import Path
import hashlib,json,socket,ssl,time
import pytest
from fastapi.testclient import TestClient
from ulpf.api import create_app
from ulpf.rbac import user_record, PasswordDirectory
from ulpf.forensics import key_path, mac
from ulpf.storage import SQLiteStore

ROOT=Path(__file__).resolve().parents[1]
RAW=(ROOT/"plugins/syslog/fixtures/allow.log").read_text().strip()
TLS=ROOT/"tests/fixtures/phase6_tls"

@pytest.fixture
def app(tmp_path):
    return create_app(str(tmp_path/"test.db"),str(ROOT/"plugins"))

def insert(app,payload=RAW):
    return app.state.engine.process(payload).model_dump(mode="json")

def test_checkpoint_and_tamper(app):
    r=insert(app);ledger=app.state.forensics
    anchor=ledger.checkpoint()
    assert ledger.verify(anchor=anchor)["status"]=="PASS"
    with app.state.store._connect() as c:
        payload="changed"
        c.execute("UPDATE raw_events SET payload=?,sha256=?,byte_length=? WHERE raw_event_id=?",(payload,hashlib.sha256(payload.encode()).hexdigest(),len(payload),r["raw_event_id"]))
    result=ledger.verify(anchor=anchor)
    assert result["status"]=="FAIL"
    assert any(x["reason"]=="record MAC mismatch" for x in result["mismatches"])
    with pytest.raises(ValueError): ledger.checkpoint()

@pytest.mark.parametrize("table,column", [("normalized_events","normalized_json"),("audit_log","details_json"),("quarantine","reason")])
def test_sealed_rows(app,table,column):
    insert(app);insert(app,"unknown opaque log")
    app.state.store.record_audit(actor="operator",action="TEST",object_type="test",object_id="x")
    with app.state.store._connect() as c:c.execute(f"UPDATE {table} SET {column}='altered'")
    assert app.state.forensics.verify()["status"]=="FAIL"

def test_file_frame_and_missing_seal(app):
    app.state.engine.process_file((RAW+"\n").encode())
    assert app.state.forensics.verify()["status"]=="PASS"
    with app.state.store._connect() as c:c.execute("UPDATE file_event_frames SET start_byte=1")
    assert app.state.forensics.verify()["status"]=="FAIL"

def test_external_checkpoint_detects_valid_prefix_rollback(app):
    ledger=app.state.forensics
    with app.state.store._connect() as c:
        c.execute("INSERT INTO audit_log(actor,action,object_type,object_id,details_json,created_at) VALUES('x','TEST','x','x','{}','2020-01-01T00:00:00Z')")
    anchor=ledger.checkpoint()
    with app.state.store._connect() as c:
        c.execute("DELETE FROM audit_log")
        c.execute("DELETE FROM forensic_seals")
    assert ledger.verify()["status"]=="PASS"
    assert ledger.verify(anchor=anchor)["status"]=="FAIL"

def test_partial_and_signature(app):
    insert(app)
    assert app.state.forensics.verify(1)["status"]=="PARTIAL"
    a=app.state.forensics.checkpoint();a["checkpoint"]["seq"]=0
    assert app.state.forensics.verify(anchor=a)["status"]=="FAIL"

def test_unsealed_insert_and_rollback(app):
    with pytest.raises(RuntimeError):
        with app.state.store._connect() as c:
            c.execute("INSERT INTO audit_log(actor,action,object_type,object_id,details_json,created_at) VALUES('x','TEST','x','x','{}','2020-01-01T00:00:00Z')")
            raise RuntimeError("simulated crash")
    assert app.state.forensics.verify()["total_seals"]==0
    insert(app)
    with app.state.store._connect() as c:c.execute("DELETE FROM forensic_seals WHERE kind='raw'")
    assert app.state.forensics.verify()["status"]=="FAIL"

def test_missing_and_wrong_key(app):
    db=app.state.store.path;key=key_path(db);original=key.read_bytes()
    key.unlink()
    with pytest.raises(ValueError,match="missing"):create_app(db,str(ROOT/"plugins"))
    key.write_bytes(b"x"*32)
    with pytest.raises(ValueError,match="match"):create_app(db,str(ROOT/"plugins"))
    key.write_bytes(original)
    assert create_app(db,str(ROOT/"plugins")).state.forensics.verify()["status"]=="PASS"

def test_migration(tmp_path):
    from ulpf.pipeline import CoreEngine
    from ulpf.registry import PluginRegistry
    db=str(tmp_path/"old.db")
    CoreEngine(SQLiteStore(db),PluginRegistry(ROOT/"plugins")).process(RAW)
    a=create_app(db,str(ROOT/"plugins"))
    assert a.state.forensics.verify()["status"]=="PASS"
    assert all(r["origin"]=="MIGRATED" for r in a.state.forensics.seal_status()["groups"])

def test_retention_holds_no_deletion(app,monkeypatch):
    import ulpf.storage
    monkeypatch.setattr(ulpf.storage,"_now",lambda:"2020-01-01T00:00:00Z")
    raw=insert(app)["raw_event_id"]
    app.state.engine.process_file((RAW+"\n").encode())
    with TestClient(app) as c:
        assert c.post("/api/v3/retention/policy",json={"days":1}).status_code==200
        assert c.get("/api/v3/retention/review").json()["eligible_raw_ids"]==[raw]
        assert c.post("/api/v3/retention/hold",json={"kind":"raw","record_id":raw,"reason":"Investigation"}).status_code==200
        assert c.get("/api/v3/retention/review").json()["eligible_count"]==0
        assert c.post("/api/v3/retention/hold",json={"kind":"raw","record_id":raw,"release":True}).status_code==200
        a=c.get("/api/v3/retention/archive").json()
        assert len(a["archive"]["records"])==1
        assert a["signature"]==mac(app.state.forensics.key,"ULPF_RETENTION_ARCHIVE_V1",a["archive"])
        assert app.state.store.get_raw(raw)
        assert c.get("/api/v3/forensics/verify").json()["status"]=="PASS"

@pytest.fixture
def role_app(tmp_path,monkeypatch):
    directory=tmp_path/"users.json"
    directory.write_text(json.dumps({"version":1,"users":{role:user_record(role,"test-password-"+role) for role in ["admin","analyst","auditor","ingestor"]}}))
    monkeypatch.setenv("ULPF_RBAC_FILE",str(directory))
    monkeypatch.setenv("ULPF_OPERATOR_PASSWORD","should-not-bypass")
    return create_app(str(tmp_path/"role.db"),str(ROOT/"plugins"))

def auth(role):return (role,"test-password-"+role)

def test_rbac_permissions_actor(role_app):
    with TestClient(role_app) as c:
        assert c.get("/health").status_code==200
        assert c.get("/api/v3/security/session").status_code==401
        assert c.get("/api/v3/security/session",auth=("operator","should-not-bypass")).status_code==401
        for role in ["admin","analyst","auditor","ingestor"]:
            assert c.get("/api/v3/security/session",auth=auth(role)).json()["role"]==role
        assert c.post("/api/v1/ingest/paste",auth=auth("ingestor"),json={"payload":RAW}).status_code==200
        assert c.get("/api/v1/events",auth=auth("ingestor")).status_code==403
        assert c.get("/api/v1/events",auth=auth("analyst")).status_code==200
        assert c.post("/api/v3/retention/policy",auth=auth("analyst"),json={"days":1}).status_code==403
        assert c.post("/api/v1/ingest/paste",auth=auth("auditor"),json={"payload":RAW}).status_code==403
        assert c.get("/api/v3/forensics/verify",auth=auth("auditor")).json()["status"]=="PASS"
        assert c.post("/api/v3/retention/policy",auth=auth("admin"),json={"days":7}).status_code==200
        audit=role_app.state.store.list_audit(100)
        assert any(x["actor"]=="ingestor" and x["action"]=="API_RESULT" for x in audit)
        assert any(x["actor"]=="admin" and x["action"]=="RETENTION_POLICY" for x in audit)
        assert any(x["actor"]=="auditor" and x["action"]=="ACCESS_DENIED" for x in audit)

def test_invalid_directory_fails_closed(tmp_path):
    p=tmp_path/"users.json";p.write_text('{"version":1,"users":{}}')
    with pytest.raises(ValueError):PasswordDirectory(p)

def test_mtls_no_config(app,monkeypatch):
    for k in ["ULPF_TLS_CERT","ULPF_TLS_KEY","ULPF_TLS_CA"]:monkeypatch.delenv(k,raising=False)
    with TestClient(app) as c:
        r=c.post("/api/v2/collectors/network",json={"collector_id":"secure","kind":"tls","port":0,"framing":"octet"})
        assert r.status_code==409

def test_real_mutual_tls(app,monkeypatch):
    for k,v in [("ULPF_TLS_CERT","server.pem"),("ULPF_TLS_KEY","server.key"),("ULPF_TLS_CA","ca.pem")]:
        monkeypatch.setenv(k,str(TLS/v))
    with TestClient(app) as c:
        r=c.post("/api/v2/collectors/network",json={"collector_id":"secure","kind":"tls","port":0,"framing":"octet"})
        assert r.status_code==201,r.text
        port=r.json()["port"]
        context=ssl.create_default_context(cafile=str(TLS/"ca.pem"))
        frame=str(len(RAW.encode())).encode()+b" "+RAW.encode()
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=4) as s:
                with context.wrap_socket(s,server_hostname="127.0.0.1") as tls:
                    tls.sendall(frame);tls.recv(1)
        except OSError:pass
        def wait_for(predicate):
            until=time.monotonic()+15
            while time.monotonic()<until:
                info=c.get("/api/v2/collectors").json()["collectors"][0]
                if predicate(info): return info
                time.sleep(.05)
            pytest.fail("TLS collector did not reach expected state: "+json.dumps(info))
        # Explicitly confirm the unauthorized handshake was rejected before testing
        # the authorized peer. Do not reuse the failed client's SSLContext.
        wait_for(lambda x:x["tls_handshake_failures"]>=1 and x["accepted"]==0)
        context=ssl.create_default_context(cafile=str(TLS/"ca.pem"))
        context.load_cert_chain(str(TLS/"client.pem"),str(TLS/"client.key"))
        with socket.create_connection(("127.0.0.1",port),timeout=6) as s:
            with context.wrap_socket(s,server_hostname="127.0.0.1") as tls:
                tls.sendall(frame)
                # TCP send completion is not a durable receipt. Keep the connection
                # alive until observed acceptance; this also prevents a Windows RST
                # from discarding pending TLS records during immediate close.
                info=wait_for(lambda x:x["accepted"]==1)
                assert info["tls_handshake_failures"]>=1,json.dumps(info)
        receipts=c.get("/api/v2/collectors/secure/receipts").json()
        assert "cert_sha256:" in json.dumps(receipts)
        assert c.get("/api/v3/forensics/verify").json()["status"]=="PASS"
        assert c.post("/api/v2/collectors/secure/stop").status_code==200

def test_inspector_selected_receipt_check(app):
    r=insert(app)
    a=app.state.store.get_inspection(r["event_id"])
    assert a["forensic_receipts"]["status"]=="PASS"
    with app.state.store._connect() as c:
        c.execute("UPDATE normalized_events SET parsed_json='{}' WHERE event_id=?",(r["event_id"],))
    assert app.state.store.get_inspection(r["event_id"])["forensic_receipts"]["status"]=="FAIL"

def test_missing_ledger_metadata_refuses_reseal(app):
    db=app.state.store.path
    with app.state.store._connect() as c:c.execute("DROP TABLE forensic_meta")
    with pytest.raises(ValueError,match="metadata missing"):
        create_app(db,str(ROOT/"plugins"))

def test_cross_origin_write_rejected(app):
    with TestClient(app) as c:
        assert c.post("/api/v1/ingest/paste",headers={"Origin":"https://other.example"},json={"payload":RAW}).status_code==403
        assert c.post("/api/v1/ingest/paste",headers={"Origin":"http://testserver"},json={"payload":RAW}).status_code==200

def test_terminal_status_mismatch(app):
    r=insert(app)
    with app.state.store._connect() as c:c.execute("UPDATE raw_events SET status='RECEIVED' WHERE raw_event_id=?",(r["raw_event_id"],))
    assert app.state.forensics.verify()["status"]=="FAIL"
