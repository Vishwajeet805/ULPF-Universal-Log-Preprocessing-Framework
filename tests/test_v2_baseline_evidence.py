from __future__ import annotations

import hashlib
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from ulpf.api import create_app
from ulpf.errors import InvalidPayloadError
from ulpf.storage import SQLiteStore, QuarantinedEvent
from .conftest import ROOT, read_fixture


def test_exact_file_and_frames(tmp_path):
    client = TestClient(create_app(str(tmp_path / "file.db"), str(ROOT / "plugins")))
    known = read_fixture("allow.log").encode()
    unknown = "unrecognized événement 🛡".encode()
    original = b"\r\n" + known + b"\r\n \n" + unknown + b"\r\n\r\n"
    res = client.post("/api/v1/ingest/file", content=original)
    assert res.status_code == 200
    assert [r["status"] for r in res.json()] == ["STORED", "QUARANTINED"]
    receipt = res.headers["X-ULPF-File-ID"]
    url = f"/api/v1/evidence/files/{receipt}"
    assert client.get(url + "/content").content == original
    meta = client.get(url).json()
    assert meta["sha256"] == hashlib.sha256(original).hexdigest()
    assert meta["integrity_ok"] and meta["event_count"] == 2
    assert meta["status_counts"] == {"STORED": 1, "QUARANTINED": 1}
    frames = client.get(url + "/frames").json()
    for i, (frame, expected, result) in enumerate(zip(frames, [known, unknown], res.json())):
        assert frame["ordinal"] == i
        assert original[frame["start_byte"]:frame["end_byte"]] == expected
        assert original[frame["end_byte"]:frame["frame_end_byte"]] == b"\r\n"
        raw = client.get(f"/api/v1/raw/{result['raw_event_id']}").json()
        assert raw["file_evidence"]["integrity_ok"]
        assert raw["payload"].encode() == expected
    inspected = client.get(f"/api/v1/events/{res.json()[0]['event_id']}/inspect").json()
    assert inspected["raw"]["integrity_ok"]
    assert inspected["raw"]["file_evidence"]["file_id"] == receipt
    assert client.get("/api/v1/evidence/files").json()[0]["file_id"] == receipt
    assert client.get(url + "/frames?limit=1&offset=1").json() == frames[1:]
    assert client.get("/api/v1/evidence/pending").json() == []


def test_whole_file_and_repeated_occurrences(engine):
    data = b"unknown\r\n\n"
    first, results = engine.process_file(data, split_lines=False)
    second, repeated = engine.process_file(data, split_lines=False)
    assert first != second
    assert results[0].raw_event_id != repeated[0].raw_event_id
    assert engine.store.read_file_evidence(first)[1] == data
    frame = engine.store.list_file_frames(first, limit=1, offset=0)[0]
    assert frame["start_byte"] == 0 and frame["end_byte"] == len(data)
    assert engine.store.get_raw(results[0].raw_event_id)["payload"] == data.decode()


@pytest.mark.parametrize("data", [b"\xff", b"\r\n \n", b""])
def test_invalid_files_create_no_receipts(tmp_path, data):
    app = create_app(str(tmp_path / "reject.db"), str(ROOT / "plugins"))
    client = TestClient(app)
    assert client.post("/api/v1/ingest/file", content=data).status_code == 400
    assert app.state.store.count_raw_events() == 0
    assert client.get("/api/v1/evidence/files").json() == []


def test_batch_prevalidation(engine):
    with pytest.raises(InvalidPayloadError):
        engine.process_batch([read_fixture("allow.log"), " "])
    assert engine.store.count_raw_events() == 0


def test_raw_commit_precedes_parsing(engine, monkeypatch):
    payload = read_fixture("allow.log")
    original = engine._prepare
    def verify(raw):
        with sqlite3.connect(engine.store.path) as conn:
            assert conn.execute("SELECT COUNT(*) FROM raw_events").fetchone()[0] == 3
        return original(raw)
    monkeypatch.setattr(engine, "_prepare", verify)
    assert len(engine.process_batch([payload] * 3)) == 3


def test_terminal_chunk_rollback_and_pending_visibility(engine):
    engine.commit_batch_size = 2
    with sqlite3.connect(engine.store.path) as conn:
        conn.execute("""CREATE TRIGGER abort_fourth BEFORE INSERT ON normalized_events
            WHEN (SELECT COUNT(*) FROM normalized_events) >= 3
            BEGIN SELECT RAISE(ABORT, 'injected storage failure'); END""")
    file = (read_fixture("allow.log") + "\r\n").encode() * 5
    with pytest.raises(sqlite3.IntegrityError):
        engine.process_file(file)
    summary = engine.store.overview()
    assert (summary["total_events"], summary["parsed_events"], summary["pending_events"]) == (5, 2, 3)
    pending = engine.store.list_pending(limit=10, offset=0)
    assert len(pending) == 3 and {r["status"] for r in pending} == {"RECEIVED"}
    file_id = engine.store.list_file_evidence()[0]["file_id"]
    assert engine.store.read_file_evidence(file_id)[1] == file
    assert engine.store.read_file_evidence(file_id)[0]["status_counts"] == {"STORED": 2, "RECEIVED": 3}
    assert {r["file_id"] for r in pending} == {file_id}
    reopened = SQLiteStore(engine.store.path)
    assert reopened.overview()["pending_events"] == 3
    assert reopened.read_file_evidence(file_id)[1] == file


def test_receipt_transaction_rollback(engine):
    with sqlite3.connect(engine.store.path) as conn:
        conn.execute("""CREATE TRIGGER fail_frames BEFORE INSERT ON file_event_frames
            BEGIN SELECT RAISE(ABORT, 'receipt failed'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        engine.process_file(b"unknown\n")
    assert engine.store.count_raw_events() == 0
    assert engine.store.list_file_evidence() == []


def test_tamper_detected_and_download_refused(tmp_path):
    app = create_app(str(tmp_path / "tamper.db"), str(ROOT / "plugins"))
    client = TestClient(app)
    payload = read_fixture("allow.log").encode() + b"\r\n"
    res = client.post("/api/v1/ingest/file", content=payload)
    file_id = res.headers["X-ULPF-File-ID"]
    event = res.json()[0]["event_id"]
    with sqlite3.connect(app.state.store.path) as conn:
        conn.execute("UPDATE raw_files SET content=? WHERE file_id=?", (b"X" + payload[1:], file_id))
    assert client.get(f"/api/v1/evidence/files/{file_id}").json()["integrity_ok"] is False
    assert client.get(f"/api/v1/evidence/files/{file_id}/content").status_code == 409
    assert not client.get(f"/api/v1/events/{event}/inspect").json()["raw"]["integrity_ok"]


def test_terminal_duplicate_rejected(engine):
    receipt = engine.store.create_raw("unknown")["raw_event_id"]
    engine.store.finalize_batch([QuarantinedEvent(receipt, "UNKNOWN_SOURCE", None)])
    with pytest.raises((ValueError, sqlite3.IntegrityError)):
        engine.store.finalize_batch([QuarantinedEvent(receipt, "UNKNOWN_SOURCE", None)])
    assert engine.store.overview()["unknown_failed"] == 1


def test_concurrent_receipts(engine):
    payload = read_fixture("allow.log")
    with ThreadPoolExecutor(max_workers=4) as pool:
        groups = list(pool.map(lambda _: engine.process_batch([payload, "unknown"] * 4), range(4)))
    results = [r for g in groups for r in g]
    assert len({r.raw_event_id for r in results}) == 32
    summary = engine.store.overview()
    assert (summary["total_events"], summary["parsed_events"], summary["unknown_failed"], summary["pending_events"]) == (32, 16, 16, 0)


def test_additive_migration_old_receipts(tmp_path):
    db = tmp_path / "old.db"
    with sqlite3.connect(db) as conn:
        conn.execute("""CREATE TABLE raw_events(raw_event_id TEXT PRIMARY KEY, payload TEXT NOT NULL,
            sha256 TEXT NOT NULL, byte_length INTEGER NOT NULL, status TEXT NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")
        conn.execute("INSERT INTO raw_events VALUES(?,?,?,?,?,?,?)",
                     ("raw_legacy", "old", hashlib.sha256(b"old").hexdigest(), 3, "RECEIVED", "then", "then"))
    store = SQLiteStore(db)
    assert store.get_raw("raw_legacy")["payload"] == "old"
    assert "file_evidence" not in store.get_raw("raw_legacy")
    assert store.list_pending(limit=10, offset=0)[0]["raw_event_id"] == "raw_legacy"
    assert store.list_file_evidence() == []
