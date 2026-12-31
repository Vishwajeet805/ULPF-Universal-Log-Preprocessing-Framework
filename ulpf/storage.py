from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from .evidence import FileEvidence
from .forensics import bind_functions, load_store_key
from .rbac import request_actor


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class StoredEvent:
    raw_event_id: str
    event_id: str
    plugin_id: str
    detection_json: str
    parsed_json: str
    normalized_json: str


@dataclass(frozen=True)
class QuarantinedEvent:
    raw_event_id: str
    reason: str
    details: str | None = None


TerminalEvent = StoredEvent | QuarantinedEvent


class SQLiteStore:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._seal_key = None
        load_store_key(self)
        self._init_db()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        bind_functions(conn,self._seal_key)
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS raw_events (
                    raw_event_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    byte_length INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS normalized_events (
                    event_id TEXT PRIMARY KEY,
                    raw_event_id TEXT NOT NULL UNIQUE,
                    plugin_id TEXT NOT NULL,
                    detection_json TEXT NOT NULL,
                    parsed_json TEXT NOT NULL,
                    normalized_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(raw_event_id) REFERENCES raw_events(raw_event_id)
                );

                CREATE TABLE IF NOT EXISTS quarantine (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    raw_event_id TEXT NOT NULL UNIQUE,
                    reason TEXT NOT NULL,
                    details TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(raw_event_id) REFERENCES raw_events(raw_event_id)
                );

                CREATE INDEX IF NOT EXISTS idx_normalized_created ON normalized_events(created_at DESC, event_id DESC);

                CREATE TABLE IF NOT EXISTS raw_files (
                    file_id TEXT PRIMARY KEY,
                    content BLOB NOT NULL,
                    sha256 TEXT NOT NULL,
                    byte_length INTEGER NOT NULL CHECK(byte_length >= 0),
                    split_lines INTEGER NOT NULL CHECK(split_lines IN (0,1)),
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS file_event_frames (
                    raw_event_id TEXT PRIMARY KEY REFERENCES raw_events(raw_event_id),
                    file_id TEXT NOT NULL REFERENCES raw_files(file_id),
                    ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
                    start_byte INTEGER NOT NULL CHECK(start_byte >= 0),
                    end_byte INTEGER NOT NULL CHECK(end_byte >= start_byte),
                    frame_end_byte INTEGER NOT NULL CHECK(frame_end_byte >= end_byte),
                    UNIQUE(file_id, ordinal)
                );

                CREATE TABLE IF NOT EXISTS processing_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    batch_size INTEGER NOT NULL,
                    elapsed_ms REAL NOT NULL,
                    events_per_sec REAL NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS onboarding_drafts (
                    draft_id TEXT PRIMARY KEY,
                    plugin_id TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    product TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    analysis_json TEXT NOT NULL,
                    mappings_json TEXT NOT NULL,
                    preview_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS intelligent_candidates (
                    candidate_id TEXT PRIMARY KEY,
                    plugin_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    spec_json TEXT NOT NULL,
                    review_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    approved_at TEXT
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    object_type TEXT NOT NULL,
                    object_id TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def create_raw(self, payload: str) -> dict[str, Any]:
        _, receipts = self.create_raw_batch([payload])
        return receipts[0]

    def create_raw_batch(
        self, payloads: list[str], *, evidence: FileEvidence | None = None,
    ) -> tuple[str | None, list[dict[str, Any]]]:
        with self._connect() as conn:
            return self.insert_raw_batch(conn, payloads, evidence=evidence)

    @staticmethod
    def insert_raw_batch(conn: sqlite3.Connection, payloads: list[str], *,
                         evidence: FileEvidence | None = None) -> tuple[str | None, list[dict[str, Any]]]:
        """Insert receipts in a caller-owned transaction; caller commits or rolls back."""
        if evidence is not None:
            if [frame.payload for frame in evidence.frames] != payloads:
                raise ValueError("file frames do not match submitted payloads")
            previous_end = 0
            for frame in evidence.frames:
                if not (previous_end <= frame.start_byte <= frame.end_byte <=
                        frame.frame_end_byte <= len(evidence.content)):
                    raise ValueError("invalid file frame offsets")
                if evidence.content[frame.start_byte:frame.end_byte] != frame.payload.encode("utf-8"):
                    raise ValueError("file frame does not match original bytes")
                previous_end = frame.frame_end_byte
        if not payloads:
            return None, []
        now = _now()
        file_id = f"file_{uuid4().hex}" if evidence is not None else None
        rows = []
        receipts = []
        for payload in payloads:
            encoded = payload.encode("utf-8")
            raw_id = f"raw_{uuid4().hex}"
            digest = hashlib.sha256(encoded).hexdigest()
            rows.append((raw_id, payload, digest, len(encoded), "RECEIVED", now, now))
            receipts.append({"raw_event_id": raw_id, "sha256": digest, "payload": payload})
        if evidence is not None:
            conn.execute(
                """INSERT INTO raw_files(file_id,content,sha256,byte_length,split_lines,created_at)
                   VALUES (?,?,?,?,?,?)""",
                (file_id, evidence.content, hashlib.sha256(evidence.content).hexdigest(),
                 len(evidence.content), int(evidence.split_lines), now),
            )
        conn.executemany(
            """INSERT INTO raw_events
               (raw_event_id,payload,sha256,byte_length,status,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?)""", rows,
        )
        if evidence is not None:
            conn.executemany(
                """INSERT INTO file_event_frames
                   (raw_event_id,file_id,ordinal,start_byte,end_byte,frame_end_byte)
                   VALUES (?,?,?,?,?,?)""",
                [(receipt["raw_event_id"], file_id, ordinal, frame.start_byte,
                  frame.end_byte, frame.frame_end_byte)
                 for ordinal, (receipt, frame) in enumerate(zip(receipts, evidence.frames, strict=True))],
            )
        return file_id, receipts

    def update_status(self, raw_event_id: str, status: str) -> None:
        # Retained for older direct store callers; V2 processing writes only
        # a committed receipt and a terminal result, with no per-stage commits.
        with self._connect() as conn:
            conn.execute(
                "UPDATE raw_events SET status=?, updated_at=? WHERE raw_event_id=?",
                (status, _now(), raw_event_id),
            )

    def finalize_batch(self, outcomes: list[TerminalEvent]) -> None:
        """Atomically write a bounded set of terminal results and raw states."""
        if not outcomes:
            return
        with self._connect() as conn:
            self.write_terminal_batch(conn, outcomes)

    @staticmethod
    def write_terminal_batch(conn: sqlite3.Connection, outcomes: list[TerminalEvent]) -> None:
        """Write outcomes inside the caller's transaction (no implicit commit)."""
        now = _now()
        for outcome in outcomes:
            if isinstance(outcome, StoredEvent):
                conn.execute(
                    """INSERT INTO normalized_events
                       (event_id,raw_event_id,plugin_id,detection_json,parsed_json,normalized_json,created_at)
                       VALUES (?,?,?,?,?,?,?)""",
                    (outcome.event_id, outcome.raw_event_id, outcome.plugin_id,
                     outcome.detection_json, outcome.parsed_json, outcome.normalized_json, now),
                )
                status = "STORED"
            elif isinstance(outcome, QuarantinedEvent):
                conn.execute(
                    """INSERT INTO quarantine(raw_event_id,reason,details,created_at)
                       VALUES (?,?,?,?)""",
                    (outcome.raw_event_id, outcome.reason, outcome.details, now),
                )
                status = "QUARANTINED"
            else:
                raise TypeError("unsupported terminal outcome")
            changed = conn.execute(
                """UPDATE raw_events SET status=?, updated_at=?
                   WHERE raw_event_id=? AND status IN ('RECEIVED','DETECTED','PARSED','NORMALIZED')""",
                (status, now, outcome.raw_event_id),
            ).rowcount
            if changed != 1:
                raise ValueError("raw receipt missing or already finalized")

    def save_normalized(
        self, *, event_id: str, raw_event_id: str, plugin_id: str,
        detection: dict[str, Any], parsed: dict[str, Any], normalized: dict[str, Any],
    ) -> None:
        self.finalize_batch([StoredEvent(raw_event_id, event_id, plugin_id,
            json.dumps(detection, sort_keys=True), json.dumps(parsed, sort_keys=True),
            json.dumps(normalized, sort_keys=True))])

    def quarantine(self, raw_event_id: str, reason: str, details: str | None = None) -> None:
        self.finalize_batch([QuarantinedEvent(raw_event_id, reason, details)])

    @staticmethod
    def _frame_evidence(conn: sqlite3.Connection, raw_event_id: str, payload: str) -> dict[str, Any] | None:
        row = conn.execute(
            """SELECT f.file_id, f.ordinal, f.start_byte, f.end_byte, f.frame_end_byte,
                      b.content, b.sha256, b.byte_length
               FROM file_event_frames f JOIN raw_files b USING(file_id)
               WHERE f.raw_event_id=?""", (raw_event_id,),
        ).fetchone()
        if row is None:
            return None
        content = bytes(row["content"])
        return {
            "file_id": row["file_id"], "ordinal": row["ordinal"],
            "start_byte": row["start_byte"], "end_byte": row["end_byte"],
            "frame_end_byte": row["frame_end_byte"], "file_sha256": row["sha256"],
            "integrity_ok": (
                len(content) == row["byte_length"]
                and 0 <= row["start_byte"] <= row["end_byte"] <= row["frame_end_byte"] <= len(content)
                and hashlib.sha256(content).hexdigest() == row["sha256"]
                and content[row["start_byte"]:row["end_byte"]] == payload.encode("utf-8")
            ),
        }

    def get_raw(self, raw_event_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            conn.execute("BEGIN")
            row = conn.execute(
                "SELECT * FROM raw_events WHERE raw_event_id=?", (raw_event_id,),
            ).fetchone()
            if row is None:
                return None
            raw = dict(row)
            evidence = self._frame_evidence(conn, raw_event_id, raw["payload"])
            if evidence is not None:
                raw["file_evidence"] = evidence
            return raw

    def read_file_evidence(self, file_id: str) -> tuple[dict[str, Any], bytes] | None:
        with self._connect() as conn:
            conn.execute("BEGIN")
            row = conn.execute("SELECT * FROM raw_files WHERE file_id=?", (file_id,)).fetchone()
            if row is None:
                return None
            counts = conn.execute(
                """SELECT r.status, COUNT(*) AS count FROM file_event_frames f
                   JOIN raw_events r USING(raw_event_id) WHERE f.file_id=?
                   GROUP BY r.status""", (file_id,),
            ).fetchall()
            metadata = dict(row)
            content = bytes(metadata.pop("content"))
            metadata["split_lines"] = bool(metadata["split_lines"])
            metadata["status_counts"] = {item["status"]: item["count"] for item in counts}
            metadata["event_count"] = sum(metadata["status_counts"].values())
            metadata["integrity_ok"] = (
                len(content) == metadata["byte_length"]
                and hashlib.sha256(content).hexdigest() == metadata["sha256"]
            )
            return metadata, content

    def list_file_evidence(self, *, limit: int = 100) -> list[dict[str, Any]]:
        # List only metadata; verify bytes individually on inspection/download.
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT b.file_id,b.sha256,b.byte_length,b.split_lines,b.created_at,
                          (SELECT COUNT(*) FROM file_event_frames f WHERE f.file_id=b.file_id) AS event_count
                   FROM raw_files b ORDER BY b.created_at DESC,b.file_id DESC LIMIT ?""", (limit,),
            ).fetchall()
        return [{**dict(row), "split_lines": bool(row["split_lines"])} for row in rows]

    def list_file_frames(self, file_id: str, *, limit: int, offset: int) -> list[dict[str, Any]] | None:
        with self._connect() as conn:
            conn.execute("BEGIN")
            if conn.execute("SELECT 1 FROM raw_files WHERE file_id=?", (file_id,)).fetchone() is None:
                return None
            rows = conn.execute(
                """SELECT f.*,r.sha256,r.status FROM file_event_frames f
                   JOIN raw_events r USING(raw_event_id) WHERE f.file_id=?
                   ORDER BY f.ordinal LIMIT ? OFFSET ?""", (file_id, limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_pending(self, *, limit: int, offset: int) -> list[dict[str, Any]]:
        # Includes pre-V2 intermediate states retained by additive migration.
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT r.raw_event_id,r.sha256,r.byte_length,r.status,r.created_at,
                          f.file_id,f.ordinal
                   FROM raw_events r LEFT JOIN file_event_frames f USING(raw_event_id)
                   WHERE r.status NOT IN ('STORED','QUARANTINED')
                   ORDER BY r.created_at,r.raw_event_id LIMIT ? OFFSET ?""", (limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT normalized_json FROM normalized_events WHERE event_id=?", (event_id,)
            ).fetchone()
        return json.loads(row["normalized_json"]) if row else None

    def get_inspection(self, event_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            conn.execute("BEGIN")
            row = conn.execute(
                """SELECT n.*, r.payload, r.sha256, r.status AS raw_status
                   FROM normalized_events n
                   JOIN raw_events r ON r.raw_event_id=n.raw_event_id
                   WHERE n.event_id=?""",
                (event_id,),
            ).fetchone()
            if not row:
                return None
            file_evidence = self._frame_evidence(conn, row["raw_event_id"], row["payload"])
            ledger=getattr(self,"forensic_ledger",None)
            forensic=ledger.verify_receipts(conn,row["raw_event_id"],event_id) if ledger else None
        normalized = json.loads(row["normalized_json"])
        from .interoperability import validate_ues, SchemaViolation
        try:
            validate_ues(normalized)
            validation = {"status": "PASS", "schema": "universal_event_v0.1"}
        except SchemaViolation as exc:
            validation = {"status": "FAIL", "schema": "universal_event_v0.1", "reason": str(exc)}
        return {
            "event_id": row["event_id"],
            "raw_event_id": row["raw_event_id"],
            "plugin_id": row["plugin_id"],
            "detection": json.loads(row["detection_json"]),
            "raw": {"payload": row["payload"], "sha256": row["sha256"], "status": row["raw_status"],
                    "integrity_ok": hashlib.sha256(row["payload"].encode("utf-8")).hexdigest() == row["sha256"]
                    and normalized.get("raw", {}).get("sha256") == row["sha256"]
                    and normalized.get("raw", {}).get("payload") == row["payload"]
                    and normalized.get("raw", {}).get("event_id") == row["raw_event_id"]
                    and (file_evidence is None or file_evidence["integrity_ok"]),
                    **({"file_evidence": file_evidence} if file_evidence is not None else {})},
            "parsed": json.loads(row["parsed_json"]),
            "normalized": normalized,
            "validation": validation,
            "forensic_receipts": forensic,
            "field_trace": normalized.get("provenance", {}).get("field_trace", {}),
            "extensions": normalized.get("extensions", {}),
        }

    def list_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT normalized_json FROM normalized_events ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(row["normalized_json"]) for row in rows]

    def query_events(
        self,
        *,
        limit: int = 250,
        action: str | None = None,
        vendor: str | None = None,
        product: str | None = None,
        source_ip: str | None = None,
        destination_ip: str | None = None,
        protocol: str | None = None,
        category: str | None = None,
        plugin_id: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        # Stream candidates instead of silently excluding records older than 5000.
        def eq(value: Any, expected: str | None) -> bool:
            return expected is None or str(value or "").lower() == expected.lower()

        results: list[dict[str, Any]] = []
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT n.normalized_json, n.plugin_id, r.status
                   FROM normalized_events n JOIN raw_events r ON r.raw_event_id=n.raw_event_id
                   ORDER BY n.created_at DESC, n.event_id DESC"""
            )
            for row in rows:
                event = json.loads(row["normalized_json"])
                if not eq(event.get("event", {}).get("action"), action):
                    continue
                if not eq(event.get("observer", {}).get("vendor"), vendor):
                    continue
                if not eq(event.get("observer", {}).get("product"), product):
                    continue
                if not eq(event.get("source", {}).get("ip"), source_ip):
                    continue
                if not eq(event.get("destination", {}).get("ip"), destination_ip):
                    continue
                if not eq(event.get("network", {}).get("transport"), protocol):
                    continue
                if not eq(event.get("event", {}).get("category"), category):
                    continue
                if plugin_id and row["plugin_id"].lower() != plugin_id.lower():
                    continue
                if search and search.lower() not in json.dumps(event, sort_keys=True).lower():
                    continue
                event["_status"] = row["status"]
                results.append(event)
                if len(results) >= limit:
                    break
        return results

    def list_quarantine(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT q.*, r.payload, r.sha256, r.status
                   FROM quarantine q JOIN raw_events r USING(raw_event_id)
                   ORDER BY q.created_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            if item.get("details"):
                try:
                    item["details"] = json.loads(item["details"])
                except (json.JSONDecodeError, TypeError):
                    pass
            results.append(item)
        return results

    def record_processing_metric(self, *, source: str, batch_size: int, elapsed_ms: float) -> None:
        events_per_sec = (batch_size / (elapsed_ms / 1000.0)) if elapsed_ms > 0 else 0.0
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO processing_metrics
                (source,batch_size,elapsed_ms,events_per_sec,created_at)
                VALUES (?,?,?,?,?)""",
                (source, batch_size, elapsed_ms, events_per_sec, _now()),
            )

    def latest_processing_metric(self, *, prefer_batch: bool = False) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = None
            if prefer_batch:
                row = conn.execute(
                    "SELECT * FROM processing_metrics WHERE batch_size > 1 ORDER BY id DESC LIMIT 1"
                ).fetchone()
            if row is None:
                row = conn.execute(
                    "SELECT * FROM processing_metrics ORDER BY id DESC LIMIT 1"
                ).fetchone()
        return dict(row) if row else None

    def overview(self) -> dict[str, Any]:
        with self._connect() as conn:
            conn.execute("BEGIN")
            total = conn.execute("SELECT COUNT(*) AS c FROM raw_events").fetchone()["c"]
            parsed = conn.execute("SELECT COUNT(*) AS c FROM normalized_events").fetchone()["c"]
            failed = conn.execute("SELECT COUNT(*) AS c FROM quarantine").fetchone()["c"]
            pending = conn.execute(
                "SELECT COUNT(*) AS c FROM raw_events WHERE status NOT IN ('STORED','QUARANTINED')"
            ).fetchone()["c"]
            rows = conn.execute("SELECT normalized_json FROM normalized_events").fetchall()
        vendor_distribution: dict[str, int] = {}
        action_distribution: dict[str, int] = {}
        category_distribution: dict[str, int] = {}
        for row in rows:
            event = json.loads(row["normalized_json"])
            vendor = event.get("observer", {}).get("vendor") or "Unknown"
            action = event.get("event", {}).get("action") or "UNKNOWN"
            category = event.get("event", {}).get("category") or "UNKNOWN"
            vendor_distribution[vendor] = vendor_distribution.get(vendor, 0) + 1
            action_distribution[action] = action_distribution.get(action, 0) + 1
            category_distribution[category] = category_distribution.get(category, 0) + 1
        return {
            "total_events": total,
            "parsed_events": parsed,
            "unknown_failed": failed,
            "pending_events": pending,
            "vendor_distribution": vendor_distribution,
            "action_distribution": action_distribution,
            "category_distribution": category_distribution,
            "latest_throughput": self.latest_processing_metric(prefer_batch=True),
        }

    def save_onboarding_draft(
        self,
        *,
        plugin_id: str,
        vendor: str,
        product: str,
        payload: str,
        analysis: dict[str, Any],
        mappings: dict[str, str],
        preview: dict[str, Any],
    ) -> dict[str, Any]:
        draft_id = f"draft_{uuid4().hex}"
        created_at = _now()
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO onboarding_drafts
                (draft_id,plugin_id,vendor,product,payload,analysis_json,mappings_json,preview_json,status,created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    draft_id,
                    plugin_id,
                    vendor,
                    product,
                    payload,
                    json.dumps(analysis, sort_keys=True),
                    json.dumps(mappings, sort_keys=True),
                    json.dumps(preview, sort_keys=True),
                    "DRAFT_REVIEW_REQUIRED",
                    created_at,
                ),
            )
        return {
            "draft_id": draft_id,
            "plugin_id": plugin_id,
            "status": "DRAFT_REVIEW_REQUIRED",
            "created_at": created_at,
            "auto_activated": False,
        }

    def get_onboarding_draft(self, draft_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM onboarding_drafts WHERE draft_id=?", (draft_id,)
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["analysis"] = json.loads(item.pop("analysis_json"))
        item["mappings"] = json.loads(item.pop("mappings_json"))
        item["preview"] = json.loads(item.pop("preview_json"))
        return item

    def update_onboarding_draft_status(self, draft_id: str, status: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE onboarding_drafts SET status=? WHERE draft_id=?", (status, draft_id)
            )

    def list_onboarding_drafts(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT draft_id,plugin_id,vendor,product,status,created_at
                   FROM onboarding_drafts ORDER BY created_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def save_intelligent_candidate(self, spec: dict, review: dict) -> dict:
        candidate_id = f"candidate_{uuid4().hex}"
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO intelligent_candidates VALUES (?,?,?,?,?,?,NULL)",
                (candidate_id, spec["plugin_id"], _now(), json.dumps(spec, sort_keys=True),
                 json.dumps(review, sort_keys=True), "DRAFT_REVIEW_REQUIRED"),
            )
        return self.get_intelligent_candidate(candidate_id)

    def get_intelligent_candidate(self, candidate_id: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM intelligent_candidates WHERE candidate_id=?", (candidate_id,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["spec"] = json.loads(result.pop("spec_json"))
        result["review"] = json.loads(result.pop("review_json"))
        return result

    def list_intelligent_candidates(self, limit: int = 50) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT candidate_id,plugin_id,status,created_at,approved_at FROM intelligent_candidates ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def mark_intelligent_registered(self, candidate_id: str) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE intelligent_candidates SET status=?,approved_at=? WHERE candidate_id=? AND status=?",
                         ("REGISTERED", _now(), candidate_id, "DRAFT_REVIEW_REQUIRED"))

    def record_audit(
        self,
        *,
        actor: str,
        action: str,
        object_type: str,
        object_id: str,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        created_at = _now()
        actor = request_actor.get() or actor
        with self._connect() as conn:
            cur = conn.execute(
                """INSERT INTO audit_log
                (actor,action,object_type,object_id,details_json,created_at) VALUES (?,?,?,?,?,?)""",
                (actor, action, object_type, object_id, json.dumps(details or {}, sort_keys=True), created_at),
            )
            audit_id = cur.lastrowid
        return {
            "id": audit_id,
            "actor": actor,
            "action": action,
            "object_type": object_type,
            "object_id": object_id,
            "details": details or {},
            "created_at": created_at,
        }

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        output: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json"))
            output.append(item)
        return output

    def export_events(self, limit: int = 10000) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT normalized_json FROM normalized_events ORDER BY created_at ASC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(row["normalized_json"]) for row in rows]

    def count_raw_events(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) AS c FROM raw_events").fetchone()["c"])
