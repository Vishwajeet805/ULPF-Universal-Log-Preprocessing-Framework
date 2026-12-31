"""Cursor-based local SIEM export and restart-safe atomic file spool."""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading

from .interoperability import SchemaViolation, validate_ues, project

TARGETS = {"ues", "ecs", "ocsf", "splunk_hec"}
MAX_PAGE_BYTES = 8 * 1024 * 1024


class ExportError(ValueError):
    pass


class SiemExport:
    def __init__(self, store, root: Path):
        self.store, self.root = store, root.resolve()
        self.lock = threading.RLock()
        with store._connect() as conn:
            conn.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS siem_sequence (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE REFERENCES normalized_events(event_id)
                );
                CREATE TRIGGER IF NOT EXISTS siem_new_event AFTER INSERT ON normalized_events
                BEGIN
                    INSERT INTO siem_sequence(event_id) VALUES (NEW.event_id);
                END;
                INSERT OR IGNORE INTO siem_sequence(event_id)
                    SELECT n.event_id FROM normalized_events n
                    LEFT JOIN siem_sequence s ON n.event_id=s.event_id
                    WHERE s.event_id IS NULL ORDER BY n.created_at,n.event_id;
                CREATE TABLE IF NOT EXISTS siem_spool (
                    target TEXT PRIMARY KEY, cursor INTEGER NOT NULL DEFAULT 0,
                    pending_next INTEGER, pending_count INTEGER,
                    pending_name TEXT, pending_body BLOB, digest TEXT
                );
                COMMIT;
            """)

    @staticmethod
    def _render(row, target):
        try:
            event = json.loads(row["normalized_json"])
            validate_ues(event)
            raw = event["raw"]
            if raw["event_id"] != row["raw_event_id"] or raw["payload"] != row["payload"] or raw["sha256"] != row["sha256"]:
                raise SchemaViolation("raw receipt mismatch")
            if hashlib.sha256(row["payload"].encode("utf-8")).hexdigest() != row["sha256"]:
                raise SchemaViolation("raw hash mismatch")
            if target == "ues":
                result = event
            elif target == "splunk_hec":
                result = {"time":datetime.fromisoformat(event["@timestamp"].replace("Z","+00:00")).timestamp(),
                          "source":"ulpf","sourcetype":"ulpf:ues","event":event}
            else:
                result = project(event,target)
            return (json.dumps(result,sort_keys=True,ensure_ascii=False,allow_nan=False)+"\n").encode("utf-8")
        except (ValueError, TypeError, KeyError, OverflowError, SchemaViolation) as exc:
            raise ExportError(f"event {row['event_id']} cannot be exported to {target}; cursor unchanged") from exc

    def _page(self, conn, target, after, limit):
        if target not in TARGETS or after < 0 or not 1<=limit<=100:
            raise ExportError("invalid export target/cursor/page size")
        records = conn.execute("""SELECT s.sequence,n.event_id,n.raw_event_id,n.normalized_json,r.payload,r.sha256
            FROM siem_sequence s JOIN normalized_events n USING(event_id)
            JOIN raw_events r USING(raw_event_id) WHERE s.sequence>? ORDER BY s.sequence LIMIT ?""",
            (after,limit+1)).fetchall()
        data, sequence, count, more = bytearray(), after, 0, len(records)>limit
        for row in records[:limit]:
            line = self._render(row,target)
            if len(data)+len(line)>MAX_PAGE_BYTES:
                if not data:
                    raise ExportError("record exceeds SIEM page size; cursor unchanged")
                more=True; break
            data.extend(line); sequence=row["sequence"]; count+=1
        return {"body":bytes(data),"next_cursor":sequence,"count":count,"has_more":more}

    def page(self, target, after, limit):
        with self.store._connect() as conn:
            conn.execute("BEGIN")
            return self._page(conn,target,after,limit)

    def status(self):
        with self.store._connect() as conn:
            rows=[{k:r[k] for k in ("target","cursor","pending_next","pending_name")}
                  for r in conn.execute("SELECT target,cursor,pending_next,pending_name FROM siem_spool")]
            newest=conn.execute("SELECT COALESCE(MAX(sequence),0) FROM siem_sequence").fetchone()[0]
        return {"outbox":str(self.root),"latest_cursor":newest,"targets":sorted(TARGETS),
                "spools":rows,"meaning":"cursor acknowledges local file materialization, not external SIEM indexing"}

    def spool(self, target, limit=100):
        if target not in TARGETS:
            raise ExportError("unsupported target")
        with self.lock:
            # DB-backed pending body makes retry of a crash-after-file-write identical,
            # even if new events have arrived. No remote transmission from server.
            with self.store._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("INSERT OR IGNORE INTO siem_spool(target,cursor) VALUES (?,0)",(target,))
                r=conn.execute("SELECT * FROM siem_spool WHERE target=?",(target,)).fetchone()
                if r["pending_name"] is None:
                    page=self._page(conn,target,r["cursor"],limit)
                    if not page["count"]:
                        return {"target":target,"count":0,"cursor":r["cursor"],"file":None}
                    digest=hashlib.sha256(page["body"]).hexdigest()
                    filename=f"{target}-{r['cursor']}-{page['next_cursor']}-{digest[:16]}.ndjson"
                    conn.execute("UPDATE siem_spool SET pending_next=?,pending_count=?,pending_name=?,pending_body=?,digest=? WHERE target=?",
                                 (page["next_cursor"],page["count"],filename,page["body"],digest,target))
                    r=conn.execute("SELECT * FROM siem_spool WHERE target=?",(target,)).fetchone()
            self.root.mkdir(parents=True,exist_ok=True)
            dest=self.root/r["pending_name"]
            if dest.exists():
                if dest.is_symlink() or not dest.is_file() or hashlib.sha256(dest.read_bytes()).hexdigest()!=r["digest"]:
                    raise ExportError("existing spool file differs; pending batch retained")
            else:
                tmp=None
                try:
                    with tempfile.NamedTemporaryFile(dir=self.root,prefix=".ulpf-",delete=False) as f:
                        tmp=Path(f.name); f.write(r["pending_body"]); f.flush(); os.fsync(f.fileno())
                    os.replace(tmp,dest)
                finally:
                    if tmp and tmp.exists(): tmp.unlink()
            with self.store._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                updated=conn.execute("""UPDATE siem_spool SET cursor=pending_next,pending_next=NULL,pending_count=NULL,
                    pending_name=NULL,pending_body=NULL,digest=NULL WHERE target=? AND pending_name=?""",
                    (target,r["pending_name"]))
                if updated.rowcount!=1:
                    raise ExportError("spool state changed; review before retry")
            return {"target":target,"count":r["pending_count"],"cursor":r["pending_next"],
                    "file":r["pending_name"],"sha256":r["digest"]}
