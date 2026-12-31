"""Durable local ingestion queue. SQLite transactions, finite leases and fencing."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from uuid import uuid4

from .evidence import frame_utf8_file
from .errors import InvalidPayloadError
from .pipeline import CoreEngine
from .storage import SQLiteStore, TerminalEvent, StoredEvent, _now

LOG = logging.getLogger(__name__)
ACTIVE = ("PENDING", "RUNNING", "RETRY")
KEY_PATTERN = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")


class QueueConflict(Exception):
    pass


class QueueCapacity(Exception):
    pass


class QueueNotFound(Exception):
    pass


@dataclass(frozen=True)
class QueueConfig:
    workers: int = 2
    claim_size: int = 32
    max_attempts: int = 3
    lease_seconds: float = 60
    retry_seconds: float = 1
    poll_seconds: float = .25
    max_active_jobs: int = 50000

    def __post_init__(self):
        if not (0 <= self.workers <= 8 and 1 <= self.claim_size <= 128
                and 1 <= self.max_attempts <= 10 and self.lease_seconds > 0
                and self.retry_seconds > 0 and self.poll_seconds > 0
                and 1 <= self.max_active_jobs <= 1000000):
            raise ValueError("invalid queue configuration")

    @classmethod
    def from_env(cls):
        return cls(workers=int(os.getenv("ULPF_QUEUE_WORKERS", "2")),
                   claim_size=int(os.getenv("ULPF_QUEUE_CLAIM_SIZE", "32")),
                   max_attempts=int(os.getenv("ULPF_QUEUE_MAX_ATTEMPTS", "3")),
                   max_active_jobs=int(os.getenv("ULPF_QUEUE_MAX_ACTIVE", "50000")))


@dataclass(frozen=True)
class Claim:
    job_id: str
    request_id: str
    raw_event_id: str
    payload: str
    sha256: str
    token: str
    generation: int
    attempt: int


class DurableQueue:
    def __init__(self, store: SQLiteStore, engine: CoreEngine, config: QueueConfig | None = None,
                 *, clock=time.time):
        self.store, self.engine = store, engine
        self.config = config or QueueConfig.from_env()
        self.clock = clock
        with store._connect() as conn:
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS ingest_requests (
                request_id TEXT PRIMARY KEY,
                idempotency_key TEXT UNIQUE,
                request_sha256 TEXT NOT NULL,
                source TEXT NOT NULL CHECK(source IN ('batch','file')),
                file_id TEXT REFERENCES raw_files(file_id),
                event_count INTEGER NOT NULL CHECK(event_count > 0),
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ingest_jobs (
                job_id TEXT PRIMARY KEY,
                request_id TEXT NOT NULL REFERENCES ingest_requests(request_id),
                raw_event_id TEXT NOT NULL UNIQUE REFERENCES raw_events(raw_event_id),
                ordinal INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('PENDING','RUNNING','RETRY','COMPLETED','DEAD')),
                generation INTEGER NOT NULL DEFAULT 0,
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL,
                available_at REAL NOT NULL,
                lease_until REAL,
                lease_token TEXT,
                worker_id TEXT,
                last_error TEXT,
                result_status TEXT CHECK(result_status IN ('STORED','QUARANTINED')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(request_id, ordinal)
            );
            CREATE INDEX IF NOT EXISTS idx_ingest_jobs_ready ON ingest_jobs(status,available_at);
            CREATE INDEX IF NOT EXISTS idx_ingest_jobs_lease ON ingest_jobs(status,lease_until);
            CREATE TABLE IF NOT EXISTS ingest_attempts (
                job_id TEXT NOT NULL REFERENCES ingest_jobs(job_id),
                generation INTEGER NOT NULL,
                attempt INTEGER NOT NULL,
                worker_id TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                outcome TEXT NOT NULL,
                error_code TEXT,
                parser_id TEXT, parser_version TEXT, mapping_version TEXT, schema_version TEXT,
                PRIMARY KEY(job_id,generation,attempt)
            );
            CREATE TABLE IF NOT EXISTS ingest_replays (
                id INTEGER PRIMARY KEY,
                job_id TEXT NOT NULL REFERENCES ingest_jobs(job_id),
                prior_generation INTEGER NOT NULL,
                prior_status TEXT NOT NULL,
                prior_error TEXT,
                quarantine_snapshot TEXT,
                created_at TEXT NOT NULL
            );
            """)

    @staticmethod
    def _validate_key(key: str | None):
        if key is not None and not KEY_PATTERN.fullmatch(key):
            raise InvalidPayloadError("Idempotency-Key must be 1-128 ASCII letters, digits or ._:-")

    def submit_batch(self, payloads: list[str], *, key: str | None = None, on_accept=None):
        if not payloads:
            raise InvalidPayloadError("no log events found")
        self.engine.security_limits.validate_batch(payloads)
        payload_digest = hashlib.sha256(b"batch\0" + json.dumps(
            payloads, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
        return self._submit(payloads, "batch", payload_digest, key, on_accept=on_accept)

    def submit_file(self, content: bytes, *, split_lines: bool = True, key: str | None = None, on_accept=None):
        self.engine.security_limits.validate_file_bytes(content)
        evidence = frame_utf8_file(content, split_lines=split_lines)
        payloads = [frame.payload for frame in evidence.frames]
        self.engine.security_limits.validate_batch(payloads)
        digest = hashlib.sha256(b"file\0" + bytes([split_lines]) + content).hexdigest()
        return self._submit(payloads, "file", digest, key, evidence, on_accept=on_accept)

    def _submit(self, payloads, source, digest, key, evidence=None, on_accept=None):
        self._validate_key(key)
        with self.store._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if key is not None:
                prior = conn.execute("SELECT * FROM ingest_requests WHERE idempotency_key=?", (key,)).fetchone()
                if prior:
                    if prior["request_sha256"] != digest:
                        raise QueueConflict("idempotency key already used for a different request")
                    return self._receipt(prior, reused=True)
            count = conn.execute("SELECT COUNT(*) FROM ingest_jobs WHERE status IN ('PENDING','RUNNING','RETRY')").fetchone()[0]
            if count + len(payloads) > self.config.max_active_jobs:
                raise QueueCapacity("queue capacity exceeded; retry submission later")
            request_id = f"req_{uuid4().hex}"
            file_id, raw = self.store.insert_raw_batch(conn, payloads, evidence=evidence)
            created = _now()
            conn.execute("INSERT INTO ingest_requests VALUES(?,?,?,?,?,?,?)",
                         (request_id, key, digest, source, file_id, len(raw), created))
            conn.executemany("""INSERT INTO ingest_jobs
                        (job_id, request_id, raw_event_id, ordinal, status, max_attempts, available_at, created_at, updated_at)
                        VALUES (?,?,?,?, 'PENDING', ?,?,?,?)""",
                        [(f"job_{uuid4().hex}", request_id, item["raw_event_id"], i,
                          self.config.max_attempts, self.clock(), created, created)
                         for i, item in enumerate(raw)])
            if on_accept is not None:
                # Trusted in-process collector hook only: source metadata and file
                # checkpoint join the same transaction as raw receipts and queue jobs.
                on_accept(conn, request_id, len(raw))
            return self._receipt(conn.execute("SELECT * FROM ingest_requests WHERE request_id=?", (request_id,)).fetchone())

    @staticmethod
    def _receipt(row, reused=False):
        return {k: row[k] for k in ("request_id","file_id","event_count","source","created_at")} | {
            "accepted": True, "idempotency_reused": reused,
        }

    def _expire(self, conn, now):
        rows = conn.execute("SELECT * FROM ingest_jobs WHERE status='RUNNING' AND lease_until<=?", (now,)).fetchall()
        for row in rows:
            self._fail(conn, row, "LEASE_EXPIRED", now, immediate=True)

    def _fail(self, conn, row, code, now, *, immediate=False, permanent=False):
        dead = permanent or row["attempts"] >= row["max_attempts"]
        status = "DEAD" if dead else "RETRY"
        delay = 0 if immediate else min(60, self.config.retry_seconds * (2 ** (row["attempts"] - 1)))
        stamp = _now()
        conn.execute("""UPDATE ingest_jobs SET status=?,available_at=?,lease_until=NULL,lease_token=NULL,
                          worker_id=NULL,last_error=?,updated_at=? WHERE job_id=?""",
                     (status, now + delay, code, stamp, row["job_id"]))
        conn.execute("""UPDATE ingest_attempts SET finished_at=?,outcome=?,error_code=?
                        WHERE job_id=? AND generation=? AND attempt=?""",
                     (stamp, status, code, row["job_id"], row["generation"], row["attempts"]))

    def claim(self, worker_id: str) -> list[Claim]:
        # Read-only fast path avoids idle writers; recheck after acquiring write lock.
        with self.store._connect() as conn:
            now = self.clock()
            ready = conn.execute("""SELECT 1 FROM ingest_jobs WHERE
                (status IN ('PENDING','RETRY') AND available_at<=?) OR
                (status='RUNNING' AND lease_until<=?) LIMIT 1""", (now, now)).fetchone()
            if not ready:
                return []
            conn.execute("BEGIN IMMEDIATE")
            now = self.clock()
            self._expire(conn, now)
            rows = conn.execute("""SELECT j.*,r.payload,r.sha256 FROM ingest_jobs j JOIN raw_events r USING(raw_event_id)
                WHERE j.status IN ('PENDING','RETRY') AND j.available_at<=?
                ORDER BY j.available_at,j.created_at,j.ordinal,j.job_id LIMIT ?""",
                                (now, self.config.claim_size)).fetchall()
            result = []
            for row in rows:
                token = uuid4().hex
                attempt = row["attempts"] + 1
                stamp = _now()
                conn.execute("""UPDATE ingest_jobs SET status='RUNNING',attempts=?,lease_until=?,
                    lease_token=?,worker_id=?,updated_at=? WHERE job_id=?""",
                             (attempt, now + self.config.lease_seconds, token, worker_id, stamp, row["job_id"]))
                conn.execute("""INSERT INTO ingest_attempts(job_id,generation,attempt,worker_id,started_at,outcome)
                    VALUES(?,?,?,?,?,'RUNNING')""", (row["job_id"], row["generation"], attempt, worker_id, stamp))
                result.append(Claim(row["job_id"], row["request_id"], row["raw_event_id"], row["payload"],
                                    row["sha256"], token, row["generation"], attempt))
            return result

    @staticmethod
    def _owned(conn, claim, now):
        return conn.execute("""SELECT * FROM ingest_jobs WHERE job_id=? AND status='RUNNING'
            AND lease_token=? AND generation=? AND attempts=? AND lease_until>?""",
                            (claim.job_id, claim.token, claim.generation, claim.attempt, now)).fetchone()

    def finish(self, prepared: list[tuple[Claim, TerminalEvent]]) -> int:
        """Commit outcome, raw terminal status and queue result together; reject stale leases."""
        if not prepared:
            return 0
        with self.store._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            now = self.clock()
            valid = [(claim,outcome) for claim,outcome in prepared if self._owned(conn, claim, now)]
            for claim, outcome in valid:
                if outcome.raw_event_id != claim.raw_event_id:
                    raise ValueError("result does not belong to lease")
            self.store.write_terminal_batch(conn, [o for _,o in valid])
            stamp = _now()
            for claim, outcome in valid:
                result = "STORED" if isinstance(outcome, StoredEvent) else "QUARANTINED"
                parser = mapping = schema = version = None
                if isinstance(outcome, StoredEvent):
                    normalized = json.loads(outcome.normalized_json)
                    prov = normalized.get("provenance", {})
                    parser, version, mapping = (prov.get(k) for k in ("parser_id","parser_version","mapping_version"))
                    schema = "0.1"  # Contract universal-event-v0.1.json; UES has no version field.
                conn.execute("""UPDATE ingest_jobs SET status='COMPLETED',result_status=?,lease_token=NULL,
                    lease_until=NULL,worker_id=NULL,last_error=NULL,updated_at=? WHERE job_id=?""",
                             (result, stamp, claim.job_id))
                conn.execute("""UPDATE ingest_attempts SET outcome=?,finished_at=?,parser_id=?,parser_version=?,
                    mapping_version=?,schema_version=? WHERE job_id=? AND generation=? AND attempt=?""",
                             (result, stamp, parser,version,mapping,schema,claim.job_id,claim.generation,claim.attempt))
            return len(valid)

    def fail(self, claims: list[Claim], code: str, *, permanent=False) -> int:
        if not claims:
            return 0
        with self.store._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            now = self.clock()
            count = 0
            for claim in claims:
                row = self._owned(conn, claim, now)
                if row:
                    self._fail(conn, row, code, now, permanent=permanent)
                    count += 1
            return count

    def replay(self, job_id: str) -> dict:
        """Retry a dead or quarantined async occurrence; retain prior quarantine and attempt history."""
        with self.store._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM ingest_jobs WHERE job_id=?", (job_id,)).fetchone()
            if row is None:
                raise QueueNotFound("job not found")
            if not (row["status"] == "DEAD" or (row["status"] == "COMPLETED" and row["result_status"] == "QUARANTINED")):
                raise QueueConflict("only dead or quarantined jobs can be replayed")
            active = conn.execute("SELECT COUNT(*) FROM ingest_jobs WHERE status IN ('PENDING','RUNNING','RETRY')").fetchone()[0]
            if active >= self.config.max_active_jobs:
                raise QueueCapacity("queue capacity exceeded")
            quarantine = conn.execute("SELECT * FROM quarantine WHERE raw_event_id=?", (row["raw_event_id"],)).fetchone()
            raw = conn.execute("SELECT * FROM raw_events WHERE raw_event_id=?", (row["raw_event_id"],)).fetchone()
            if hashlib.sha256(raw["payload"].encode()).hexdigest() != raw["sha256"]:
                raise QueueConflict("raw evidence integrity mismatch; replay refused")
            if row["status"] == "COMPLETED" and not quarantine:
                raise QueueConflict("quarantine record is missing")
            if conn.execute("SELECT 1 FROM normalized_events WHERE raw_event_id=?", (row["raw_event_id"],)).fetchone():
                raise QueueConflict("normalized event already exists")
            stamp = _now()
            conn.execute("""INSERT INTO ingest_replays(job_id,prior_generation,prior_status,prior_error,quarantine_snapshot,created_at)
                   VALUES (?,?,?,?,?,?)""", (job_id,row["generation"],row["status"],row["last_error"],
                   json.dumps(dict(quarantine),sort_keys=True) if quarantine else None,stamp))
            if quarantine:
                conn.execute("DELETE FROM quarantine WHERE raw_event_id=?", (row["raw_event_id"],))
            conn.execute("UPDATE raw_events SET status='RECEIVED',updated_at=? WHERE raw_event_id=?",
                         (stamp,row["raw_event_id"]))
            conn.execute("""UPDATE ingest_jobs SET status='PENDING',generation=generation+1,attempts=0,
                available_at=?,lease_token=NULL,lease_until=NULL,worker_id=NULL,last_error=NULL,result_status=NULL,
                updated_at=? WHERE job_id=?""", (self.clock(),stamp,job_id))
            return {"job_id":job_id,"request_id":row["request_id"],"status":"PENDING",
                    "generation":row["generation"]+1}

    @staticmethod
    def _summary(conn, row):
        counts = {status: 0 for status in ("PENDING","RUNNING","RETRY","COMPLETED","DEAD")}
        counts.update({r["status"]:r["n"] for r in conn.execute(
            "SELECT status,COUNT(*) n FROM ingest_jobs WHERE request_id=? GROUP BY status",(row["request_id"],))})
        outcomes = {r["result_status"]:r["n"] for r in conn.execute(
            "SELECT result_status,COUNT(*) n FROM ingest_jobs WHERE request_id=? AND status='COMPLETED' GROUP BY result_status",
            (row["request_id"],))}
        finished = counts["COMPLETED"]+counts["DEAD"]
        return DurableQueue._receipt(row) | {"counts":counts,"stored":outcomes.get("STORED",0),
            "quarantined":outcomes.get("QUARANTINED",0),"finished":finished,
            "status": ("COMPLETED_WITH_FAILURES" if counts["DEAD"] else "COMPLETED")
                      if finished==row["event_count"] else ("PROCESSING" if counts["RUNNING"] or finished or counts["RETRY"] else "PENDING")}

    def request(self, request_id):
        with self.store._connect() as conn:
            conn.execute("BEGIN")
            row = conn.execute("SELECT * FROM ingest_requests WHERE request_id=?", (request_id,)).fetchone()
            return self._summary(conn,row) if row else None

    def requests(self, limit=20, offset=0):
        with self.store._connect() as conn:
            conn.execute("BEGIN")
            rows = conn.execute("SELECT * FROM ingest_requests ORDER BY created_at DESC,request_id DESC LIMIT ? OFFSET ?",
                                (limit,offset)).fetchall()
            return [self._summary(conn,row) for row in rows]

    def jobs(self, request_id, limit=100, offset=0):
        with self.store._connect() as conn:
            conn.execute("BEGIN")
            if not conn.execute("SELECT 1 FROM ingest_requests WHERE request_id=?", (request_id,)).fetchone():
                return None
            return [dict(row) for row in conn.execute("""SELECT j.job_id,j.request_id,j.raw_event_id,j.ordinal,j.status,
                j.generation,j.attempts,j.max_attempts,j.last_error,j.result_status,j.created_at,j.updated_at,
                n.event_id,q.reason AS quarantine_reason FROM ingest_jobs j
                LEFT JOIN normalized_events n USING(raw_event_id) LEFT JOIN quarantine q USING(raw_event_id)
                WHERE request_id=? ORDER BY ordinal LIMIT ? OFFSET ?""",(request_id,limit,offset))]

    def history(self, job_id):
        with self.store._connect() as conn:
            if not conn.execute("SELECT 1 FROM ingest_jobs WHERE job_id=?", (job_id,)).fetchone():
                return None
            return [dict(r) for r in conn.execute("SELECT * FROM ingest_attempts WHERE job_id=? ORDER BY generation,attempt",(job_id,))]

    def replays(self, job_id: str):
        with self.store._connect() as conn:
            if not conn.execute("SELECT 1 FROM ingest_jobs WHERE job_id=?", (job_id,)).fetchone():
                return None
            rows = []
            for r in conn.execute("SELECT * FROM ingest_replays WHERE job_id=? ORDER BY id", (job_id,)):
                record = dict(r)
                snapshot = record.pop("quarantine_snapshot")
                record["prior_quarantine"] = json.loads(snapshot) if snapshot else None
                rows.append(record)
            return rows

    def stats(self):
        counts = {status: 0 for status in ("PENDING","RUNNING","RETRY","COMPLETED","DEAD")}
        with self.store._connect() as conn:
            counts.update({r["status"]:r["n"] for r in conn.execute("SELECT status,COUNT(*) n FROM ingest_jobs GROUP BY status")})
        return {"counts":counts,"max_active_jobs":self.config.max_active_jobs,
                "active_jobs":sum(counts[s] for s in ACTIVE),"lease_seconds":self.config.lease_seconds,
                "configured_workers":self.config.workers}


class QueueWorkers:
    """Bounded thread workers; crash recovery is driven by durable lease expiry."""
    def __init__(self, queue: DurableQueue):
        self.queue = queue
        self.stop_event = threading.Event()
        self.threads: list[threading.Thread] = []

    def start(self):
        if self.threads:
            return
        self.stop_event.clear()
        for index in range(self.queue.config.workers):
            worker = f"worker_{uuid4().hex[:12]}_{index}"
            thread = threading.Thread(target=self._run,args=(worker,),name=worker,daemon=True)
            self.threads.append(thread)
            thread.start()

    def stop(self):
        self.stop_event.set()
        # Share a bounded shutdown wait across all workers. Unfinished claims expire after a crash.
        deadline = time.monotonic()+5
        for thread in self.threads:
            thread.join(timeout=max(0,deadline-time.monotonic()))
        self.threads = [t for t in self.threads if t.is_alive()]

    def run_once(self, worker_id: str) -> int:
        claims = self.queue.claim(worker_id)
        prepared = []
        failed = []
        corrupt = []
        for claim in claims:
            if hashlib.sha256(claim.payload.encode()).hexdigest() != claim.sha256:
                corrupt.append(claim)
                continue
            try:
                _, outcome = self.queue.engine._prepare({"raw_event_id":claim.raw_event_id,
                          "payload":claim.payload,"sha256":claim.sha256})
                prepared.append((claim,outcome))
            except Exception:
                # Do not persist raw payloads or exception messages in queue metadata.
                failed.append(claim)
        self.queue.fail(corrupt,"RAW_INTEGRITY_MISMATCH",permanent=True)
        self.queue.fail(failed,"PROCESSING_FAILURE")
        try:
            self.queue.finish(prepared)
        except Exception:
            self.queue.fail([claim for claim,_ in prepared],"TERMINAL_WRITE_FAILURE")
        return len(claims)

    def _run(self, worker_id):
        while not self.stop_event.is_set():
            try:
                if self.run_once(worker_id):
                    continue
            except Exception as exc:
                # Retry polling; jobs committed before failure are fenced and recoverable.
                LOG.warning("Queue worker iteration failed: %s", type(exc).__name__)
            self.stop_event.wait(self.queue.config.poll_seconds)
