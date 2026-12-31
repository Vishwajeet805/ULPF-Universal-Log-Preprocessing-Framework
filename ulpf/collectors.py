"""Bounded, opt-in live collectors for a persistent single-host ULPF runtime."""
from __future__ import annotations

import hashlib
import ipaddress
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from uuid import uuid4

from .queue import DurableQueue, QueueCapacity, QueueConflict
from .errors import SecurityError
from .storage import _now

IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,48}\Z")
MAX_COLLECTORS = 8
MAX_CLIENTS = 16
MAX_BATCH = 64


class CollectorError(ValueError):
    pass


class FrameError(ValueError):
    pass


class TCPFramer:
    """Explicit newline (LF/CRLF) or RFC 6587 octet-counting; no guesswork."""
    def __init__(self, framing: str, maximum: int):
        if framing not in {"newline", "octet"}:
            raise FrameError("unsupported framing")
        self.framing, self.maximum = framing, maximum
        self.buffer = bytearray()
        self.expected = None

    def feed(self, data: bytes):
        self.buffer.extend(data)
        while self.buffer:
            if self.framing == "newline":
                i = self.buffer.find(b"\n")
                if i < 0:
                    if len(self.buffer) > self.maximum + 1:
                        raise FrameError("line exceeds limit")
                    break
                frame = bytes(self.buffer[:i])
                del self.buffer[:i+1]
                if frame.endswith(b"\r"):
                    frame = frame[:-1]
                if len(frame) > self.maximum:
                    raise FrameError("line exceeds limit")
                yield frame
            else:
                if self.expected is None:
                    i = self.buffer.find(b" ")
                    if i < 0:
                        if len(self.buffer) > 8 or not self.buffer.isdigit():
                            raise FrameError("invalid octet length")
                        break
                    prefix = bytes(self.buffer[:i])
                    if not re.fullmatch(rb"[1-9][0-9]{0,7}", prefix):
                        raise FrameError("invalid octet length")
                    self.expected = int(prefix)
                    if self.expected > self.maximum:
                        raise FrameError("frame exceeds limit")
                    del self.buffer[:i+1]
                if len(self.buffer) < self.expected:
                    break
                frame = bytes(self.buffer[:self.expected])
                del self.buffer[:self.expected]
                self.expected = None
                yield frame

    @property
    def incomplete(self):
        return bool(self.buffer) or self.expected is not None


@dataclass
class LiveCollector:
    collector_id: str
    kind: str
    address: str
    port: int | None = None
    framing: str | None = None
    relative_path: str | None = None
    state: str = "RUNNING"
    started_at: str = field(default_factory=_now)
    stop_event: threading.Event = field(default_factory=threading.Event, repr=False)
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    counters: Counter = field(default_factory=Counter, repr=False)
    last_error: str | None = None
    thread: threading.Thread | None = field(default=None, repr=False)
    listener: socket.socket | None = field(default=None, repr=False)
    clients: set = field(default_factory=set, repr=False)
    client_threads: set = field(default_factory=set, repr=False)
    offset: int | None = None
    tls_context: ssl.SSLContext | None = field(default=None, repr=False)

    def add(self, **values):
        with self.lock:
            self.counters.update(values)

    def fail(self, code):
        with self.lock:
            self.last_error = code

    def snapshot(self):
        with self.lock:
            c = {k: self.counters[k] for k in ("accepted", "rejected", "backpressure", "udp_dropped",
                                                "bytes_received", "connections_rejected", "incomplete_frames", "tls_handshake_failures")}
            return dict(collector_id=self.collector_id, kind=self.kind, address=self.address, port=self.port,
                        framing=self.framing, relative_path=self.relative_path, state=self.state,
                        started_at=self.started_at, last_error=self.last_error, offset=self.offset,
                        active_connections=len(self.clients), **c)


class CollectorManager:
    def __init__(self, queue: DurableQueue, file_root: Path):
        self.queue = queue
        self.store = queue.store
        self.root = file_root.resolve()
        self.items = {}
        self.lock = threading.RLock()
        self.limits = queue.engine.security_limits
        # The queue acceptance hook writes both receipt and file checkpoint atomically.
        with self.store._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS collector_receipts (
                    request_id TEXT PRIMARY KEY REFERENCES ingest_requests(request_id),
                    collector_id TEXT NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL,
                    byte_start INTEGER, byte_end INTEGER, created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_collector_receipt ON collector_receipts(collector_id,created_at);
                CREATE TABLE IF NOT EXISTS collector_checkpoints (
                    path TEXT PRIMARY KEY, identity TEXT NOT NULL, byte_offset INTEGER NOT NULL,
                    anchor TEXT NOT NULL, generation TEXT NOT NULL, updated_at TEXT NOT NULL
                );
            """)

    def info(self):
        with self.lock:
            return {"available": True, "file_root": str(self.root), "remote_bind_enabled":
                    os.getenv("ULPF_COLLECTOR_ALLOW_REMOTE") == "1",
                    "max_collectors": MAX_COLLECTORS, "collectors": [c.snapshot() for c in self.items.values()]}

    def _check_slot(self, name):
        if not IDENTIFIER.fullmatch(name):
            raise CollectorError("invalid collector ID")
        old = self.items.get(name)
        if old and (old.state == "RUNNING" or (old.thread and old.thread.is_alive()) or old.client_threads):
            raise CollectorError("collector is already active")
        if not old and len(self.items) >= MAX_COLLECTORS:
            raise CollectorError("collector limit reached; reuse a stopped ID")

    def _start(self, c, run):
        self.items[c.collector_id] = c
        def guarded():
            try:
                run(c)
            except Exception:
                if not c.stop_event.is_set():
                    c.fail("COLLECTOR_IO_OR_STORAGE_ERROR")
                    with c.lock:
                        c.state = "ERROR"
            finally:
                if c.listener:
                    c.listener.close()
                with c.lock:
                    if c.state == "RUNNING":
                        c.state = "STOPPED"
        c.thread = threading.Thread(target=guarded, name="collector-"+c.collector_id, daemon=True)
        c.thread.start()
        return c.snapshot()

    def start_network(self, name, kind, host, port, framing):
        if kind not in {"tcp", "udp", "tls"} or not 0 <= port <= 65535:
            raise CollectorError("invalid listener")
        try:
            addr = ipaddress.IPv4Address(host)
        except ValueError as exc:
            raise CollectorError("listener requires a literal IPv4 address") from exc
        if not addr.is_loopback and (os.getenv("ULPF_COLLECTOR_ALLOW_REMOTE") != "1" or addr.is_unspecified
                                     or addr.is_multicast or addr.is_reserved):
            raise CollectorError("non-loopback requires explicit server opt-in and a specific unicast bind address")
        if framing not in {"newline", "octet"}:
            raise CollectorError("invalid TCP framing")
        tls = None
        if kind=="tls":
            if framing!="octet": raise CollectorError("TLS requires octet-counted framing")
            cert,key,ca=(os.getenv(n) for n in ("ULPF_TLS_CERT","ULPF_TLS_KEY","ULPF_TLS_CA"))
            if not all((cert,key,ca)): raise CollectorError("TLS requires configured server certificate, key and client CA")
            try:
                tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version=ssl.TLSVersion.TLSv1_2
                tls.verify_mode=ssl.CERT_REQUIRED
                # No session tickets: each connection presents its client certificate,
                # and the server avoids post-handshake ticket writes to closing senders.
                tls.options |= ssl.OP_NO_TICKET
                tls.num_tickets=0
                tls.load_cert_chain(cert,key)
                tls.load_verify_locations(cafile=ca)
            except (OSError,ssl.SSLError,ValueError) as exc:
                raise CollectorError("invalid TLS configuration") from exc
        with self.lock:
            self._check_slot(name)
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind in {"tcp","tls"} else socket.SOCK_DGRAM)
            try:
                # No SO_REUSEADDR on Windows: avoid cross-process port hijacking.
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                elif kind in {"tcp","tls"}:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind((str(addr), port))
                listener.settimeout(.25)
                if kind in {"tcp","tls"}:
                    listener.listen(MAX_CLIENTS)
                c = LiveCollector(name, kind, str(addr), listener.getsockname()[1],
                                  framing if kind in {"tcp","tls"} else None, listener=listener,tls_context=tls)
                return self._start(c, self._tcp if kind in {"tcp","tls"} else self._udp)
            except OSError as exc:
                listener.close()
                raise CollectorError("unable to bind collector socket") from exc

    def _record(self, c, source, byte_start=None, byte_end=None, checkpoint=None):
        def write(conn, request_id, count):
            conn.execute("INSERT INTO collector_receipts VALUES (?,?,?,?,?,?,?)",
                         (request_id, c.collector_id, c.kind, source, byte_start, byte_end, _now()))
            if checkpoint:
                path, identity, old, new, anchor, generation = checkpoint
                row = conn.execute("UPDATE collector_checkpoints SET byte_offset=?,anchor=?,updated_at=? "
                                   "WHERE path=? AND identity=? AND byte_offset=? AND generation=?",
                                   (new, anchor, _now(), path, identity, old, generation))
                if row.rowcount != 1:
                    raise QueueConflict("file checkpoint changed; queue acceptance rolled back")
        return write

    def _accept(self, c, frames, peer, *, wait):
        payloads = []
        for frame in frames:
            try:
                payload = frame.decode("utf-8")
                self.limits.validate_payload(payload)
                payloads.append(payload)
            except (UnicodeError, SecurityError):
                c.add(rejected=1)
                c.fail("INVALID_FRAME")
        # Limit per-request size by queue capacity and byte/event budgets.
        while payloads:
            size = min(MAX_BATCH, self.queue.config.max_active_jobs, self.limits.max_batch_events, len(payloads))
            while size > 1 and sum(len(x.encode("utf-8")) for x in payloads[:size]) > self.limits.max_batch_bytes:
                size //= 2
            batch = payloads[:size]
            if len(batch[0].encode("utf-8")) > self.limits.max_batch_bytes:
                c.add(rejected=1); payloads = payloads[1:]; continue
            while True:
                if c.stop_event.is_set():
                    c.add(rejected=len(payloads))
                    return
                try:
                    self.queue.submit_batch(batch, on_accept=self._record(c, peer))
                    c.add(accepted=len(batch))
                    break
                except QueueCapacity:
                    c.add(backpressure=1)
                    if not wait:
                        c.add(udp_dropped=len(batch)); c.fail("QUEUE_CAPACITY")
                        break
                    c.stop_event.wait(.1)
                except (SecurityError, QueueConflict):
                    c.add(rejected=len(batch)); c.fail("QUEUE_REJECTED")
                    break
                except Exception:
                    if not wait:
                        c.add(udp_dropped=len(batch)); c.fail("QUEUE_STORAGE_ERROR")
                        break
                    # Do not claim acceptance when persistence fails.
                    c.add(rejected=len(payloads)); c.fail("QUEUE_STORAGE_ERROR")
                    return
            payloads = payloads[size:]

    def _tcp(self, c):
        while not c.stop_event.is_set():
            try:
                conn, peer = c.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if c.stop_event.is_set(): break
                raise
            with c.lock:
                if len(c.clients) >= MAX_CLIENTS:
                    c.add(connections_rejected=1)
                    conn.close()
                    continue
                c.clients.add(conn)
                thread = threading.Thread(target=self._tcp_client, args=(c, conn, peer[0]), daemon=True)
                c.client_threads.add(thread)
                thread.start()

    def _tcp_client(self, c, conn, peer):
        framer = TCPFramer(c.framing, min(self.limits.max_event_bytes, self.limits.max_batch_bytes))
        last = time.monotonic()
        try:
            if c.tls_context:
                try:
                    conn.settimeout(5)
                    with c.lock:
                        raw=conn
                        conn=c.tls_context.wrap_socket(raw,server_side=True,do_handshake_on_connect=False)
                        c.clients.discard(raw);c.clients.add(conn)
                    conn.do_handshake()
                    peer += "|cert_sha256:"+hashlib.sha256(conn.getpeercert(binary_form=True)).hexdigest()
                except (OSError,ssl.SSLError):
                    c.add(tls_handshake_failures=1);c.fail("TLS_HANDSHAKE_FAILED");return
            conn.settimeout(.25)
            while not c.stop_event.is_set():
                try:
                    data = conn.recv(16384)
                except socket.timeout:
                    if time.monotonic()-last > 15: break
                    continue
                if not data:
                    break
                last = time.monotonic()
                c.add(bytes_received=len(data))
                # Yield frames incrementally so valid preceding frames survive
                # a malformed frame later in the same TCP chunk.
                frames = []
                try:
                    for frame in framer.feed(data):
                        frames.append(frame)
                        if len(frames) >= MAX_BATCH:
                            self._accept(c, frames, peer, wait=True)
                            frames = []
                except FrameError:
                    if frames: self._accept(c, frames, peer, wait=True)
                    c.add(rejected=1); c.fail("INVALID_TCP_FRAMING")
                    return
                if frames:
                    self._accept(c, frames, peer, wait=True)
            if framer.incomplete:
                c.add(incomplete_frames=1); c.fail("INCOMPLETE_TCP_FRAME")
        except OSError:
            if not c.stop_event.is_set():
                c.fail("TCP_CONNECTION_ERROR")
                if framer.incomplete: c.add(incomplete_frames=1)
        finally:
            conn.close()
            with c.lock:
                c.clients.discard(conn)
                c.client_threads.discard(threading.current_thread())

    def _udp(self, c):
        while not c.stop_event.is_set():
            try:
                data, peer = c.listener.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if c.stop_event.is_set(): break
                raise
            c.add(bytes_received=len(data))
            self._accept(c, [data], peer[0], wait=False)

    def _path(self, relative):
        path = Path(relative)
        if path.is_absolute() or path.drive or not relative or any(p in {"..", "."} for p in path.parts):
            raise CollectorError("file must be relative to collector input directory")
        # Backslashes are separators on Windows; reject traversal consistently.
        if "\\" in relative or ":" in relative:
            raise CollectorError("use a relative path with forward slashes")
        candidate = self.root / path
        try:
            resolved = candidate.resolve(strict=True)
            if not resolved.is_relative_to(self.root) or resolved != candidate.absolute() or not resolved.is_file():
                raise CollectorError("file path must be a regular file inside collector root, no links")
        except OSError as exc:
            raise CollectorError("collector input file does not exist") from exc
        return resolved

    @staticmethod
    def _identity(st):
        if not stat.S_ISREG(st.st_mode) or not st.st_ino:
            raise CollectorError("file identity unavailable or not a regular file")
        return f"{st.st_dev}:{st.st_ino}"

    @staticmethod
    def _anchor(f, offset):
        f.seek(max(0,offset-256))
        return hashlib.sha256(f.read(min(offset,256))).hexdigest()

    def start_file(self, name, relative, *, reset=False):
        self.root.mkdir(parents=True, exist_ok=True)
        path = self._path(relative)
        key = path.relative_to(self.root).as_posix()
        with self.lock:
            self._check_slot(name)
            if any(c.kind=="file" and c.relative_path==key and c.state=="RUNNING" for c in self.items.values()):
                raise CollectorError("file already monitored")
            with path.open("rb") as f:
                info = os.fstat(f.fileno())
                identity = self._identity(info)
                with self.store._connect() as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    prev = conn.execute("SELECT * FROM collector_checkpoints WHERE path=?", (key,)).fetchone()
                    if prev and not reset:
                        if identity != prev["identity"] or info.st_size < prev["byte_offset"] or self._anchor(f,prev["byte_offset"]) != prev["anchor"]:
                            raise CollectorError("file rotated/truncated/changed; explicit checkpoint reset required")
                        offset = prev["byte_offset"]
                    else:
                        offset = 0
                        conn.execute("INSERT OR REPLACE INTO collector_checkpoints VALUES (?,?,?,?,?,?)",
                                     (key, identity, 0, self._anchor(f,0), uuid4().hex, _now()))
            c = LiveCollector(name,"file","local file",relative_path=key,offset=offset)
            return self._start(c,self._tail)

    def _tail(self, c):
        key = c.relative_path
        while not c.stop_event.is_set():
            with self.store._connect() as conn:
                prev = conn.execute("SELECT * FROM collector_checkpoints WHERE path=?", (key,)).fetchone()
            try:
                path = self._path(key)
                with path.open("rb") as f:
                    st = os.fstat(f.fileno())
                    offset = prev["byte_offset"]
                    if (self._identity(st)!=prev["identity"] or st.st_size<offset or
                            self._anchor(f,offset)!=prev["anchor"]):
                        raise CollectorError("file changed")
                    f.seek(offset)
                    lines = []
                    total = 0
                    maximum = min(self.limits.max_event_bytes, self.limits.max_batch_bytes, self.limits.max_file_bytes)
                    limit = min(MAX_BATCH,self.queue.config.max_active_jobs,self.limits.max_batch_events)
                    for _ in range(limit):
                        line = f.readline(maximum+3)
                        if not line: break
                        if not line.endswith(b"\n"):
                            if len(line)>maximum+1:
                                raise FrameError("oversized file line")
                            break
                        if len(line.rstrip(b"\r\n"))>maximum:
                            raise FrameError("oversized file line")
                        if total+len(line)>min(self.limits.max_file_bytes,self.limits.max_batch_bytes):
                            if not lines: raise FrameError("line exceeds chunk limit")
                            break
                        # Explicitly reject embedded alternate Unicode line separators
                        # to keep byte offsets and logical records identical.
                        decoded = line.decode("utf-8")
                        if len(decoded.splitlines()) != 1:
                            raise FrameError("unsupported file line separators")
                        total += len(line); lines.append(line)
                    end = offset + total
                    anchor = self._anchor(f,end)
                    f.seek(offset)
                    if (f.read(total)!=b"".join(lines) or self._anchor(f,offset)!=prev["anchor"] or
                            self._identity(os.stat(path))!=prev["identity"]):
                        raise CollectorError("file changed")
                if not lines:
                    c.stop_event.wait(.15); continue
                chunk = b"".join(lines)
                cp = (key,prev["identity"],offset,end,anchor,prev["generation"])
                if not chunk.strip():
                    # Whitespace-only lines are not events; advance explicitly without
                    # manufacturing events. Nonblank batches retain original chunk bytes.
                    with self.store._connect() as conn:
                        n=conn.execute("UPDATE collector_checkpoints SET byte_offset=?,anchor=?,updated_at=? "
                                       "WHERE path=? AND identity=? AND byte_offset=? AND generation=?",
                                       (end,anchor,_now(),key,prev["identity"],offset,prev["generation"])).rowcount
                        if n!=1: raise QueueConflict("checkpoint changed")
                else:
                    receipt = self.queue.submit_file(chunk,on_accept=self._record(c,key,offset,end,cp))
                    c.add(accepted=receipt["event_count"],bytes_received=len(chunk))
                with c.lock: c.offset=end
            except QueueCapacity:
                c.add(backpressure=1); c.stop_event.wait(.15)
            except (CollectorError, FrameError, UnicodeError, SecurityError, OSError, QueueConflict):
                c.fail("FILE_CHANGED_OR_INVALID; CHECKPOINT_NOT_ADVANCED")
                with c.lock: c.state="ERROR"
                return

    def stop(self, name):
        with self.lock:
            c = self.items.get(name)
            if c is None:
                raise KeyError(name)
            c.stop_event.set()
            if c.listener: c.listener.close()
            with c.lock:
                clients = list(c.clients)
            for conn in clients:
                try: conn.shutdown(socket.SHUT_RDWR)
                except OSError: pass
            if c.thread: c.thread.join(3)
            with c.lock: threads=list(c.client_threads)
            deadline=time.monotonic()+3
            for t in threads: t.join(max(0,deadline-time.monotonic()))
            with c.lock:
                if c.thread and c.thread.is_alive() or c.client_threads:
                    c.state="STOPPING"
                elif c.state!="ERROR":
                    c.state="STOPPED"
            return c.snapshot()

    def stop_all(self):
        with self.lock: ids=list(self.items)
        for name in ids: self.stop(name)

    def receipts(self, name, limit):
        with self.store._connect() as conn:
            return [dict(r) for r in conn.execute("""SELECT c.*,i.event_count,i.file_id
                FROM collector_receipts c JOIN ingest_requests i USING(request_id)
                WHERE c.collector_id=? ORDER BY c.created_at DESC,c.request_id DESC LIMIT ?""",(name,limit))]
