from __future__ import annotations

import os
import base64
import binascii
import hmac
import time
import threading
from urllib.parse import urlsplit
from starlette.concurrency import run_in_threadpool
from .rbac import request_actor, authorize
from dataclasses import dataclass
from pathlib import Path

from starlette.responses import JSONResponse

from .errors import ContractError, SecurityError, InvalidPayloadError


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise SecurityError(f"{name} must be an integer") from exc
    if value <= 0:
        raise SecurityError(f"{name} must be positive")
    return value


@dataclass(frozen=True)
class SecurityLimits:
    max_event_bytes: int = 64 * 1024
    max_file_bytes: int = 5 * 1024 * 1024
    max_batch_events: int = 10_000
    max_batch_bytes: int = 5 * 1024 * 1024
    max_plugin_file_bytes: int = 256 * 1024

    @classmethod
    def from_env(cls) -> "SecurityLimits":
        return cls(
            max_event_bytes=_env_int("ULPF_MAX_EVENT_BYTES", cls.max_event_bytes),
            max_file_bytes=_env_int("ULPF_MAX_FILE_BYTES", cls.max_file_bytes),
            max_batch_events=_env_int("ULPF_MAX_BATCH_EVENTS", cls.max_batch_events),
            max_batch_bytes=_env_int("ULPF_MAX_BATCH_BYTES", cls.max_batch_bytes),
            max_plugin_file_bytes=_env_int("ULPF_MAX_PLUGIN_FILE_BYTES", cls.max_plugin_file_bytes),
        )

    def validate_payload(self, payload: str) -> int:
        if not payload.strip():
            raise InvalidPayloadError("event must contain non-whitespace text")
        try:
            size = len(payload.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise InvalidPayloadError("event must be valid UTF-8 text") from exc
        if size > self.max_event_bytes:
            raise SecurityError(f"event exceeds {self.max_event_bytes} byte limit")
        return size

    def validate_batch(self, payloads: list[str]) -> int:
        if len(payloads) > self.max_batch_events:
            raise SecurityError(f"batch exceeds {self.max_batch_events} event limit")
        total = 0
        for payload in payloads:
            total += self.validate_payload(payload)
            if total > self.max_batch_bytes:
                raise SecurityError(f"batch exceeds {self.max_batch_bytes} byte limit")
        return total

    def validate_file_bytes(self, body: bytes) -> None:
        if len(body) > self.max_file_bytes:
            raise SecurityError(f"file body exceeds {self.max_file_bytes} byte limit")


def safe_plugin_child(root: Path, relative: str, *, max_bytes: int) -> Path:
    """Resolve a plugin-declared path without allowing traversal or symlink escape."""
    if not relative or Path(relative).is_absolute():
        raise ContractError("plugin file path must be relative")
    candidate = root / relative
    try:
        resolved_root = root.resolve(strict=True)
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise ContractError(f"missing plugin file: {relative}") from exc
    if resolved_root != resolved and resolved_root not in resolved.parents:
        raise ContractError(f"plugin file escapes plugin directory: {relative}")
    if candidate.is_symlink():
        raise ContractError(f"plugin files may not be symlinks: {relative}")
    if resolved.stat().st_size > max_bytes:
        raise ContractError(f"plugin file too large: {relative}")
    return resolved


class RequestGuard:
    """Single-operator prototype guard and bounded request-body buffering.

    Use HTTPS when password protection is enabled outside localhost.
    """
    def __init__(self, app, *, limits: SecurityLimits, username: str, password: str | None, require_auth: bool, directory=None, audit=None):
        self.app = app
        self.limits = limits
        self.username = username
        self.password = password
        self.require_auth = require_auth
        self.directory = directory
        self.audit = audit
        self.failures = {}
        self.lock = threading.Lock()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope["path"]
        headers = dict(scope.get("headers", []))
        if path == "/health":
            return await self.app(scope, receive, send)
        actor, role, mode = self.username, "admin", "legacy-local"
        if self.directory or self.password:
            allowed = False
            try:
                scheme, encoded = headers.get(b"authorization", b"").split(b" ", 1)
                credentials = base64.b64decode(encoded, validate=True) if scheme.lower() == b"basic" and len(encoded)<=2048 else b""
                if self.directory:
                    username, password = credentials.decode("utf-8").split(":",1)
                    peer = (scope.get("client") or ("unknown",0))[0]
                    now = time.monotonic()
                    with self.lock:
                        self.failures = {k:v for k,v in self.failures.items() if now-v[0]<60}
                        blocked = self.failures.get(peer,(0,0))[1]>=8
                    if blocked:
                        return await JSONResponse({"detail":"Authentication rate limit"},status_code=429,headers={"Retry-After":"60"})(scope,receive,send)
                    found = await run_in_threadpool(self.directory.authenticate, username, password)
                    if found:
                        actor,role,mode=username,found,"rbac";allowed=True
                        with self.lock: self.failures.pop(peer,None)
                    else:
                        with self.lock:
                            if peer not in self.failures and len(self.failures)>=1024: self.failures.pop(next(iter(self.failures)))
                            first,count=self.failures.get(peer,(now,0));self.failures[peer]=(first,count+1)
                else:
                    allowed = hmac.compare_digest(credentials, f"{self.username}:{self.password}".encode())
                    mode="legacy-password"
            except (ValueError, binascii.Error, UnicodeError):
                allowed=False
            if not allowed:
                return await JSONResponse({"detail":"Operator authentication required"},status_code=401,headers={"WWW-Authenticate":'Basic realm="ULPF", charset="UTF-8"'})(scope,receive,send)
        elif self.require_auth:
            return await JSONResponse({"detail":"Set ULPF_OPERATOR_PASSWORD before hosted use"},status_code=503)(scope,receive,send)
        scope.setdefault("state",{})["principal"]={"actor":actor,"role":role,"mode":mode}
        token=request_actor.set(actor if mode=="rbac" else None)
        try:
            if not authorize(role,scope["method"],path):
                if self.audit:
                    await run_in_threadpool(self.audit,actor=actor,action="ACCESS_DENIED",object_type="api",object_id="restricted",details={"method":scope["method"],"role":role})
                return await JSONResponse({"detail":"Role not permitted"},status_code=403)(scope,receive,send)
            # Record authenticated state-changing access before dispatch; no bodies or credentials.
            tracked=mode=="rbac" and scope["method"] in {"POST","PATCH","PUT","DELETE"} and bool(self.audit)
            if tracked:
                await run_in_threadpool(self.audit,actor=actor,action="API_REQUEST",object_type="api",object_id="mutation",details={"method":scope["method"],"role":role})
            async def audited_send(message):
                if tracked and message["type"]=="http.response.start":
                    route=getattr(scope.get("route"),"path","unknown")
                    await run_in_threadpool(self.audit,actor=actor,action="API_RESULT",object_type="api",object_id=route,details={"status":message["status"],"method":scope["method"]})
                await send(message)
            return await self._dispatch(scope,receive,audited_send)
        finally:
            request_actor.reset(token)

    async def _dispatch(self,scope,receive,send):
        path=scope["path"]
        headers=dict(scope.get("headers",[]))
        if scope["method"] not in {"POST", "PATCH", "PUT", "DELETE"}:
            return await self.app(scope, receive, send)
        origin=headers.get(b"origin")
        if origin:
            try:
                parsed=urlsplit(origin.decode("ascii"))
                same_origin=parsed.scheme in {"http","https"} and parsed.netloc.lower()==headers.get(b"host",b"").decode("ascii").lower() and not parsed.path and not parsed.query and not parsed.fragment
            except (ValueError,UnicodeError): same_origin=False
        else: same_origin=True
        if headers.get(b"sec-fetch-site") == b"cross-site" or not same_origin:
            return await JSONResponse({"detail": "Cross-site writes are not permitted"}, status_code=403)(scope, receive, send)
        # JSON escaping can expand UTF-8 bytes up to sixfold; bound wire size
        # before FastAPI constructs the parsed request.
        limit = self.limits.max_file_bytes if path in {"/api/v1/ingest/file", "/api/v2/queue/file"} else 6 * self.limits.max_batch_bytes + 1024 * 1024
        try:
            declared = int(headers.get(b"content-length", b"0"))
        except ValueError:
            return await JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)(scope, receive, send)
        if declared > limit:
            return await JSONResponse({"detail": "Request body too large"}, status_code=413)(scope, receive, send)
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > limit:
                return await JSONResponse({"detail": "Request body too large"}, status_code=413)(scope, receive, send)
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        delivered = False
        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()
        await self.app(scope, replay, send)
