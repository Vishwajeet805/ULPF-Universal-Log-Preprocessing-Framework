"""Offline user directory and explicit, deny-by-default non-admin permissions."""
from contextvars import ContextVar
import hashlib, hmac, json, re, secrets
from pathlib import Path

request_actor = ContextVar("ulpf_request_actor", default=None)
ROLES = {"admin", "analyst", "auditor", "ingestor"}
ROUNDS = 600_000
NAME = re.compile(r"[A-Za-z0-9_.-]{1,48}\Z")
HEX = re.compile(r"[0-9a-f]+\Z")

def password_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), ROUNDS).hex()

def user_record(role, password):
    if role not in ROLES or not 12 <= len(password) <= 256:
        raise ValueError("choose a supported role and password of 12–256 characters")
    salt = secrets.token_hex(16)
    return {"role": role, "salt": salt, "hash": password_hash(password, salt), "iterations": ROUNDS}

class PasswordDirectory:
    def __init__(self, path):
        p = Path(path)
        if p.stat().st_size > 100_000: raise ValueError("RBAC file too large")
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("users"), dict):
            raise ValueError("invalid RBAC directory")
        self.users = data["users"]
        if not 1 <= len(self.users) <= 100: raise ValueError("invalid RBAC user count")
        for name, rec in self.users.items():
            if not NAME.fullmatch(name) or not isinstance(rec, dict) or rec.get("role") not in ROLES or rec.get("iterations") != ROUNDS:
                raise ValueError("invalid RBAC record")
            for field, size in (("salt",32),("hash",64)):
                val = rec.get(field)
                if not isinstance(val,str) or len(val)!=size or not HEX.fullmatch(val):
                    raise ValueError("invalid RBAC password hash")
        if not any(r["role"]=="admin" for r in self.users.values()): raise ValueError("RBAC requires an admin")
        self.dummy = secrets.token_hex(16)
    def authenticate(self, username, password):
        if len(password)>256 or len(username)>48: return None
        rec = self.users.get(username)
        digest = password_hash(password, rec["salt"] if rec else self.dummy)
        if rec and hmac.compare_digest(digest,rec["hash"]): return rec["role"]
        return None

def authorize(role, method, path):
    if role=="admin": return True
    if path in {"/health","/api/v3/security/session"} and method=="GET": return True
    if method=="GET" and (path=="/" or path.startswith("/static/")): return role in {"analyst","auditor"}
    ingest={"/api/v1/ingest/paste","/api/v1/ingest/batch","/api/v1/ingest/file","/api/v2/queue/batch","/api/v2/queue/file"}
    if method=="POST" and path in ingest: return role in {"analyst","ingestor"}
    if role=="ingestor": return False
    if role=="auditor" and method=="POST" and path=="/api/v3/forensics/checkpoint/verify": return True
    if method!="GET": return False
    roots=("/api/v1/overview","/api/v1/plugins","/api/v1/evidence","/api/v1/events","/api/v1/raw","/api/v1/quarantine","/api/v1/export","/api/v1/demo/datasets","/api/v2/queue","/api/v2/collectors","/api/v2/siem/status","/api/v2/interoperability","/api/v2/events","/api/v2/export")
    if role=="auditor":
        roots+=("/api/v1/audit","/api/v3/forensics","/api/v3/retention")
    return any(path==root or path.startswith(root+"/") for root in roots)
