"""Keyed append-only evidence seals and externally retainable checkpoints.

The key is stored outside SQLite. This detects database-only modification,
not a compromise of the application account/key or rollback past an anchor
that the operator has not retained independently.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from datetime import datetime, timezone
import re

GENESIS="0"*64

# Mutable lifecycle state is excluded; immutable receipt, source attribution,
# file offsets, canonical event and audit contents are sealed.
TABLES={
 "raw":("raw_events","raw_event_id",("raw_event_id","payload","sha256","byte_length","created_at")),
 "file":("raw_files","file_id",("file_id","content","sha256","byte_length","split_lines","created_at")),
 "frame":("file_event_frames","raw_event_id",("raw_event_id","file_id","ordinal","start_byte","end_byte","frame_end_byte")),
 "normalized":("normalized_events","event_id",("event_id","raw_event_id","plugin_id","detection_json","parsed_json","normalized_json","created_at")),
 "quarantine":("quarantine","raw_event_id",("raw_event_id","reason","details","created_at")),
 "audit":("audit_log","id",("id","actor","action","object_type","object_id","details_json","created_at")),
 "collector":("collector_receipts","request_id",("request_id","collector_id","kind","source","byte_start","byte_end","created_at")),
 "queue":("ingest_requests","request_id",("request_id","idempotency_key","request_sha256","source","file_id","event_count","created_at")),
}


def key_path(db):
    return Path(os.environ.get("ULPF_FORENSIC_KEY_FILE",str(db)+".forensic.key")).expanduser().resolve()


def read_key(path):
    if not path.exists(): return None
    key=path.read_bytes()
    if len(key)!=32: raise ValueError("invalid forensic key file")
    return key


def load_store_key(store):
    # Existing independently opened stores must register the same SQL functions.
    store._seal_key=read_key(key_path(store.path))


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00","Z")


def canonical(value):
    return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")


def mac(key, domain, *values):
    # Typed binary values are represented by byte length + SHA256, not decoded.
    normal=[{"blob_sha256":hashlib.sha256(v).hexdigest(),"bytes":len(v)} if isinstance(v,bytes) else v for v in values]
    return hmac.new(key,canonical([domain,*normal]),hashlib.sha256).hexdigest()


def equal(a,b):
    return isinstance(a,str) and isinstance(b,str) and hmac.compare_digest(a,b)

def bind_functions(conn,key):
    if key:
        conn.create_function("ulpf_row_mac",-1,lambda *x:mac(key,"ULPF_ROW_V1",*x),deterministic=True)
        conn.create_function("ulpf_chain_mac",-1,lambda *x:mac(key,"ULPF_CHAIN_V1",*x),deterministic=True)


class ForensicLedger:
    def __init__(self,store):
        self.store=store
        path=key_path(store.path)
        with store._connect() as conn:
            existing=conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='forensic_meta'").fetchone()
        key=read_key(path)
        if key is not None and not existing:
            raise ValueError("forensic database metadata missing for existing key; restore matching backup")
        if existing and key is None:
            raise ValueError("forensic key missing; restore the original key before opening this database")
        if key is None:
            path.parent.mkdir(parents=True,exist_ok=True)
            try:
                fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                with os.fdopen(fd,"wb") as f:
                    f.write(os.urandom(32));f.flush();os.fsync(f.fileno())
            except FileExistsError:
                pass
            key=read_key(path)
        self.key=store._seal_key=key
        store.forensic_ledger=self
        self.key_id=hashlib.sha256(key).hexdigest()[:24]
        with store._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("CREATE TABLE IF NOT EXISTS forensic_meta (id INTEGER PRIMARY KEY CHECK(id=1), key_id TEXT NOT NULL)")
            meta=conn.execute("SELECT key_id FROM forensic_meta WHERE id=1").fetchone()
            if meta and meta["key_id"]!=self.key_id: raise ValueError("forensic key does not match database")
            conn.execute("""CREATE TABLE IF NOT EXISTS forensic_seals (
                seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, record_id TEXT NOT NULL,
                origin TEXT NOT NULL, row_mac TEXT NOT NULL, prev_mac TEXT NOT NULL,
                chain_mac TEXT NOT NULL, UNIQUE(kind,record_id))""")
            if meta is None:
                conn.execute("INSERT INTO forensic_meta VALUES (1,?)",(self.key_id,))
                # Seal pre-existing records as a baseline, not proof of their historical authenticity.
                for kind,(table,pkey,cols) in TABLES.items():
                    for row in conn.execute(f"SELECT {','.join(cols)} FROM {table} ORDER BY {pkey}"):
                        self._append(conn,kind,str(row[pkey]),"MIGRATED",mac(key,"ULPF_ROW_V1",kind,*[row[x] for x in cols]))
            for kind,(table,pkey,cols) in TABLES.items():
                # No update/delete trigger: a database-only attacker may tamper;
                # verification then detects it. Inserts must atomically seal.
                args=",".join("NEW."+x for x in cols)
                conn.execute(f"""CREATE TRIGGER IF NOT EXISTS forensic_capture_{kind} AFTER INSERT ON {table}
                 BEGIN
                   INSERT INTO forensic_seals(seq,kind,record_id,origin,row_mac,prev_mac,chain_mac)
                   SELECT n,'{kind}',CAST(NEW.{pkey} AS TEXT),'CAPTURED',rowmac,prev,
                          ulpf_chain_mac(n,'{kind}',CAST(NEW.{pkey} AS TEXT),'CAPTURED',rowmac,prev)
                   FROM (SELECT COALESCE((SELECT MAX(seq) FROM forensic_seals),0)+1 AS n,
                          COALESCE((SELECT chain_mac FROM forensic_seals ORDER BY seq DESC LIMIT 1),'{GENESIS}') AS prev,
                          ulpf_row_mac('{kind}',{args}) AS rowmac);
                 END""")

    def _append(self,conn,kind,record_id,origin,row_mac):
        head=conn.execute("SELECT seq,chain_mac FROM forensic_seals ORDER BY seq DESC LIMIT 1").fetchone()
        seq=(head["seq"]+1) if head else 1;prev=head["chain_mac"] if head else GENESIS
        conn.execute("INSERT INTO forensic_seals VALUES (?,?,?,?,?,?,?)",(seq,kind,record_id,origin,row_mac,prev,
                     mac(self.key,"ULPF_CHAIN_V1",seq,kind,record_id,origin,row_mac,prev)))

    def verify(self,limit=50000, *, anchor=None):
        if not 1<=limit<=50000: raise ValueError("invalid forensic scan bound")
        with self.store._connect() as conn:
            conn.execute("BEGIN")
            errors=[];count=0;total_errors=0;prev=GENESIS;expected=1
            def error(kind,record,reason):
                nonlocal total_errors
                total_errors+=1
                if len(errors)<30: errors.append({"kind":kind,"record_id":record,"reason":reason})
            meta=conn.execute("SELECT key_id FROM forensic_meta WHERE id=1").fetchone()
            if not meta or meta["key_id"]!=self.key_id: error("metadata","*","key identity mismatch")
            for kind in TABLES:
                if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name=?",("forensic_capture_"+kind,)).fetchone():
                    error(kind,"*","capture trigger missing")
            inconsistent=conn.execute("""SELECT COUNT(*) FROM raw_events r
              LEFT JOIN normalized_events n ON n.raw_event_id=r.raw_event_id
              LEFT JOIN quarantine q ON q.raw_event_id=r.raw_event_id
              WHERE (r.status='STORED' AND (n.event_id IS NULL OR q.id IS NOT NULL))
              OR (r.status='QUARANTINED' AND (q.id IS NULL OR n.event_id IS NOT NULL))
              OR (r.status NOT IN ('STORED','QUARANTINED') AND (n.event_id IS NOT NULL OR q.id IS NOT NULL))""").fetchone()[0]
            if inconsistent:error("raw","*","terminal state inconsistent: "+str(inconsistent))
            total=conn.execute("SELECT COUNT(*) FROM forensic_seals").fetchone()[0]
            for row in conn.execute("SELECT * FROM forensic_seals ORDER BY seq LIMIT ?",(limit,)):
                kind,record=row["kind"],row["record_id"]
                if row["seq"]!=expected or row["prev_mac"]!=prev:
                    error(kind,record,"chain sequence/previous mismatch")
                calculated=mac(self.key,"ULPF_CHAIN_V1",row["seq"],kind,record,row["origin"],row["row_mac"],row["prev_mac"])
                if not equal(calculated,row["chain_mac"]):
                    error(kind,record,"chain MAC mismatch")
                if kind not in TABLES:
                    error(kind,record,"unknown seal type")
                else:
                    table,pkey,cols=TABLES[kind]
                    source=conn.execute(f"SELECT {','.join(cols)} FROM {table} WHERE {pkey}=?",(record,)).fetchone()
                    if source is None:
                        error(kind,record,"sealed record missing")
                    elif not equal(mac(self.key,"ULPF_ROW_V1",kind,*[source[x] for x in cols]),row["row_mac"]):
                        error(kind,record,"record MAC mismatch")
                prev=row["chain_mac"];expected=row["seq"]+1;count+=1
            for kind,(table,pkey,cols) in TABLES.items():
                missing=conn.execute(f"""SELECT COUNT(*) FROM {table} r
                   LEFT JOIN forensic_seals s ON s.kind=? AND s.record_id=CAST(r.{pkey} AS TEXT)
                   WHERE s.seq IS NULL""",(kind,)).fetchone()[0]
                if missing:error(kind,"*","unsealed records: "+str(missing))
            if anchor is not None:
                payload=anchor.get("checkpoint",{})
                if (not isinstance(payload,dict) or set(payload)!={"version","key_id","seq","head","created_at"} or
                    payload.get("version")!=1 or payload.get("key_id")!=self.key_id or
                    type(payload.get("seq")) is not int or not 0<=payload["seq"]<=9223372036854775807 or
                    not isinstance(anchor.get("signature"),str) or not hmac.compare_digest(
                        mac(self.key,"ULPF_CHECKPOINT_V1",payload),anchor["signature"])):
                    error("checkpoint","*","invalid checkpoint signature or key")
                else:
                    seq=payload["seq"]
                    head=conn.execute("SELECT chain_mac FROM forensic_seals WHERE seq=?",(seq,)).fetchone()
                    actual=GENESIS if seq==0 else (head["chain_mac"] if head else None)
                    if actual!=payload["head"]:error("checkpoint",str(seq),"missing or changed anchored prefix")
            result={"status":"FAIL" if total_errors else ("PARTIAL" if total>count else "PASS"),
                    "scanned":count,"total_seals":total,"mismatch_count":total_errors,"mismatches":errors,
                    "key_id":self.key_id,"anchored":anchor is not None}
        return result

    def verify_receipts(self,conn,raw_id,event_id):
        targets=[("raw",raw_id),("normalized",event_id)]
        frame=conn.execute("SELECT file_id FROM file_event_frames WHERE raw_event_id=?",(raw_id,)).fetchone()
        if frame: targets.extend([("frame",raw_id),("file",frame["file_id"])])
        results=[]
        for kind,record in targets:
            table,pkey,cols=TABLES[kind]
            row=conn.execute(f"SELECT {','.join(cols)} FROM {table} WHERE {pkey}=?",(record,)).fetchone()
            seal=conn.execute("SELECT * FROM forensic_seals WHERE kind=? AND record_id=?",(kind,record)).fetchone()
            ok=bool(row and seal and equal(mac(self.key,"ULPF_ROW_V1",kind,*[row[x] for x in cols]),seal["row_mac"]) and equal(mac(self.key,"ULPF_CHAIN_V1",seal["seq"],kind,record,seal["origin"],seal["row_mac"],seal["prev_mac"]),seal["chain_mac"]))
            results.append({"kind":kind,"status":"PASS" if ok else "FAIL","origin":seal["origin"] if seal else None})
        return {"status":"PASS" if all(r["status"]=="PASS" for r in results) else "FAIL","receipts":results,"scope":"selected receipts only; verify complete chain separately"}

    def checkpoint(self):
        # A full bounded verification is required before issuing an anchor.
        with self.store._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            result=self.verify()
            if result["status"]!="PASS":raise ValueError("ledger must pass complete verification before checkpoint")
            row=conn.execute("SELECT seq,chain_mac FROM forensic_seals ORDER BY seq DESC LIMIT 1").fetchone()
            body={"version":1,"key_id":self.key_id,"seq":row["seq"] if row else 0,
                  "head":row["chain_mac"] if row else GENESIS,"created_at":now()}
        return {"checkpoint":body,"signature":mac(self.key,"ULPF_CHECKPOINT_V1",body)}

    def seal_status(self):
        with self.store._connect() as conn:
            grouped=[dict(row) for row in conn.execute("SELECT kind,origin,COUNT(*) count FROM forensic_seals GROUP BY kind,origin")]
        return {"available":True,"key_id":self.key_id,"algorithm":"HMAC-SHA256 chained immutable receipts",
                "groups":grouped,"scope":"database-only tamper evidence; retain signed anchors separately"}
