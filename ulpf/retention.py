"""Non-destructive retention review with administrative holds and signed exports."""
from datetime import datetime, timedelta, timezone
from .forensics import mac, canonical, now

class RetentionManager:
    def __init__(self, store, ledger):
        self.store,self.ledger=store,ledger
        with store._connect() as c:
            c.executescript("""
              CREATE TABLE IF NOT EXISTS retention_policy(id INTEGER PRIMARY KEY CHECK(id=1), days INTEGER NOT NULL CHECK(days BETWEEN 1 AND 3650));
              INSERT OR IGNORE INTO retention_policy VALUES(1,90);
              CREATE TABLE IF NOT EXISTS retention_holds (
                kind TEXT NOT NULL, record_id TEXT NOT NULL, reason TEXT NOT NULL,
                created_at TEXT NOT NULL, released_at TEXT, PRIMARY KEY(kind,record_id));
            """)
    def policy(self, days=None):
        with self.store._connect() as c:
            if days is not None:
                if not 1<=days<=3650: raise ValueError("invalid retention days")
                c.execute("UPDATE retention_policy SET days=? WHERE id=1",(days,))
                self._audit(c,"RETENTION_POLICY","policy",{"days":days})
            return {"days":c.execute("SELECT days FROM retention_policy WHERE id=1").fetchone()[0],"automatic_deletion":False}
    def _audit(self,c,action,object_id,details):
        import json
        from .rbac import request_actor
        c.execute("INSERT INTO audit_log(actor,action,object_type,object_id,details_json,created_at) VALUES(?,?,?,?,?,?)",
                  (request_actor.get() or "operator",action,"retention",object_id,json.dumps(details,sort_keys=True),now()))
    def hold(self,kind,record_id,reason=None,release=False):
        if kind not in {"raw","file"}: raise ValueError("invalid hold type")
        table,col=("raw_events","raw_event_id") if kind=="raw" else ("raw_files","file_id")
        with self.store._connect() as c:
            c.execute("BEGIN IMMEDIATE")
            if not c.execute(f"SELECT 1 FROM {table} WHERE {col}=?",(record_id,)).fetchone(): raise ValueError("evidence not found")
            if release:
                if not c.execute("UPDATE retention_holds SET released_at=? WHERE kind=? AND record_id=? AND released_at IS NULL",(now(),kind,record_id)).rowcount:
                    raise ValueError("active hold not found")
            else:
                if not reason or not reason.strip() or len(reason)>200: raise ValueError("hold reason required")
                c.execute("INSERT INTO retention_holds VALUES(?,?,?,?,NULL) ON CONFLICT(kind,record_id) DO UPDATE SET reason=excluded.reason,created_at=excluded.created_at,released_at=NULL",(kind,record_id,reason,now()))
            self._audit(c,"RETENTION_RELEASE" if release else "RETENTION_HOLD",record_id,{"kind":kind})
        return {"kind":kind,"record_id":record_id,"active":not release}
    def _select(self,c,limit):
        days=c.execute("SELECT days FROM retention_policy WHERE id=1").fetchone()[0]
        cutoff=(datetime.now(timezone.utc)-timedelta(days=days)).isoformat().replace("+00:00","Z")
        where="""r.status IN ('STORED','QUARANTINED') AND r.created_at<=?
                 AND NOT EXISTS(SELECT 1 FROM file_event_frames f WHERE f.raw_event_id=r.raw_event_id)
                 AND NOT EXISTS(SELECT 1 FROM retention_holds h WHERE h.kind='raw' AND h.record_id=r.raw_event_id AND h.released_at IS NULL)"""
        count=c.execute("SELECT COUNT(*) FROM raw_events r WHERE "+where,(cutoff,)).fetchone()[0]
        ids=[r[0] for r in c.execute("SELECT raw_event_id FROM raw_events r WHERE "+where+" ORDER BY created_at,raw_event_id LIMIT ?",(cutoff,limit))]
        holds=c.execute("SELECT COUNT(*) FROM retention_holds WHERE released_at IS NULL").fetchone()[0]
        hold_records=[dict(r) for r in c.execute("SELECT kind,record_id,reason,created_at FROM retention_holds WHERE released_at IS NULL ORDER BY created_at DESC LIMIT 100")]
        return {"days":days,"cutoff":cutoff,"eligible_count":count,"active_holds":holds,"hold_records":hold_records,"eligible_raw_ids":ids,"automatic_deletion":False,"scope":"standalone terminal raw events; uploaded file evidence excluded"}
    def review(self,limit=100):
        with self.store._connect() as c:
            c.execute("BEGIN")
            return self._select(c,limit)
    def archive(self,limit=20):
        # Reservation serializes policy/hold changes with selection and snapshot.
        with self.store._connect() as c:
            c.execute("BEGIN IMMEDIATE")
            if self.ledger.verify()["status"]!="PASS": raise ValueError("complete ledger verification required")
            review=self._select(c,limit);records=[]
            for raw_id in review["eligible_raw_ids"]:
                record={}
                for name in ("raw_events","normalized_events","quarantine"):
                    row=c.execute(f"SELECT * FROM {name} WHERE raw_event_id=?",(raw_id,)).fetchone()
                    record[name]=dict(row) if row else None
                record["seals"]=[dict(r) for r in c.execute("SELECT * FROM forensic_seals WHERE (kind IN ('raw','quarantine') AND record_id=?) OR (kind='normalized' AND record_id IN (SELECT event_id FROM normalized_events WHERE raw_event_id=?))",(raw_id,raw_id))]
                records.append(record)
                if len(canonical(records))>8*1024*1024: raise ValueError("archive exceeds 8 MiB; lower the limit")
            body={"version":1,"created_at":now(),"review":review,"records":records,"key_id":self.ledger.key_id}
            return {"archive":body,"signature":mac(self.ledger.key,"ULPF_RETENTION_ARCHIVE_V1",body)}
