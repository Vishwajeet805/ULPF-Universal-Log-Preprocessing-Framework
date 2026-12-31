"""Phase 7 held-out synthetic semantics and sealed load benchmark.

No production data, network service or preexisting database is used.
"""
from __future__ import annotations
import argparse, hashlib, json, os, platform, sqlite3, statistics, sys, tempfile, time
from collections import Counter
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from ulpf.pipeline import CoreEngine
from ulpf.registry import PluginRegistry
from ulpf.storage import SQLiteStore
from ulpf.queue import DurableQueue
from ulpf.collectors import CollectorManager
from ulpf.siem import SiemExport
from ulpf.forensics import ForensicLedger

PLUGINS=("fortigate","cisco_asa","palo_alto","cef","syslog","aws_vpc","leef","syslog3164","suricata_eve")
BASE=(ROOT/"datasets/v2_phase3_network_decisions.log").read_text(encoding="utf-8").splitlines()


def isolated(root):
    """Same table initialization/sealing as persistent API; no user database/key."""
    if os.getenv("ULPF_FORENSIC_KEY_FILE"):
        raise ValueError("unset ULPF_FORENSIC_KEY_FILE for isolated validation")
    store=SQLiteStore(root/"final-validation.db")
    registry=PluginRegistry(ROOT/"plugins")
    engine=CoreEngine(store,registry)
    queue=DurableQueue(store,engine)
    CollectorManager(queue,root/"collector-inputs")
    SiemExport(store,root/"outbox")
    ledger=ForensicLedger(store)
    return engine,store,ledger


def holdout_cases():
    # Fixed new address variations, expected semantic action and adapter assigned
    # from the source format, not from parser output. No tuning of parsers here.
    for i in range(1,6):
        for j, template in enumerate(BASE):
            action="ALLOW" if j%2==0 else "DENY"
            src,dst=f"192.0.2.{30+i}",f"198.51.100.{70+i}"
            if j==11: # IPv6 AWS REJECT record
                src,dst=f"2001:db8:1::{i}",f"2001:db8:2::{i}"
                payload=template.replace("2001:db8::1",src).replace("2001:db8::2",dst)
            else:
                payload=template
                for field in ("10.0.0.5","10.0.0.25","192.0.2.10"):payload=payload.replace(field,src)
                for field in ("8.8.8.8","203.0.113.80","198.51.100.20"):payload=payload.replace(field,dst)
            yield payload,PLUGINS[j//2],action,src,dst
    for i in range(10):
        yield f"unregistered-device-{i} experimental_matrix source_addr=192.0.2.{i+1} destination_addr=198.51.100.{i+1} event_decision=ALLOW",None,None,None,None


def evaluate_holdout():
    cases=list(holdout_cases())
    if len(BASE)!=18 or len({c[0] for c in cases})!=len(cases):
        raise ValueError("unexpected holdout corpus duplication")
    with tempfile.TemporaryDirectory(prefix="ulpf-phase7-holdout-") as d:
        engine,store,ledger=isolated(Path(d))
        receipts=engine.process_batch([c[0] for c in cases])
        by_source=Counter(); correct=Counter(); errors=[]; negative_accepts=0
        for receipt,(payload,plugin,action,src,dst) in zip(receipts,cases,strict=True):
            raw=store.get_raw(receipt.raw_event_id)
            if raw is None or raw["payload"]!=payload or raw["sha256"]!=hashlib.sha256(payload.encode()).hexdigest():
                errors.append({"case":len(by_source),"reason":"raw mismatch"})
            if plugin is None:
                negative_accepts+=int(receipt.status!="QUARANTINED");continue
            by_source[plugin]+=1
            event=store.get_event(receipt.event_id) if receipt.event_id else None
            if (receipt.status=="STORED" and receipt.plugin_id==plugin and event
                and event["event"]["action"]==action and event["source"]["ip"]==src and event["destination"]["ip"]==dst):
                correct[plugin]+=1
        seals=ledger.verify()
        result={"status":"PASS" if by_source==correct and negative_accepts==0 and not errors and seals["status"]=="PASS" else "FAIL",
                "positive_cases":sum(by_source.values()),"semantic_correct":sum(correct.values()),
                "negative_cases":len(cases)-sum(by_source.values()),"negative_false_accepts":negative_accepts,
                "per_adapter":{k:{"correct":correct[k],"total":n} for k,n in by_source.items()},
                "raw_errors":len(errors),"forensic":{k:seals[k] for k in ("status","scanned","total_seals","mismatch_count")},
                "corpus_sha256":hashlib.sha256(json.dumps(cases,ensure_ascii=False,separators=(",",":")).encode()).hexdigest(),
                "method":"Synthetic fixed address variations of known formats; holdout-like metamorphic validation, NOT unseen external vendor formats or production accuracy."}
        return result


def percentile(samples,p):
    seq=sorted(samples);i=(len(seq)-1)*p;lo=int(i)
    return seq[lo]+(seq[min(lo+1,len(seq)-1)]-seq[lo])*(i-lo)


def benchmark(events,runs,batch_size):
    if not 1<=events<=20000 or not 1<=runs<=10 or not 1<=batch_size<=1000:
        raise ValueError("events 1-20000, runs 1-10, batch 1-1000; keep full forensic scan below 50000")
    corpus=[c[0] for c in holdout_cases() if c[1] is not None]
    payloads=[corpus[i%len(corpus)] for i in range(events)]
    measurements=[]
    for r in range(runs):
        with tempfile.TemporaryDirectory(prefix="ulpf-phase7-bench-") as d:
            root=Path(d)
            engine,store,ledger=isolated(root)
            # Parser-only: pre-resolve plugin, exact same repeated ordered input.
            parsers=[engine.registry.resolve(PLUGINS[(i%18)//2]).parser for i in range(events)]
            t=time.perf_counter();cpu=time.process_time()
            for fn,payload in zip(parsers,payloads,strict=True):
                parsed=fn(payload)
                if not parsed:raise RuntimeError("parser returned empty")
            parser_seconds=time.perf_counter()-t
            parser_cpu=time.process_time()-cpu
            batches=[];t=time.perf_counter();cpu=time.process_time()
            for i in range(0,events,batch_size):
                start=time.perf_counter()
                results=engine.process_batch(payloads[i:i+batch_size])
                if not all(x.status=="STORED" for x in results):raise RuntimeError("unexpected quarantine")
                batches.append((time.perf_counter()-start)*1000)
            elapsed=time.perf_counter()-t;cpu_elapsed=time.process_time()-cpu
            overview=store.overview()
            if (overview["total_events"],overview["parsed_events"],overview["unknown_failed"],overview["pending_events"])!=(events,events,0,0):
                raise RuntimeError("lifecycle count mismatch")
            t=time.perf_counter();proof=ledger.verify();verify_s=time.perf_counter()-t
            if proof["status"]!="PASS":raise RuntimeError("full ledger verification failed")
            measurements.append({"run":r+1,"parser_only_eps":round(events/parser_seconds,2),
                "sealed_core_eps":round(events/elapsed,2),"sealed_core_seconds":round(elapsed,4),
                "parser_cpu_seconds":round(parser_cpu,4),"sealed_core_cpu_seconds":round(cpu_elapsed,4),
                "batch_p50_ms":round(percentile(batches,.5),3),"batch_p95_ms":round(percentile(batches,.95),3),
                "batch_p99_ms":round(percentile(batches,.99),3),"db_bytes":(root/"final-validation.db").stat().st_size,
                "stored":events,"quarantined":0,"pending":0,"seals":proof["scanned"],"seal_mismatches":proof["mismatch_count"],
                "verification_seconds":round(verify_s,4)})
    return {"status":"PASS","events_per_run":events,"runs_requested":runs,"batch_size":batch_size,
            "corpus_sha256":hashlib.sha256("\n".join(corpus).encode()).hexdigest(),
            "environment":{"python":platform.python_version(),"platform":platform.platform(),"sqlite":sqlite3.sqlite_version,"logical_cpus":os.cpu_count()},
            "method":"Repeated synthetic holdout positives, fresh SQLite + HMAC ledger per run; parser-only excludes detection, mapping, validation and persistence. Sealed-core includes deterministic detection, parse, normalize, schema, SQLite and seal generation. Verification timed separately. No network, production capacity or machine-independent comparison.",
            "summary":{key:{"min":min(row[key] for row in measurements),"median":statistics.median(row[key] for row in measurements),"max":max(row[key] for row in measurements)}
                       for key in ("parser_only_eps","sealed_core_eps","batch_p95_ms","batch_p99_ms","db_bytes")},
            "runs":measurements}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--events",type=int,default=1000)
    p.add_argument("--runs",type=int,default=3)
    p.add_argument("--batch-size",type=int,default=100)
    p.add_argument("--output",type=Path)
    p.add_argument("--holdout-only",action="store_true")
    args=p.parse_args()
    validation=evaluate_holdout()
    result={"holdout":validation}
    if validation["status"]!="PASS":
        print(json.dumps(result,indent=2));raise SystemExit("held-out semantics failed")
    if not args.holdout_only:result["benchmark"]=benchmark(args.events,args.runs,args.batch_size)
    body=json.dumps(result,indent=2)+"\n"
    if args.output:args.output.write_text(body,encoding="utf-8")
    print(body,end="")


if __name__=="__main__":main()
