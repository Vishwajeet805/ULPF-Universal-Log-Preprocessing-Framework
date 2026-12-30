"""Measure async acceptance and end-to-end completion; fresh local DB per run."""
from __future__ import annotations
import argparse
import hashlib
import json
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from ulpf.pipeline import CoreEngine
from ulpf.queue import DurableQueue, QueueConfig, QueueWorkers
from ulpf.registry import PluginRegistry
from ulpf.storage import SQLiteStore


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events",type=int,default=500)
    parser.add_argument("--workers",type=int,default=2)
    parser.add_argument("--runs",type=int,default=3)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    if not 1<=args.events<=10000 or not 1<=args.workers<=8 or args.runs<1:
        parser.error("events 1-10000, workers 1-8, runs >=1")
    raw=(ROOT/"datasets"/"judge_demo.log").read_bytes()
    corpus=[line for line in raw.decode().splitlines() if line.strip()]
    payloads=[corpus[i%len(corpus)] for i in range(args.events)]
    reports=[]
    for index in range(args.runs):
        with tempfile.TemporaryDirectory(prefix="ulpf-queue-bench-") as temp:
            store=SQLiteStore(Path(temp)/"benchmark.db")
            engine=CoreEngine(store,PluginRegistry(ROOT/"plugins"))
            queue=DurableQueue(store,engine,QueueConfig(workers=args.workers,poll_seconds=.05))
            workers=QueueWorkers(queue)
            workers.start()
            try:
                start=time.perf_counter()
                accepted=queue.submit_batch(payloads,key="benchmark")
                accepted_at=time.perf_counter()
                request_id=accepted["request_id"]
                while True:
                    state=queue.request(request_id)
                    if state["finished"]==args.events:
                        break
                    if time.perf_counter()-start>120:
                        raise RuntimeError("queue benchmark exceeded 120s")
                    time.sleep(.01)
                end=time.perf_counter()
                counts=store.overview()
                assert state["stored"]==args.events and state["quarantined"]==0 and state["counts"]["DEAD"]==0
                assert counts["total_events"]==counts["parsed_events"]==args.events and counts["pending_events"]==0
                reports.append({"run":index+1,"acceptance_ms":round((accepted_at-start)*1000,3),
                    "completion_ms":round((end-start)*1000,3),
                    "end_to_end_events_per_second":round(args.events/(end-start),2),
                    "stored":state["stored"],"quarantined":state["quarantined"],"dead":state["counts"]["DEAD"],"pending":counts["pending_events"]})
            finally:
                workers.stop()
            if workers.threads:
                raise RuntimeError("benchmark workers did not shut down")
    report={"events_per_run":args.events,"workers":args.workers,"run_count":args.runs,
            "corpus_sha256":hashlib.sha256(raw).hexdigest(),"environment":{"python":platform.python_version(),
            "platform":platform.platform(),"sqlite":sqlite3.sqlite_version},
            "method":"fresh DB each run; one durable batch submission; worker completion measured by 10ms polling; no HTTP",
            "median_acceptance_ms":round(statistics.median(r["acceptance_ms"] for r in reports),3),
            "median_completion_ms":round(statistics.median(r["completion_ms"] for r in reports),3),
            "median_end_to_end_events_per_second":round(statistics.median(r["end_to_end_events_per_second"] for r in reports),2),
            "runs":reports}
    output=json.dumps(report,indent=2)+"\n"
    if args.output: args.output.write_text(output,encoding="utf-8")
    print(output,end="")


if __name__=="__main__":
    main()
