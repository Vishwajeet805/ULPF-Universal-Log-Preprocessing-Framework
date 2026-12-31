"""Reproducible local comparison of serial or batch CoreEngine ingestion."""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
from pathlib import Path
from contextlib import closing


def percentile(values, p):
    ordered = sorted(values)
    index = (len(ordered) - 1) * p
    low = int(index)
    return ordered[low] + (ordered[min(low + 1, len(ordered) - 1)] - ordered[low]) * (index - low)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--events", type=int, default=500)
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--seal", action="store_true", help="Enable V2 forensic ledger and verify all seals outside timed ingestion")
    args = parser.parse_args()
    if min(args.events, args.batch_size, args.runs) < 1 or args.batch_size > 10000:
        parser.error("positive counts required; batch size <= 10000")
    root = args.repo_root.resolve()
    sys.path.insert(0, str(root))
    from ulpf.pipeline import CoreEngine
    from ulpf.registry import PluginRegistry
    from ulpf.storage import SQLiteStore

    corpus_bytes = (root / "datasets" / "judge_demo.log").read_bytes()
    corpus = [line for line in corpus_bytes.decode("utf-8").splitlines() if line.strip()]
    logs = [corpus[i % len(corpus)] for i in range(args.events)]
    runs = []
    for i in range(args.runs):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "benchmark.db"
            store = SQLiteStore(path)
            engine = CoreEngine(store, PluginRegistry(root / "plugins"))
            ledger = None
            if args.seal:
                from ulpf.forensics import ForensicLedger
                from ulpf.queue import DurableQueue
                from ulpf.collectors import CollectorManager
                from ulpf.siem import SiemExport
                queue = DurableQueue(store, engine)
                CollectorManager(queue, Path(tmp) / "collector-inputs")
                SiemExport(store, Path(tmp) / "siem-outbox")
                ledger = ForensicLedger(store)
            latencies = []
            with closing(sqlite3.connect(path)) as conn:
                journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
                synchronous = conn.execute("PRAGMA synchronous").fetchone()[0]
            started = time.perf_counter()
            result_count = 0
            for offset in range(0, len(logs), args.batch_size):
                batch = logs[offset:offset + args.batch_size]
                begin = time.perf_counter()
                results = [engine.process(batch[0])] if args.batch_size == 1 else engine.process_batch(batch)
                latencies.append((time.perf_counter() - begin) * 1000)
                result_count += len(results)
                if any(r.status != "STORED" for r in results):
                    raise RuntimeError("expected all known fixture events to be stored")
            duration = time.perf_counter() - started
            with closing(sqlite3.connect(path)) as conn:
                raw = conn.execute("SELECT COUNT(*) FROM raw_events").fetchone()[0]
                stored = conn.execute("SELECT COUNT(*) FROM normalized_events").fetchone()[0]
                quarantined = conn.execute("SELECT COUNT(*) FROM quarantine").fetchone()[0]
                pending = conn.execute("SELECT COUNT(*) FROM raw_events WHERE status NOT IN ('STORED','QUARANTINED')").fetchone()[0]
            assert raw == stored == result_count == args.events and quarantined == pending == 0
            verification = ledger.verify() if ledger else None
            if verification is not None and (verification["status"] != "PASS" or verification["scanned"] != 2 * args.events):
                raise RuntimeError("full forensic verification failed or incomplete")
            runs.append({"run": i + 1, "duration_seconds": round(duration, 6),
                         "events_per_second": round(args.events / duration, 2),
                         "batch_latency_p50_ms": round(percentile(latencies, .5), 3),
                         "batch_latency_p95_ms": round(percentile(latencies, .95), 3),
                         "raw": raw, "stored": stored, "quarantined": quarantined, "pending": pending,
                         "forensic_verification": verification})
    result = {"events_per_run": args.events, "batch_size": args.batch_size, "run_count": args.runs,
              "corpus": "datasets/judge_demo.log", "corpus_sha256": hashlib.sha256(corpus_bytes).hexdigest(),
              "corpus_event_count": len(corpus), "method": "fresh SQLite DB per run; repeated ordered synthetic corpus; timed core ingestion only (verification excluded)",
              "forensic_ledger_enabled": args.seal,
              "environment": {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                              "platform": platform.platform(), "logical_cpus": os.cpu_count(),
                              "sqlite_journal_mode": journal, "sqlite_synchronous": synchronous,
                              "dependencies": {name: importlib.metadata.version(name) for name in ("fastapi", "pydantic", "PyYAML")}},
              "median_events_per_second": round(statistics.median(r["events_per_second"] for r in runs), 2),
              "runs": runs}
    output = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    print(output, end="")


if __name__ == "__main__":
    main()
