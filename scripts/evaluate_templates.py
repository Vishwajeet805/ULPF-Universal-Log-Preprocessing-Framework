"""Reproduce Loghub research-only template evaluation, without shipping raw logs."""
from __future__ import annotations

import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import sys
import shutil
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ulpf.template_mining import discover_templates

COMMIT = "dd61d0952749ee7963bde24220d1be5ede023033"
DATASETS = {
    "OpenSSH": "c0996a11545f4b94b435993760afa441a9e373f7bfc9e787afdb8e62f65acb4f",
    "Apache": "54331d12eedf513f2127f4d89f0284c8b15fddfa5471103abf9db2c73d737778",
}


RAW_DATASETS = {
    "OpenSSH": "1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f",
    "Apache": "c7efa3eb686e3a96bd2f8f4457b2a7887e9cf2f3649327f1b4e87af841363ce8",
}


def raw_safety_check(dataset_dir):
    """Test unsupported real sources with the actual approved parser active."""
    from fastapi.testclient import TestClient
    from ulpf.api import create_app
    with tempfile.TemporaryDirectory(prefix="ulpf-loghub-") as directory:
        temp = Path(directory)
        plugins = temp / "plugins"
        shutil.copytree(ROOT / "plugins", plugins, ignore=shutil.ignore_patterns("__pycache__"))
        app = create_app(str(temp / "evaluation.db"), str(plugins))
        spec = json.loads((ROOT / "datasets/v2_phase4_onboarding.json").read_text())
        with TestClient(app) as client:
            saved = client.post("/api/v2/onboarding/candidates", json=spec)
            saved.raise_for_status()
            candidate = saved.json()
            approved = client.post(f"/api/v2/onboarding/candidates/{candidate['candidate_id']}/approve",
                                   json={"approved": True, "spec_fingerprint": candidate["review"]["spec_fingerprint"]})
            approved.raise_for_status()
            result = {}
            for name, expected in RAW_DATASETS.items():
                content = (dataset_dir / f"{name}_2k.log").read_bytes()
                digest = hashlib.sha256(content).hexdigest()
                if digest != expected:
                    raise ValueError(f"{name}: raw corpus SHA-256 mismatch")
                from ulpf.pipeline import CoreEngine
                from ulpf.registry import PluginRegistry
                from ulpf.storage import SQLiteStore
                store = SQLiteStore(temp / "evaluation.db")
                engine = CoreEngine(store, PluginRegistry(plugins))
                file_id, receipts = engine.process_file(content)
                retrieved = store.read_file_evidence(file_id)
                assert retrieved is not None and retrieved[1] == content
                integrity_matches = 0
                for receipt in receipts:
                    raw = store.get_raw(receipt.raw_event_id)
                    assert raw is not None
                    integrity_matches += int(raw["sha256"] == hashlib.sha256(raw["payload"].encode()).hexdigest()
                                             and raw["file_evidence"]["integrity_ok"])
                counts = Counter(receipt.status for receipt in receipts)
                reasons = Counter(receipt.reason for receipt in receipts if receipt.reason)
                assert len(receipts) == 2000 and integrity_matches == 2000
                assert counts == {"QUARANTINED": 2000}, "unexpected normalization of unsupported source"
                result[name] = {"sha256": digest, "records": len(receipts), "status_counts": dict(counts),
                                "quarantine_reasons": dict(reasons), "raw_integrity_matches": integrity_matches,
                                "byte_exact_original_file": True}
            ledger = app.state.forensics.verify()
            assert ledger["status"] == "PASS"
            result["forensic_verification"] = {k: ledger[k] for k in ("status", "scanned", "total_seals", "mismatch_count")}
            return result


def pair_count(n):
    return n * (n - 1) // 2


def metrics(labels, predicted):
    cells = Counter(zip(labels, predicted))
    gold, found = Counter(labels), Counter(predicted)
    tp = sum(pair_count(n) for n in cells.values())
    p = tp / max(1, sum(pair_count(n) for n in found.values()))
    r = tp / max(1, sum(pair_count(n) for n in gold.values()))
    # Record accuracy requires the entire predicted cluster to exactly match
    # the entire reference group (not just its majority label).
    exact = sum(n for (label, pred), n in cells.items() if n == gold[label] == found[pred])
    best = {}
    for (_label, pred), n in cells.items():
        best[pred] = max(best.get(pred, 0), n)
    return {"records": len(labels), "reference_groups": len(gold), "discovered_groups": len(found),
            "pairwise_precision": round(p, 6), "pairwise_recall": round(r, 6),
            "pairwise_f1": round(2*p*r/(p+r), 6) if p+r else 0,
            "exact_grouping_accuracy": round(exact/len(labels), 6),
            "purity": round(sum(best.values())/len(labels), 6)}


def evaluate(dataset_dir):
    results = {}
    for name, expected in DATASETS.items():
        file = dataset_dir / f"{name}_2k.log_structured.csv"
        digest = hashlib.sha256(file.read_bytes()).hexdigest()
        if digest != expected:
            raise ValueError(f"{name}: expected pinned corpus SHA-256, got {digest}")
        with file.open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream))
        if len(rows) != 2000 or any(not row["EventId"] or not row["Content"] for row in rows):
            raise ValueError(f"{name}: inconsistent reference fixture")
        # No reference templates or labels are passed to discovery.
        predicted = discover_templates([row["Content"] for row in rows], force_text=True)["assignments"]
        results[name] = {"sha256": digest, **metrics([row["EventId"] for row in rows], predicted)}
    return {"source": "https://github.com/logpai/loghub", "commit": COMMIT,
            "license": "Loghub academic/research-use conditions; download separately and retain notice",
            "method": "Deterministic single-pass unlabeled clustering on Content in dataset order; EventId used only for scoring.",
            "total_records": sum(row["records"] for row in results.values()), "results": results,
            "scope": "Template grouping only, not security semantic normalization, deployment throughput or generalization."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", required=True, type=Path)
    parser.add_argument("--raw-safety", action="store_true", help="also validate original, pinned 2k.log files")
    args = parser.parse_args()
    report = evaluate(args.dataset_dir)
    if args.raw_safety:
        report["raw_safety"] = raw_safety_check(args.dataset_dir)
    print(json.dumps(report, indent=2))
