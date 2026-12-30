"""Regression for Windows refusing to unlink an open SQLite database."""
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

from scripts import benchmark_v2


def test_benchmark_closes_connections_before_temp_cleanup(monkeypatch, capsys):
    connections = []
    original_connect = sqlite3.connect
    original_tempdir = tempfile.TemporaryDirectory

    class TrackedConnection(sqlite3.Connection):
        closed = False

        def close(self):
            super().close()
            self.closed = True

    def tracked_connect(*args, **kwargs):
        conn = original_connect(*args, **kwargs, factory=TrackedConnection)
        connections.append(conn)
        return conn

    class CheckedTempdir(original_tempdir):
        def __exit__(self, *args):
            # Windows cannot remove the SQLite file if any connection is open.
            assert connections
            assert all(conn.closed for conn in connections)
            return super().__exit__(*args)

    monkeypatch.setattr(sqlite3, "connect", tracked_connect)
    monkeypatch.setattr(tempfile, "TemporaryDirectory", CheckedTempdir)
    root = Path(__file__).resolve().parents[1]
    monkeypatch.setattr(sys, "argv", [
        "benchmark_v2.py", "--repo-root", str(root), "--events", "10",
        "--batch-size", "5", "--runs", "2",
    ])
    monkeypatch.setattr(sys, "path", sys.path.copy())
    benchmark_v2.main()
    report = json.loads(capsys.readouterr().out)
    assert len(report["runs"]) == 2
    assert all(run["raw"] == run["stored"] == 10 and run["pending"] == 0
               for run in report["runs"])
