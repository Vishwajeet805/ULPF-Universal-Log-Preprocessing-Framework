"""Release-only regression gates: data isolation, host policy, metadata."""
import importlib.util
import json
from pathlib import Path
import tomllib

from fastapi.testclient import TestClient
from ulpf import __version__
from ulpf.api import create_app
from scripts.release_proof import build_sbom

ROOT = Path(__file__).resolve().parents[1]


def test_candidate_version_and_sbom(tmp_path):
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["version"] == __version__ == "2.0.0rc1"
    site = tmp_path / "site"
    site.mkdir()
    metadata = site / "example-1.0.dist-info"
    metadata.mkdir()
    (metadata / "METADATA").write_text("Metadata-Version: 2.1\nName: example\nVersion: 1.0\n")
    target = tmp_path / "sbom.json"
    build_sbom(site, "3.12.10", target, application_version=project["version"])
    assert json.loads(target.read_text())["metadata"]["component"]["version"] == __version__


def test_windows_default_data_isolated(monkeypatch, tmp_path):
    legacy = tmp_path / "ULPF" / "data"
    legacy.mkdir(parents=True)
    marker = legacy / "marker.txt"
    marker.write_bytes(b"V1")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.delenv("ULPF_DATA_DIR", raising=False)
    spec = importlib.util.spec_from_file_location("release_launcher_test", ROOT / "packaging/windows/launcher.py")
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    assert launcher.DATA == tmp_path / "ULPF-V2" / "data"
    assert marker.read_bytes() == b"V1"
    monkeypatch.setenv("ULPF_DATA_DIR", str(tmp_path / "explicit"))
    assert launcher.resolve_data_dir() == tmp_path / "explicit"


def test_local_host_guard_rejects_untrusted_read_and_write(monkeypatch, tmp_path):
    monkeypatch.setenv("ULPF_LOCAL_HOST_GUARD", "1")
    monkeypatch.delenv("VERCEL", raising=False)
    with TestClient(create_app(str(tmp_path / "release.db"), str(ROOT / "plugins")),
                    base_url="http://127.0.0.1:8000") as client:
        assert client.get("/health").json()["version"] == __version__
        assert client.get("/health").json()["local_host_guard"] is True
        assert client.get("/health", headers={"Host": "localhost:8000"}).status_code == 200
        assert client.get("/health", headers={"Host": "untrusted.invalid"}).status_code == 400
        assert client.get("/api/v1/events", headers={"Host": "untrusted.invalid"}).status_code == 400
        assert client.post("/api/v1/ingest/paste", json={"payload": "test"}, headers={"Host": "untrusted.invalid"}).status_code == 400
        assert client.get("/api/v1/events").json() == []


def test_guard_opt_in_does_not_break_hosted_route(monkeypatch, tmp_path):
    monkeypatch.delenv("ULPF_LOCAL_HOST_GUARD", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    with TestClient(create_app(str(tmp_path / "release.db"), str(ROOT / "plugins"))) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/health").json()["local_host_guard"] is False


def test_sealed_comparable_benchmark(monkeypatch, capsys):
    import sys
    from scripts import benchmark_v2
    monkeypatch.setattr(sys, "path", sys.path.copy())
    monkeypatch.setattr(sys, "argv", ["benchmark_v2.py", "--repo-root", str(ROOT),
                                      "--events", "20", "--batch-size", "10",
                                      "--runs", "1", "--seal"])
    benchmark_v2.main()
    result = json.loads(capsys.readouterr().out)
    assert result["forensic_ledger_enabled"] is True
    run = result["runs"][0]
    assert run["stored"] == run["raw"] == 20
    assert run["forensic_verification"]["status"] == "PASS"
    assert run["forensic_verification"]["scanned"] == 40
    assert run["forensic_verification"]["mismatch_count"] == 0
