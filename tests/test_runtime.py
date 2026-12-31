from pathlib import Path

from fastapi.testclient import TestClient

from ulpf.api import create_app
from ulpf.runtime import resolve_runtime

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = 'timestamp=2026-08-26T17:00:00Z srcip=192.0.2.1 dstip=198.51.100.1 action=allow'
BODY = dict(payload=SAMPLE, mappings={'timestamp':'@timestamp','srcip':'source.ip','dstip':'destination.ip','action':'event.action'}, vendor='Synthetic', product='Device', plugin_id='audit_device')


def test_portable_registration_survives_restart(monkeypatch, tmp_path):
    monkeypatch.delenv('VERCEL', raising=False)
    monkeypatch.setenv('ULPF_DATA_DIR', str(tmp_path / 'portable data'))
    for key in ('ULPF_DB_PATH', 'ULPF_PLUGIN_DIR'):
        monkeypatch.delenv(key, raising=False)
    with TestClient(create_app()) as client:
        assert client.get('/health').json()['runtime_mode'] == 'portable'
        draft = client.post('/api/v1/onboarding/drafts', json=BODY).json()
        response = client.post(f"/api/v1/onboarding/drafts/{draft['draft_id']}/register", json={})
        assert response.status_code == 200, response.text
    with TestClient(create_app()) as client:
        assert client.get('/health').json()['plugins'] == 10
        assert client.post('/api/v1/ingest/paste', json={'payload': SAMPLE}).json()['status'] == 'STORED'


def test_hosted_runtime_seeds_writable_plugins_and_handles_missing_draft(monkeypatch, tmp_path):
    monkeypatch.setenv('VERCEL', '1')
    monkeypatch.setenv('VERCEL_DEPLOYMENT_ID', 'test-runtime')
    monkeypatch.setenv('ULPF_OPERATOR_PASSWORD', 'test-password')
    monkeypatch.setattr('ulpf.runtime.tempfile.gettempdir', lambda: str(tmp_path))
    for key in ('ULPF_DB_PATH', 'ULPF_PLUGIN_DIR'):
        monkeypatch.delenv(key, raising=False)
    paths = resolve_runtime(ROOT)
    assert paths.plugins != ROOT / 'plugins'
    assert paths.plugins.is_relative_to(tmp_path)
    with TestClient(create_app()) as client:
        assert client.get('/health').json()['temporary_state'] is True
        assert client.get('/api/v1/plugins').status_code == 401
        client.auth = ('operator', 'test-password')
        assert len(client.get('/api/v1/plugins').json()) == 9
        draft = client.post('/api/v1/onboarding/drafts', json=BODY).json()
        response = client.post(f"/api/v1/onboarding/drafts/{draft['draft_id']}/register", json={})
        assert response.status_code == 200, response.text
        assert client.post('/api/v1/ingest/paste', json={'payload': SAMPLE}).json()['status'] == 'STORED'
        assert 'Temporary state' in client.get('/api/v1/onboarding/drafts/not-here').json()['detail']
    monkeypatch.setenv('VERCEL_DEPLOYMENT_ID', 'next-runtime')
    with TestClient(create_app()) as client:
        client.auth = ('operator', 'test-password')
        assert client.get('/health').json()['plugins'] == 9
        assert client.get(f"/api/v1/onboarding/drafts/{draft['draft_id']}").status_code == 404

        response = client.post('/api/v1/onboarding/demo/register-and-verify', json={'draft':BODY,'draft_id':draft['draft_id']})
        assert response.status_code == 200, response.text
        assert response.json()['verified'] is True
        assert response.json()['temporary'] is True


def test_seed_does_not_change_packaged_plugins(monkeypatch, tmp_path):
    import shutil
    package = tmp_path / "readonly"
    shutil.copytree(ROOT / "plugins", package / "plugins")
    marker = package / "plugins" / "cef" / "manifest.yaml"
    original = marker.read_bytes()
    for directory in [package, package / "plugins", *(package / "plugins").iterdir()]:
        directory.chmod(0o555)
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setattr("ulpf.runtime.tempfile.gettempdir", lambda: str(tmp_path / "runtime"))
    runtime = resolve_runtime(package)
    assert (runtime.plugins / "cef" / "manifest.yaml").read_bytes() == original
    (runtime.plugins / "cef" / "manifest.yaml").write_text("user changes", encoding="utf-8")
    resolve_runtime(package)
    assert (runtime.plugins / "cef" / "manifest.yaml").read_text() == "user changes"
    assert marker.read_bytes() == original
    for directory in [package, package / "plugins", *(package / "plugins").iterdir()]:
        directory.chmod(0o755)


def test_hosted_fallback_keeps_review_validation_and_security(monkeypatch, tmp_path):
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("ULPF_OPERATOR_PASSWORD", "test-password")
    monkeypatch.setattr("ulpf.runtime.tempfile.gettempdir", lambda: str(tmp_path))
    with TestClient(create_app()) as client:
        endpoint = "/api/v1/onboarding/demo/register-and-verify"
        assert client.post(endpoint, json={"draft": BODY}).status_code == 401
        client.auth = ("operator", "test-password")
        assert client.post(endpoint, json={"draft": BODY | {"plugin_id":"../escape"}}).status_code == 422
        assert client.post(endpoint, json={"draft": BODY, "detection_rules":{"rules":{"all_regex":[".*"]}}}).status_code == 400
        assert client.post(endpoint, json={"draft": BODY, "fixtures":["not a matching log"]}).status_code == 400
        assert client.post(endpoint, json={"draft": BODY | {"mappings":{"action":"event.action"}}}).status_code == 400
        assert len(client.get("/api/v1/plugins").json()) == 9
        result = client.post("/api/v1/onboarding/demo/test", json={"draft": BODY, "payload": SAMPLE})
        assert result.status_code == 200
        assert result.json()["validation"]["ready_for_plugin_review"]
