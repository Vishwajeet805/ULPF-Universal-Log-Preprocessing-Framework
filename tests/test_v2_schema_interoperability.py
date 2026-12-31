from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import shutil

from fastapi.testclient import TestClient
import pytest
import yaml

from ulpf.api import create_app
from ulpf.interoperability import SchemaViolation, project, validate_projection, validate_ues
from ulpf.pipeline import CoreEngine
from ulpf.registry import PluginRegistry
from ulpf.storage import SQLiteStore
from .conftest import ROOT

ADAPTERS = ["aws_vpc", "leef", "syslog3164", "suricata_eve"]
BUILTINS = ["fortigate", "cisco_asa", "palo_alto", "cef", "syslog", *ADAPTERS]


def fixture(plugin, case):
    return (ROOT / "plugins" / plugin / "fixtures" / f"{case}.log").read_text(encoding="utf-8").rstrip("\r\n")


@pytest.mark.parametrize("plugin", BUILTINS)
@pytest.mark.parametrize("case", ["allow", "deny"])
def test_all_nine_decision_profiles(engine, plugin, case):
    raw = fixture(plugin, case)
    result = engine.process(raw)
    assert result.status == "STORED", (plugin, result)
    assert result.plugin_id == plugin
    event = engine.store.get_event(result.event_id)
    validate_ues(event)
    assert event["event"]["action"] == case.upper()
    assert event["raw"]["payload"] == raw
    assert event["raw"]["sha256"] == sha256(raw.encode()).hexdigest()
    assert event["provenance"]["field_trace"]["event.action"]
    ecs, ocsf = (project(event, target) for target in ("ecs", "ocsf"))
    assert ecs["event"]["action"] == case
    assert ecs["source"] == event["source"]
    assert ecs["destination"] == event["destination"]
    assert ecs["event"]["original"] == ocsf["raw_data"] == raw
    assert ecs["ulpf"]["provenance"] == ocsf["unmapped"]["ulpf"]["provenance"] == event["provenance"]
    assert ecs["ulpf"]["extensions"] == ocsf["unmapped"]["ulpf"]["extensions"] == event["extensions"]
    assert ocsf["action_id"] == (1 if case == "allow" else 2)
    assert ocsf["class_uid"] == 4001 and ocsf["type_uid"] == 400100
    assert type(ocsf["time"]) is int


@pytest.mark.parametrize("plugin,case,old,new", [
    ("aws_vpc","allow","ACCEPT OK","ACCEPT NODATA"),
    ("aws_vpc","allow","1787702460","1787702399"),
    ("aws_vpc","allow","54321","65536"),
    ("aws_vpc","allow","192.0.2.10","999.1.1.1"),
    ("leef","allow","action=allow","action=allow\taction=deny"),
    ("leef","deny","2026-08-26T00:00:00Z","2026-08-26T00:00:00"),
    ("leef","deny","act=deny","category=deny"),
    ("leef","deny","|x5E|","|xy|"),
    ("syslog3164","allow","timestamp=2026-08-26T00:00:00Z ",""),
    ("syslog3164","allow","action=allow","action=allow action=deny"),
    ("suricata_eve","allow",',"verdict":{"action":"pass"}',""),
    ("suricata_eve","deny",'"verdict":{"action":"drop"}','"verdict":{"action":"alert"}'),
    ("suricata_eve","allow",'"src_port":54321','"src_port":true'),
    ("suricata_eve","allow",'"event_type":"alert"','"event_type":"alert","event_type":"flow"'),
    ("suricata_eve","allow",'"signature_id":1001','"signature_id":NaN'),
])
def test_malformed_is_retained_and_quarantined(engine, plugin, case, old, new):
    raw = fixture(plugin,case).replace(old,new)
    result = engine.process(raw)
    assert result.status == "QUARANTINED", result
    assert engine.store.get_raw(result.raw_event_id)["payload"] == raw
    assert engine.store.get_raw(result.raw_event_id)["status"] == "QUARANTINED"
    assert not engine.store.export_events()


def test_cef_escape_and_duplicates(engine):
    raw = r"2026-08-26T11:30:00Z CEF:0|Example\|Vendor|Firewall|1|sig|name\|value|5|src=192.0.2.10 dst=198.51.100.20 proto=6 act=allow msg=foo\=bar\nline"
    result = engine.process(raw)
    assert result.status == "STORED", result
    data = engine.store.get_inspection(result.event_id)
    assert data["parsed"]["device_vendor"] == "Example|Vendor"
    assert data["parsed"]["name"] == "name|value"
    assert data["parsed"]["msg"] == "foo=bar\nline"
    for suffix in [" act=deny", " timestamp=2026-09-01T00:00:00Z", " device_vendor=other"]:
        result = engine.process(raw+suffix)
        assert result.status == "QUARANTINED"


def test_ambiguous_top_confidence(tmp_path):
    plugins = tmp_path / "plugins"
    shutil.copytree(ROOT / "plugins", plugins)
    shutil.copytree(plugins / "aws_vpc", plugins / "aws_copy")
    path = plugins / "aws_copy" / "manifest.yaml"
    manifest = yaml.safe_load(path.read_text())
    manifest["id"] = "aws_copy"
    path.write_text(yaml.safe_dump(manifest))
    engine = CoreEngine(SQLiteStore(tmp_path / "test.db"), PluginRegistry(plugins))
    raw = fixture("aws_vpc","allow")
    result = engine.process(raw)
    assert result.reason == "AMBIGUOUS_SOURCE"
    assert engine.store.get_raw(result.raw_event_id)["payload"] == raw
    assert {a.plugin_id for a in result.detection_report if a.matched} == {"aws_copy", "aws_vpc"}


@pytest.mark.parametrize("kind", ["hash", "ip", "port", "time", "confidence", "extra", "type"])
def test_invalid_ues_rejected(engine, kind):
    result = engine.process(fixture("aws_vpc","allow"))
    event = engine.store.get_event(result.event_id)
    if kind == "hash": event["raw"]["sha256"] = "0" * 64
    elif kind == "ip": event["source"]["ip"] = "not-an-ip"
    elif kind == "port": event["source"]["port"] = 65536
    elif kind == "time": event["@timestamp"] = "2026-08-26T00:00:00"
    elif kind == "confidence": event["provenance"]["detection_confidence"] = 1.1
    elif kind == "extra": event["unknown"] = 1
    else: event["source"]["port"] = "443"
    with pytest.raises(SchemaViolation):
        project(event, "ecs")


@pytest.mark.parametrize("target", ["ecs", "ocsf"])
def test_projection_schema_rejects_corruption(engine, target):
    event = engine.store.get_event(engine.process(fixture("aws_vpc","allow")).event_id)
    projected = project(event, target)
    valid = deepcopy(projected)
    if target == "ecs":
        projected["event"]["type"] = ["denied"]
    else:
        projected["action_id"] = 2
    with pytest.raises(SchemaViolation): validate_projection(projected, target)
    projected = deepcopy(valid)
    projected["source" if target == "ecs" else "src_endpoint"]["port"] = "443"
    with pytest.raises(SchemaViolation): validate_projection(projected, target)
    projected = deepcopy(valid)
    if target == "ecs": projected["event"]["original"] = "tampered"
    else: projected["raw_data"] = "tampered"
    with pytest.raises(SchemaViolation): validate_projection(projected, target)


def test_api_export_and_preview(tmp_path):
    with TestClient(create_app(tmp_path / "api.db", ROOT / "plugins")) as client:
        assert client.get("/api/v2/interoperability").json()["profiles"]["ocsf"]["target_version"] == "1.3.0"
        payloads = [fixture(plugin, case) for plugin in BUILTINS for case in ("allow","deny")]
        result = client.post("/api/v1/ingest/batch", json={"payloads":payloads}).json()
        assert len(result) == 18 and all(r["status"] == "STORED" for r in result)
        for target in ("ecs","ocsf"):
            response = client.get(f"/api/v2/export/{target}/ndjson")
            assert response.status_code == 200, response.text
            assert response.headers["content-type"].startswith("application/x-ndjson")
            assert len(response.text.splitlines()) == 18
            for line in response.text.splitlines():
                validate_projection(json.loads(line), target)
            sample = client.get(f"/api/v2/events/{result[0]['event_id']}/project/{target}")
            assert sample.status_code == 200
            validate_projection(sample.json(), target)
        assert client.get("/api/v2/export/other/ndjson").status_code == 404
        assert client.get("/api/v2/export/ecs/ndjson?limit=1001").status_code == 422
        assert client.get("/api/v2/events/nope/project/ecs").status_code == 404
        assert len(client.get("/api/v1/export/ndjson").text.splitlines()) == 18
        # Legacy UES allows optional endpoints. Preserve record but reject profile export.
        incomplete = fixture("cef","allow").replace("src=10.0.0.5 ", "")
        receipt = client.post("/api/v1/ingest/paste", json={"payload":incomplete}).json()
        assert receipt["status"] == "STORED"
        for target in ("ecs","ocsf"):
            response = client.get(f"/api/v2/export/{target}/ndjson")
            assert response.status_code == 422
            assert response.json()["detail"]["event_id"] == receipt["event_id"]
            assert "original" not in response.text
        assert len(client.get("/api/v1/export/ndjson").text.splitlines()) == 19


def test_inspector_detects_tampered_schema_and_export_refuses(engine):
    result = engine.process(fixture("aws_vpc","allow"))
    event = engine.store.get_event(result.event_id)
    event["source"]["port"] = 99999
    with engine.store._connect() as conn:
        conn.execute("UPDATE normalized_events SET normalized_json=? WHERE event_id=?",
                     (json.dumps(event), result.event_id))
    assert engine.store.get_inspection(result.event_id)["validation"]["status"] == "FAIL"
    with pytest.raises(SchemaViolation): project(event, "ocsf")


@pytest.mark.parametrize("value", [True, False, 4.5, 4.0, "4.5", "1e3"])
def test_integer_cast_never_truncates_or_coerces_bool(value):
    from ulpf.mapper import map_event
    from ulpf.errors import MappingError
    with pytest.raises(MappingError):
        map_event({"port":value}, {"fields":{"port":{"target":"source.port","cast":"integer"}}})


def test_projected_raw_receipt_mismatch_refused(tmp_path):
    with TestClient(create_app(tmp_path / "test.db", ROOT / "plugins")) as client:
        result = client.post("/api/v1/ingest/paste", json={"payload":fixture("aws_vpc","allow")}).json()
        event = client.app.state.store.get_event(result["event_id"])
        # Even a self-consistent replacement hash must not hide mismatch with the actual receipt.
        event["raw"]["payload"] = "different raw evidence"
        event["raw"]["sha256"] = sha256(event["raw"]["payload"].encode()).hexdigest()
        with client.app.state.store._connect() as conn:
            conn.execute("UPDATE normalized_events SET normalized_json=? WHERE event_id=?",
                         (json.dumps(event), result["event_id"]))
        assert client.get(f"/api/v2/events/{result['event_id']}/project/ecs").status_code == 422
        assert client.get("/api/v2/export/ocsf/ndjson").status_code == 422
        assert client.get(f"/api/v1/events/{result['event_id']}/inspect").json()["raw"]["integrity_ok"] is False
