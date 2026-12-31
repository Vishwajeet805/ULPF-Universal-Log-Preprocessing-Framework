from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil

import pytest
from fastapi.testclient import TestClient

from ulpf.api import create_app
from ulpf.intelligent_onboarding import analyze_samples, prepare_candidate
from ulpf.structured import parse_structured
from ulpf.template_mining import discover_templates

ROOT = Path(__file__).resolve().parents[1]
BASE = "/api/v2/onboarding"


@pytest.fixture
def spec():
    return json.loads((ROOT / "datasets/v2_phase4_onboarding.json").read_text())


@pytest.fixture
def environment(tmp_path):
    plugins = tmp_path / "plugins"
    shutil.copytree(ROOT / "plugins", plugins)
    db = tmp_path / "data.db"
    return db, plugins


def client(environment):
    db, plugins = environment
    return TestClient(create_app(str(db), str(plugins)))


def approve(c, candidate):
    return c.post(f"{BASE}/candidates/{candidate['candidate_id']}/approve",
                  json={"approved": True, "spec_fingerprint": candidate["review"]["spec_fingerprint"]})


@pytest.mark.parametrize("payload", ['{"a":1,"a":2}', '{"a":{"b":1},"a.b":2}', '{"a":1e999}', '{"a":NaN}',
                                     'x=1 x=2', 'x=1 stray', 'x="unterminated', 'x='])
def test_strict_structured_rejects_malformed(payload):
    with pytest.raises(ValueError):
        parse_structured(payload)


def test_nested_json_and_reordered_keys():
    rows = ['{"device":{"vendor":"X"},"src":{"ip":"192.0.2.1"},"list":[1,2]}',
            '{"list":[3],"src":{"ip":"192.0.2.2"},"device":{"vendor":"X"}}']
    assert parse_structured(rows[0])[1]["src.ip"] == "192.0.2.1"
    assert discover_templates(rows)["assignments"] == [0, 0]


def test_text_discovery_no_parser_authoring():
    samples = ["connection opened from 192.0.2.1 port 22", "connection opened from 192.0.2.2 port 23",
               "database initialization completed"]
    result = analyze_samples(samples)
    assert result["assignments"] == [0, 0, 1]
    assert not result["candidate_possible"]
    assert result["suggested_mappings"] == {}
    assert not result["auto_activated"]


def test_alias_conflict_no_automatic_choice(spec):
    rows = [s + " client_ip=192.0.2.33" for s in spec["training"]]
    result = analyze_samples(rows)
    assert "source.ip" not in result["suggested_mappings"].values()
    assert any(x["target"] == "source.ip" for x in result["mapping_conflicts"])


def test_mixed_formats_are_discovery_only(spec):
    result = analyze_samples(spec["training"]+["unstructured event"])
    assert not result["structured_candidate_supported"]


@pytest.mark.parametrize("change", ["missing-target", "duplicate-holdout", "unknown-identity", "duplicate-target"])
def test_reject_invalid_candidate_api(environment, spec, change):
    if change == "missing-target":
        del spec["mappings"]["srcip"]
    elif change == "duplicate-holdout":
        spec["holdout"] = [" ".join(reversed(spec["training"][0].split()))]
    elif change == "unknown-identity":
        spec["identity_key"] = "action"
    else:
        spec["mappings"]["dstip"] = "source.ip"
    with client(environment) as c:
        assert c.post(f"{BASE}/candidates/preview", json=spec).status_code == 422
        assert c.post(f"{BASE}/candidates", json=spec).status_code == 422
        assert c.get(f"{BASE}/candidates").json() == []


@pytest.mark.parametrize("change", ["matching-negative", "no-near-miss", "bad-ip", "missing-timezone", "wild-action"])
def test_candidate_gates(environment, spec, change):
    if change == "matching-negative":
        spec["negatives"].append(spec["training"][0].replace("192.0.2.1", "192.0.2.99"))
    elif change == "no-near-miss":
        spec["negatives"] = ["unknown text log 1", "unknown text log 2"]
    elif change == "bad-ip":
        spec["holdout"][0] = spec["holdout"][0].replace("192.0.2.4","999.1.1.1")
    elif change == "missing-timezone":
        spec["holdout"][0] = spec["holdout"][0].replace("04Z","04")
    else:
        spec["holdout"][0] = spec["holdout"][0].replace("action=deny","action=other")
    with client(environment) as c:
        r = c.post(f"{BASE}/candidates/preview", json=spec)
        assert r.status_code == 200
        assert not r.json()["ready_for_review"]
        assert c.post(f"{BASE}/candidates", json=spec).status_code == 422


def test_review_approval_restart_and_live_ingestion(environment, spec):
    with client(environment) as c:
        assert c.get(f"{BASE}/demo").json() == spec
        start=len(c.get("/api/v1/plugins").json())
        discover=c.post(f"{BASE}/discover", json={"samples":spec["training"]}).json()
        assert discover["candidate_possible"]
        assert discover["suggested_mappings"] == spec["mappings"]
        review=c.post(f"{BASE}/candidates/preview",json=spec).json()
        assert review["ready_for_review"]
        assert review["groups"] == {"training":{"passed":3,"total":3},"holdout":{"passed":2,"total":2},
                                    "negative":{"passed":2,"total":2},"builtin_control":{"passed":18,"total":18}}
        assert c.get(f"{BASE}/candidates").json()==[]
        response=c.post(f"{BASE}/candidates",json=spec)
        assert response.status_code==201
        candidate=response.json()
        assert candidate["status"]=="DRAFT_REVIEW_REQUIRED"
        assert len(c.get("/api/v1/plugins").json())==start
        assert c.post("/api/v1/ingest/paste",json={"payload":spec["holdout"][0]}).json()["status"]=="QUARANTINED"
        endpoint=f"{BASE}/candidates/{candidate['candidate_id']}/approve"
        assert c.post(endpoint,json={"approved":1,"spec_fingerprint":review["spec_fingerprint"]}).status_code==422
        assert c.post(endpoint,json={"approved":False,"spec_fingerprint":review["spec_fingerprint"]}).status_code==422
        assert c.post(endpoint,json={"approved":True,"spec_fingerprint":"0"*64}).status_code==409
    with client(environment) as c:
        saved=c.get(f"{BASE}/candidates/{candidate['candidate_id']}").json()
        assert saved==candidate
        assert approve(c,saved).status_code==200
        assert approve(c,saved).status_code==409
        assert len(c.get("/api/v1/plugins").json())==start+1
    with client(environment) as c:
        assert c.get(f"{BASE}/candidates/{candidate['candidate_id']}").json()["status"]=="REGISTERED"
        for payload,action in zip(spec["holdout"],["DENY","ALLOW"]):
            result=c.post("/api/v1/ingest/paste",json={"payload":payload}).json()
            assert result["status"]=="STORED"
            assert result["plugin_id"]==spec["plugin_id"]
            data=c.get(f"/api/v1/events/{result['event_id']}").json()
            assert data["event"]["action"]==action
            assert data["raw"]["sha256"]==hashlib.sha256(payload.encode()).hexdigest()
            assert data["provenance"]["field_trace"]["event.action"]["source_field"]=="action"
        for payload in [*spec["negatives"],spec["holdout"][0].replace("srcport=45004","srcport=-1")]:
            result=c.post("/api/v1/ingest/paste",json={"payload":payload}).json()
            assert result["status"]=="QUARANTINED"
        for target in ["ecs","ocsf"]:
            response=c.get(f"/api/v2/export/{target}/ndjson")
            assert response.status_code==200
            assert len(response.text.splitlines())==2
        assert any(x["action"]=="INTELLIGENT_PARSER_APPROVED" for x in c.get("/api/v1/audit").json())


def test_existing_registry_conflict(environment,spec):
    with client(environment) as c:
        r=c.post(f"{BASE}/candidates",json=spec).json()
        assert approve(c,r).status_code==200
        spec["plugin_id"]="different_id_same_source"
        review=c.post(f"{BASE}/candidates/preview",json=spec).json()
        assert not review["ready_for_review"]
        assert review["registry_conflicts"][0]["plugin_id"]=="edge_phase4_demo"


def test_json_candidate_and_runtime_typed_check(environment,spec):
    def convert(line):
        fields=parse_structured(line)[1]
        return json.dumps(fields,sort_keys=True) if "vendor=" in line else line
    for key in ("training","holdout","negatives"):
        spec[key]=[convert(x) for x in spec[key]] if key!="negatives" else [convert(spec[key][0]),spec[key][1]]
    with client(environment) as c:
        r=c.post(f"{BASE}/candidates",json=spec)
        assert r.status_code==201, r.text
        assert approve(c,r.json()).status_code==200
        p=json.loads(spec["holdout"][0]);p["srcport"]=True
        assert c.post("/api/v1/ingest/paste",json={"payload":json.dumps(p)}).json()["status"]=="QUARANTINED"
        assert c.post("/api/v1/ingest/paste",json={"payload":spec["holdout"][0]}).json()["status"]=="STORED"


def test_api_sample_limits(environment):
    with client(environment) as c:
        assert c.post(f"{BASE}/discover",json={"samples":["x=1"]*101}).status_code==422
        assert c.post(f"{BASE}/discover",json={"samples":["x="+"a"*100000]}).status_code==413
