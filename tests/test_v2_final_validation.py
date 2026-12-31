from pathlib import Path
import json
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from scripts.release_proof import (ARCHIVE, SBOM, MANIFEST, SIGNATURE, PUBLIC, build_sbom,
                                   sign_bundle, verify_bundle, fingerprint)
from scripts.final_validation_v2 import benchmark, evaluate_holdout

@pytest.fixture
def bundle(tmp_path):
    (tmp_path / ARCHIVE).write_bytes(b"test archive")
    (tmp_path / SBOM).write_text('{"bomFormat":"CycloneDX","specVersion":"1.5"}', encoding="utf-8")
    key=Ed25519PrivateKey.generate()
    sign_bundle(tmp_path,key,source_commit="a"*40,signing_mode="ci-ephemeral-candidate")
    return tmp_path,key

def test_release_signature_and_fingerprint(bundle):
    root,key=bundle
    f=fingerprint(key.public_key())
    assert verify_bundle(root,root/PUBLIC,f)["status"]=="PASS"
    with pytest.raises(ValueError,match="fingerprint"):
        verify_bundle(root,root/PUBLIC,"0"*64)

@pytest.mark.parametrize("name",[ARCHIVE,SBOM,MANIFEST,SIGNATURE])
def test_release_tamper_fails(bundle,name):
    root,key=bundle
    with (root/name).open("ab") as f: f.write(b"!")
    with pytest.raises(ValueError):
        verify_bundle(root,root/PUBLIC,fingerprint(key.public_key()))

def test_wrong_signer_rejected(bundle,tmp_path):
    from cryptography.hazmat.primitives import serialization
    root,key=bundle
    other=Ed25519PrivateKey.generate().public_key()
    p=tmp_path/"wrong.pem"
    p.write_bytes(other.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
    with pytest.raises(ValueError,match="signature"):
        verify_bundle(root,p,fingerprint(other))

def test_sbom_staging_metadata_not_host(tmp_path):
    site=tmp_path/"site";site.mkdir()
    meta=site/"demo-1.2.3.dist-info";meta.mkdir()
    (meta/"METADATA").write_text("Metadata-Version: 2.1\nName: Example_Demo\nVersion: 1.2.3\nLicense: MIT\n",encoding="utf-8")
    result=build_sbom(site,"3.12.10",tmp_path/"sbom.json")
    assert len(result["components"])==2
    assert result["components"][1]["purl"]=="pkg:pypi/example-demo@1.2.3"
    assert json.loads((tmp_path/"sbom.json").read_text())==result

def test_no_overwrite_proof(bundle):
    root,key=bundle
    with pytest.raises(FileExistsError):
        sign_bundle(root,key,source_commit="b"*40,signing_mode="operator-supplied")

def test_heldout_semantics():
    r=evaluate_holdout()
    assert r["status"]=="PASS" and r["semantic_correct"]==90 and r["negative_false_accepts"]==0
    assert r["forensic"]["scanned"]==200

def test_sealed_bench_small():
    r=benchmark(36,2,12)
    assert r["status"]=="PASS" and all(x["stored"]==36 and x["seals"]==72 for x in r["runs"])
