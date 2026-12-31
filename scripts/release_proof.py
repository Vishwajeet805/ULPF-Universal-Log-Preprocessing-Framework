"""Build and verify detached Ed25519 release proofs and a package-derived SBOM.

CI candidate signatures are not trusted publisher signatures. Verify with a
public key fingerprint retained independently of the downloaded artifact.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import secrets
from urllib.parse import quote

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ARCHIVE = "ULPF-Offline-Windows-x64.zip"
SBOM = "ULPF-SBOM.cdx.json"
MANIFEST = "ULPF-RELEASE-MANIFEST.json"
SIGNATURE = "ULPF-RELEASE-MANIFEST.sig"
PUBLIC = "ULPF-SIGNING-PUBLIC.pem"


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode()


def sha256(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def fingerprint(key):
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def write_new(path, body, mode=0o644):
    """Never silently overwrite an existing key or proof."""
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode), "wb") as f:
        f.write(body)


def build_sbom(site_packages, python_version, target, *, application_version="V2-phase7-candidate"):
    """Inventory installed metadata from the actual package staging directory."""
    components = [{"type": "platform", "name": "CPython", "version": python_version,
                   "bom-ref": f"cpython:{python_version}"}]
    seen = set()
    for dist in sorted(importlib.metadata.distributions(path=[str(site_packages)]),
                       key=lambda d: (d.metadata.get("Name") or "").lower()):
        name, version = dist.metadata["Name"], dist.version
        if not name or not version:
            raise ValueError("installed distribution missing name/version")
        normalized = re.sub(r"[-_.]+", "-", name).lower()
        if normalized in seen:
            raise ValueError("duplicate installed distribution: " + normalized)
        seen.add(normalized)
        purl = f"pkg:pypi/{quote(normalized, safe='')}@{quote(version, safe='')}"
        properties = [{"name": "ulpf:metadata:license", "value": str(dist.metadata.get("License-Expression") or dist.metadata.get("License") or "not declared")[:2048]}]
        components.append({"type": "library", "name": name, "version": version,
                           "purl": purl, "bom-ref": purl, "properties": properties})
    if not seen:
        raise ValueError("no installed distribution metadata")
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"component": {"type": "application", "name": "ULPF", "version": application_version,
                                      "bom-ref": f"ulpf:{application_version}"}},
           "components": components}
    Path(target).write_bytes(canonical(bom))
    return bom


def sign_bundle(directory, key, *, source_commit, signing_mode):
    directory = Path(directory)
    if not re.fullmatch(r"[0-9a-f]{40}", source_commit):
        raise ValueError("source commit must be an exact 40-character git SHA")
    if signing_mode not in {"ci-ephemeral-candidate", "operator-supplied"}:
        raise ValueError("unknown signing mode")
    public = key.public_key()
    files = []
    for name in (ARCHIVE, SBOM):
        path = directory / name
        files.append({"name": name, "bytes": path.stat().st_size, "sha256": sha256(path)})
    manifest = {"format": "ULPF_RELEASE_MANIFEST_V1", "algorithm": "Ed25519",
                "source_commit": source_commit, "signing_mode": signing_mode,
                "public_key_sha256": fingerprint(public), "files": files}
    payload = canonical(manifest)
    write_new(directory / MANIFEST, payload)
    write_new(directory / SIGNATURE, key.sign(payload))
    write_new(directory / PUBLIC, public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return manifest


def verify_bundle(directory, trusted_public, expected_fingerprint):
    directory = Path(directory)
    public = serialization.load_pem_public_key(Path(trusted_public).read_bytes())
    if not isinstance(public, Ed25519PublicKey):
        raise ValueError("expected Ed25519 public key")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_fingerprint) or not secrets.compare_digest(fingerprint(public), expected_fingerprint):
        raise ValueError("trusted public-key fingerprint mismatch")
    payload = (directory / MANIFEST).read_bytes()
    if len(payload) > 65536:
        raise ValueError("manifest too large")
    try:
        public.verify((directory / SIGNATURE).read_bytes(), payload)
    except InvalidSignature as exc:
        raise ValueError("invalid release signature") from exc
    manifest = json.loads(payload)
    if canonical(manifest) != payload or manifest.get("format") != "ULPF_RELEASE_MANIFEST_V1" or manifest.get("algorithm") != "Ed25519":
        raise ValueError("unsupported release manifest")
    if manifest.get("public_key_sha256") != fingerprint(public) or not re.fullmatch(r"[0-9a-f]{40}", manifest.get("source_commit", "")):
        raise ValueError("manifest key or source commit mismatch")
    if manifest.get("signing_mode") not in {"ci-ephemeral-candidate", "operator-supplied"}:
        raise ValueError("invalid signing mode")
    files = manifest.get("files", [])
    if [f.get("name") for f in files] != [ARCHIVE, SBOM]:
        raise ValueError("manifest names must match the expected release files")
    for f in files:
        p = directory / f["name"]
        if p.stat().st_size != f["bytes"] or not secrets.compare_digest(sha256(p), f["sha256"]):
            raise ValueError(f"release file mismatch: {p.name}")
    return {"status": "PASS", "algorithm": "Ed25519", "source_commit": manifest["source_commit"],
            "signing_mode": manifest["signing_mode"], "verified_files": len(files),
            "public_key_sha256": fingerprint(public), "publisher_trust": "depends on independently authenticated key fingerprint"}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    keyp = sub.add_parser("generate-key")
    keyp.add_argument("--private", type=Path, required=True)
    keyp.add_argument("--public", type=Path, required=True)
    sign = sub.add_parser("sign")
    sign.add_argument("--directory", type=Path, required=True)
    sign.add_argument("--private", type=Path, required=True)
    sign.add_argument("--commit", required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("--directory", type=Path, required=True)
    verify.add_argument("--public", type=Path, required=True)
    verify.add_argument("--fingerprint", required=True)
    args = ap.parse_args()
    try:
        if args.command == "generate-key":
            from getpass import getpass
            password = getpass("Protect new signing key (12+ characters): ")
            if len(password) < 12 or password != getpass("Confirm: "):
                raise ValueError("password too short or mismatch")
            key = Ed25519PrivateKey.generate()
            write_new(args.private, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.BestAvailableEncryption(password.encode())), 0o600)
            public = key.public_key()
            write_new(args.public, public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            print(json.dumps({"public_key_sha256": fingerprint(public)}))
        elif args.command == "sign":
            from getpass import getpass
            key = serialization.load_pem_private_key(args.private.read_bytes(), password=getpass("Signing key password: ").encode())
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError("expected Ed25519 signing key")
            print(json.dumps(sign_bundle(args.directory, key, source_commit=args.commit, signing_mode="operator-supplied"), indent=2))
        else:
            print(json.dumps(verify_bundle(args.directory, args.public, args.fingerprint), indent=2))
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise SystemExit(f"FAIL: {exc}") from exc


if __name__ == "__main__":
    main()
