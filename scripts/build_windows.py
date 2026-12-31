"""Build a Windows x64 ZIP using official embeddable CPython and pinned runtime wheels.
Run this script on a Windows x64 CI runner with CPython 3.12 and internet access.
The result itself requires no network connection.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tomllib
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT / "packaging" / "windows"
VERSION = "3.12.10"
OUT = ROOT / "dist"
STAGE = OUT / "ULPF-Offline-Windows-x64"
RUNTIME = STAGE / "runtime"


def main():
    if sys.platform != "win32" or sys.maxsize <= 2**32:
        raise SystemExit("Build on Windows x64 with Python x64.")
    if STAGE.exists():
        shutil.rmtree(STAGE)
    RUNTIME.mkdir(parents=True)
    for name in ("ULPF-RELEASE-MANIFEST.json", "ULPF-RELEASE-MANIFEST.sig", "ULPF-SIGNING-PUBLIC.pem"):
        (OUT / name).unlink(missing_ok=True)
    runtime_zip = OUT / "cpython-embed.zip"
    url = f"https://www.python.org/ftp/python/{VERSION}/python-{VERSION}-embed-amd64.zip"
    with urllib.request.urlopen(url, timeout=90) as response, runtime_zip.open("wb") as output:
        shutil.copyfileobj(response, output)
    with zipfile.ZipFile(runtime_zip) as archive:
        archive.extractall(RUNTIME)
    runtime_zip.unlink()
    # Embeddable distribution uses an explicit import whitelist.
    pth = next(RUNTIME.glob("python*._pth"))
    pth.write_text(pth.read_text().replace("#import site", "import site") + "\nLib/site-packages\n", encoding="utf-8")
    packages = RUNTIME / "Lib" / "site-packages"
    subprocess.run([sys.executable, "-m", "pip", "install", "--only-binary=:all:",
                    "--target", str(packages), "-r", str(PACKAGING / "requirements-runtime.txt")], check=True)
    app = STAGE / "app"
    app.mkdir()
    for name in ("ulpf", "plugins", "contracts", "datasets", "docs"):
        shutil.copytree(ROOT / name, app / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db"))
    (app / "scripts").mkdir()
    shutil.copy2(ROOT / "scripts" / "manage_users.py", app / "scripts")
    (app / "reports").mkdir()
    # Bundle reviewed aggregate evidence, not private datasets or keys.
    for pattern in ("v2_*.json", "v2_*.md", "phase4_benchmark.json"):
        for evidence in sorted((ROOT / "reports").glob(pattern)):
            shutil.copy2(evidence, app / "reports")
    for name in ("launcher.py", "START_ULPF.cmd", "STOP_ULPF.cmd", "README.txt"):
        shutil.copy2(PACKAGING / name, STAGE / name)
    shutil.copy2(ROOT / "README.md", app)
    subprocess.run([str(RUNTIME / "python.exe"), "-c", "import fastapi,uvicorn,pydantic,yaml; print('Bundled imports OK')"], check=True)
    # Preserve original wheel metadata and licenses, and Python's LICENSE.txt.
    notices = STAGE / "THIRD_PARTY_NOTICES.txt"
    notices.write_text("CPython license: runtime/LICENSE.txt\nDependency licenses and metadata are retained in runtime/Lib/site-packages/*.dist-info/.\n", encoding="utf-8")
    # Actual installed wheel inventory, not the build machine's pip freeze.
    from release_proof import build_sbom, sign_bundle, verify_bundle, fingerprint, SBOM, PUBLIC
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    application_version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    build_sbom(packages, VERSION, OUT / SBOM, application_version=application_version)
    shutil.copy2(OUT / SBOM, STAGE / SBOM)
    archive = Path(shutil.make_archive(str(OUT / "ULPF-Offline-Windows-x64"), "zip", OUT, STAGE.name))
    (OUT / "SHA256SUMS.txt").write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n", encoding="utf-8")
    # Ephemeral CI candidate signature; private key never written or uploaded.
    # A trusted release is signed separately with the maintainer's protected key.
    commit = os.getenv("GITHUB_SHA") or subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    # pull_request GITHUB_SHA is the actual checked out merge commit; report exactly that.
    key = Ed25519PrivateKey.generate()
    sign_bundle(OUT, key, source_commit=commit, signing_mode="ci-ephemeral-candidate")
    verification = verify_bundle(OUT, OUT / PUBLIC, fingerprint(key.public_key()))
    print(json.dumps(verification, indent=2))
    print(archive)


if __name__ == "__main__":
    main()
