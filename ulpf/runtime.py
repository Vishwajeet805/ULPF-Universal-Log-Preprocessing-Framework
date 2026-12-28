"""Runtime storage policy for source, portable, and Vercel installations."""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RuntimePaths:
    mode: str
    db: Path
    plugins: Path

    @property
    def temporary(self) -> bool:
        return self.mode == "vercel-demo"


def seed_plugins(source: Path, destination: Path) -> None:
    """Copy missing trusted built-ins atomically; never overwrite user changes."""
    destination.mkdir(parents=True, exist_ok=True)
    for plugin in sorted(source.iterdir()):
        if not plugin.is_dir() or not (plugin / "manifest.yaml").is_file():
            continue
        target = destination / plugin.name
        if target.exists():
            continue
        with tempfile.TemporaryDirectory(prefix=".ulpf-seed-", dir=destination.parent) as stage:
            staged = Path(stage) / plugin.name
            shutil.copytree(plugin, staged, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            # copytree preserves source permissions; runtime files must be writable.
            for item in (staged, *staged.rglob("*")):
                item.chmod(item.stat().st_mode | stat.S_IWUSR)
            try:
                staged.rename(target)
            except OSError:
                if not target.is_dir():
                    raise


def resolve_runtime(package_root: Path, db_path=None, plugin_root=None) -> RuntimePaths:
    hosted = bool(os.getenv("VERCEL"))
    data_dir = os.getenv("ULPF_DATA_DIR")
    if hosted:
        # Separate deployment snapshots where Vercel provides a deployment ID.
        deployment = os.getenv("VERCEL_DEPLOYMENT_ID") or os.getenv("VERCEL_GIT_COMMIT_SHA") or "demo"
        namespace = hashlib.sha256(deployment.encode()).hexdigest()[:16]
        root = Path(tempfile.gettempdir()) / ("ulpf-" + namespace)
        mode = "vercel-demo"
    elif data_dir:
        root = Path(data_dir).expanduser().resolve()
        mode = "portable"
    else:
        root = package_root / "data"
        mode = "local"
    explicit_plugins = plugin_root or os.getenv("ULPF_PLUGIN_DIR")
    plugins = Path(explicit_plugins) if explicit_plugins else (package_root / "plugins" if mode == "local" else root / "plugins")
    if not explicit_plugins and mode != "local":
        seed_plugins(package_root / "plugins", plugins)
    db = Path(db_path or os.getenv("ULPF_DB_PATH") or root / "ulpf.db")
    return RuntimePaths(mode, db, plugins)
