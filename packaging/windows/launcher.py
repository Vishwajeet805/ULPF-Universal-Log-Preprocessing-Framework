"""Local-only portable launcher. Runs with the bundled Windows Python runtime."""
from __future__ import annotations

import json
import os
import secrets
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
def resolve_data_dir():
    # Never reuse the historical V1 portable folder implicitly.
    return Path(os.environ.get("ULPF_DATA_DIR") or
                (Path(os.environ.get("LOCALAPPDATA", ROOT)) / "ULPF-V2" / "data")).resolve()


DATA = resolve_data_dir()


def main() -> int:
    import msvcrt

    DATA.mkdir(parents=True, exist_ok=True)
    state_path = DATA / "launcher.json"
    stop_path = DATA / "stop.request"
    lock_path = DATA / "launcher.lock"
    if "--stop" in sys.argv:
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            stop_path.write_text(state["token"], encoding="utf-8")
            print("Shutdown requested.")
        except (OSError, ValueError, KeyError):
            print("No running ULPF instance found.")
        return 0

    with lock_path.open("a+b") as lock:
        # Windows permits locking beyond EOF. Do not read a potentially locked byte.
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            print("ULPF is already running. Use its existing browser tab or STOP_ULPF.")
            return 0

        token = secrets.token_hex(16)
        try:
            os.environ["ULPF_DATA_DIR"] = str(DATA)
            os.environ["ULPF_LOCAL_HOST_GUARD"] = "1"
            os.environ.pop("VERCEL", None)
            # Bundle the source separately from writable data; do not use stale overrides.
            os.environ.pop("ULPF_DB_PATH", None)
            os.environ.pop("ULPF_PLUGIN_DIR", None)
            sys.path.insert(0, str(ROOT / "app"))
            import uvicorn
            from ulpf.api import app

            # Keep the bound socket until Uvicorn takes ownership. No port-check race.
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                try:
                    sock.bind(("127.0.0.1", 8000))
                except OSError:
                    sock.bind(("127.0.0.1", 0))
                sock.listen()
                port = sock.getsockname()[1]
                url = f"http://127.0.0.1:{port}"
                state_path.write_text(json.dumps({"token": token, "url": url}), encoding="utf-8")
                server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="info"))
                done = threading.Event()

                def monitor():
                    opened = False
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    deadline = time.monotonic() + 30
                    while not done.wait(.25):
                        try:
                            if stop_path.read_text(encoding="utf-8") == token:
                                server.should_exit = True
                                return
                        except OSError:
                            pass
                        if not opened:
                            try:
                                with opener.open(url + "/health", timeout=1) as response:
                                    if json.load(response).get("status") == "ok":
                                        if "--no-browser" not in sys.argv:
                                            webbrowser.open(url)
                                        print(f"ULPF ready: {url}", flush=True)
                                        opened = True
                            except (OSError, ValueError):
                                if time.monotonic() > deadline:
                                    print("ULPF did not become healthy within 30 seconds.")
                                    server.should_exit = True
                                    return

                thread = threading.Thread(target=monitor, daemon=True)
                thread.start()
                try:
                    server.run(sockets=[sock])
                finally:
                    done.set()
                    thread.join(timeout=2)
        finally:
            state_path.unlink(missing_ok=True)
            stop_path.unlink(missing_ok=True)
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ULPF launch failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
