"""Explicit opt-in Splunk HEC sender; at-least-once HTTP acceptance, not indexer ACK."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import tempfile
from urllib.parse import urlsplit

import httpx


def endpoint(url, *, source=False):
    p=urlsplit(url)
    if p.username or p.password or p.query or p.fragment or not p.hostname or p.scheme not in {"http","https"}:
        raise ValueError("URL must be HTTP(S) without credentials, query or fragment")
    try:
        loopback=ipaddress.ip_address(p.hostname).is_loopback
    except ValueError:
        loopback=False
    if source and (not loopback or p.path not in ("","/")):
        raise ValueError("ULPF source must be an explicit loopback origin")
    if not source and (p.scheme!="https" and not loopback):
        raise ValueError("non-loopback HEC requires HTTPS")
    if not source and not p.path.rstrip("/").endswith("/services/collector/event"):
        raise ValueError("use the HEC /services/collector/event endpoint")
    return url.rstrip("/")


def save_cursor(path, value):
    tmp=None
    try:
        with tempfile.NamedTemporaryFile(mode="w",encoding="utf-8",dir=path.parent,delete=False) as f:
            tmp=Path(f.name)
            json.dump(value,f,sort_keys=True); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if tmp and tmp.exists(): tmp.unlink()


def ship(source_url, hec_url, token, cursor_file: Path, *, max_pages=1, timeout=15.0, source_auth=None):
    source=endpoint(source_url,source=True)
    target=endpoint(hec_url)
    if not token or any(ord(c)<33 or ord(c)>126 for c in token):
        raise ValueError("set a valid ULPF_HEC_TOKEN environment variable")
    if not 1<=max_pages<=100:
        raise ValueError("max-pages must be 1–100")
    fingerprint=hashlib.sha256((source+"\n"+target).encode()).hexdigest()
    cursor_file.parent.mkdir(parents=True,exist_ok=True)
    lock=cursor_file.with_name(cursor_file.name+".lock")
    try:
        fd=os.open(lock,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
    except FileExistsError as exc:
        raise ValueError("cursor lock exists; verify no sender is running before removing stale lock") from exc
    try:
        if cursor_file.exists():
            state=json.loads(cursor_file.read_text(encoding="utf-8"))
            if state.get("stream")!=fingerprint or type(state.get("cursor")) is not int or state["cursor"]<0:
                raise ValueError("cursor belongs to another source/target; use a new cursor file")
            cursor=state["cursor"]
        else:
            cursor=0
        count=0
        with httpx.Client(timeout=timeout,trust_env=False,follow_redirects=False) as client:
            for _ in range(max_pages):
                response=client.get(source+"/api/v2/siem/pull/splunk_hec",params={"after":cursor,"limit":100},auth=source_auth)
                response.raise_for_status()
                new=int(response.headers["X-ULPF-Next-Cursor"]); n=int(response.headers["X-ULPF-Count"])
                if n==0: break
                if new<=cursor or n!=len(response.content.splitlines()):
                    raise ValueError("invalid source cursor or page count")
                delivered=client.post(target,content=response.content,headers={"Authorization":"Splunk "+token,"Content-Type":"application/json"})
                delivered.raise_for_status()
                body=delivered.json()
                if type(body.get("code")) is not int or body["code"]!=0:
                    raise ValueError("HEC did not accept the batch; cursor unchanged")
                save_cursor(cursor_file,{"stream":fingerprint,"cursor":new})
                cursor=new;count+=n
                if response.headers["X-ULPF-Has-More"]!="true": break
        return {"http_accepted_events":count,"cursor":cursor,"delivery":"at-least-once; HTTP acceptance only"}
    finally:
        lock.unlink(missing_ok=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",default="http://127.0.0.1:8000")
    p.add_argument("--cursor-file",type=Path,required=True)
    p.add_argument("--max-pages",type=int,default=1)
    args=p.parse_args()
    auth=None
    if os.environ.get("ULPF_SOURCE_PASSWORD"):
        auth=(os.environ.get("ULPF_SOURCE_USERNAME","operator"),os.environ["ULPF_SOURCE_PASSWORD"])
    try:
        print(json.dumps(ship(args.source,os.environ.get("ULPF_HEC_URL",""),os.environ.get("ULPF_HEC_TOKEN",""),
                              args.cursor_file,max_pages=args.max_pages,source_auth=auth),indent=2))
    except (ValueError, OSError, httpx.HTTPError, KeyError):
        # Avoid exposing destination credentials, source payloads or error bodies.
        raise SystemExit("Shipping failed. Check configured endpoint, token, local cursor and source service; unaccepted pages were not advanced.")
