"""Actual HTTP/TCP/UDP/file integration and bounded loopback synthetic stress gate."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

ROOT=Path(__file__).resolve().parents[1]
RAW=(ROOT/"plugins/syslog/fixtures/allow.log").read_bytes().rstrip(b"\r\n")
DENY=(ROOT/"plugins/syslog/fixtures/deny.log").read_bytes().rstrip(b"\r\n")


def main():
    with tempfile.TemporaryDirectory(prefix="ulpf-live-") as directory:
        tmp=Path(directory)
        shutil.copytree(ROOT/"plugins",tmp/"plugins",ignore=shutil.ignore_patterns("__pycache__"))
        root=tmp/"collector-inputs";root.mkdir()
        with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
        env=os.environ|{"ULPF_DB_PATH":str(tmp/"live.db"),"ULPF_PLUGIN_DIR":str(tmp/"plugins"),
                        "ULPF_QUEUE_MAX_ACTIVE":"128","ULPF_QUEUE_WORKERS":"2","ULPF_COLLECTOR_FILE_ROOT":str(root)}
        for key in ("VERCEL","ULPF_DATA_DIR","ULPF_REQUIRE_AUTH","ULPF_OPERATOR_PASSWORD","ULPF_COLLECTOR_ALLOW_REMOTE"):
            env.pop(key,None)
        proc=subprocess.Popen([sys.executable,"-m","uvicorn","ulpf.api:app","--host","127.0.0.1","--port",str(port)],
                              cwd=ROOT,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}",timeout=15,trust_env=False) as c:
                def check(response,code=200):
                    assert response.status_code==code,(response.status_code,response.text[:300]);return response
                def wait(predicate,timeout=90):
                    until=time.monotonic()+timeout
                    while time.monotonic()<until:
                        try:
                            value=predicate()
                            if value:return value
                        except httpx.TransportError:pass
                        time.sleep(.08)
                    raise RuntimeError("condition not reached")
                wait(lambda:c.get("/health",timeout=.5).status_code==200,20)
                def start(name,kind,framing="newline"):
                    return check(c.post("/api/v2/collectors/network",json={"collector_id":name,"kind":kind,
                           "port":0,"framing":framing}),201).json()["port"]
                def status(name):
                    return next(x for x in check(c.get("/api/v2/collectors")).json()["collectors"] if x["collector_id"]==name)
                tcp=start("stress","tcp")
                total=2000
                def sender():
                    with socket.create_connection(("127.0.0.1",tcp),timeout=20) as s:
                        s.sendall((RAW+b"\n"+DENY+b"\n")*(total//4))
                begin=time.perf_counter()
                with ThreadPoolExecutor(max_workers=2) as pool:
                    futures=[pool.submit(sender) for _ in range(2)]
                    for future in futures:future.result()
                wait(lambda:status("stress")["accepted"]==total)
                wait(lambda:check(c.get("/api/v2/queue/stats")).json()["counts"]["COMPLETED"]==total)
                elapsed=time.perf_counter()-begin
                stats=status("stress")
                assert stats["rejected"]==0 and stats["incomplete_frames"]==0
                assert stats["backpressure"]>0,stats
                check(c.post("/api/v2/collectors/stress/stop"))
                octet=start("octet","tcp","octet")
                with socket.create_connection(("127.0.0.1",octet)) as s:
                    prefix=str(len(RAW)).encode()+b" "
                    s.sendall(prefix[:1]);s.sendall(prefix[1:]+RAW)
                wait(lambda:status("octet")["accepted"]==1)
                udp=start("udp","udp")
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(DENY,("127.0.0.1",udp))
                wait(lambda:status("udp")["accepted"]==1)
                file=root/"live.log";file.write_bytes(RAW+b"\r\n"+DENY[:20])
                check(c.post("/api/v2/collectors/file",json={"collector_id":"tail","path":"live.log"}),201)
                wait(lambda:status("tail")["accepted"]==1)
                with file.open("ab") as f:f.write(DENY[20:]+b"\n")
                wait(lambda:status("tail")["accepted"]==2)
                check(c.post("/api/v2/collectors/tail/stop"))
                check(c.post("/api/v2/collectors/file",json={"collector_id":"tail","path":"live.log"}),201)
                assert status("tail")["offset"]==file.stat().st_size
                wait(lambda:check(c.get("/api/v2/queue/stats")).json()["counts"]["COMPLETED"]==total+4)
                # Full forward cursor sweep, no overlap, no missing raw receipt.
                cursor=0;ids=set()
                while True:
                    res=check(c.get("/api/v2/siem/pull/ues",params={"after":cursor,"limit":100}))
                    for line in res.text.splitlines():
                        row=json.loads(line)
                        assert row["event_id"] not in ids
                        assert row["raw"]["sha256"]==hashlib.sha256(row["raw"]["payload"].encode()).hexdigest()
                        ids.add(row["event_id"])
                    cursor=int(res.headers["X-ULPF-Next-Cursor"])
                    if res.headers["X-ULPF-Has-More"]=="false":break
                assert len(ids)==total+4
                exports={}
                for target in ("ecs","ocsf","splunk_hec"):
                    output=check(c.post("/api/v2/siem/spool/"+target+"?limit=10")).json()
                    blob=(tmp/"siem-outbox"/output["file"]).read_bytes()
                    assert output["count"]==len(blob.splitlines())==10
                    assert output["sha256"]==hashlib.sha256(blob).hexdigest()
                    exports[target]=output["count"]
                for name in ("octet","udp","tail"):check(c.post("/api/v2/collectors/"+name+"/stop"))
                q=check(c.get("/api/v2/queue/stats")).json()
                assert q["counts"]["DEAD"]==0 and q["active_jobs"]==0
                forensic=check(c.get("/api/v3/forensics/verify")).json()
                assert forensic["status"]=="PASS", forensic
                print(json.dumps({"forensic_verification":forensic,"status":"PASS","synthetic_loopback_tcp_events":total,"tcp_clients":2,
                  "queue_max_active":128,"elapsed_seconds":round(elapsed,3),"end_to_end_events_per_second":round(total/elapsed,2),
                  "backpressure_waits":stats["backpressure"],"tcp_rejected":stats["rejected"],
                  "tcp_octet_events":1,"udp_events":1,"file_tail_events":2,"file_resume":"no duplicate",
                  "unique_cursor_events":len(ids),"verified_raw_hashes":len(ids),"local_spool_exports":exports,
                  "dead_jobs":0,"scope":"single local synthetic workload, not a production capacity or network loss claim"},indent=2))
        finally:
            proc.terminate();proc.wait(timeout=20)


if __name__=="__main__":main()
