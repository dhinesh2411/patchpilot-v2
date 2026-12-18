"""Exercise release rollback against a private copy of the operator's local exercise database."""
import contextlib
import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from backup import backup

root=pathlib.Path(__file__).resolve().parents[1]
source=root/"data/verified-exercise/investigations.db"
creds=json.loads((root/"secrets/exercise/login.json").read_text())
name="soc-rollback-"+uuid.uuid4().hex[:10]
def docker(*args):
    return subprocess.check_output(["docker",*args],text=True).strip()
def check(port):
    site=f"http://127.0.0.1:{port}"
    for _ in range(30):
        try:
            with urllib.request.urlopen(site+"/api/health",timeout=1): break
        except OSError: time.sleep(.4)
    req=urllib.request.Request(site+"/api/login",json.dumps({k:creds[k] for k in ("email","password")}).encode(),
                               {"Content-Type":"application/json"})
    with urllib.request.urlopen(req,timeout=5) as res: cookie=res.headers["Set-Cookie"].split(";")[0]
    with urllib.request.urlopen(urllib.request.Request(site+"/api/cases",headers={"Cookie":cookie})) as res:
        return [(r["id"],r["status"],r["verdict"]) for r in json.load(res)["items"]]
with tempfile.TemporaryDirectory() as work:
    os.chmod(work,0o700)
    path=pathlib.Path(work)/"state.db"
    backup(source,path)
    image=docker("inspect","soc-workbench-backend-1","--format","{{.Image}}")
    created=False
    try:
        docker("run","-d","--name",name,"--user",str(getattr(os,"getuid",lambda:1000)())+":0",
               "-e","SOC_SECURE_COOKIES=0","-e","SOC_DB=/data/state.db",
               "-v",work+":/data","-p","127.0.0.1::8000",image)
        created=True
        port=lambda:docker("port",name,"8000/tcp").split(":")[-1]
        expected=check(port());assert expected
        docker("stop",name)
        failed=subprocess.run(["docker","run","--rm",image,"python","-c","raise SystemExit(7)"],check=False)
        assert failed.returncode==7
        docker("start",name)
        assert check(port())==expected
        print("Verified prior image restart, restored account login and identical persisted case dispositions after a failed candidate.")
    finally:
        if created:docker("rm","-f",name)
