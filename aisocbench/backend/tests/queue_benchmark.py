"""Run a disposable authenticated case-queue benchmark from backend/."""

import json
import math
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.auth import create_user
from app.db import connect, migrate


def run():
    with tempfile.TemporaryDirectory(prefix="soc-workbench-queue-bench-") as directory:
        path = Path(directory) / "bench.db"
        migrate(path)
        password = secrets.token_urlsafe(30)
        with connect(path) as db:
            create_user(db, "bench", "reader@bench.invalid", password, "viewer")
            db.execute("BEGIN")
            for i in range(1000):
                db.execute(
                    "INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)",
                    (
                        "bench",
                        str(i),
                        "Case " + str(i),
                        "low",
                        "queued",
                        "inconclusive",
                        "Awaiting triage",
                        "test",
                        "test",
                        1000 + i,
                        1000 + i,
                    ),
                )
            db.commit()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        server = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--no-access-log",
            ],
            env={**os.environ, "SOC_DB": str(path), "SOC_SECURE_COOKIES": "0"},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        origin = "http://127.0.0.1:" + str(port)
        try:
            for attempt in range(100):
                try:
                    with urlopen(origin + "/api/health", timeout=1) as response:
                        assert response.status == 200
                    break
                except OSError:
                    time.sleep(0.1)
            payload = json.dumps(
                {"email": "reader@bench.invalid", "password": password}
            ).encode()
            with urlopen(
                Request(
                    origin + "/api/login",
                    data=payload,
                    headers={"Content-Type": "application/json"},
                ),
                timeout=8,
            ) as login:
                cookie = login.headers["set-cookie"].split(";")[0]

            def fetch(i):
                started = time.perf_counter()
                request = Request(
                    origin + "/api/cases?limit=25&offset=" + str((i % 40) * 25),
                    headers={"Cookie": cookie},
                )
                with urlopen(request, timeout=10) as response:
                    result = json.load(response)
                assert result["total"] == 1000 and len(result["items"]) == 25
                return 1000 * (time.perf_counter() - started)

            started = time.perf_counter()
            with ThreadPoolExecutor(max_workers=8) as pool:
                samples = sorted(pool.map(fetch, range(400)))
            elapsed = time.perf_counter() - started
            result = {
                "rows": 1000,
                "requests": 400,
                "concurrency": 8,
                "requestsPerSecond": round(400 / elapsed, 1),
                "p95Ms": round(samples[math.ceil(len(samples) * 0.95) - 1], 1),
            }
            print(json.dumps(result))
            if result["p95Ms"] >= 250:
                raise RuntimeError(
                    "Pilot authenticated queue p95 target of 250 ms exceeded."
                )
        finally:
            server.terminate()
            server.wait(timeout=15)


if __name__ == "__main__":
    run()
