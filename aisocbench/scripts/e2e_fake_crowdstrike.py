"""End-to-end proof without real CrowdStrike or webhook credentials, on a temporary stack:

    fake Falcon API -> read-only connector -> worker -> AI agent (your real model) -> full report -> notifier (dry run)

It uses its own temporary database and its own inference agent port, so the running workbench is untouched.
    python scripts/e2e_fake_crowdstrike.py [--agent-port 8091]
"""
import argparse
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.request import ProxyHandler, build_opener

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "integrations"))

from preflight import load_env  # noqa: E402

TENANT = "e2e"


def wait_ready(url, proc, seconds=30):
    opener = build_opener(ProxyHandler({}))
    deadline = time.time() + seconds
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SystemExit("The temporary inference agent exited during startup.")
        try:
            with opener.open(url, timeout=2) as res:
                if res.status == 200:
                    return
        except OSError:
            time.sleep(0.5)
    raise SystemExit("The temporary inference agent did not become ready (check model credentials).")


def stop_tree(proc):
    """Stop the agent and its children (a Windows venv python.exe is a launcher that starts a child interpreter)."""
    if proc.poll() is None and sys.platform == "win32":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
    elif proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()


def notify_dry_run(db_path):
    import notifications
    from app.db import connect
    rendered = []

    def capture(cfg, event):
        report = event["report"]
        link = cfg["console"] + "/#/cases/" + event["case_id"]
        body = notifications.slack_report(report, link) if cfg["channel"] == "slack" else notifications.teams_report(report, link)
        headline = notifications.report_digest(report)["headline"]
        rendered.append((cfg["channel"], len(json.dumps(body).encode()), report["title"], headline))
        return 200

    for channel in ("slack", "teams"):
        cfg = {"tenant": TENANT, "channel": channel, "endpoint": "https://dry-run.invalid/hook", "console": "http://127.0.0.1:4190",
               "events": ["investigation_report"], "fromEvent": 0, "detail": "full"}
        with connect(db_path) as db:
            notifications.tick(db, cfg, int(time.time()), sender=capture)
    return rendered


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--agent-port", type=int, default=0, help="default: a free loopback port")
    args = parser.parse_args()
    env = load_env()
    model = (env.get("SOC_AI_MODEL") or "").strip()
    if not model:
        raise SystemExit("Set SOC_AI_MODEL (and the provider credentials) first.")
    work = Path(tempfile.mkdtemp(prefix="soc-e2e-"))
    agent = None
    try:
        db_path = work / "e2e.db"
        from app.db import connect, migrate
        migrate(db_path)
        with connect(db_path) as db:
            db.execute("INSERT INTO tenants VALUES (?,?)", (TENANT, "E2E"))
        if not args.agent_port:
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                args.agent_port = probe.getsockname()[1]
        token = secrets.token_urlsafe(36)
        log = open(work / "agent.log", "w", encoding="utf-8")
        agent_env = {**env, "SOC_AGENT_TOKEN": token, "PYTHONPATH": str(ROOT / "ai-agents")}
        agent_env.pop("SOC_AGENT_TOKEN_FILE", None)
        agent = subprocess.Popen([sys.executable, "-c", f"import service; service.serve(port={args.agent_port})"],
                                 env=agent_env, cwd=ROOT / "ai-agents", stdout=log, stderr=subprocess.STDOUT)
        origin = f"http://127.0.0.1:{args.agent_port}"
        wait_ready(origin + "/ready", agent)
        print(f"1/3 temporary agent ready on {origin} with model {model}")
        print("2/3 fake Falcon -> connector -> worker -> AI investigation (this takes up to a few minutes)...")
        proc = subprocess.run(["node", str(ROOT / "scripts" / "e2e_fake_crowdstrike.mjs"), str(db_path), origin, token, model, TENANT],
                              capture_output=True, text=True, timeout=330, cwd=ROOT)
        lines = [line for line in proc.stdout.splitlines() if line.startswith("{")]
        result = json.loads(lines[-1]) if lines else {"ok": False, "reason": (proc.stderr or "no output")[-400:]}
        if not result.get("ok"):
            print("   FAILED: " + result.get("reason", "unknown"))
            return 1
        case = result["case"]
        print(f"   case {case['id']} '{case['title']}' ({case['severity']}) -> status {case['status']}, outcome {result['outcome']}")
        print(f"   stages {' -> '.join(result['stages'])} in {result['seconds']}s; Falcon calls: {', '.join(result['falconCalls'])}")
        print("3/3 notifier dry run (nothing sent):")
        rendered = notify_dry_run(db_path)
        for channel, size, title, headline in rendered:
            print(f"   {channel:<5} payload {size} bytes | {headline} | {title}")
        ok = len(rendered) == 2 and "investigation" in result["stages"] and "triage" in result["stages"] \
            and result["outcome"] != "recovery_exhausted"
        if not ok:
            log.flush()
            statuses = [json.loads(x) for x in (work / "agent.log").read_text(encoding="utf-8").splitlines() if x.startswith("{")]
            print("   agent responses: " + ", ".join(f"{x.get('route')}={x.get('status')}" for x in statuses[-8:]))
            print("   worker errors: " + " | ".join(proc.stderr.strip().splitlines()[-4:])[:900])
        print("E2E RESULT: " + ("PASS" if ok else "FAIL"))
        return 0 if ok else 1
    finally:
        if agent:
            stop_tree(agent)
        if agent:
            log.close()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    sys.exit(main())
