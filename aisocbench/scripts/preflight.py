"""Check every piece of the workbench and print a pass/fail setup checklist. Secret values are never printed.

    python scripts/preflight.py          # configuration, files and running services
    python scripts/preflight.py --live   # also obtain a Vertex token and make one tiny model call
"""
import argparse
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "integrations"))
sys.path.insert(0, str(ROOT / "ai-agents"))

import configure  # noqa: E402

COLOR = {"PASS": "\033[32m", "WARN": "\033[33m", "FAIL": "\033[31m", "SKIP": "\033[90m"}
MARK = {"PASS": "OK  ", "WARN": "WARN", "FAIL": "FAIL", "SKIP": "SKIP"}


class Checklist:
    def __init__(self, color):
        self.rows, self.color = [], color

    def add(self, state, name, detail=""):
        self.rows.append((state, name, detail))
        tag = MARK[state]
        if self.color:
            tag = COLOR[state] + tag + "\033[0m"
        print(f"  {tag} {name}" + (f" - {detail}" if detail else ""))

    @property
    def failed(self):
        return any(state == "FAIL" for state, _, _ in self.rows)


def load_env():
    """Process environment, then .env / detections/.env (process wins), then Windows User-scope Google vars."""
    env = configure.load_dotenv_map()
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
                for name in ("GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_LOCATION"):
                    if not env.get(name):
                        try:
                            env[name] = winreg.QueryValueEx(key, name)[0]
                        except OSError:
                            pass
        except OSError:
            pass
    env.setdefault("SOC_DB", str(ROOT / "data" / "local" / "investigations.db"))
    return env


def get(url, timeout=3):
    try:
        with build_opener(ProxyHandler({})).open(Request(url), timeout=timeout) as res:
            body = res.read(4096)
            try:
                return res.status, json.loads(body)
            except ValueError:
                return res.status, None
    except HTTPError as exc:
        return exc.code, None
    except (URLError, OSError):
        return None, None


def has(env, name):
    return bool((env.get(name) or "").strip() or (env.get(name + "_FILE") or "").strip())


def check_model(c, env, live):
    try:
        from analyst import Settings
        settings = Settings.load(env)
    except Exception as exc:  # noqa: BLE001 - report any configuration problem
        c.add("FAIL", "AI model configuration", str(exc))
        return
    kind = (env.get("SOC_AI_PROVIDER") or "openai").lower()
    model = (env.get("SOC_AI_MODEL") or "").strip()
    c.add("PASS" if model else "FAIL", "AI model selected", model or "set SOC_AI_MODEL")
    c.add("PASS" if settings.token else "FAIL", "Agent service token", "configured" if settings.token else "set SOC_AGENT_TOKEN")
    if kind != "vertex":
        c.add("PASS" if settings.configured else "FAIL", f"Model provider ({kind})",
              "credentials present" if settings.configured else "missing API key")
        return
    creds = (env.get("SOC_VERTEX_CREDENTIALS_FILE") or env.get("GOOGLE_APPLICATION_CREDENTIALS") or "").strip()
    project = (env.get("SOC_VERTEX_PROJECT") or env.get("GOOGLE_CLOUD_PROJECT") or "").strip()
    c.add("PASS" if project else "FAIL", "Vertex project", "set" if project else "set GOOGLE_CLOUD_PROJECT")
    try:
        doc = json.loads(Path(creds).read_text(encoding="utf-8"))
        ok = doc.get("type") == "service_account" and doc.get("client_email") and doc.get("private_key")
        c.add("PASS" if ok else "FAIL", "Vertex service-account key file",
              "readable service-account key" if ok else "file is not a service-account key")
    except (OSError, ValueError):
        c.add("FAIL", "Vertex service-account key file", "set GOOGLE_APPLICATION_CREDENTIALS to a readable key file")
        return
    if not live:
        c.add("SKIP", "Vertex token and model call", "run with --live to test")
        return
    try:
        settings.bearer()
        c.add("PASS", "Vertex access token", "obtained from Google OAuth")
    except Exception as exc:  # noqa: BLE001
        c.add("FAIL", "Vertex access token", type(exc).__name__)
        return
    try:
        from analyst import analyze
        started = time.monotonic()
        result = analyze(settings, {"role": "triage", "model": model, "context": {"records": [
            {"seq": 1, "title": "Preflight check", "kind": "alert", "detail": "Preflight connectivity test record. "
             "A user signed in successfully from the usual office network.", "observed_at": int(time.time())}],
            "incident": {"severity": 0}}})
        tokens = sum((result.get("usage") or {}).values()) if result.get("usage") else "?"
        c.add("PASS", "Model call", f"{model} answered in {time.monotonic() - started:.1f}s ({tokens} tokens)")
    except Exception as exc:  # noqa: BLE001
        c.add("FAIL", "Model call", f"{type(exc).__name__}: {getattr(exc, 'code', '') or exc}"[:200])


def check_services(c):
    status = {}
    for name, url in (("Backend API", "http://127.0.0.1:8000/api/health"), ("Inference agent", "http://127.0.0.1:8081/ready"),
                      ("Worker", "http://127.0.0.1:4174/health"), ("Console UI", "http://127.0.0.1:4190/")):
        code, body = get(url)
        status[name] = body
        if code == 200:
            c.add("PASS", name, url.rsplit("/", 1)[0] if name != "Console UI" else url)
        elif code == 503 and name == "Inference agent":
            c.add("FAIL", name, "running but not configured (model, token or credentials missing)")
        else:
            c.add("FAIL", name, f"not reachable at {url} - run .\\start_dashboard.ps1")
    return status


def check_ingest(c, env):
    tenant = (env.get("SOC_INGEST_TENANT") or "").strip()
    if not has(env, "SOC_INGEST_TOKEN"):
        c.add("SKIP", "HTTP ingest (/api/ingest)", "not enabled; optional when CrowdStrike is connected")
        return
    if not tenant:
        c.add("FAIL", "HTTP ingest tenant binding", "SOC_INGEST_TOKEN is set but SOC_INGEST_TENANT is not")
        return
    c.add("PASS" if tenant_exists(env, tenant) else "FAIL", "HTTP ingest tenant binding",
          f"token bound to tenant '{tenant}'" + ("" if tenant_exists(env, tenant) else " (tenant missing in database)"))


def tenant_exists(env, tenant):
    try:
        with sqlite3.connect(f"file:{env['SOC_DB']}?mode=ro", uri=True, timeout=5) as db:
            return bool(db.execute("SELECT 1 FROM tenants WHERE id=?", (tenant,)).fetchone())
    except sqlite3.Error:
        return False


def sources_file(env):
    path = (env.get("SOC_WORKER_SOURCES_FILE") or "").strip()
    auto = ROOT / "secrets" / "local" / "sources.auto.json"
    return Path(path) if path else auto if auto.exists() else None


def check_crowdstrike(c, env):
    if not configure.crowdstrike_wanted(env):
        c.add("WARN", "CrowdStrike credentials", "not set or CROWDSTRIKE_ENABLED=false - add FALCON_CLIENT_ID, "
              "FALCON_CLIENT_SECRET and FALCON_BASE_URL (see CONNECT.md)")
        return False
    base = env.get("FALCON_BASE_URL") or env.get("CS_BASE_URL") or "https://api.crowdstrike.com"
    c.add("PASS", "CrowdStrike credentials", f"configured for {base}")
    port = int(env.get("CS_MCP_PORT") or 4181)
    code, _ = get(f"http://127.0.0.1:{port}/health")
    c.add("PASS" if code == 200 else "FAIL", "CrowdStrike connector", f"running on 127.0.0.1:{port}" if code == 200
          else "not running - restart .\\start_dashboard.ps1")
    run_env = dict(env)
    if not has(run_env, "CS_MCP_TOKEN"):
        run_env["CS_MCP_TOKEN_FILE"] = str(ROOT / "secrets" / "local" / "cs-mcp.token")
    try:
        proc = subprocess.run(["node", str(ROOT / "integrations" / "crowdstrike" / "alerts-mcp.mjs"), "--check"],
                              env=run_env, capture_output=True, text=True, timeout=60)
        result = json.loads(proc.stdout or "{}")
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        c.add("FAIL", "CrowdStrike API check", type(exc).__name__)
        return True
    if result.get("ok"):
        products = ", ".join(f"{k}:{v}" for k, v in (result.get("byProduct") or {}).items()) or "none"
        c.add("PASS", "CrowdStrike API check", f"authenticated; {result.get('alertsInLookback')} alert(s) in "
              f"{result.get('lookbackHours')}h (by product {products})")
    else:
        c.add("FAIL", "CrowdStrike API check", f"{result.get('failedStep')}: {result.get('reason')}. {result.get('hint', '')}".strip())
    if configure.flag(env, "CROWDSTRIKE_MCP_ENABLED"):
        url = (env.get("CROWDSTRIKE_MCP_URL") or f"http://127.0.0.1:{configure.FALCON_MCP_PORT}/mcp").strip()
        code, _ = get(url)
        # falcon-mcp answers a plain GET with a 4xx (it expects MCP POSTs); any HTTP answer means it is listening.
        c.add("PASS" if code else "FAIL", "Falcon MCP server", f"listening at {url}" if code
              else f"not reachable at {url} - see data/local/logs/falcon-mcp.err.log")
    return True


def check_worker_sources(c, env, worker_health, crowdstrike):
    path = sources_file(env)
    entries = []
    if path:
        try:
            entries = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            c.add("FAIL", "Worker sources file", f"{path.name} is unreadable or not JSON")
            return []
    loaded = (worker_health or {}).get("sources")
    if crowdstrike and not any(e.get("source") == "crowdstrike" for e in entries):
        c.add("FAIL", "Worker sources", "CrowdStrike is configured but no worker source points at it - restart start_dashboard.ps1")
    elif entries and loaded is not None and loaded < len(entries):
        c.add("FAIL", "Worker sources", f"worker loaded {loaded} of {len(entries)} source(s) - restart start_dashboard.ps1")
    elif entries:
        c.add("PASS", "Worker sources", f"{len(entries)} source(s): " + ", ".join(f"{e['tenant']}/{e['source']}" for e in entries)
              + ("" if loaded is None else f"; worker reports {loaded} loaded"))
    else:
        c.add("WARN", "Worker sources", "no alert source bound; alerts arrive only through HTTP ingest")
    return entries


def check_verification(c, entries, env=None):
    autonomous = configure.flag(env or {}, "SOC_AUTONOMOUS_RESOLUTION", False)
    verifiers = [e for e in entries if isinstance(e.get("verify"), dict)]
    if autonomous:
        c.add("PASS", "Autonomous case resolution", "100% autonomous closure enabled (SOC_AUTONOMOUS_RESOLUTION=true)")
    elif verifiers:
        c.add("PASS", "Independent verification source", ", ".join(f"{e['source']} -> {e['verify'].get('source')}" for e in verifiers))
    else:
        c.add("WARN", "Independent verification source", "none bound: every investigated case is ESCALATED to an analyst with a "
              "full report and is never auto-closed. Bind a change/ITSM read source as 'verify' to allow verified closure.")


def check_notifications(c, env):
    path = (env.get("SOC_NOTIFICATION_ROUTES_FILE") or "").strip()
    auto = ROOT / "secrets" / "local" / "notification-routes.auto.json"
    target = Path(path) if path else auto if auto.exists() else None
    wanted = has(env, "SOC_SLACK_WEBHOOK_URL") or has(env, "SOC_TEAMS_WEBHOOK_URL")
    if not target:
        c.add("WARN" if not wanted else "FAIL", "Slack / Teams routes",
              "restart start_dashboard.ps1 to generate routes" if wanted else
              "not set - add SOC_SLACK_WEBHOOK_URL and/or SOC_TEAMS_WEBHOOK_URL (see CONNECT.md)")
        return
    try:
        import notifications
        routes = notifications.routes(str(target))
    except Exception as exc:  # noqa: BLE001
        c.add("FAIL", "Slack / Teams routes", f"{target.name} is invalid: {exc}")
        return
    placeholders = [r["channel"] for r in routes if "REPLACE" in r.get("endpoint", "").upper()]
    detail = ", ".join(f"{r['channel']} ({r['tenant']}, {r.get('detail')})" for r in routes)
    if placeholders:
        c.add("FAIL", "Slack / Teams routes", f"placeholder webhook URL for {', '.join(placeholders)} in {target.name}")
    else:
        c.add("PASS", "Slack / Teams routes", detail)
    beat = Path(env.get("SOC_NOTIFIER_HEARTBEAT") or os.path.join(tempfile.gettempdir(), "soc-notifier-heartbeat"))
    fresh = beat.exists() and time.time() - beat.stat().st_mtime < 30
    c.add("PASS" if fresh else "FAIL", "Notifier process", "delivering" if fresh else "not running - restart start_dashboard.ps1")


def main(argv=None):
    parser = argparse.ArgumentParser(description="AISOCBench setup checklist")
    parser.add_argument("--live", action="store_true", help="obtain a Vertex token and make one tiny model call")
    parser.add_argument("--no-color", action="store_true")
    args = parser.parse_args(argv)
    env = load_env()
    c = Checklist(color=not args.no_color and sys.stdout.isatty())
    print("AI model")
    check_model(c, env, args.live)
    print("Services")
    health = check_services(c)
    print("Alert intake")
    check_ingest(c, env)
    crowdstrike = check_crowdstrike(c, env)
    entries = check_worker_sources(c, env, health.get("Worker"), crowdstrike)
    check_verification(c, entries, env)
    print("Notifications")
    check_notifications(c, env)
    print("\nResult: " + ("FAILED - fix the FAIL items above" if c.failed else "ready (WARN items are optional)"))
    return 1 if c.failed else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    sys.exit(main())
