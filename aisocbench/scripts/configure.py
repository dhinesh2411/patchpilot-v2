"""Turn .env credentials into the worker source and notifier route files, so connecting CrowdStrike, Slack and Teams
needs no hand-written JSON.

    python scripts/configure.py                 # local (start_dashboard.ps1 calls this)
    python scripts/configure.py --target compose

Inputs (environment, usually loaded from .env):
  CrowdStrike : CROWDSTRIKE_ENABLED, FALCON_CLIENT_ID[_FILE], FALCON_CLIENT_SECRET[_FILE], FALCON_BASE_URL
                (the older CS_* names still work), CROWDSTRIKE_POLL_INTERVAL_SECONDS, CROWDSTRIKE_EVENT_STREAM_ENABLED
  Falcon MCP  : CROWDSTRIKE_MCP_ENABLED, CROWDSTRIKE_MCP_TRANSPORT, CROWDSTRIKE_MCP_URL, CROWDSTRIKE_MCP_AUTH_TOKEN[_FILE]
  Slack       : SOC_SLACK_WEBHOOK_URL[_FILE]
  Teams       : SOC_TEAMS_WEBHOOK_URL[_FILE]
  Tenant      : SOC_INGEST_TENANT (default "local"); SOC_NOTIFY_TENANT overrides it for notifications
  Events      : SOC_NOTIFY_EVENTS (default investigation_report)
  Critical    : SOC_NOTIFY_CRITICAL_PING (default 1: instant ping when a critical alert arrives)
  Verification: SOC_VERIFY_MCP_URL, SOC_VERIFY_TOOL, SOC_VERIFY_SOURCE (default change-management),
                SOC_VERIFY_TOKEN[_FILE], SOC_VERIFY_CLOSURE_RULES (local; attaches to the CrowdStrike source)
  Voice       : SOC_VAPI_API_KEY[_FILE], SOC_VAPI_ASSISTANT_ID, SOC_VAPI_PHONE_NUMBER_ID, SOC_ONCALL_NUMBER (local)

A file the operator points at explicitly (SOC_WORKER_SOURCES_FILE, SOC_NOTIFICATION_ROUTES_FILE) is never touched.
Local mode prints `SET KEY=VALUE` lines (paths only, never secret values) for the start script to export.
"""
import argparse
import json
import os
import re
import secrets
import sqlite3
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
CS_PORT = 4181
FALCON_MCP_PORT = 4182
# Read-only falcon-mcp module tools the worker may call (keep in sync with FALCON_TOOLS in workers/falcon.mjs).
FALCON_MCP_MODULES = "detections,hosts,intel,spotlight"
FALCON_MCP_TOOLS = ("falcon_search_hosts,falcon_get_detection_details,falcon_search_detections,"
                    "falcon_search_indicators,falcon_search_vulnerabilities")
SLACK_HOSTS = ("hooks.slack.com",)
TEAMS_SUFFIXES = (".logic.azure.com", ".powerplatform.com", ".webhook.office.com", ".azure-api.net")


def info(msg):
    print("INFO " + msg)


def warn(msg):
    print("WARN " + msg)


def load_dotenv_map(base_env=None):
    merged = dict(os.environ if base_env is None else base_env)
    explicit = (merged.get("SOC_ENV_FILE") or "").strip()
    candidates = []
    if explicit:
        path = Path(explicit)
        candidates.append(path if path.is_absolute() else ROOT / path)
    candidates.extend([ROOT / ".env", ROOT / "detections" / ".env"])
    for path in candidates:
        if not path.is_file():
            continue
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            if not key or not (key[0].isalpha() or key[0] == "_") or not all(ch.isalnum() or ch == "_" for ch in key):
                continue
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            merged.setdefault(key, val)
    return merged


def secret(env, name):
    path, value = (env.get(name + "_FILE") or "").strip(), (env.get(name) or "").strip()
    if path and value:
        raise SystemExit(f"ERROR Configure only one of {name} and {name}_FILE")
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError:
            raise SystemExit(f"ERROR {name}_FILE is set but the file cannot be read")
    return value


def falcon_secret(env, name):
    """FALCON_<name> (official falcon-mcp naming) or the original CS_<name>."""
    return secret(env, "FALCON_" + name) or secret(env, "CS_" + name)


def flag(env, name, default=False):
    value = (env.get(name) or "").strip().lower()
    if value not in ("", "true", "false", "1", "0", "yes", "no"):
        raise SystemExit(f"ERROR {name} must be true or false")
    return default if not value else value in ("true", "1", "yes")


def crowdstrike_wanted(env):
    """Credentials present and not switched off. Unset CROWDSTRIKE_ENABLED keeps older .env files working."""
    if not flag(env, "CROWDSTRIKE_ENABLED", True):
        return False
    if (env.get("CROWDSTRIKE_READ_ONLY") or "true").strip().lower() != "true":
        raise SystemExit("ERROR CROWDSTRIKE_READ_ONLY must stay true: the integration has no write operations")
    return bool(falcon_secret(env, "CLIENT_ID") and falcon_secret(env, "CLIENT_SECRET"))


def poll_seconds(env):
    """Worker -> connector cadence. With Event Streams the connector answers locally until a detection arrives."""
    if flag(env, "CROWDSTRIKE_EVENT_STREAM_ENABLED"):
        return 5
    raw = (env.get("CROWDSTRIKE_POLL_INTERVAL_SECONDS") or "60").strip()
    if not raw.isdigit() or not 10 <= int(raw) <= 3600:
        raise SystemExit("ERROR CROWDSTRIKE_POLL_INTERVAL_SECONDS must be 10-3600")
    return int(raw)


def falcon_mcp(env, key_path):
    """Context binding for the official falcon-mcp server, or None. Returns (binding, managed, key_written)."""
    if not flag(env, "CROWDSTRIKE_MCP_ENABLED"):
        return None, False, False
    transport = (env.get("CROWDSTRIKE_MCP_TRANSPORT") or "streamable-http").strip().lower()
    if transport != "streamable-http":
        raise SystemExit("ERROR CROWDSTRIKE_MCP_TRANSPORT must be streamable-http: the worker opens a short MCP session per "
                         "investigation stage, which needs a long-running falcon-mcp server rather than a stdio child")
    url = (env.get("CROWDSTRIKE_MCP_URL") or "").strip()
    managed = not url
    if url:
        site = urlsplit(url)
        local = site.hostname in ("127.0.0.1", "localhost", "::1")
        if not (site.scheme == "https" or (site.scheme == "http" and local)) or site.username or site.query or site.fragment:
            raise SystemExit("ERROR CROWDSTRIKE_MCP_URL must be an https:// falcon-mcp endpoint (http only on loopback)")
    token = secret(env, "CROWDSTRIKE_MCP_AUTH_TOKEN")
    written = False
    if token:
        if not key_path.exists() or key_path.read_text(encoding="utf-8").strip() != token:
            write_private(key_path, token)
            written = True
    elif managed:
        written = ensure_token(key_path)
    elif key_path.exists():
        key_path.unlink()
    binding = {"endpoint": url or f"http://127.0.0.1:{FALCON_MCP_PORT}/mcp", "telemetry": "crowdstrike"}
    if token or managed:
        binding["apiKeyFile"] = str(key_path)
    return binding, managed, written


def crowdstrike_source(env, tenant, token_file, context, verify=None):
    source = {"tenant": tenant, "source": "crowdstrike", "telemetry": "crowdstrike",
              "endpoint": f"http://127.0.0.1:{int(env.get('CS_MCP_PORT') or CS_PORT)}/mcp",
              "tool": "crowdstrike_alerts", "tokenFile": token_file, "pollSeconds": poll_seconds(env)}
    if context:
        source["context"] = context
    if verify:
        source["verify"] = verify
        rules = [r.strip() for r in (env.get("SOC_VERIFY_CLOSURE_RULES") or "").split(",") if r.strip()]
        if not all(IDENT.fullmatch(r) for r in rules):
            raise SystemExit("ERROR SOC_VERIFY_CLOSURE_RULES must be a comma list of rule ids")
        if rules:
            source["allowClosureFor"] = rules
    return source


IDENT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}")


def loopback_port(url):
    site = urlsplit(url)
    return site.port if site.hostname in ("127.0.0.1", "localhost", "::1") else None


def verifier(env, token_path):
    """Independent verification MCP binding (e.g. change management), or None. Mirrors workers/source.mjs checks so a
    bad .env fails here with a clear message instead of crashing the worker at startup."""
    url = (env.get("SOC_VERIFY_MCP_URL") or "").strip()
    if not url:
        return None
    site = urlsplit(url)
    local = site.hostname in ("127.0.0.1", "localhost", "::1")
    if not (site.scheme == "https" or (site.scheme == "http" and local)) or site.username or site.query or site.fragment:
        raise SystemExit("ERROR SOC_VERIFY_MCP_URL must be an https:// MCP endpoint (http only on loopback)")
    if loopback_port(url) in (int(env.get("CS_MCP_PORT") or CS_PORT), FALCON_MCP_PORT):
        raise SystemExit("ERROR SOC_VERIFY_MCP_URL must not be the CrowdStrike connector: verification needs independent telemetry")
    tool = (env.get("SOC_VERIFY_TOOL") or "").strip()
    source = (env.get("SOC_VERIFY_SOURCE") or "change-management").strip()
    if not IDENT.fullmatch(tool) or re.match(r"(falcon|crowdstrike)_", tool, re.I):
        raise SystemExit("ERROR SOC_VERIFY_TOOL must name the verifier's read tool (not a falcon_/crowdstrike_ tool)")
    if not IDENT.fullmatch(source) or source == "crowdstrike":
        raise SystemExit("ERROR SOC_VERIFY_SOURCE must be an id other than crowdstrike")
    binding = {"source": source, "endpoint": url, "tool": tool, "telemetry": source}
    token = secret(env, "SOC_VERIFY_TOKEN")
    if token:
        write_private(token_path, token)
        binding["tokenFile"] = str(token_path)
    elif token_path.exists():
        token_path.unlink()
    return binding


def voice_route(env, tenant, key_path, previous, first_event):
    """Vapi critical-incident call route, or None. One always-on on-call number."""
    key = secret(env, "SOC_VAPI_API_KEY")
    if not key:
        return None
    assistant = (env.get("SOC_VAPI_ASSISTANT_ID") or "").strip()
    phone_id = (env.get("SOC_VAPI_PHONE_NUMBER_ID") or "").strip()
    number = (env.get("SOC_ONCALL_NUMBER") or "").strip()
    if not all(re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", v) for v in (assistant, phone_id)):
        raise SystemExit("ERROR Set SOC_VAPI_ASSISTANT_ID and SOC_VAPI_PHONE_NUMBER_ID (from the Vapi dashboard)")
    if not re.fullmatch(r"\+[1-9]\d{7,14}", number):
        raise SystemExit("ERROR SOC_ONCALL_NUMBER must be an E.164 phone number, e.g. +14155550123")
    write_private(key_path, key)
    prior = next((r for r in previous if r.get("tenant") == tenant), None)
    # Keep the original start point so a restart does not skip critical alerts queued while down.
    from_event = prior["fromEvent"] if prior and isinstance(prior.get("fromEvent"), int) else max(first_event, 1)
    # shortcut: one number around the clock; hand-write SOC_VOICE_ROUTES_FILE for rotating on-call schedules.
    return {"tenant": tenant, "assistantId": assistant, "phoneNumberId": phone_id, "apiKeyFile": str(key_path),
            "fromEvent": from_event, "onCall": [{"from": 0, "until": 4102444800, "number": number}]}


def tenant_of(env, key="SOC_INGEST_TENANT"):
    tenant = (env.get(key) or env.get("SOC_INGEST_TENANT") or "local").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", tenant):
        raise SystemExit("ERROR The tenant id may contain only letters, digits, '.', '_' and '-'")
    return tenant


def write_private(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def ensure_token(path):
    if path.exists() and len(path.read_text(encoding="utf-8").strip()) >= 32:
        return False
    write_private(path, secrets.token_urlsafe(36))
    return True


def webhook(env, name, channel):
    url = secret(env, name)
    if not url:
        return None
    site = urlsplit(url)
    if site.scheme != "https" or not site.hostname or site.username or site.password or site.fragment:
        raise SystemExit(f"ERROR {name} must be an https:// webhook URL")
    host = site.hostname.lower()
    if "REPLACE" in url.upper():
        warn(f"{name} still contains a placeholder; {channel} delivery will fail until you paste the real URL")
    elif channel == "slack" and host not in SLACK_HOSTS:
        warn(f"{name} host is not hooks.slack.com; check you copied a Slack incoming-webhook URL")
    elif channel == "teams" and not host.endswith(TEAMS_SUFFIXES):
        warn(f"{name} host is not a Teams Workflows/Power Automate webhook host; check the URL")
    return url


def latest_event(db_path, tenant):
    try:
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5) as db:
            if not db.execute("SELECT 1 FROM tenants WHERE id=?", (tenant,)).fetchone():
                warn(f"tenant '{tenant}' does not exist in the database yet; create it or set SOC_INGEST_TENANT")
            return (db.execute("SELECT max(id) FROM events WHERE tenant_id=?", (tenant,)).fetchone()[0] or 0) + 1
    except sqlite3.Error:
        return 0


def build_routes(env, tenant, console, previous, first_event):
    events = [e.strip() for e in (env.get("SOC_NOTIFY_EVENTS") or "investigation_report").split(",") if e.strip()]
    if not all(re.fullmatch(r"[a-z_.-]{1,64}", e) for e in events):
        raise SystemExit("ERROR SOC_NOTIFY_EVENTS must be a comma list of event kinds, e.g. investigation_report")
    old = {(r.get("tenant"), r.get("channel")): r for r in previous}
    out = []
    for name, channel in (("SOC_SLACK_WEBHOOK_URL", "slack"), ("SOC_TEAMS_WEBHOOK_URL", "teams")):
        url = webhook(env, name, channel)
        if not url:
            continue
        prior = old.get((tenant, channel))
        # Keep the original start point so a restart neither re-sends history nor skips events queued while down.
        from_event = prior["fromEvent"] if prior and prior.get("endpoint") == url else first_event
        out.append({"tenant": tenant, "channel": channel, "endpoint": url, "console": console, "events": events,
                    "fromEvent": from_event, "detail": "full",
                    "criticalPing": (env.get("SOC_NOTIFY_CRITICAL_PING") or "1").strip() != "0"})
    return out


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []


def local(env):
    out_dir = ROOT / "secrets" / "local"
    tenant = tenant_of(env)
    exports = {}
    if crowdstrike_wanted(env):
        if not (env.get("CS_MCP_TOKEN") or env.get("CS_MCP_TOKEN_FILE")):
            token = out_dir / "cs-mcp.token"
            if ensure_token(token):
                info("generated a connector access token in secrets/local/cs-mcp.token")
            exports["CS_MCP_TOKEN_FILE"] = str(token)
        token_file = exports.get("CS_MCP_TOKEN_FILE") or (env.get("CS_MCP_TOKEN_FILE") or "").strip()
        if env.get("SOC_WORKER_SOURCES_FILE"):
            info("SOC_WORKER_SOURCES_FILE is set; leaving the operator's sources file unchanged")
        elif not token_file:
            warn("CS_MCP_TOKEN is set inline; set CS_MCP_TOKEN_FILE instead so the worker can read the same token")
        else:
            context, managed, _ = falcon_mcp(env, out_dir / "falcon-mcp.key")
            verify = verifier(env, out_dir / "verify.token")
            sources = [crowdstrike_source(env, tenant, str(Path(token_file).resolve()), context, verify)]
            path = out_dir / "sources.auto.json"
            write_private(path, json.dumps(sources, indent=2))
            exports["SOC_WORKER_SOURCES_FILE"] = str(path)
            info(f"CrowdStrike alerts -> tenant '{tenant}' (secrets/local/sources.auto.json)")
            if verify:
                info(f"verification -> {verify['source']} via {verify['endpoint']} tool {verify['tool']}")
            if context:
                info("Falcon MCP context for L1/L2/L3 -> " + ("local falcon-mcp server (started by the launcher)"
                                                               if managed else context["endpoint"]))
                if managed:
                    exports["CROWDSTRIKE_MCP_MANAGED"] = "1"
                    exports["CROWDSTRIKE_MCP_KEY_FILE"] = context["apiKeyFile"]
        exports["CROWDSTRIKE_CONNECTOR"] = "1"
    elif (env.get("SOC_VERIFY_MCP_URL") or "").strip():
        warn("SOC_VERIFY_MCP_URL is set but CrowdStrike is not configured; verification attaches to the CrowdStrike source")
    db_path = env.get("SOC_DB") or str(ROOT / "data" / "local" / "investigations.db")
    if env.get("SOC_VOICE_ROUTES_FILE"):
        info("SOC_VOICE_ROUTES_FILE is set; leaving the operator's voice routes file unchanged")
    else:
        path = out_dir / "voice-routes.auto.json"
        route = voice_route(env, tenant, out_dir / "vapi.key", read_json(path), latest_event(db_path, tenant))
        if route:
            write_private(path, json.dumps([route], indent=2))
            exports["SOC_VOICE_ROUTES_FILE"] = str(path)
            info(f"voice: critical alerts call {route['onCall'][0]['number'][:4]}*** for tenant '{tenant}' via Vapi")
        elif path.exists():
            path.unlink()
    if env.get("SOC_NOTIFICATION_ROUTES_FILE"):
        info("SOC_NOTIFICATION_ROUTES_FILE is set; leaving the operator's routes file unchanged")
    else:
        path = out_dir / "notification-routes.auto.json"
        ntenant = tenant_of(env, "SOC_NOTIFY_TENANT")
        console = (env.get("SOC_PUBLIC_ORIGIN") or "http://127.0.0.1:4190").rstrip("/")
        routes = build_routes(env, ntenant, console, read_json(path), latest_event(db_path, ntenant))
        if routes:
            write_private(path, json.dumps(routes, indent=2))
            exports["SOC_NOTIFICATION_ROUTES_FILE"] = str(path)
            info("notifications: " + ", ".join(r["channel"] for r in routes) + f" for tenant '{ntenant}' (full reports)")
        elif path.exists():
            path.unlink()
    for key, value in exports.items():
        print(f"SET {key}={value}")


def compose(env):
    tenant = tenant_of(env)
    sec = ROOT / "secrets"
    if crowdstrike_wanted(env):
        for name, file in (("CLIENT_ID", "client-id"), ("CLIENT_SECRET", "client-secret")):
            write_private(sec / "crowdstrike" / file, falcon_secret(env, name))
        if ensure_token(sec / "shared" / "cs-mcp.token"):
            info("generated secrets/shared/cs-mcp.token")
        context, managed, _ = falcon_mcp(env, sec / "shared" / "falcon-mcp.key")
        if context and context.get("apiKeyFile"):
            context["apiKeyFile"] = "/run/shared/falcon-mcp.key"
        sources = [crowdstrike_source({**env, "CS_MCP_PORT": ""}, tenant, "/run/shared/cs-mcp.token", context)]
        write_private(sec / "worker" / "sources.json", json.dumps(sources, indent=2))
        info("wrote secrets/crowdstrike/*, secrets/worker/sources.json (start with --profile crowdstrike)")
        if context:
            info("Falcon MCP context enabled" + (": start with --profile crowdstrike-mcp" if managed
                                                 else " via " + context["endpoint"]))
    elif (sec / "worker" / "sources.json").exists() and not flag(env, "CROWDSTRIKE_ENABLED", True):
        (sec / "worker" / "sources.json").unlink()
        info("CROWDSTRIKE_ENABLED=false: removed secrets/worker/sources.json")
    path = sec / "notifications" / "routes.json"
    console = (env.get("SOC_PUBLIC_ORIGIN") or "").rstrip("/")
    if not console.startswith("https://"):
        warn("SOC_PUBLIC_ORIGIN should be the public https:// console origin so report links work")
    routes = build_routes(env, tenant_of(env, "SOC_NOTIFY_TENANT"), console or "https://soc.example.invalid",
                          read_json(path), 0)
    if routes:
        write_private(path, json.dumps(routes, indent=2))
        info("wrote secrets/notifications/routes.json (start with --profile notifications)")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", choices=("local", "compose"), default="local")
    args = parser.parse_args()
    (compose if args.target == "compose" else local)(load_dotenv_map())


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    try:
        main()
    except SystemExit as exc:
        if isinstance(exc.code, str):
            print(exc.code)
            sys.exit(1)
        raise

