"""Private WSGI service for model inference. Production entry point is service:app."""
import hmac
import json
import os
import re
import secrets
import sys
import time
from http import HTTPStatus
from pathlib import Path
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIServer, make_server

from registry import view
from analyst import LIMIT, Problem, Settings, analyze

ROOT = Path(__file__).resolve().parent.parent


def _autoload_dotenv():
    if (
        os.environ.get("PYTEST_CURRENT_TEST")
        or os.environ.get("SOC_SKIP_DOTENV") == "1"
        or "pytest" in sys.modules
        or "unittest" in sys.modules
    ):
        return
    explicit = (os.environ.get("SOC_ENV_FILE") or "").strip()
    candidates = []
    if explicit:
        p = Path(explicit)
        candidates.append(p if p.is_absolute() else ROOT / p)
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
            if not key or not (key[0].isalpha() or key[0] == "_") or not all(c.isalnum() or c == "_" for c in key):
                continue
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            os.environ.setdefault(key, val)

TRACE = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}")


def application(settings, execute=analyze):
    def handle(env, respond):
        start = time.monotonic()
        status, result = 200, None
        path = env.get("PATH_INFO")
        trace = TRACE.fullmatch(env.get("HTTP_TRACEPARENT", ""))
        trace_id = trace.group(1) if trace and int(trace.group(1), 16) and int(trace.group(2), 16) else secrets.token_hex(16)
        try:
            if env["REQUEST_METHOD"] == "GET" and path in ("/health", "/ready"):
                if path == "/ready" and not settings.configured:
                    raise Problem(503, "agent_unconfigured")
                result = {"status": "available", "modelConfigured": settings.configured}
            elif path == "/v1/registry" and env["REQUEST_METHOD"] == "GET":
                supplied = env.get("HTTP_AUTHORIZATION","").encode()
                if not settings.token or not hmac.compare_digest(supplied,("Bearer "+settings.token).encode()):
                    raise Problem(401,"unauthorized")
                result = {"roles":view(settings.configured)}
            elif path == "/v1/analyze" and env["REQUEST_METHOD"] == "POST":
                auth = env.get("HTTP_AUTHORIZATION", "").encode("utf8")
                if not settings.token or not hmac.compare_digest(auth, ("Bearer " + settings.token).encode()):
                    raise Problem(401, "unauthorized")
                if env.get("CONTENT_TYPE", "").split(";")[0].strip() != "application/json":
                    raise Problem(415, "invalid_content_type")
                size = env.get("CONTENT_LENGTH", "")
                if not size.isascii() or not size.isdecimal() or len(size) > 8 or not 0 < int(size) <= LIMIT:
                    raise Problem(413, "invalid_body_size")
                try:
                    body = json.loads(env["wsgi.input"].read(int(size)))
                except (ValueError, RecursionError):
                    raise Problem(400, "invalid_json") from None
                result = execute(settings, body)
            else:
                raise Problem(404, "unknown_route")
        except Problem as err:
            status, result = err.status, {"error": err.code}
        except Exception:
            status, result = 500, {"error": "agent_error"}
        print(json.dumps({"service": "agent", "route": path if path in ("/health", "/ready", "/v1/registry", "/v1/analyze") else "unknown",
                          "status": status, "durationMs": round(1000 * (time.monotonic() - start)), "traceId": trace_id}), flush=True)
        content = json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf8")
        respond(f"{status} {HTTPStatus(status).phrase}", [("Content-Type", "application/json"),
                ("Cache-Control", "no-store"), ("Content-Length", str(len(content)))])
        return [content]
    return handle


_autoload_dotenv()
app = application(Settings.load())


class ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def serve(host="127.0.0.1", port=8081, app_obj=None):
    server = make_server(
        host,
        port,
        app if app_obj is None else app_obj,
        server_class=ThreadingWSGIServer,
    )
    print(f"Agent WSGI listening on {host}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    serve()
