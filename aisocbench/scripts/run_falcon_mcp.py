"""Run the official CrowdStrike falcon-mcp server for local (non-Docker) use, locked to read-only.

    python scripts/run_falcon_mcp.py          # started by start_dashboard.ps1 / start_dashboard.sh

Reads FALCON_CLIENT_ID / FALCON_CLIENT_SECRET (or CS_*, or their _FILE variants), FALCON_BASE_URL, FALCON_MEMBER_CID and
the API key file written by scripts/configure.py (CROWDSTRIKE_MCP_KEY_FILE). Installs the pinned falcon-mcp package into
this Python environment the first time it is needed. The server binds to loopback only, registers no tool that mutates
tenant state (--read-only) and loads only the investigation tools the worker uses (--tools).
"""
import os
import subprocess
import time
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import configure  # noqa: E402

VERSION = "0.20.2"
PORT = configure.FALCON_MCP_PORT


def server_args():
    return ["falcon-mcp", "--transport", "streamable-http", "--host", "127.0.0.1", "--port", str(PORT),
            "--modules", configure.FALCON_MCP_MODULES, "--tools", configure.FALCON_MCP_TOOLS, "--read-only"]


def server_env(env):
    client_id, client_secret = configure.falcon_secret(env, "CLIENT_ID"), configure.falcon_secret(env, "CLIENT_SECRET")
    if not client_id or not client_secret:
        raise SystemExit("ERROR Configure FALCON_CLIENT_ID and FALCON_CLIENT_SECRET")
    key_file = (env.get("CROWDSTRIKE_MCP_KEY_FILE") or "").strip()
    out = {"FALCON_CLIENT_ID": client_id, "FALCON_CLIENT_SECRET": client_secret, "FALCON_MCP_READ_ONLY": "true",
           "FALCON_BASE_URL": (env.get("FALCON_BASE_URL") or env.get("CS_BASE_URL") or "https://api.crowdstrike.com").strip(),
           "FALCON_MCP_USER_AGENT_COMMENT": "aisocbench"}
    if key_file:
        out["FALCON_MCP_API_KEY"] = Path(key_file).read_text(encoding="utf-8").strip()
    member = (env.get("FALCON_MEMBER_CID") or env.get("CS_MEMBER_CID") or "").strip()
    if member:
        out["FALCON_MEMBER_CID"] = member
    # Never inherit tool filters that could widen the surface.
    for name in ("FALCON_MCP_TOOLS", "FALCON_MCP_EXCLUDE_TOOLS", "FALCON_MCP_DYNAMIC", "FALCON_MCP_MODULES"):
        out[name] = ""
    return out


def main():
    env = configure.load_dotenv_map()
    os.environ.update(server_env(env))
    try:
        from falcon_mcp.server import main as run
    except ImportError:
        print(f"Installing falcon-mcp {VERSION} (official CrowdStrike MCP server)...", file=sys.stderr)
        subprocess.run([sys.executable, "-m", "pip", "install", "--disable-pip-version-check", f"falcon-mcp=={VERSION}"],
                       check=True)
        from falcon_mcp.server import main as run
    # falcon-mcp authenticates at startup and exits on failure. Keep retrying so a credential or network problem shows
    # up as "Falcon MCP unavailable" in Settings instead of stopping the launcher, which treats any exit as fatal.
    for attempt in range(1_000_000):
        sys.argv = server_args()
        try:
            run()
            return
        except SystemExit as exc:
            if exc.code == 0:
                return
        wait = min(300, 15 * 2 ** min(attempt, 4))
        print(f"falcon-mcp stopped; retrying in {wait}s (check FALCON_CLIENT_ID/SECRET, FALCON_BASE_URL, API scopes)",
              file=sys.stderr, flush=True)
        time.sleep(wait)


if __name__ == "__main__":
    main()
