#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

ENV_CANDIDATES=()
if [ -n "${SOC_ENV_FILE:-}" ]; then
  if [[ "$SOC_ENV_FILE" =~ ^([A-Za-z]:[/\\]|/) ]]; then
    ENV_CANDIDATES+=("$SOC_ENV_FILE")
  else
    ENV_CANDIDATES+=("$ROOT_DIR/$SOC_ENV_FILE")
  fi
fi
ENV_CANDIDATES+=("$ROOT_DIR/.env" "$ROOT_DIR/detections/.env")

loaded_any_env=0
env_model=""
for env_file in "${ENV_CANDIDATES[@]}"; do
  [ -f "$env_file" ] || continue
  loaded_any_env=1
  while IFS= read -r raw_line || [ -n "$raw_line" ]; do
    line="${raw_line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    case "$line" in
      ''|\#*) continue ;;
      *=*) ;;
      *) continue ;;
    esac
    key="${line%%=*}"
    val="${line#*=}"
    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    if [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      if [[ "$val" == \"*\" && "$val" == *\" && ${#val} -ge 2 ]]; then
        val="${val:1:${#val}-2}"
      elif [[ "$val" == \'*\' && "$val" == *\' && ${#val} -ge 2 ]]; then
        val="${val:1:${#val}-2}"
      fi
      if [ "$key" = "SOC_AI_MODEL" ] && [ -z "${env_model//[[:space:]]/}" ]; then
        env_model="$val"
      elif [ -z "${!key+x}" ]; then
        export "$key=$val"
      fi
    fi
  done < "$env_file"
done
if [ "$loaded_any_env" -eq 1 ]; then
  if [ -z "${env_model//[[:space:]]/}" ]; then
    export SOC_AI_MODEL="neon"
  else
    export SOC_AI_MODEL="$env_model"
  fi
elif [ -z "${SOC_AI_MODEL:-}" ]; then
  export SOC_AI_MODEL="neon"
fi
export SOC_AUTONOMOUS_RESOLUTION="${SOC_AUTONOMOUS_RESOLUTION:-true}"

if [ -z "${PYTHON_BIN:-}" ]; then
  if [ -x "$ROOT_DIR/.venv/bin/python" ]; then
    PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
  elif [ -x "$ROOT_DIR/.venv/Scripts/python.exe" ]; then
    PYTHON_BIN="$ROOT_DIR/.venv/Scripts/python.exe"
  elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
  elif command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
  else
    echo "Error: python or python3 is required." >&2
    exit 1
  fi
fi

PATCHPILOT_DIR="$ROOT_DIR/patchpilot"
PATCHPILOT_PY="$PATCHPILOT_DIR/.venv/bin/python"
[ -x "$PATCHPILOT_PY" ] || PATCHPILOT_PY="$PATCHPILOT_DIR/.venv/Scripts/python.exe"
if [ ! -x "$PATCHPILOT_PY" ]; then
  echo "==> Preparing PatchPilot backend environment (first run)..."
  "$PYTHON_BIN" -m venv "$PATCHPILOT_DIR/.venv"
  if [ -x "$PATCHPILOT_DIR/.venv/bin/python" ]; then PATCHPILOT_PY="$PATCHPILOT_DIR/.venv/bin/python"; else PATCHPILOT_PY="$PATCHPILOT_DIR/.venv/Scripts/python.exe"; fi
  "$PATCHPILOT_PY" -m pip install --quiet --disable-pip-version-check -r "$PATCHPILOT_DIR/backend/requirements.txt"
fi
PATCHPILOT_HOST="${PATCHPILOT_BIND:-0.0.0.0}"

NODE_BIN="${NODE_BIN:-node}"
NPM_BIN="${NPM_BIN:-npm}"
PORTS=(8000 8081 4174 4190 8002)

free_port() {
  local port="$1"
  if command -v lsof >/dev/null 2>&1; then
    local pids
    pids="$(lsof -tiTCP:"$port" -sTCP:LISTEN 2>/dev/null || true)"
    [ -n "$pids" ] && kill -9 $pids 2>/dev/null || true
  elif command -v fuser >/dev/null 2>&1; then
    fuser -k -n tcp "$port" 2>/dev/null || true
  elif command -v netstat.exe >/dev/null 2>&1; then
    local pid
    for pid in $(netstat.exe -ano -p TCP | tr -d '\r' | awk -v s=":${port}" '$4 == "LISTENING" && substr($2, length($2) - length(s) + 1) == s {print $5}' | sort -u); do
      [ "$pid" -gt 0 ] 2>/dev/null && MSYS_NO_PATHCONV=1 taskkill.exe /F /PID "$pid" >/dev/null 2>&1 || true
    done
  fi
}

export SOC_DB="${SOC_DB:-$ROOT_DIR/data/local/investigations.db}"
export SOC_SECURE_COOKIES="${SOC_SECURE_COOKIES:-0}"
if [ -z "${SOC_PUBLIC_ORIGIN:-}" ] || [ "${SOC_PUBLIC_ORIGIN}" = "http://127.0.0.1:4192" ]; then
  export SOC_PUBLIC_ORIGIN="http://127.0.0.1:4190"
fi
export SOC_AGENT_ORIGIN="${SOC_AGENT_ORIGIN:-http://127.0.0.1:8081}"
export SOC_RESEARCH_AGENT_ORIGIN="${SOC_RESEARCH_AGENT_ORIGIN:-$SOC_AGENT_ORIGIN}"

if ! PYTHONPATH="$ROOT_DIR/ai-agents" "$PYTHON_BIN" -c 'from analyst import Settings; Settings.load()'; then
  echo "Error: Inference configuration is invalid. Check SOC_AI_MODEL, SOC_MODEL_CATALOG, and provider settings in .env and the current shell environment." >&2
  exit 1
fi

# Turn CrowdStrike / Slack / Teams credentials from .env into the worker source files (paths only, never secret values).
configure_out="$(PYTHONPATH="$ROOT_DIR" "$PYTHON_BIN" "$ROOT_DIR/scripts/configure.py" 2>&1)" || { echo "$configure_out" >&2; exit 1; }
while IFS= read -r line; do
  line="${line%$'\r'}"
  case "$line" in
    "SET "*) pair="${line#SET }"; export "${pair%%=*}=${pair#*=}" ;;
    "WARN "*) echo "  ! ${line#WARN }" ;;
    "INFO "*) echo "  - ${line#INFO }" ;;
  esac
done <<< "$configure_out"
CS_PORT="${CS_MCP_PORT:-4181}"
[ "${CROWDSTRIKE_CONNECTOR:-}" = "1" ] && PORTS+=("$CS_PORT")
[ "${CROWDSTRIKE_CONNECTOR:-}" = "1" ] && [ "${CROWDSTRIKE_MCP_MANAGED:-}" = "1" ] && PORTS+=(4182)

for port in "${PORTS[@]}"; do
  free_port "$port"
done

LOG_DIR="$ROOT_DIR/data/local/logs"
mkdir -p "$LOG_DIR" "$(dirname "$SOC_DB")"

PYTHONPATH="$ROOT_DIR/backend" "$PYTHON_BIN" -m app.manage migrate

PIDS=()
NAMES=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup INT TERM EXIT

PYTHONPATH="$ROOT_DIR/backend" nohup "$PYTHON_BIN" -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log >"$LOG_DIR/backend.out.log" 2>"$LOG_DIR/backend.err.log" </dev/null &
PIDS+=($!); NAMES+=(backend)

PYTHONPATH="$ROOT_DIR/ai-agents" nohup "$PYTHON_BIN" -m service >"$LOG_DIR/agent.out.log" 2>"$LOG_DIR/agent.err.log" </dev/null &
PIDS+=($!); NAMES+=(agent)

EXTRA_HEALTH=""
if [ "${CROWDSTRIKE_CONNECTOR:-}" = "1" ]; then
  echo "Checking CrowdStrike API access (read-only)..."
  "$NODE_BIN" "$ROOT_DIR/integrations/crowdstrike/alerts-mcp.mjs" --check || echo "  The rest of the workbench will start; the worker keeps retrying the connector."
  nohup "$NODE_BIN" "$ROOT_DIR/integrations/crowdstrike/alerts-mcp.mjs" >"$LOG_DIR/crowdstrike.out.log" 2>"$LOG_DIR/crowdstrike.err.log" </dev/null &
  PIDS+=($!); NAMES+=(crowdstrike)
  EXTRA_HEALTH=",'http://127.0.0.1:$CS_PORT/health'"
  if [ "${CROWDSTRIKE_MCP_MANAGED:-}" = "1" ]; then
    echo "  Falcon MCP : starting read-only falcon-mcp on 127.0.0.1:4182 (first start installs it)"
    PYTHONPATH="$ROOT_DIR" nohup "$PYTHON_BIN" "$ROOT_DIR/scripts/run_falcon_mcp.py" >"$LOG_DIR/falcon-mcp.out.log" 2>"$LOG_DIR/falcon-mcp.err.log" </dev/null &
    PIDS+=($!); NAMES+=(falcon-mcp)
  fi
fi

nohup "$NODE_BIN" "$ROOT_DIR/workers/main.mjs" >"$LOG_DIR/worker.out.log" 2>"$LOG_DIR/worker.err.log" </dev/null &
PIDS+=($!); NAMES+=(worker)

nohup "$NPM_BIN" run dev --prefix "$ROOT_DIR/frontend" -- --host 127.0.0.1 --port 4190 --bypass-lock >"$LOG_DIR/frontend.out.log" 2>"$LOG_DIR/frontend.err.log" </dev/null &
PIDS+=($!); NAMES+=(frontend)

if [ ! -f "$PATCHPILOT_DIR/.env" ]; then
  echo "  ! patchpilot/.env not found - PatchPilot LLM agents will report LLM NOT CONFIGURED until configured."
fi
PYTHONPATH="$PATCHPILOT_DIR/backend" nohup "$PATCHPILOT_PY" -m uvicorn app.main:app --host "$PATCHPILOT_HOST" --port 8002 --app-dir "$PATCHPILOT_DIR/backend" >"$LOG_DIR/patchpilot.out.log" 2>"$LOG_DIR/patchpilot.err.log" </dev/null &
PIDS+=($!); NAMES+=(patchpilot)

ready=0
for _ in $(seq 1 60); do
  for pid in "${PIDS[@]}"; do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "Error: A service exited during startup. Check logs in $LOG_DIR." >&2
      exit 1
    fi
  done
  if "$PYTHON_BIN" -c "import urllib.request
for u in ('http://127.0.0.1:8000/api/health','http://127.0.0.1:8081/health','http://127.0.0.1:4174/health','http://127.0.0.1:8002/api/health','http://127.0.0.1:4190/'$EXTRA_HEALTH):
    urllib.request.urlopen(u, timeout=2).close()" 2>/dev/null; then
    ready=1
    break
  fi
  sleep 1
done

if [ "$ready" -ne 1 ]; then
  echo "Error: Services did not become healthy. Check logs in $LOG_DIR." >&2
  exit 1
fi

trap - INT TERM EXIT
for i in "${!PIDS[@]}"; do printf "%s=%s\n" "${NAMES[$i]}" "${PIDS[$i]}"; done > "$LOG_DIR/dashboard.pids"

echo "Autonomous SOC Workbench running in background:"
echo "  Console : http://127.0.0.1:4190/"
echo "  Backend : http://127.0.0.1:8000/api/health"
echo "  Agent   : http://127.0.0.1:8081/health"
echo "  Worker  : http://127.0.0.1:4174/health"
echo "  PatchPilot : http://127.0.0.1:8002/api/health  (patch-management backend, bind $PATCHPILOT_HOST; console: http://127.0.0.1:8002/)"
echo "Service logs: $LOG_DIR"
echo "PID file    : $LOG_DIR/dashboard.pids"
