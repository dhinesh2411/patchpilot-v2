#!/usr/bin/env bash
# One-command launcher for the full application (backend, AI agent, worker, frontend).
# Runs first-time setup if needed, ensures the login account, then starts everything.
# Login ID / password come from .env (SOC_ADMIN_EMAIL / SOC_ADMIN_PASSWORD); defaults are used if unset.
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

env_value() {
  local f val=""
  for f in "${ENV_CANDIDATES[@]}"; do
    [ -f "$f" ] || continue
    val="$(grep -E "^[[:space:]]*$1[[:space:]]*=" "$f" | tail -n1 | cut -d= -f2- | tr -d '\r' \
      | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/" || true)"
    [ -n "$val" ] && { printf '%s' "$val"; return 0; }
  done
}

LOGIN_EMAIL="${SOC_ADMIN_EMAIL:-$(env_value SOC_ADMIN_EMAIL)}"; LOGIN_EMAIL="${LOGIN_EMAIL:-admin@example.test}"
LOGIN_PASSWORD="${SOC_ADMIN_PASSWORD:-$(env_value SOC_ADMIN_PASSWORD)}"; LOGIN_PASSWORD="${LOGIN_PASSWORD:-SocAdmin@2026!}"
TENANT="${SOC_TENANT:-$(env_value SOC_TENANT)}"; TENANT="${TENANT:-local}"
if [ "${#LOGIN_PASSWORD}" -lt 14 ]; then echo "SOC_ADMIN_PASSWORD must be at least 14 characters." >&2; exit 1; fi

if [ -x "$ROOT_DIR/.venv/bin/python" ]; then PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
elif [ -x "$ROOT_DIR/.venv/Scripts/python.exe" ]; then PYTHON_BIN="$ROOT_DIR/.venv/Scripts/python.exe"
else PYTHON_BIN=""; fi

if [ -z "$PYTHON_BIN" ] || [ ! -f "$ROOT_DIR/frontend/node_modules/vite/bin/vite.js" ] || [ ! -f "$ROOT_DIR/frontend/node_modules/react/package.json" ] || [ ! -d "$ROOT_DIR/workers/node_modules" ]; then
  echo "==> Dependencies missing; running first-time setup..."
  bash "$ROOT_DIR/first_time.sh"
  if [ -x "$ROOT_DIR/.venv/bin/python" ]; then PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
  else PYTHON_BIN="$ROOT_DIR/.venv/Scripts/python.exe"; fi
fi

export SOC_DB="${SOC_DB:-$ROOT_DIR/data/local/investigations.db}"
mkdir -p "$(dirname "$SOC_DB")"
echo "==> Ensuring login account $LOGIN_EMAIL ..."
SOC_INITIAL_PASSWORD="$LOGIN_PASSWORD" PYTHONPATH="$ROOT_DIR/backend" \
  "$PYTHON_BIN" -m app.manage ensure-user --tenant "$TENANT" --email "$LOGIN_EMAIL" --role tenant_admin

echo
echo "=================================================="
echo "  URL      : http://127.0.0.1:4190/"
echo "  Login ID : $LOGIN_EMAIL"
echo "  Password : $LOGIN_PASSWORD"
echo "=================================================="
echo

exec bash "$ROOT_DIR/start_dashboard.sh"
