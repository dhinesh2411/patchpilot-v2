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
for env_file in "${ENV_CANDIDATES[@]}"; do
  [ -f "$env_file" ] || continue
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
      if [ -z "${!key+x}" ]; then
        export "$key=$val"
      fi
    fi
  done < "$env_file"
done

if [ -z "${PYTHON_BIN:-}" ]; then
  if command -v python >/dev/null 2>&1; then
    SYS_PYTHON="python"
  elif command -v python3 >/dev/null 2>&1; then
    SYS_PYTHON="python3"
  else
    echo "Error: python or python3 is required." >&2
    exit 1
  fi
  if [ ! -d "$ROOT_DIR/.venv" ]; then
    echo "==> Creating virtual environment (.venv)..."
    "$SYS_PYTHON" -m venv "$ROOT_DIR/.venv"
  fi
  if [ -x "$ROOT_DIR/.venv/bin/python" ]; then
    PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
  else
    PYTHON_BIN="$ROOT_DIR/.venv/Scripts/python.exe"
  fi
fi

NPM_BIN="${NPM_BIN:-npm}"

export SOC_DB="${SOC_DB:-$ROOT_DIR/data/local/investigations.db}"
export SOC_LOGIN_FILE="${SOC_LOGIN_FILE:-$ROOT_DIR/secrets/local/login.json}"
TENANT="${SOC_TENANT:-local}"
EMAIL="${SOC_ADMIN_EMAIL:-admin@example.test}"

echo "==> Installing Python dependencies..."
"$PYTHON_BIN" -m pip install --upgrade pip >/dev/null
"$PYTHON_BIN" -m pip install -r "$ROOT_DIR/backend/requirements.txt"
"$PYTHON_BIN" -m pip install -r "$ROOT_DIR/ai-agents/requirements.txt"

echo "==> Installing Node dependencies..."
"$NPM_BIN" ci --prefix "$ROOT_DIR/workers"
"$NPM_BIN" ci --prefix "$ROOT_DIR/frontend"

echo "==> Preparing database and migrations..."
mkdir -p "$(dirname "$SOC_DB")"
PYTHONPATH="$ROOT_DIR/backend" "$PYTHON_BIN" -m app.manage migrate

HAS_USERS="$("$PYTHON_BIN" -c "import os, sqlite3; c=sqlite3.connect(os.environ['SOC_DB']); print('1' if c.execute('SELECT 1 FROM users LIMIT 1').fetchone() else '0')")"
if [ "$HAS_USERS" = "0" ]; then
  PASSWORD="${SOC_INITIAL_PASSWORD:-${SOC_ADMIN_PASSWORD:-admin-local-dev-2026}}"
  echo "==> Provisioning initial tenant_admin ($EMAIL in tenant '$TENANT')..."
  SOC_INITIAL_PASSWORD="$PASSWORD" PYTHONPATH="$ROOT_DIR/backend" "$PYTHON_BIN" -m app.manage provision \
    --tenant "$TENANT" \
    --email "$EMAIL" \
    --role tenant_admin

  mkdir -p "$(dirname "$SOC_LOGIN_FILE")"
  SOC_LOGIN_PWD="$PASSWORD" SOC_TENANT_VAL="$TENANT" SOC_EMAIL_VAL="$EMAIL" "$PYTHON_BIN" -c "import json, os, pathlib; p = pathlib.Path(os.environ['SOC_LOGIN_FILE']); p.write_text(json.dumps({'tenant': os.environ['SOC_TENANT_VAL'], 'email': os.environ['SOC_EMAIL_VAL'], 'password': os.environ['SOC_LOGIN_PWD']}, indent=2) + '\n', encoding='utf-8')"
  chmod 600 "$SOC_LOGIN_FILE" 2>/dev/null || true
  echo "==> Saved local login credentials to $SOC_LOGIN_FILE"
else
  echo "==> Existing account(s) found in $SOC_DB; skipping user provisioning."
fi

echo "==> First-time setup complete. Run ./start_dashboard.sh to launch the workbench."
