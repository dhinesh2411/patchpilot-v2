#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ -z "$ROOT_DIR" ] || [ "$ROOT_DIR" = "/" ]; then
  echo "Error: refusing to run with unsafe ROOT_DIR='$ROOT_DIR'." >&2
  exit 1
fi

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run|-n)
      DRY_RUN=1
      ;;
    --help|-h)
      cat <<'EOF'
Usage: ./clear_cache.sh [--dry-run|-n] [--help|-h]

Clears local runtime data, databases, secrets, build artifacts, and caches
while preserving .venv, node_modules, .env, .git, .worktrees, and tracked source files.

Options:
  -n, --dry-run   Show what would be removed without deleting anything
  -h, --help      Show this help message
EOF
      exit 0
      ;;
    *)
      echo "Error: unknown option '$arg'. Use --help for usage." >&2
      exit 1
      ;;
  esac
done

cd "$ROOT_DIR"

TARGETS=()

for rel in data secrets; do
  if [ -e "$ROOT_DIR/$rel" ]; then
    TARGETS+=("$rel")
  fi
done

while IFS= read -r -d '' path; do
  TARGETS+=("${path#./}")
done < <(
  find . -mindepth 1 \
    \( -name .git -o -name .venv -o -name node_modules -o -name .worktrees -o -path ./data -o -path ./secrets \) -prune \
    -o \
    \( \
      -type d \( \
        -name __pycache__ \
        -o -name .pytest_cache \
        -o -name .ruff_cache \
        -o -name .mypy_cache \
        -o -name dist \
        -o -name .vite \
        -o -name .vitest \
        -o -name .cache \
        -o -name coverage \
        -o -name htmlcov \
        -o -name artifacts \
        -o -name playwright-report \
        -o -name test-results \
        -o -name .eggs \
        -o -name '*.egg-info' \
      \) -prune -print0 \
      -o \
      -type f \( \
        -name '*.pyc' \
        -o -name '*.pyo' \
        -o -name '*.tsbuildinfo' \
        -o -name '.eslintcache' \
        -o -name '.coverage' \
        -o -name '.coverage.*' \
        -o -name '*.db' \
        -o -name '*.db-wal' \
        -o -name '*.db-shm' \
        -o -name '*.db-journal' \
        -o -name '*.sqlite' \
        -o -name '*.sqlite3' \
        -o -name '*.sqlite-wal' \
        -o -name '*.sqlite-shm' \
        -o -name '*.sqlite-journal' \
        -o -name '*.sqlite3-wal' \
        -o -name '*.sqlite3-shm' \
        -o -name '*.sqlite3-journal' \
      \) -print0 \
    \)
)

if [ "$DRY_RUN" -eq 1 ]; then
  echo "==> Dry run: inspecting caches and local data in $ROOT_DIR..."
else
  echo "==> Clearing caches and local data in $ROOT_DIR..."
fi

COUNT=0
if [ "${#TARGETS[@]}" -gt 0 ]; then
  for rel_path in "${TARGETS[@]}"; do
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "  [dry-run] $rel_path"
    else
      rm -rf -- "$ROOT_DIR/$rel_path"
      echo "  removed: $rel_path"
    fi
    COUNT=$((COUNT + 1))
  done
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "==> Dry run complete ($COUNT item(s) would be removed)."
else
  echo "==> Fresh start clean complete ($COUNT item(s) removed)."
  echo "==> Preserved: .venv, node_modules, .env*, and tracked source files."
  echo "==> Run ./first_time.sh to re-initialize the database and local credentials."
fi
