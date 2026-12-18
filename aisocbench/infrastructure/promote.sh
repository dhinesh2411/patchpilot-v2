#!/usr/bin/env bash
set -euo pipefail
umask 077
root=/opt/soc-workbench
mkdir -p "$root/releases"
exec 9>"$root/deploy.lock"
flock -n 9 || exit 1
candidate="$root/releases/${GITHUB_SHA:?}"
[[ $GITHUB_SHA =~ ^[0-9a-f]{40}$ && $SOC_PUBLIC_ORIGIN =~ ^https:// ]]
mkdir -p "$candidate/infrastructure"
cp compose.yaml "$candidate/"
cp infrastructure/release.yaml "$candidate/infrastructure/"
cat manifests/*/image.env > "$candidate/images.env"
for key in BACKEND FRONTEND WORKER AGENT NOTIFIER; do grep -Eq "^${key}_IMAGE=ghcr.io/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$" "$candidate/images.env"; done
ln -sfn /etc/soc-workbench/secrets "$candidate/secrets"
compose() {
  local dir="$1"; shift
  docker compose -p soc-workbench --project-directory "$dir" --env-file /etc/soc-workbench/runtime.env --env-file "$dir/images.env" -f "$dir/compose.yaml" -f "$dir/infrastructure/release.yaml" "$@"
}
prior=$(readlink -f "$root/current" || true)
compose "$candidate" config -q
compose "$candidate" pull
if [[ -f "$prior/images.env" ]]; then
  python3 scripts/backup.py "${SOC_DATA_DIR:?}/investigations.db" "$SOC_DATA_DIR/before-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT.sqlite"
fi
smoke() {
  curl -fsS --max-time 15 "$SOC_PUBLIC_ORIGIN/api/health" >/dev/null &&
  curl -fsS --max-time 15 "$SOC_PUBLIC_ORIGIN/" | grep -qi '<!doctype html' &&
  [[ $(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "$SOC_PUBLIC_ORIGIN/api/cases") == 401 ]]
}
if compose "$candidate" up -d --no-build --wait --wait-timeout 180 && smoke; then
  ln -sfn "$candidate" "$root/current.next"
  mv -Tf "$root/current.next" "$root/current"
else
  if [[ -f "$prior/images.env" ]]; then compose "$prior" up -d --no-build --wait --wait-timeout 180; smoke; fi
  exit 1
fi
