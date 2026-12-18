#!/usr/bin/env bash
# Публикация машинных списков geoblock-scout (doh.txt / dns.txt / meta.json)
# в ветку main репозитория geoblock-scout-data (код живёт в develop).
# Использование: bash publish_github.sh
# Требует: SSH-ключ ${GEOSCOUT_DEPLOY_KEY:-$HOME/.ssh/geoscout_deploy} добавлен
# в репозиторий как Deploy key с правом записи.
set -euo pipefail

# Пути относительны расположению этого скрипта (корень репозитория geoblock-scout),
# чтобы скрипт работал на любой машине и не светил структуру дисков в публичном репозитории.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$SCRIPT_DIR"
DST="$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd)/geoblock-scout-data"
PY="$SRC/.venv/Scripts/python.exe"
[ -x "$PY" ] || PY="python"

cd "$SRC"
# RU-проверка обязательна: список публикует только резолверы, которые реально
# обходят блокировки из РФ (см. geoscout/ruvantage.py). --no-ru-check = аварийный режим.
"$PY" -m geoscout publish --report out/report.json --out out \
  --ru-ssh "${GEOSCOUT_RU_SSH:?set GEOSCOUT_RU_SSH}" \
  ${GEOSCOUT_PUBLISH_EXTRA:-}

cp out/doh.txt out/dns.txt out/meta.json "$DST/"

cd "$DST"
# списки всегда коммитятся в main; код разработки — в develop
git checkout -q main
git pull -q --ff-only origin main 2>/dev/null || true
git add -A
if git diff --cached --quiet; then
  echo "no changes"
  exit 0
fi
git -c user.name="${GIT_USER_NAME:-geoscout}" -c user.email="${GIT_USER_EMAIL:-geoscout@users.noreply.github.com}" commit -qm "dns lists $(date +%Y-%m-%dT%H:%M%z)"

if ! git remote get-url origin >/dev/null 2>&1; then
  echo "commit ready, но remote origin не задан — см. tasks/geoblock-scout.md (шаг владельца)"
  exit 0
fi

SSH_KEY="${GEOSCOUT_DEPLOY_KEY:-$HOME/.ssh/geoscout_deploy}"
GIT_SSH_COMMAND="ssh -i $SSH_KEY -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new" git push origin main
echo "pushed ok"
