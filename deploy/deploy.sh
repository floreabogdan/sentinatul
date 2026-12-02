#!/bin/sh
# Deploy Sentinel on redwood-staging, exactly like the manual deploys:
#   git pull → build app image → stop app → DB backup → migration → start app → wait healthy → /login 200
#
# Run as the repo owner (dev, in the docker group) from anywhere:
#   /var/www/utils/sentinel/deploy/deploy.sh             normal deploy (pull first)
#   /var/www/utils/sentinel/deploy/deploy.sh --no-pull   rebuild/restart the checked-out commit
# Safe to run from a CI job over ssh (ssh -tt):
# no pagers, no prompts, every failure exits non-zero. Prints no secrets (.env is never read here).
set -eu

export GIT_PAGER=cat PAGER=cat LESS=FRX GIT_TERMINAL_PROMPT=0 COMPOSE_PROGRESS=plain

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
SELF=deploy/deploy.sh
CONTAINER=sentinel
HEALTH_TIMEOUT=${HEALTH_TIMEOUT:-180}
KEEP_BACKUPS=5

log() { printf '[deploy %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() { log "ERROR: $*"; exit 1; }

PULL=1
for a in "$@"; do
  case "$a" in
    --no-pull) PULL=0 ;;
    *) die "unknown option: $a" ;;
  esac
done

# one deploy at a time (pipeline + a manual run must not interleave)
if [ -z "${SENTINEL_DEPLOY_LOCKED:-}" ]; then
  command -v flock >/dev/null || die "flock not found"
  export SENTINEL_DEPLOY_LOCKED=1
  exec flock -w 600 "$ROOT/data/.deploy.lock" "$ROOT/$SELF" "$@"
fi

[ -f .env ] || die ".env missing in $ROOT"
command -v docker >/dev/null || die "docker not found"
docker compose version >/dev/null 2>&1 || die "docker compose v2 not available"
mkdir -p data/remote-logs     # logs-part5: owned by this user, not created by Docker as root on the crowdsec mount

PREV=${SENTINEL_DEPLOY_PREV:-$(git rev-parse HEAD)}   # kept across the re-exec below
if [ "$PULL" = 1 ]; then
  [ -z "$(git status --porcelain --untracked-files=no)" ] || die "tracked files changed on the server (git status): refusing to pull"
  BEFORE=$(git hash-object "$SELF")
  log "git pull --ff-only (was $(git rev-parse --short HEAD))"
  git pull --ff-only --quiet
  if [ "$(git hash-object "$SELF")" != "$BEFORE" ]; then
    log "deploy.sh changed in this pull: re-running the new version"
    export SENTINEL_DEPLOY_PREV="$PREV"
    exec "$ROOT/$SELF" --no-pull
  fi
fi
NEW=$(git rev-parse HEAD)
log "deploying $(git log -1 --format='%h %s' HEAD)"

# keep the running image as :previous, so a code rollback needs no rebuild
if docker image inspect redwood/sentinel:local >/dev/null 2>&1; then
  docker tag redwood/sentinel:local redwood/sentinel:previous
fi

# no pipe after build: its exit status must stop the deploy (a "| tail" once hid a failed build)
log "docker compose build app"
docker compose build app || die "image build failed — nothing was stopped, the old app still runs"

log "docker compose stop app"
docker compose stop app

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
BACKUP="data/sentinel.db.pre-deploy-$STAMP"
if [ -f data/sentinel.db ]; then
  log "backup → $BACKUP"
  python3 - "$BACKUP" <<'EOF' || { docker compose up -d app; die "DB backup failed — app restarted on the old image"; }
import sqlite3, sys
src = sqlite3.connect("file:data/sentinel.db?mode=ro", uri=True)
dst = sqlite3.connect(sys.argv[1])
src.backup(dst)
dst.close(); src.close()
EOF
  # keep the newest $KEEP_BACKUPS pre-deploy backups (names sort by time)
  ls -1 data/sentinel.db.pre-deploy-* 2>/dev/null | sort -r | tail -n +$((KEEP_BACKUPS + 1)) | while read -r f; do
    rm -f -- "$f"
  done
fi

rollback_hint() {
  log "ROLLBACK (by hand, as $(id -un) in $ROOT):"
  log "  docker compose stop app"
  if [ -n "${BACKUP:-}" ] && [ -f "$BACKUP" ]; then
    log "  cp $BACKUP data/sentinel.db"
  fi
  log "  git checkout $PREV   # was HEAD before this deploy; then git checkout main after the fix"
  log "  docker tag redwood/sentinel:previous redwood/sentinel:local && docker compose up -d --no-build app"
  return 0
}

log "migration (python -m sentinel server list)"
if ! docker compose run --rm --no-deps app python -m sentinel server list >/dev/null; then
  rollback_hint
  die "migration failed — app is stopped"
fi

log "docker compose up -d app"
docker compose up -d --no-build app

log "waiting for healthy (max ${HEALTH_TIMEOUT}s)"
waited=0
while :; do
  status=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$CONTAINER" 2>/dev/null || echo missing)
  [ "$status" = healthy ] && break
  if [ "$status" = unhealthy ] || [ "$waited" -ge "$HEALTH_TIMEOUT" ]; then
    log "container status: $status — last log lines:"
    docker compose logs --no-color --tail 60 app || true
    rollback_hint
    die "app did not become healthy"
  fi
  sleep 5
  waited=$((waited + 5))
done

code=$(docker exec "$CONTAINER" python -c "
import urllib.request, urllib.error
try:
    print(urllib.request.urlopen('http://127.0.0.1:8090/login', timeout=10).status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print(0)
" 2>/dev/null || echo 0)
if [ "$code" != 200 ]; then
  docker compose logs --no-color --tail 60 app || true
  rollback_hint
  die "/login answered $code"
fi

log "OK: $(git rev-parse --short "$PREV") → $(git rev-parse --short "$NEW"), healthy, /login 200"
