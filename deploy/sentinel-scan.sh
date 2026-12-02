#!/bin/sh
# Nightly: scan the host, images and lockfiles, rescan the remote servers' inventories, then import + enrich + mail new P1/P2.
# Runs as user dev (docker group); no root needed.
# Both Trivy steps hold the lock sentinel-remote-scan.sh takes, so a remote scan never reads the
# Trivy cache while this one downloads the DB into it.
# staging-on-probe A8: once redwood-staging uses the probe (`python -m sentinel server use-probe redwood-staging`)
# the probe brings host, kernel and lockfiles; this script then only refreshes the Trivy DB, scans the local
# Docker images (the bridge until probe 1.6 sees libraries inside images) and rescans every probe inventory.
set -eu
APP=${SENTINEL_APP:-/var/www/utils/sentinel}
LOCK="$APP/data/trivy-cache.lock"
cd "$APP"
# who brings this host's data: "collector" (the old way) or "probe". The app is asked twice, a minute apart
# (a restart during the deploy); still no answer = this host's own scan is skipped (running the old collect
# on a probe-run host would mix two sources), but the Trivy DB and the other servers' rescans still run
# (review M5) and the script ends non-zero.
MODE=""
for try in 1 2; do
    MODE=$(docker compose exec -T app python -m sentinel server collector redwood-staging) && break
    MODE=""
    [ "$try" -eq 1 ] && sleep "${SENTINEL_RETRY_WAIT:-60}"
done
failed=0
rc=0
if [ "$MODE" = "probe" ] || [ -z "$MODE" ]; then
    [ -z "$MODE" ] && echo "sentinel: cannot ask the app whether redwood-staging uses the probe;" \
        "this host's own scan skipped, the other servers are still rescanned" >&2 && failed=1
    # a lock timeout (flock exit 75) skips the local steps but still rescans and imports
    flock -E 75 -w 3600 "$LOCK" \
        python3 collector/sentinel-collect.py --update-db --cache "$APP/data/trivy-cache" || rc=$?
    if [ "$rc" -eq 75 ]; then
        echo "sentinel: Trivy cache lock busy for 1h, DB update and local image scan skipped" >&2
    elif [ "$rc" -ne 0 ]; then
        exit "$rc"
    elif [ "$MODE" = "probe" ]; then
        flock -w 3600 "$LOCK" \
            python3 collector/sentinel-collect.py --local-images --out "$APP/data/inbox" \
            --cache "$APP/data/trivy-cache" --keep 14 \
            || echo "sentinel: local image scan failed or incomplete (see above)" >&2
    fi
elif [ "$MODE" = "collector" ]; then
    # a lock timeout (flock exit 75) skips this scan but still imports; a failing collect stops here, as before
    flock -E 75 -w 3600 "$LOCK" \
        python3 collector/sentinel-collect.py --out "$APP/data/inbox" --cache "$APP/data/trivy-cache" \
        --projects /var/www/docker /var/www/utils --keep 14 || rc=$?
    if [ "$rc" -eq 75 ]; then
        echo "sentinel: Trivy cache lock busy for 1h, local scan skipped" >&2
    elif [ "$rc" -ne 0 ]; then
        exit "$rc"
    fi
else
    echo "sentinel: unexpected answer from 'server collector': $MODE; nothing scanned" >&2
    exit 1
fi
# the servers' newest probe inventories (redwood-staging's too once it uses the probe), against the DB just
# updated (offline, no network); a failed rescan (or lock timeout) must not keep the import from running
flock -w 3600 "$LOCK" \
    python3 collector/sentinel-collect.py --rescan-remote "$APP/data" --cache "$APP/data/trivy-cache" \
    || echo "sentinel: remote rescan failed (see above)" >&2
# with the app down the import fails too; the rescans wait in data/inbox for the next sync
docker compose exec -T app python -m sentinel sync || failed=1
exit "$failed"
