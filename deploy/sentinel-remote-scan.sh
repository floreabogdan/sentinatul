#!/bin/sh
# Scan the inventories the probes uploaded (data/scan-queue/*.json, written by the probe API),
# then import them. Started by sentinel-remote-scan.path; runs as user dev (docker group).
# Trivy runs offline (--network none, no capabilities, read-only cache) on the DB the nightly scan
# keeps current; the lock keeps it off that cache while the nightly scan updates it.
set -eu
APP=${SENTINEL_APP:-/var/www/utils/sentinel}
cd "$APP"
rc=0
flock -w 3600 "$APP/data/trivy-cache.lock" \
    python3 collector/sentinel-collect.py --remote "$APP/data" --cache "$APP/data/trivy-cache" || rc=$?
# import whatever was scanned, even if one job failed; report the scan's status
docker compose exec -T app python -m sentinel sync
exit "$rc"
