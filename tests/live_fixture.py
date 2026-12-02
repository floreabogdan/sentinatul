"""Plan 04 live: a Sentinel DB with server meridian, project shop (containers shop-php, shop-cron, site
shop.example.ro) and the design §6.3 example beat body."""
from __future__ import annotations

import copy
import gzip
import json

from sentinel import servers
from sentinel.db import connect
from tests.test_phase23 import settings_for

AT = "2026-11-27T10:00:00+00:00"

BODY = {
    "schema": 1, "at": 1764238622,
    "probe": {"version": "2.0.0", "seq": 9, "rss_kib": 41200, "outbox": {"files": 0, "bytes": 0},
              "last": {"audit": {"at": "2026-11-27T09:50:00Z", "seconds": 41.2, "error": ""},
                       "inventory": {"at": "2026-11-27T03:00:00Z", "seconds": 512.0, "error": ""}}},
    "host": {"load": [0.4, 0.5, 0.6], "mem_total": 67108864000, "mem_avail": 31000000000,
             "disks": [{"mount": "/", "used_pct": 71}]},
    "containers": [{"name": "shop-php", "state": "running", "health": "healthy", "restarts": 0,
                    "cpu": 12.5, "mem": 734003200, "mem_limit": 2147483648, "rx": 1200000, "tx": 800000,
                    "pids": 14}],
    "events": [{"t": 1764238500, "action": "die", "container": "shop-cron", "image": "shop-php:latest",
                "exit": 137}],
    "events_truncated": False,
    "sites": [{"site": "shop.example.ro", "addr": "127.0.0.1:443", "status": 200, "ms": 182, "bytes": 51234,
               "location": "", "tls_ok": True, "tls_days": 61, "error": ""}],
}


def live_db(tmp_path):
    """(settings, connection, server row of meridian) with project shop of plan 03 on meridian."""
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, _token = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    facts = json.dumps({"sites": ["shop.example.ro"], "containers": ["shop-php", "shop-cron"]})
    c.execute("INSERT INTO projects(server_id, key, name, path, kind, facts, first_seen, last_seen)"
              " VALUES(?, 'shop', 'shop', '/var/www/docker/shop', 'magento2', ?, ?, ?)", (sid, facts, AT, AT))
    for name in ("shop-php", "shop-cron"):
        c.execute("INSERT INTO containers(server_id, name, project_key, facts, state, first_seen, last_seen)"
                  " VALUES(?, ?, 'shop', '{}', 'running', ?, ?)", (sid, name, AT, AT))
    c.commit()
    return s, c, servers.get(c, sid)


def beat_body(**over) -> dict:
    """The §6.3 example body; each keyword replaces that top-level key (None drops it)."""
    doc = copy.deepcopy(BODY)
    doc.update(over)
    return {k: v for k, v in doc.items() if v is not None}       # containers=None drops the key


def gz(doc) -> bytes:
    return gzip.compress(json.dumps(doc).encode())


def seed_pages(c, s, now: int) -> None:
    """On roles_fixture's redwood-staging (server 1): projects alpha, beta with sites, containers alpha-php (running)
    and beta-php (exited), two beats, an error signature per project and three CrowdSec alerts (2 alpha, 1 beta)."""
    import datetime as dt

    from sentinel import live

    def iso(t):
        return dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat(timespec="seconds")
    at = iso(now)
    for key in ("alpha", "beta"):
        facts = json.dumps({"sites": [f"{key}.example.com"]})
        c.execute("INSERT OR IGNORE INTO projects(server_id, key, name, path, kind, facts, first_seen, last_seen)"
                  " VALUES(1, ?, ?, ?, 'unknown', ?, ?, ?)", (key, key, f"/var/www/docker/{key}", facts, at, at))
        row = c.execute("SELECT facts FROM projects WHERE server_id = 1 AND key = ?", (key,)).fetchone()
        old = json.loads(row["facts"] or "{}") if row else {}
        old = old if isinstance(old, dict) else {}
        if f"{key}.example.com" not in (old.get("sites") or []):       # keep the other facts (seed_rich, plan 03)
            old["sites"] = list(old.get("sites") or []) + [f"{key}.example.com"]
        c.execute("UPDATE projects SET facts = ? WHERE server_id = 1 AND key = ?", (json.dumps(old), key))
        c.execute("INSERT OR IGNORE INTO containers(server_id, name, project_key, facts, first_seen, last_seen)"
                  " VALUES(1, ?, ?, '{}', ?, ?)", (f"{key}-php", key, at, at))
        c.execute("UPDATE containers SET project_key = ?, gone_at = NULL WHERE server_id = 1 AND name = ?",
                  (key, f"{key}-php"))
    c.commit()
    mib = 1 << 20
    body = beat_body(
        containers=[{"name": "alpha-php", "state": "running", "health": "", "cpu": 10, "mem": 100 * mib,
                     "mem_limit": 200 * mib},
                    {"name": "beta-php", "state": "exited", "health": ""}],
        events=[{"t": now - 900, "action": "create", "container": "alpha-php", "image": "alpha-php", "exit": None}],
        sites=[{"site": "alpha.example.com", "status": 200, "ms": 120, "tls_ok": True, "tls_days": 60, "error": ""},
               {"site": "beta.example.com", "status": 503, "ms": 180, "tls_ok": True, "tls_days": 60,
                "error": "HTTP 503"}])
    srv = servers.get(c, 1)
    live.receive(c, s, srv, json.dumps(body).encode(), now=now - 600)
    body["containers"][0]["cpu"], body["containers"][0]["mem"] = 20, 200 * mib
    body["sites"][0]["ms"] = 180
    live.receive(c, s, servers.get(c, 1), json.dumps(body).encode(), now=now - 300)
    for key, sig, sample in (("alpha", "a" * 16, "boom"), ("beta", "b" * 16, "BETA-SECRET")):
        c.execute("INSERT OR REPLACE INTO error_sigs(server_id, project_key, sig, source, sample, count, first_seen,"
                  " last_seen, state) VALUES(1, ?, ?, 'exception.log', ?, 5, ?, ?, 'new')", (key, sig, sample, at, at))
    for k, target in enumerate(('["alpha.example.com"]', '["alpha.example.com"]', '["beta.example.com"]')):
        c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, country, as_name, targets,"
                  " server_id) VALUES(?, ?, ?, 'HTTP probing', 'medium', ?, 'NL', 'TEST-AS', ?, 1)",
                  (f"live-{k}", iso(now - 3600 * (k + 1)), "crowdsecurity/http-probing", f"203.0.113.{k + 10}", target))
    c.commit()


__all__ = ["live_db", "beat_body", "gz", "BODY", "seed_pages"]
