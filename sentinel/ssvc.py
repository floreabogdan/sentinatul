"""CISA Vulnrichment (CC0): the SSVC decision points CISA's ADP adds to a CVE record — Exploitation
(none | poc | active) and Automatable (yes | no) — for the open CVEs only, each looked up at most once a week.

Used as a nudge in the priority view (sentinel/db.py, v_findings_all), never to lower anything:
  Exploitation = active                              -> P1 (CISA saw it exploited; the same weight as KEV)
  Exploitation = poc and Automatable = yes           -> at least P2 for critical / high / unrated findings
  anything else (none, no record, lookup failed)     -> no change
"""
from __future__ import annotations

import datetime as dt
import logging
import sqlite3

import httpx

from .db import now

log = logging.getLogger(__name__)
URL = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop/{year}/{bucket}/{cve}.json"
MAX_AGE = dt.timedelta(days=7)
LIMIT = 400                 # lookups per sync: the oldest first, the rest on the next days
MAX_ERRORS = 5              # in a row: GitHub is down or rate limits us, try again next sync
EXPLOITATION = ("none", "poc", "active")


def url(cve: str) -> str:
    """CVE-2024-34102 -> .../2024/34xxx/CVE-2024-34102.json (the repo's buckets of 1000)."""
    _, year, num = cve.upper().split("-", 2)
    return URL.format(year=year, bucket=num[:-3] + "xxx", cve=cve.upper())


def parse(doc: dict) -> tuple[str | None, str | None]:
    """(exploitation, automatable) from a CVE JSON 5 record's CISA ADP container, lower case; None if absent."""
    exp = auto = None
    for adp in ((doc.get("containers") or {}).get("adp") or []):
        for m in adp.get("metrics") or []:
            other = m.get("other") or {}
            if other.get("type") != "ssvc":
                continue
            for opt in (other.get("content") or {}).get("options") or []:
                for k, v in (opt.items() if isinstance(opt, dict) else ()):
                    v = str(v).strip().lower()
                    if k == "Exploitation" and v in EXPLOITATION:
                        exp = v
                    elif k == "Automatable" and v in ("yes", "no"):
                        auto = v
    return exp, auto


def due(conn: sqlite3.Connection, limit: int = LIMIT, at: dt.datetime | None = None) -> list[str]:
    """Open CVEs whose SSVC was never looked up or not in the last 7 days, the oldest lookup first."""
    cutoff = ((at or dt.datetime.now(dt.timezone.utc)) - MAX_AGE).isoformat(timespec="seconds")
    return [r[0] for r in conn.execute(
        "SELECT f.vuln_id FROM findings f LEFT JOIN vuln_meta m ON m.vuln_id = f.vuln_id"
        " WHERE f.resolved_at IS NULL AND f.vuln_id LIKE 'CVE-%' AND (m.ssvc_at IS NULL OR m.ssvc_at < ?)"
        " GROUP BY f.vuln_id ORDER BY MAX(m.ssvc_at IS NOT NULL), MAX(m.ssvc_at), f.vuln_id LIMIT ?", (cutoff, limit))]


def store(conn: sqlite3.Connection, cve: str, exp: str | None, auto: str | None) -> None:
    ts = now()
    conn.execute("INSERT INTO vuln_meta(vuln_id, ssvc_exploitation, ssvc_automatable, ssvc_at, updated)"
                 " VALUES(?, ?, ?, ?, ?) ON CONFLICT(vuln_id) DO UPDATE SET"
                 " ssvc_exploitation = excluded.ssvc_exploitation, ssvc_automatable = excluded.ssvc_automatable,"
                 " ssvc_at = excluded.ssvc_at, updated = excluded.updated", (cve, exp, auto, ts, ts))


def update(conn: sqlite3.Connection, client: httpx.Client, limit: int = LIMIT) -> dict:
    """Look up the due CVEs. A 404 (no CISA record) is an answer too: cached for a week like the others."""
    checked = found = errors = 0
    for cve in due(conn, limit):
        try:
            r = client.get(url(cve))
            if r.status_code == 404:
                exp = auto = None
            elif r.status_code == 200:
                exp, auto = parse(r.json())
            else:
                raise ValueError(f"HTTP {r.status_code}")
        except Exception as e:
            errors += 1
            log.warning("vulnrichment %s: %s", cve, e)
            if errors >= MAX_ERRORS:
                break
            continue
        errors = 0
        store(conn, cve, exp, auto)
        checked += 1
        found += exp is not None
    conn.commit()
    return {"checked": checked, "with_ssvc": found}
