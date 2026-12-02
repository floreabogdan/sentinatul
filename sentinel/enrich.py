"""Enrich findings with CISA KEV (exploited in the wild) and FIRST EPSS (exploit probability).

Both sources are free and keyless. Only CVE ids are sent out (to the EPSS API).
"""
from __future__ import annotations

import datetime as dt
import logging
import sqlite3

import httpx

from .db import now

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# cisa.gov answers 403 to the Hetzner server IP; CISA's own GitHub mirror has the same catalog.
KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_BATCH = 100
log = logging.getLogger(__name__)


def kev_deadline(due, today: dt.date | None = None) -> dict | None:
    """CISA's due date for a KEV entry, relative to today (UTC). It is the deadline of US federal
    agencies (BOD 22-01), shown as a hint, not our own SLA. None when missing or not a date."""
    try:
        d = dt.date.fromisoformat(str(due or "")[:10])
    except ValueError:
        return None
    days = (d - (today or dt.datetime.now(dt.timezone.utc).date())).days
    short = f"overdue {-days}d" if days < 0 else "due today" if days == 0 else f"due in {days}d"
    long = (f"overdue {-days} day{'' if days == -1 else 's'}" if days < 0 else "due today" if days == 0
            else f"{days} day{'' if days == 1 else 's'} left")
    return {"date": d.isoformat(), "days": days, "overdue": days < 0, "short": short, "long": long}


def _open_cves(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute("SELECT DISTINCT vuln_id FROM findings WHERE resolved_at IS NULL AND vuln_id LIKE 'CVE-%'")
    return [r[0] for r in rows]


def update_kev(conn: sqlite3.Connection, client: httpx.Client) -> int:
    resp = client.get(KEV_URL)
    if resp.status_code != 200:
        resp = client.get(KEV_MIRROR)
    data = resp.raise_for_status().json()
    ts, n = now(), 0
    conn.execute("UPDATE vuln_meta SET kev = 0")
    wanted = set(_open_cves(conn))
    for v in data.get("vulnerabilities", []):
        if v["cveID"] not in wanted:
            continue
        n += 1
        conn.execute(
            "INSERT INTO vuln_meta(vuln_id, kev, kev_added, kev_due, kev_ransomware, kev_name, updated)"
            " VALUES(?, 1, ?, ?, ?, ?, ?) ON CONFLICT(vuln_id) DO UPDATE SET kev = 1,"
            " kev_added = excluded.kev_added, kev_due = excluded.kev_due,"
            " kev_ransomware = excluded.kev_ransomware, kev_name = excluded.kev_name, updated = excluded.updated",
            (v["cveID"], v.get("dateAdded"), v.get("dueDate"), v.get("knownRansomwareCampaignUse"),
             v.get("vulnerabilityName"), ts))
    conn.commit()
    return n


def update_epss(conn: sqlite3.Connection, client: httpx.Client) -> int:
    cves, ts, n = _open_cves(conn), now(), 0
    for i in range(0, len(cves), EPSS_BATCH):
        batch = cves[i:i + EPSS_BATCH]
        resp = client.get(EPSS_URL, params={"cve": ",".join(batch), "limit": EPSS_BATCH}).raise_for_status()
        for row in resp.json().get("data", []):
            n += 1
            conn.execute(
                "INSERT INTO vuln_meta(vuln_id, epss, epss_pct, updated) VALUES(?, ?, ?, ?)"
                " ON CONFLICT(vuln_id) DO UPDATE SET epss = excluded.epss, epss_pct = excluded.epss_pct,"
                " updated = excluded.updated",
                (row["cve"], float(row["epss"]), float(row["percentile"]), ts))
        conn.commit()
    return n


def enrich(conn: sqlite3.Connection, client: httpx.Client | None = None) -> dict:
    """KEV, EPSS, then CISA SSVC (sentinel/ssvc.py, weekly per CVE). A failed step (network, bad answer) is rolled back and reported as "error: ...";
    the previous data stays and the other step and the rest of the sync still run."""
    own = client is None
    if own:
        client = httpx.Client(timeout=60, headers={"User-Agent": "sentinel/0.1"}, follow_redirects=True)
    out: dict = {}
    try:
        from . import ssvc
        for name, step in (("kev", update_kev), ("epss", update_epss), ("ssvc", ssvc.update)):
            try:
                out[name] = step(conn, client)
            except Exception as e:
                conn.rollback()   # e.g. the `kev = 0` reset of a half-done KEV update
                out[name] = f"error: {type(e).__name__}: {e}"[:300]
                log.warning("enrich %s failed: %s", name, out[name])
    finally:
        if own:
            client.close()
    return out
