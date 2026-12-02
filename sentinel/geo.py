"""Country of an IP, offline: DB-IP "IP to Country Lite" (CC BY 4.0) parsed into data/geo.db.

The feed is a gzipped CSV "start,end,cc" for IPv4 and IPv6. It goes into a separate SQLite file next to
the main DB (keeps the main DB small and its backups fast), built in a temp file and moved into place.
Addresses are stored as 16-byte big-endian blobs, IPv4 as v4-mapped IPv6, so one range query serves both.
"""
from __future__ import annotations

import csv
import datetime as dt
import gzip
import io
import ipaddress
import os
import sqlite3
from pathlib import Path

from .countries import NAMES

ATTRIBUTION = "IP Geolocation by DB-IP"
GEO_FILE = "geo.db"


def feed_url(today: dt.date | None = None) -> str:
    """This month's file; on the 1st and 2nd the previous month's (the new one may not be out yet)."""
    d = today or dt.date.today()
    if d.day <= 2:
        d = (d.replace(day=1) - dt.timedelta(days=1))
    return f"https://download.db-ip.com/free/dbip-country-lite-{d:%Y-%m}.csv.gz"


def _key(ip: str) -> bytes | None:
    try:
        a = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None
    if a.version == 4:
        a = ipaddress.IPv6Address(b"\0" * 10 + b"\xff\xff" + a.packed)
    return a.packed


def geo_path(db_path) -> Path:
    return Path(db_path).parent / GEO_FILE


def _main_db_path(conn: sqlite3.Connection) -> Path:
    row = next((r for r in conn.execute("PRAGMA database_list") if r[1] == "main"), None)
    return Path(row[2]) if row and row[2] else Path("data/sentinel.db")


def parse(conn: sqlite3.Connection, path: Path) -> int:
    """Build geo.db next to the main DB from the downloaded file; the main DB is not touched."""
    target = geo_path(_main_db_path(conn))
    tmp = target.with_name(f"{target.name}.tmp.{os.getpid()}")
    tmp.unlink(missing_ok=True)
    raw = path.read_bytes()
    text = gzip.decompress(raw).decode("utf-8") if raw[:2] == b"\x1f\x8b" else raw.decode("utf-8")
    g = sqlite3.connect(tmp)
    try:
        g.execute("PRAGMA journal_mode = OFF")
        g.execute("CREATE TABLE ranges(start BLOB PRIMARY KEY, end BLOB NOT NULL, cc TEXT NOT NULL) WITHOUT ROWID")
        rows = 0
        batch = []
        for rec in csv.reader(io.StringIO(text)):
            if len(rec) < 3:
                continue
            s, e = _key(rec[0]), _key(rec[1])
            cc = rec[2].strip().upper()[:2]
            if s is None or e is None or not cc:
                continue
            batch.append((s, e, cc))
            if len(batch) >= 5000:
                g.executemany("INSERT OR REPLACE INTO ranges VALUES(?, ?, ?)", batch)
                rows += len(batch)
                batch = []
        if batch:
            g.executemany("INSERT OR REPLACE INTO ranges VALUES(?, ?, ?)", batch)
            rows += len(batch)
        if not rows:
            raise ValueError("no ranges in the file")
        g.commit()
    finally:
        g.close()
    os.replace(tmp, target)
    return rows


def has_rows(conn: sqlite3.Connection) -> bool:
    return geo_path(_main_db_path(conn)).exists()


def feeds():
    from .feeds import Feed
    return [Feed("dbip-country", feed_url(), "dbip-country-lite.csv.gz", parse, has_rows)]


def country(settings, ip: str | None) -> str | None:
    """ISO code ('DE') of an IP, or None (no geo.db, not an IP, not found). Never raises."""
    k = _key(ip or "")
    path = geo_path(settings.db_path)
    if k is None or not path.exists():
        return None
    try:
        g = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            row = g.execute("SELECT end, cc FROM ranges WHERE start <= ? ORDER BY start DESC LIMIT 1", (k,)).fetchone()
        finally:
            g.close()
    except sqlite3.Error:
        return None
    return row[1] if row and row[0] >= k else None


def country_name(cc: str | None) -> str:
    """'Germany (DE)', or 'unknown'."""
    if not cc:
        return "unknown"
    return f"{NAMES.get(cc.upper(), cc.upper())} ({cc.upper()})"
