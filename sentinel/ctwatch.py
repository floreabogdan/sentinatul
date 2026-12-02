"""Certificate Transparency watch (design 2026-11-30 §4.2): once a day ask crt.sh which certificates exist for
every site, keep them in ct_certs, and raise one ct_new_issuer event when a certificate comes from an issuer
never seen for that site. The first answer for a site is the baseline and raises nothing. Every failure of
crt.sh is tolerated: nothing is stored, nothing is raised, the site is asked again on a later day."""
from __future__ import annotations

import datetime as dt
import json
import logging
import re
import threading
import time
import urllib.parse

import httpx

from . import exposure, hostaudit, servers
from .db import connect, kv_get, kv_set
from .db import now as db_now

log = logging.getLogger("sentinel.ctwatch")

URL = "https://crt.sh/?q={host}&output=json&exclude=expired"
UA = "Sentinel-CTWatch/1.0 (certificate watch run by the site's owner)"
TIMEOUT = 20.0              # seconds for one request, start to end
MAX_BODY = 2_000_000        # bytes of one answer; a larger answer is a failure
GAP = 5.0                   # seconds between two requests
MAX_FAILS = 3               # failures in a row that end a round
HOUR = 3                    # UTC; the round starts at the watcher's first turn after this hour
MAX_ROWS = 300              # rows of one answer that are read
MAX_NAMES = 50              # names kept for one certificate
RE_SERIAL = re.compile(r"^[0-9a-f]{1,64}$")
RE_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
RE_ORG = re.compile(r'(?:^|,)\s*O=("[^"]*"|[^,]*)')
RE_CTRL = re.compile(r"[\x00-\x1f\x7f]+")


def issuer(issuer_name: str) -> str:
    """The O= part of an issuer name ("C=US, O=Let's Encrypt, CN=YE2" -> "Let's Encrypt"), else the whole string."""
    text = RE_CTRL.sub(" ", issuer_name).strip()
    m = RE_ORG.search(text)
    org = m.group(1).strip().strip('"').strip() if m else ""
    return (org or text)[:120]


def _date(value) -> str | None:
    return value[:19] if isinstance(value, str) and RE_DATE.match(value) else None


def _names(row: dict) -> set[str]:
    out: set[str] = set()
    for key in ("name_value", "common_name"):
        value = row.get(key)
        if not isinstance(value, str):
            continue
        for name in value[:20_000].split("\n"):
            name = name.strip().lower()
            if servers.RE_DOMAIN.match(name):
                out.add(name)
    return out


def parse(body: bytes, site: str) -> list[dict] | None:
    """A crt.sh answer -> one dict per serial that names the site; None when the body is not a JSON list."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, list):
        return None
    wildcard = "*." + site.split(".", 1)[1] if "." in site else ""
    found: dict[str, dict] = {}
    for row in data[:MAX_ROWS]:
        if not isinstance(row, dict):
            continue
        serial, name = row.get("serial_number"), row.get("issuer_name")
        if not isinstance(serial, str) or not isinstance(name, str):
            continue
        serial, who, names = serial.strip().lower(), issuer(name), _names(row)
        if not RE_SERIAL.match(serial) or not who or not (site in names or wildcard in names):
            continue
        cert = found.setdefault(serial, {"serial": serial, "issuer": who, "names": set(),
                                         "not_before": _date(row.get("not_before")),
                                         "not_after": _date(row.get("not_after"))})
        cert["names"] |= names
    out = []
    for cert in found.values():
        first = [n for n in (site, wildcard) if n in cert["names"]]      # the names that made the row count
        out.append({**cert, "names": (first + sorted(cert["names"] - set(first)))[:MAX_NAMES]})
    return out


def _get(url: str, transport=None) -> tuple[int, bytes]:
    """The real request: no redirect followed, reading stops just over MAX_BODY and after TIMEOUT seconds."""
    started = time.monotonic()
    with httpx.Client(timeout=TIMEOUT, follow_redirects=False, headers={"User-Agent": UA},
                      transport=transport) as client:
        with client.stream("GET", url) as r:
            body = b""
            for chunk in r.iter_bytes(65_536):
                body += chunk
                if len(body) > MAX_BODY:
                    break
                if time.monotonic() - started > TIMEOUT:
                    raise TimeoutError("crt.sh answered too slowly")
            return r.status_code, body


def fetch(site: str, get=None) -> list[dict] | None:
    """One crt.sh request for the site: its certificates (see parse), None on every failure."""
    url = URL.format(host=urllib.parse.quote(site, safe=""))
    try:
        status, body = (get or _get)(url)
    except Exception as e:  # noqa: BLE001  crt.sh is often slow or down; the site is asked again another day
        log.info("ct: %s: no answer (%s)", site, type(e).__name__)
        return None
    if status != 200 or len(body) > MAX_BODY:
        log.info("ct: %s: no usable answer (HTTP %s, %d bytes)", site, status, len(body))
        return None
    return parse(body, site)


def _when(value: str | None) -> str:
    return (value or "unknown")[:16].replace("T", " ")


def store(conn, server_id: int, site: str, certs: list[dict], scope: str = "server", now: str | None = None) -> int:
    """Store the certificates not seen before; returns the number of ct_new_issuer events added. No commit.
    A site with no stored row is in baseline: everything is stored with baseline = 1 and nothing is raised."""
    stamp = now or db_now()
    known = {r[0]: r[1] for r in conn.execute("SELECT serial, issuer FROM ct_certs WHERE server_id = ? AND site = ?",
                                              (server_id, site))}
    baseline = not known
    issuers = {v.lower() for v in known.values()}
    events = 0
    for cert in certs:
        serial, who = cert["serial"], cert["issuer"]
        if serial in known:
            continue
        known[serial] = who
        conn.execute("INSERT OR IGNORE INTO ct_certs (server_id, site, serial, issuer, names, not_before, not_after,"
                     " first_seen, baseline) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (server_id, site, serial, who, json.dumps(cert["names"][:MAX_NAMES]), cert["not_before"],
                      cert["not_after"], stamp, 1 if baseline else 0))
        seen_before = who.lower() in issuers
        issuers.add(who.lower())
        if baseline or seen_before:
            continue
        detail = (f"Valid: {_when(cert['not_before'])} to {_when(cert['not_after'])} (UTC)\n"
                  f"See https://crt.sh/?serial={serial}\n"
                  f"Names: {', '.join(cert['names'])[:1500]}")
        hostaudit.add_event(conn, "exposure", "ct_new_issuer", "medium",
                            f"{site}: a certificate was issued by {who}, never used for this site before",
                            detail, ref=f"{exposure.PAGE}/site/{site}", scope=scope or "server", server_id=server_id)
        events += 1
    return events


_lock = threading.Lock()


def running() -> bool:
    return _lock.locked()


def targets(conn) -> list[tuple[int, str]]:
    """(server id, site) for every site of every server that is not paused or archived, in a stable order."""
    out: list[tuple[int, str]] = []
    for srv in servers.enabled(conn):
        if servers.lifecycle(srv) in ("archived", "paused"):
            continue
        out += [(srv["id"], site) for site in exposure.sites(conn, srv)]
    return out


def run_round(settings, get=None, sleep=time.sleep, now: dt.datetime | None = None) -> dict:
    """One daily round over every target. Three failures in a row end it; ct_cursor says where the next round
    starts. Returns the counts, {} when a round is already running."""
    if not _lock.acquire(blocking=False):
        return {}
    out = {"asked": 0, "failed": 0, "events": 0, "stopped": False}
    conn = connect(settings.db_path)
    try:
        stamp = (now or dt.datetime.now(dt.timezone.utc)).isoformat(timespec="seconds")
        todo = targets(conn)
        keys = [f"{sid}:{site}" for sid, site in todo]
        cursor = kv_get(conn, "ct_cursor") or ""
        start = keys.index(cursor) if cursor in keys else 0
        order = todo[start:] + todo[:start]
        scopes: dict[int, dict[str, str]] = {}
        streak, next_cursor = 0, ""
        for i, (sid, site) in enumerate(order):
            if i:
                sleep(GAP)
            out["asked"] += 1
            certs = fetch(site, get)
            if certs is None:
                out["failed"] += 1
                streak += 1
                if streak >= MAX_FAILS:
                    after = order[(i + 1) % len(order)]
                    next_cursor = f"{after[0]}:{after[1]}"
                    out["stopped"] = True
                    break
                continue
            streak = 0
            try:
                if sid not in scopes:
                    scopes[sid] = hostaudit.vhost_scope(conn, sid)
                out["events"] += store(conn, sid, site, certs, scope=scopes[sid].get(site) or "server", now=stamp)
                conn.commit()
            except Exception:  # noqa: BLE001  one site must not end the round
                conn.rollback()
                log.warning("ct: storing the certificates of %s failed", site, exc_info=True)
        kv_set(conn, "ct_cursor", next_cursor)
        conn.commit()
        log.info("ct: round done: %(asked)d asked, %(failed)d failed, %(events)d events, stopped=%(stopped)s", out)
        return out
    finally:
        conn.close()
        _lock.release()


def due(conn, now: dt.datetime | None = None) -> bool:
    """True from HOUR (UTC) on, once per UTC day (kv ct_last holds the day of the last started round)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    return now.hour >= HOUR and kv_get(conn, "ct_last") != now.date().isoformat()


def start_if_due(settings, now: dt.datetime | None = None, spawn=None) -> bool:
    """Called by the watcher on every turn: start today's round in its own thread when it is due."""
    if not settings.ct:
        return False
    now = now or dt.datetime.now(dt.timezone.utc)
    conn = connect(settings.db_path)
    try:
        if not due(conn, now) or running():
            return False
        kv_set(conn, "ct_last", now.date().isoformat())
        conn.commit()
    finally:
        conn.close()
    (spawn or _spawn)(settings)
    return True


def _spawn(settings) -> None:
    threading.Thread(target=run_round, args=(settings,), name="sentinel-ct", daemon=True).start()


def for_site(conn, server_id: int, site: str, limit: int = 20) -> list[dict]:
    """The certificates seen for one site, newest first (the site page's "Certificates issued")."""
    rows = conn.execute(
        "SELECT serial, issuer, names, not_before, not_after, first_seen, baseline FROM ct_certs"
        " WHERE server_id = ? AND site = ? ORDER BY COALESCE(not_before, '') DESC, id DESC LIMIT ?",
        (server_id, site, max(1, min(int(limit), 200)))).fetchall()
    out = []
    for r in rows:
        try:
            names = json.loads(r["names"])
        except ValueError:
            names = []
        out.append({"serial": r["serial"], "issuer": r["issuer"],
                    "names": [str(n) for n in names] if isinstance(names, list) else [],
                    "not_before": r["not_before"], "not_after": r["not_after"], "first_seen": r["first_seen"],
                    "baseline": bool(r["baseline"]), "url": "https://crt.sh/?serial=" + r["serial"]})
    return out
