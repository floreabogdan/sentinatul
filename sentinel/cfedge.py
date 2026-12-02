"""Edge security events from Cloudflare (Cloudflare plan Tasks 10–12): a 15-minute GraphQL poll into cf_events
(sampled rows, ≤30 days) and cf_counts (hourly counts, exact on Pro+), and the read models for the site page, the
IP page, the MCP tool and the "attacked now" escalation."""
from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import threading
import time

from . import access, agentscan, cfapi, cloudflare, exposure, secretbox
from .config import get_settings
from .db import connect, kv_get, kv_set

log = logging.getLogger(__name__)
EVERY = dt.timedelta(minutes=15)
# LAG: Cloudflare's analytics show an event a few minutes late; the window ends LAG before now and the next one
# starts where it ended (the cursor), so a late event is read once and never twice
FIRST, MAX_WINDOW, LAG = dt.timedelta(hours=1), dt.timedelta(hours=6), dt.timedelta(minutes=5)
LIMIT, GROUP_LIMIT = 1000, 5000
QUERY_MAX = 2048            # the query string is cut to this before the exploit match (bounded regex work)
GQL_GAP = 1.0               # seconds between two GraphQL calls of one token
NO_PERMISSION = "edge events: no Analytics Read permission"
# The `action` values kept (the GraphQL field is a plain string in snake_case, e.g. the dashboard's
# ?action=managed_challenge; Logpush spells the same codes without underscores). Unknown values are not an error.
BLOCKED = ("block", "connection_close", "drop")
CHALLENGED = ("challenge", "jschallenge", "managed_challenge")
_lock = threading.Lock()

# Checked live on a Free zone (2026-12-01): firewallEventsAdaptive and the settings node answer; querying
# firewallEventsAdaptiveGroups there is an "authz ... does not have access to the path" error, hence the flag first.
# clientRequestQuery is read only to spot an exploit (spec R9) and is never stored (spec R14).
Q_EVENTS = """query($zone: string!, $since: Time!, $until: Time!, $actions: [string!], $limit: uint64!) {
  viewer { zones(filter: {zoneTag: $zone}) {
    settings { firewallEventsAdaptiveGroups { enabled } }
    firewallEventsAdaptive(limit: $limit, orderBy: [datetime_DESC],
      filter: {datetime_geq: $since, datetime_lt: $until, action_in: $actions}) {
      action source clientIP clientCountryName clientRequestHTTPHost clientRequestPath clientRequestQuery datetime
      rayName sampleInterval
    } } } }"""
Q_GROUPS = """query($zone: string!, $since: Time!, $until: Time!, $actions: [string!], $limit: uint64!) {
  viewer { zones(filter: {zoneTag: $zone}) {
    firewallEventsAdaptiveGroups(limit: $limit,
      filter: {datetime_geq: $since, datetime_lt: $until, action_in: $actions}) {
      count dimensions { action source clientCountryName clientRequestHTTPHost datetimeHour }
    } } } }"""


def _z(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso(cf_time) -> str:
    """Cloudflare's "…Z" time as UTC ISO-8601 with +00:00, the format of the retention purge's cutoffs
    (cloudflare.purge compares cf_events.ts and cf_counts.hour as text)."""
    t = dt.datetime.fromisoformat(str(cf_time).replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError("no time zone")
    return t.astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def _zone(data: dict) -> dict:
    zones = (data.get("viewer") or {}).get("zones") or [{}]
    return zones[0] if isinstance(zones[0], dict) else {}


def _count(conn, zid, sid, site, hour, action, source, country, n, exact) -> None:
    conn.execute("INSERT INTO cf_counts(zone_id, server_id, site, hour, action, source, country, n, exact)"
                 " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(zone_id, server_id, site, hour, action, source, country)"
                 " DO UPDATE SET n = n + excluded.n, exact = excluded.exact",
                 (zid, sid, site, hour, action, source, country, n, exact))


def norm_ip(text: str) -> str:
    """The address as stored: ::ffff:a.b.c.d becomes a.b.c.d. ValueError when it is no address."""
    a = ipaddress.ip_address(text.strip())
    return str(a.ipv4_mapped or a) if a.version == 6 else str(a)


class _Paced:
    """The GraphQL calls of one token, at least GQL_GAP seconds apart (cfapi's own gap is shorter and process-wide)."""

    def __init__(self, client, sleep):
        self.client, self.sleep, self.last = client, sleep, None

    def graphql(self, query: str, variables: dict) -> dict:
        if self.last is not None:
            wait = self.last + GQL_GAP - time.monotonic()
            if wait > 0:
                self.sleep(wait)
        try:
            return self.client.graphql(query, variables)
        finally:
            self.last = time.monotonic()


def _no_permission(e: cfapi.CfError) -> bool:
    """Only an error whose text says permission/authorization (final review M6): a bare 401/403 (a revoked or
    expired token) is not "no Analytics Read"."""
    text = str(e).lower()
    return any(w in text for w in ("access to the path", "not authorized", "authz", "permission"))


def _note(conn, cid: int, text: str) -> None:
    """Add text to the connection's last_error (admin page) unless it is there; the daily round resets it."""
    conn.execute("UPDATE cf_conns SET last_error = substr(coalesce(nullif(last_error, '') || '; ', '') || ?, 1, 300)"
                 " WHERE id = ? AND instr(coalesce(last_error, ''), ?) = 0", (text, cid, text))


def _note_permission(conn, cid: int, now: dt.datetime) -> None:
    """The token lacks Analytics Read: say it on the connection (admin page) and log it at most once a UTC day."""
    _note(conn, cid, NO_PERMISSION)
    key, day = f"cf_ev_perm:{cid}", now.date().isoformat()
    if kv_get(conn, key) != day:
        kv_set(conn, key, day)
        log.warning("cloudflare: connection %s: %s", cid, NO_PERMISSION)
    conn.commit()


def _event(e) -> dict | None:
    """One firewallEventsAdaptive row, cut to the column sizes; None when it is unusable (bad IP or time)."""
    if not isinstance(e, dict):
        return None
    try:
        ip = norm_ip(str(e.get("clientIP", "")))
        ts = _iso(e["datetime"])
        weight = max(int(e.get("sampleInterval") or 1), 1)
    except (ValueError, KeyError, TypeError):
        return None
    path = str(e.get("clientRequestPath") or "")
    query = str(e.get("clientRequestQuery") or "")[:QUERY_MAX]
    hit = agentscan.exploit_of(path[:QUERY_MAX] + (("?" + query.lstrip("?")) if query else ""))
    return {"ip": ip, "ts": ts, "weight": weight, "path": path[:300],
            "cve": hit[0] if hit and hit[0].upper().startswith("CVE-") else None,
            "host": str(e.get("clientRequestHTTPHost") or "").lower()[:253],
            "action": str(e.get("action") or "")[:40], "source": str(e.get("source") or "")[:40],
            "country": str(e.get("clientCountryName") or "")[:2], "ray": str(e.get("rayName") or "")[:40]}


def poll_zone(conn, client: cfapi.Client, zone, now: dt.datetime) -> int:
    """Read the zone's events since its cursor (kv cf_ev:<zone_id>; first time the last hour, at most MAX_WINDOW:
    older gaps are skipped, not back-filled) up to now − LAG. Returns the sampled rows kept; the caller commits."""
    zid = zone["zone_id"]
    key = f"cf_ev:{zid}"
    until = now - LAG
    last = kv_get(conn, key)
    since = dt.datetime.fromisoformat(last) if last else until - FIRST
    since = max(since, until - MAX_WINDOW)
    if since >= until:
        return 0
    var = {"zone": zid, "since": _z(since), "until": _z(until), "actions": [*BLOCKED, *CHALLENGED], "limit": LIMIT}
    z = _zone(client.graphql(Q_EVENTS, var))
    groups = int(bool((((z.get("settings") or {}).get("firewallEventsAdaptiveGroups")) or {}).get("enabled")))
    grouped = []                 # both calls before the first write: no write lock across the network (review I1)
    if groups:
        grouped = _zone(client.graphql(Q_GROUPS, {**var, "limit": GROUP_LIMIT})).get(
            "firewallEventsAdaptiveGroups") or []
    conn.execute("UPDATE cf_zones SET groups = ? WHERE zone_id = ?", (groups, zid))
    hosts: dict[str, list[tuple[int, str]]] = {}
    for r in conn.execute("SELECT server_id, site FROM cf_sites WHERE zone_id = ?", (zid,)):
        hosts.setdefault(r[1], []).append((r[0], r[1]))
    n = 0
    rows = z.get("firewallEventsAdaptive") or []
    if len(rows) >= LIMIT:              # newest first: the window's oldest samples are missing; the card says so
        kv_set(conn, f"cf_ev_cut:{zid}", until.isoformat(timespec="seconds"))
        log.info("cloudflare: zone %s: %d sampled rows in one window, the oldest are cut", zone["name"], len(rows))
    for e in rows:
        ev = _event(e)
        if ev is None:
            continue
        for sid, site in hosts.get(ev["host"]) or [(0, ev["host"])]:
            conn.execute("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, cve,"
                         " ray, weight) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (zid, sid, site, ev["ts"], ev["action"], ev["source"], ev["ip"], ev["country"], ev["path"],
                          ev["cve"], ev["ray"], ev["weight"]))
            if not groups:
                _count(conn, zid, sid, site, ev["ts"][:13], ev["action"], ev["source"], ev["country"],
                       ev["weight"], 0)
        n += 1
    if groups:
        for g in grouped:
            d = (g.get("dimensions") if isinstance(g, dict) else None) or {}
            host = str(d.get("clientRequestHTTPHost") or "").lower()[:253]
            try:
                hour = _iso(d["datetimeHour"])[:13]
                count = int(g.get("count") or 0)
            except (ValueError, KeyError, TypeError):
                continue
            for sid, site in hosts.get(host) or [(0, host)]:
                _count(conn, zid, sid, site, hour, str(d.get("action") or "")[:40], str(d.get("source") or "")[:40],
                       str(d.get("clientCountryName") or "")[:2], count, 1)
    kv_set(conn, key, until.isoformat(timespec="seconds"))
    return n


def run_poll(settings, transport=None, now: dt.datetime | None = None, sleep=None) -> dict:
    """poll_zone for every zone with a mapped site of every enabled connection; each zone commits on its own and
    one failing zone or connection never ends the poll. Returns the counts, {} when a poll is already running."""
    if not _lock.acquire(blocking=False):
        return {}
    conn = None
    sleep = sleep or (time.sleep if transport is None else (lambda s: None))
    try:
        now = now or dt.datetime.now(dt.timezone.utc)
        out = {"zones": 0, "rows": 0, "failed": 0}
        conn = connect(settings.db_path)
        for row in conn.execute("SELECT * FROM cf_conns WHERE enabled = 1 ORDER BY id").fetchall():
            try:
                client = _Paced(cfapi.Client(cloudflare.token(conn, settings, row["id"]), transport=transport), sleep)
            except secretbox.SecretError:
                out["failed"] += 1
                continue                       # the daily round reports it on the admin page
            for zone in conn.execute("SELECT * FROM cf_zones WHERE conn_id = ? AND zone_id IN"
                                     " (SELECT zone_id FROM cf_sites) ORDER BY name", (row["id"],)).fetchall():
                out["zones"] += 1
                try:
                    out["rows"] += poll_zone(conn, client, zone, now)
                    conn.commit()
                except cfapi.CfError as e:
                    conn.rollback()
                    out["failed"] += 1
                    if _no_permission(e):
                        _note_permission(conn, row["id"], now)
                        continue
                    log.warning("cloudflare: events of zone %s: %s", zone["name"], e)
                    if e.status in (401, 403):           # the token itself refused: its real (scrubbed) text
                        _note(conn, row["id"], f"edge events: {e}"[:200])
                        conn.commit()
                except Exception:  # noqa: BLE001  one zone must not end the poll
                    conn.rollback()
                    out["failed"] += 1
                    log.warning("cloudflare: events of zone %s failed", zone["name"], exc_info=True)
        if out["rows"] or out["failed"]:
            log.info("cloudflare: events poll: %(zones)d zones, %(rows)d rows, %(failed)d failed", out)
        return out
    finally:
        if conn is not None:
            conn.close()
        _lock.release()


def due(conn, now: dt.datetime) -> bool:
    last = kv_get(conn, "cf_poll_last")
    return not last or now - dt.datetime.fromisoformat(last) >= EVERY


def start_if_due(settings, now: dt.datetime | None = None, spawn=None) -> bool:
    """Called by the watcher on every turn: start the poll in its own thread every EVERY when an enabled connection
    exists and no poll is running. Off with SENTINEL_CLOUDFLARE=off."""
    if not settings.cloudflare:
        return False
    now = now or dt.datetime.now(dt.timezone.utc)
    conn = connect(settings.db_path)
    try:
        if not conn.execute("SELECT 1 FROM cf_conns WHERE enabled = 1").fetchone():
            return False
        if not due(conn, now) or _lock.locked():
            return False
        kv_set(conn, "cf_poll_last", now.isoformat(timespec="seconds"))
        conn.commit()
    finally:
        conn.close()
    (spawn or _spawn)(settings)
    return True


def _spawn(settings) -> None:
    threading.Thread(target=run_poll, args=(settings,), name="sentinel-cf-edge", daemon=True).start()


# ---------------------------------------------------------------- read models: site card, IP page (spec R7, R8, R13)

TOP = 5
IP_DAYS = 30


def site_card(conn, server_id: int, site: str, now: dt.datetime | None = None) -> dict | None:
    """The "Blocked at Cloudflare" card of one site over the last 24 hours; None when the site is in no zone of an
    enabled connection. Totals from cf_counts (exact only if every count of the window is), paths and addresses
    from the sampled cf_events rows (weighted). The caller has checked that the user may see the site."""
    zone = cloudflare.zone_for(conn, server_id, site)
    if zone is None:
        return None
    since = card_since(now)
    cut = kv_get(conn, f"cf_ev_cut:{zone['zone_id']}")
    counts = conn.execute("SELECT action, source, country, n, exact FROM cf_counts WHERE server_id = ? AND site = ?"
                          " AND hour >= ?", (server_id, site, since[:13])).fetchall()

    def top(pairs) -> list:
        agg: dict = {}
        for k, n in pairs:
            agg[k] = agg.get(k, 0) + n
        return sorted(agg.items(), key=lambda kv: (-kv[1], str(kv[0])))[:TOP]
    ev = (server_id, site, since)
    paths = conn.execute("SELECT path, SUM(weight) n, MAX(cve) cve FROM cf_events WHERE server_id = ? AND site = ?"
                         " AND ts >= ? GROUP BY path ORDER BY n DESC, path LIMIT ?", (*ev, TOP)).fetchall()
    ips = conn.execute("SELECT ip, SUM(weight) n FROM cf_events WHERE server_id = ? AND site = ? AND ts >= ?"
                       " GROUP BY ip ORDER BY n DESC, ip LIMIT ?", (*ev, TOP)).fetchall()
    blocked = sum(r["n"] for r in counts if r["action"] in BLOCKED)
    challenged = sum(r["n"] for r in counts if r["action"] in CHALLENGED)
    return {"zone": zone["name"], "plan": zone["plan"] or "",
            "exact": all(r["exact"] for r in counts) if counts else bool(zone["groups"]),
            "proxied": zone["proxied"], "blocked": blocked, "challenged": challenged,
            "logged": sum(r["n"] for r in counts) - blocked - challenged,
            "sources": top((r["source"], r["n"]) for r in counts),
            "countries": top((r["country"] or "–", r["n"]) for r in counts),
            "paths": [(r["path"], r["n"], r["cve"]) for r in paths], "ips": [(r["ip"], r["n"]) for r in ips],
            "truncated": bool(cut and cut > since), "since": since}


def card_since(now: dt.datetime | None = None) -> str:
    """Start of the site card's window, UTC ISO: whole hours, so the hourly counts and the sampled paths and
    addresses cover the same span ("last 24 h (whole hours)": up to 25 hours)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    since = (now.astimezone(dt.timezone.utc) - dt.timedelta(hours=24)).replace(minute=0, second=0, microsecond=0)
    return since.isoformat(timespec="seconds")


def ip_lines(conn, user, ip: str, now: dt.datetime | None = None) -> list[dict]:
    """One line per site where Cloudflare stopped this address in the last IP_DAYS days, on the servers the user
    may see and only the sites he may see there (routes.exposure.allowed_sites, the site page's rule). Rows of no
    Sentinel site (server_id 0) never. "about" is always True: cf_events rows are samples even on Pro (F6)."""
    from .routes import exposure as exposure_page   # here, not at the top: that module is loaded by the web module
    now = now or dt.datetime.now(dt.timezone.utc)
    since = (now - dt.timedelta(days=IP_DAYS)).isoformat(timespec="seconds")
    try:
        ip = norm_ip(ip)
    except ValueError:
        return []
    rows: dict[int, list] = {}
    for r in conn.execute("SELECT server_id, site, SUM(weight) n, MAX(ts) last FROM cf_events WHERE ip = ? AND ts >= ?"
                          " AND server_id != 0 GROUP BY server_id, site ORDER BY n DESC, site", (ip, since)):
        rows.setdefault(r["server_id"], []).append(r)
    out = []
    for srv in access.visible_servers(conn, user):
        if srv["id"] not in rows:
            continue
        allowed = exposure_page.allowed_sites(conn, user, srv)
        for r in rows[srv["id"]]:
            if allowed is None or r["site"] in allowed:      # page: the site page exists (else no link, it would 404)
                out.append({"slug": srv["slug"], "site": r["site"], "n": r["n"], "last": r["last"], "about": True,
                            "page": exposure.site_row(conn, srv["id"], r["site"]) is not None})
    return out


# ---------------------------------------------------------------- attacked now (spec R9)

def cve_hits(conn, since: str) -> list[dict]:
    """(server_id, cve, f, l, n, scenario) of edge events on mapped sites that aimed at a known CVE since `since`.
    Blocked or challenged, it counts: the attacker is after that CVE now, and the edge stops only what its rules
    know. Merged into cve_attacks by cshub.refresh_attacks next to the CrowdSec alerts. Nothing while the Cloudflare
    switch is off or no connection is enabled (index cf_events_cve keeps it cheap otherwise)."""
    if not get_settings().cloudflare or not conn.execute("SELECT 1 FROM cf_conns WHERE enabled = 1").fetchone():
        return []
    out = []
    for r in conn.execute("SELECT server_id, cve, MIN(ts) f, MAX(ts) l, SUM(weight) n FROM cf_events"
                          " WHERE cve IS NOT NULL AND server_id != 0 AND ts >= ? GROUP BY server_id, cve"
                          " ORDER BY server_id, cve", (since,)):
        last = conn.execute("SELECT site, path FROM cf_events WHERE server_id = ? AND cve = ? AND ts >= ?"
                            " ORDER BY ts DESC, id DESC LIMIT 1", (r["server_id"], r["cve"], since)).fetchone()
        out.append({"server_id": r["server_id"], "cve": r["cve"], "f": r["f"], "l": r["l"], "n": r["n"],
                    "scenario": scenario(last["site"], last["path"])})
    return out


def scenario(site: str, path: str) -> str:
    """"cloudflare: <site> <path>" in 200 characters; a long site name is cut first, so the path (what escalate's
    "Seen at Cloudflare" shows) stays."""
    head, path = "cloudflare: ", path[:180]
    room = 200 - len(head) - 1 - len(path)
    return f"{head}{site[:max(room, 0)]} {path}"


def threat_cves(conn, user, srv, scope, days: int, now: dt.datetime | None = None) -> list[dict]:
    """The Threats page's Cloudflare rows: CVEs whose exploit paths Cloudflare stopped on this server's sites in the
    last `days`, only the sites the user may see (the site page's rule); "vulnerable" when the user's scope has an
    open finding of that CVE on this server (cshub.annotate's rule). Vulnerable first, then the latest."""
    from .routes import exposure as exposure_page
    now = now or dt.datetime.now(dt.timezone.utc)
    since = (now - dt.timedelta(days=days)).isoformat(timespec="seconds")
    allowed = exposure_page.allowed_sites(conn, user, srv)
    agg: dict[str, dict] = {}
    for r in conn.execute("SELECT site, cve, SUM(weight) n, MAX(ts) l FROM cf_events WHERE server_id = ?"
                          " AND cve IS NOT NULL AND ts >= ? GROUP BY site, cve", (srv["id"], since)):
        if allowed is not None and r["site"] not in allowed:
            continue
        a = agg.setdefault(r["cve"], {"cve": r["cve"], "n": 0, "last": "", "sites": []})
        a["n"] += r["n"]
        a["last"] = max(a["last"], r["l"])
        a["sites"].append(r["site"])
    if agg:
        vuln = {r[0] for r in conn.execute(
            f"SELECT DISTINCT vuln_id FROM v_findings WHERE server_id = ? AND {access.tid_sql(scope)}"
            f" AND vuln_id IN ({','.join('?' * len(agg))})", (srv["id"], *agg))}
        for a in agg.values():
            a["vulnerable"] = a["cve"] in vuln
            a["sites"].sort()
    out = sorted(agg.values(), key=lambda a: a["last"], reverse=True)
    return sorted(out, key=lambda a: not a["vulnerable"])
