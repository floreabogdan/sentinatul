"""CrowdSec (phase 3): read alerts from the local API as a watcher machine, store them, and raise
events for the ones worth a mail. CrowdSec only detects here; nothing is blocked."""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
import time

import httpx

from .config import Settings
from .db import LOCAL_SERVER, kv_get, kv_set
from .hostaudit import add_event, vhost_scope
from . import intel

# scenario -> (severity, plain-language label). First match wins; prefix match on the scenario name.
SCENARIOS = [
    ("redwood/magento-carding", "high", "Card testing on checkout"),
    ("redwood/magento-admin-bf", "high", "Magento admin brute force"),
    ("redwood/magento-api-token-bf", "high", "Magento API token brute force"),
    ("redwood/magento-probing", "medium", "Probing for Magento secrets"),
    ("crowdsecurity/http-cve", "high", "Exploit attempt for a known CVE"),
    ("crowdsecurity/CVE-", "high", "Exploit attempt for a known CVE"),
    # SSH brute force from the internet never stops (fail2ban already bans): shown, not mailed
    ("crowdsecurity/ssh-bf", "low", "SSH brute force"),
    ("crowdsecurity/ssh-slow-bf", "low", "Slow SSH brute force"),
    ("crowdsecurity/ssh-cve", "high", "SSH exploit attempt"),
    ("crowdsecurity/ssh-", "low", "SSH attack"),
    ("crowdsecurity/http-bf-wordpress", "low", "WordPress brute force"),
    ("crowdsecurity/http-wordpress", "low", "WordPress scan"),
    ("crowdsecurity/http-sensitive-files", "low", "Looking for sensitive files"),
    ("crowdsecurity/http-path-traversal", "medium", "Path traversal attempt"),
    ("crowdsecurity/http-sqli", "high", "SQL injection attempt"),
    ("crowdsecurity/http-xss", "medium", "XSS attempt"),
    ("crowdsecurity/http-backdoors", "medium", "Looking for web shells"),
    ("crowdsecurity/http-admin-interface", "low", "Probing admin panels"),
    ("crowdsecurity/http-generic-bf", "medium", "Login brute force"),
    ("crowdsecurity/http-probing", "low", "Scanner (many 404s)"),
    ("crowdsecurity/http-crawl", "low", "Aggressive crawler"),
    ("crowdsecurity/http-bad-user-agent", "low", "Known attack tool"),
    ("crowdsecurity/http-open-proxy", "low", "Open proxy probe"),
]
SEVERITIES = ("high", "medium", "low")
MAIL_SEVERITIES = ("high", "medium")


def classify(scenario: str) -> tuple[str, str]:
    for prefix, sev, label in SCENARIOS:
        if scenario.startswith(prefix):
            return sev, label
    return "low", scenario.split("/")[-1].replace("-", " ")


def _meta(ev: dict) -> dict:
    return {m.get("key"): m.get("value") for m in ev.get("meta") or []}


def parse(alert: dict, metas: list[dict] | None = None) -> dict:
    """One LAPI alert -> a cs_alerts row; metas: only these events' meta (one server's share of the alert)."""
    src = alert.get("source") or {}
    if metas is None:
        metas = [_meta(e) for e in alert.get("events") or []]
    first = metas[0] if metas else {}
    sev, label = classify(alert.get("scenario") or "")

    def uniq(key, n=8):
        out = []
        for m in metas:
            v = m.get(key)
            if v and v not in out:
                out.append(v)
        return out[:n]

    if first.get("service") == "ssh" or "ssh" in (alert.get("scenario") or ""):
        targets = ["ssh"]
        paths = [f"user {u}" for u in uniq("target_user", 12)]
    else:
        targets = uniq("target_fqdn")
        paths = [f"{m.get('http_verb', '')} {m.get('http_path', '')} → {m.get('http_status', '')}".strip()
                 for m in metas if m.get("http_path")]
        paths = list(dict.fromkeys(paths))[:12]
    dec = next((d for d in alert.get("decisions") or []), None)
    return {
        "uuid": alert.get("uuid") or f"id-{alert.get('id')}",
        "created_at": (alert.get("created_at") or alert.get("start_at") or "").replace("Z", "+00:00"),
        "scenario": alert.get("scenario") or "",
        "label": label, "severity": sev,
        "ip": src.get("ip") or src.get("value") or first.get("source_ip") or "",
        "country": src.get("cn") or first.get("IsoCode") or "",
        "as_name": src.get("as_name") or first.get("ASNOrg") or "",
        "events_count": alert.get("events_count") or len(metas),
        "targets": json.dumps(targets), "paths": json.dumps(paths),
        "user_agent": first.get("http_user_agent") or "",
        "decision": f"{dec.get('type')} {dec.get('duration', '')}".strip() if dec else "",
        "raw": json.dumps({k: alert.get(k) for k in ("id", "scenario", "start_at", "stop_at", "capacity",
                                                     "message", "source")})[:4000],
    }


MINOR_SHARE = 0.2      # a server with less of an alert's events gets it one severity step lower (forged lines)
LOWER = {"high": "medium", "medium": "low", "low": "low"}


def _context(alert: dict, key: str) -> list[str]:
    """Alert context values (crowdsec/contexts/sentinel.yaml); LAPI sends each as a JSON list in a string."""
    out = []
    for m in alert.get("meta") or []:
        if m.get("key") != key:
            continue
        v = m.get("value")
        try:
            v = json.loads(v) if isinstance(v, str) and v.startswith("[") else v
        except ValueError:
            pass
        out += [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, str)]
    return out


def _slug_of(meta: dict) -> str | None:
    if meta.get("sentinel_server"):
        return meta["sentinel_server"]
    src = meta.get("log_file") or ""
    if src.startswith("/remote-logs/") and len(src.split("/")) > 3:
        return src.split("/")[2]
    return None


def alert_servers(conn: sqlite3.Connection, alert: dict, slugs: dict | None = None) -> dict[int, list[dict]]:
    """server id -> that server's events (their meta) in this alert. Untagged events are this server's (the
    local acquisition); events of an unknown or disabled slug are dropped. An alert without events falls back
    to its context (sentinel_server, log_file)."""
    if slugs is None:
        slugs = {r[0]: r[1] for r in conn.execute("SELECT slug, id FROM servers WHERE enabled = 1")}
    out: dict[int, list[dict]] = {}
    metas = [_meta(e) for e in alert.get("events") or []]
    if not metas:
        tags = _context(alert, "sentinel_server") or [f.split("/")[2] for f in _context(alert, "log_file")
                                                      if f.startswith("/remote-logs/") and len(f.split("/")) > 3]
        sid = slugs.get(tags[0]) if tags else LOCAL_SERVER
        return {sid: []} if sid is not None else {}
    for m in metas:
        slug = _slug_of(m)
        sid = LOCAL_SERVER if slug is None else slugs.get(slug)
        if sid is not None:
            out.setdefault(sid, []).append(m)
    return out


def split(conn: sqlite3.Connection, alert: dict, slugs: dict | None = None) -> list[dict]:
    """One cs_alerts row per server of the alert, the largest share first (it keeps the plain uuid)."""
    if slugs is None:
        slugs = {r[0]: r[1] for r in conn.execute("SELECT slug, id FROM servers WHERE enabled = 1")}
    names = {v: k for k, v in slugs.items()}
    per = alert_servers(conn, alert, slugs)
    if not per:
        return []
    total = sum(len(v) for v in per.values())
    order = sorted(per, key=lambda sid: (-len(per[sid]), sid))
    rows = []
    for i, sid in enumerate(order):
        row = parse(alert, per[sid] or None)
        row["server_id"] = sid
        row["n_events"] = len(per[sid])
        row["mixed"] = ",".join(names.get(o, str(o)) for o in order if o != sid)
        if i:
            row["uuid"] = f"{row['uuid']}:{names.get(sid, sid)}"
        if len(per) > 1:
            row["events_count"] = total
            if total and len(per[sid]) / total < MINOR_SHARE:
                row["severity"] = LOWER[row["severity"]]
        rows.append(row)
    return rows


def store(conn: sqlite3.Connection, alerts: list[dict]) -> int:
    """Insert new alerts, one row per server they came from; returns how many events were raised. Within 6
    hours, per server, a high scenario raises one event per IP and a medium scenario one event in total
    (bots probe all day long)."""
    raised, hosts = 0, {}
    slugs = {r[0]: r[1] for r in conn.execute("SELECT slug, id FROM servers WHERE enabled = 1")}
    rows = [r for x in alerts for r in split(conn, x, slugs)]
    for a in sorted(rows, key=lambda r: r["created_at"]):
        cur = conn.execute(
            "INSERT OR IGNORE INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, country, as_name,"
            " events_count, targets, paths, user_agent, decision, raw, server_id, n_events, mixed) VALUES(:uuid,"
            " :created_at, :scenario, :label, :severity, :ip, :country, :as_name, :events_count, :targets, :paths,"
            " :user_agent, :decision, :raw, :server_id, :n_events, :mixed)", a)
        if cur.rowcount and a["ip"]:           # observed-indicator store (an attacker: labels, no intel event)
            intel.observe(conn, a["server_id"], a["ip"], "alert", a["created_at"] or None)
        if not cur.rowcount or a["severity"] not in MAIL_SEVERITIES:
            continue
        sid = a["server_id"]
        since = (dt.datetime.fromisoformat(a["created_at"]) - dt.timedelta(hours=6)).isoformat(timespec="seconds") \
            if a["created_at"] else ""
        ip_like = f"%ip={a['ip']}" if a["severity"] == "high" else "%"
        dup = conn.execute("SELECT 1 FROM events WHERE source = 'crowdsec' AND kind = ? AND ref LIKE ? AND ts >= ?"
                           " AND server_id = ?", (a["scenario"], ip_like, since, sid)).fetchone()
        if dup:
            continue
        tg = json.loads(a["targets"])
        if sid not in hosts:
            hosts[sid] = vhost_scope(conn, sid)
        scope = ",".join(sorted({hosts[sid][h] for h in tg if h in hosts[sid]})) or "server"
        where = "" if tg == ["ssh"] else " on " + (", ".join(tg[:2]) + (f" +{len(tg) - 2}" if len(tg) > 2 else "")
                                                   if tg else "the server")
        add_event(conn, "crowdsec", a["scenario"], a["severity"],
                  f"{a['label']}{where} from {a['ip']} ({a['country'] or '?'})",
                  f"{a['events_count']} requests · {a['as_name']} · "
                  + "; ".join(json.loads(a["paths"])[:3]),
                  f"/threats?ip={a['ip']}", ts=a["created_at"] or None, scope=scope, server_id=sid)
        raised += 1
    conn.commit()
    return raised


class Lapi:
    """Minimal CrowdSec local API client (watcher login -> JWT)."""

    def __init__(self, settings: Settings, client: httpx.Client | None = None, timeout: float = 15):
        self.s = settings
        self.client = client or httpx.Client(base_url=settings.crowdsec_url, timeout=timeout)
        self.token = ""
        self.expires = 0.0

    def _login(self) -> None:
        r = self.client.post("/v1/watchers/login", json={"machine_id": self.s.crowdsec_machine,
                                                         "password": self.s.crowdsec_password})
        r.raise_for_status()
        self.token = r.json()["token"]
        self.expires = time.time() + 50 * 60

    def alerts(self, since: str | None) -> list[dict]:
        if not self.token or time.time() > self.expires:
            self._login()
        params = {"include_capi": "false", "limit": "500"}
        if since:
            params["since"] = since
        r = self.client.get("/v1/alerts", params=params, headers={"Authorization": f"Bearer {self.token}"})
        if r.status_code == 401:
            self.token = ""
            return self.alerts(since)
        r.raise_for_status()
        return r.json() or []

    def health(self) -> bool:
        try:
            return self.client.get("/health").status_code == 200
        except httpx.HTTPError:
            return False


def poll(conn: sqlite3.Connection, lapi: Lapi) -> int:
    """Fetch alerts since the last poll (CrowdSec's `since` is a duration)."""
    last = kv_get(conn, "crowdsec_polled")
    since = "168h"
    if last:
        secs = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(last)).total_seconds()
        since = f"{int(min(secs, 168 * 3600)) + 120}s"
    started = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    raised = store(conn, lapi.alerts(since))
    kv_set(conn, "crowdsec_polled", started)
    conn.commit()
    return raised


# ---------------------------------------------------------------- read side (pages, dashboard)

def _row(r: sqlite3.Row) -> dict:
    d = dict(r)
    d["targets"] = json.loads(d["targets"] or "[]")
    d["paths"] = json.loads(d["paths"] or "[]")
    return d


def since_iso(days: float) -> str:
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")


def _srv(server_id: int | None) -> tuple[str, tuple]:
    return ("", ()) if server_id is None else (" AND server_id = ?", (server_id,))


def stats(conn: sqlite3.Connection, days: int = 7, server_id: int | None = None) -> dict:
    """server_id None = every server (the status page only); pages pass the current server."""
    since = since_iso(days)
    w, wa = _srv(server_id)
    by_sev = {s: 0 for s in SEVERITIES}
    for r in conn.execute(f"SELECT severity, COUNT(*) n FROM cs_alerts WHERE created_at >= ?{w} GROUP BY severity",
                          (since, *wa)):
        by_sev[r["severity"]] = r["n"]
    q = lambda sql, *a: [dict(r) for r in conn.execute(sql, (since, *wa, *a))]  # noqa: E731
    daily = {r["d"]: r["n"] for r in conn.execute(
        f"SELECT substr(created_at, 1, 10) d, COUNT(*) n FROM cs_alerts WHERE created_at >= ?{w} GROUP BY d",
        (since, *wa))}
    today = dt.datetime.now(dt.timezone.utc).date()
    days_list = [(today - dt.timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]
    return {
        "total": sum(by_sev.values()), "by_sev": by_sev,
        "ips": conn.execute(f"SELECT COUNT(DISTINCT ip) FROM cs_alerts WHERE created_at >= ?{w}",
                            (since, *wa)).fetchone()[0],
        "top_ips": q("SELECT ip, country, as_name, COUNT(*) n, MAX(created_at) last,"
                     f" GROUP_CONCAT(DISTINCT label) labels FROM cs_alerts WHERE created_at >= ?{w}"
                     " GROUP BY ip ORDER BY n DESC LIMIT 8"),
        "top_scenarios": q(f"SELECT label, severity, COUNT(*) n FROM cs_alerts WHERE created_at >= ?{w}"
                           " GROUP BY label ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1"
                           " ELSE 2 END, n DESC LIMIT 10"),
        "countries": q(f"SELECT country, COUNT(*) n FROM cs_alerts WHERE created_at >= ?{w} AND country != ''"
                       " GROUP BY country ORDER BY n DESC LIMIT 8"),
        "daily": [{"d": d, "n": daily.get(d, 0)} for d in days_list],
        "last": kv_get(conn, "crowdsec_polled"),
    }


def targets_hit(conn: sqlite3.Connection, days: int = 7, server_id: int | None = None) -> dict[str, int]:
    """fqdn -> alert count, used to mark attacked areas."""
    w, wa = _srv(server_id)
    out: dict[str, int] = {}
    for r in conn.execute(f"SELECT targets FROM cs_alerts WHERE created_at >= ?{w}", (since_iso(days), *wa)):
        for t in json.loads(r["targets"] or "[]"):
            out[t] = out.get(t, 0) + 1
    return out


def valid_day(day: str) -> str:
    """A YYYY-MM-DD day or "" (anything else is ignored)."""
    try:
        return dt.date.fromisoformat(day).isoformat() if len(day) == 10 else ""
    except ValueError:
        return ""


EXCLUDE_COLS = {"ip": "ip", "sev": "severity", "label": "label", "country": "country"}


def _recent_where(ip: str, sev: str, q: str, label: str = "", country: str = "", day: str = "",
                  since: str = "", exclude: dict | None = None) -> tuple[str, list]:
    """exclude: {"ip" | "sev" | "label" | "country": [values]}, the click-to-filter "not" filters."""
    sql, args = "", []
    for key, vals in (exclude or {}).items():
        vals = [v for v in vals if v] if key in EXCLUDE_COLS else []
        if vals:
            sql += f" AND COALESCE({EXCLUDE_COLS[key]}, '') NOT IN ({','.join('?' * len(vals))})"
            args.extend(vals)
    if since:
        sql += " AND created_at >= ?"
        args.append(since)
    if ip:
        sql += " AND ip = ?"
        args.append(ip)
    if sev in SEVERITIES:
        sql += " AND severity = ?"
        args.append(sev)
    if label:
        sql += " AND label = ?"
        args.append(label)
    if country:
        sql += " AND country = ?"
        args.append(country)
    if valid_day(day):
        sql += " AND substr(created_at, 1, 10) = ?"
        args.append(valid_day(day))
    if q:
        sql += " AND (label LIKE ? OR scenario LIKE ? OR targets LIKE ? OR paths LIKE ? OR as_name LIKE ?)"
        args += [f"%{q}%"] * 5
    return sql, args


def recent(conn: sqlite3.Connection, ip: str = "", sev: str = "", q: str = "", limit: int = 200,
           offset: int = 0, label: str = "", country: str = "", day: str = "", since: str = "",
           server_id: int | None = None, exclude: dict | None = None) -> list[dict]:
    w, args = _recent_where(ip, sev, q, label, country, day, since, exclude)
    if server_id is not None:
        w, args = w + " AND server_id = ?", [*args, server_id]
    sql = f"SELECT * FROM cs_alerts WHERE 1=1{w} ORDER BY created_at DESC LIMIT ? OFFSET ?"
    return [_row(r) for r in conn.execute(sql, (*args, limit, offset))]


def count_recent(conn: sqlite3.Connection, ip: str = "", sev: str = "", q: str = "", label: str = "",
                 country: str = "", day: str = "", since: str = "", server_id: int | None = None,
                 exclude: dict | None = None) -> int:
    w, args = _recent_where(ip, sev, q, label, country, day, since, exclude)
    if server_id is not None:
        w, args = w + " AND server_id = ?", [*args, server_id]
    return conn.execute(f"SELECT COUNT(*) FROM cs_alerts WHERE 1=1{w}", args).fetchone()[0]


# ---------------------------------------------------------------- poll history ("Last poll" tile)
POLL_HISTORY = 10
POLL_MIN_GAP = 60          # seconds between two manual "Update now" polls


def poll_history(conn: sqlite3.Connection) -> list[dict]:
    """The last polls, newest first: {ts, ok, n, error, by}."""
    try:
        h = json.loads(kv_get(conn, "crowdsec_polls") or "[]")
    except ValueError:
        return []
    return [p for p in h if isinstance(p, dict)] if isinstance(h, list) else []


def poll_logged(conn: sqlite3.Connection, lapi: Lapi, by: str = "", manual: bool = False) -> dict:
    """poll() plus the bookkeeping: crowdsec_error and the short history. Never raises.
    Manual polls are always kept; a watcher poll only when it failed or its result changed,
    so the routine "0 new" polls every minute do not push everything else out."""
    ts = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    try:
        entry = {"ts": ts, "ok": True, "n": poll(conn, lapi), "error": "", "by": by, "manual": manual}
        kv_set(conn, "crowdsec_error", "")
    except Exception as e:  # noqa: BLE001 - a broken LAPI must not stop the watcher
        msg = f"{type(e).__name__}: {e}"
        entry = {"ts": ts, "ok": False, "n": 0, "error": msg[:200], "by": by, "manual": manual}
        kv_set(conn, "crowdsec_error", f"{ts} {msg}"[:300])
    h = poll_history(conn)
    if not manual:
        last = next((p for p in h if not p.get("manual")), None)
        keep = not entry["ok"] or last is None or (last.get("ok"), last.get("n")) != (entry["ok"], entry["n"])
    else:
        keep = True
    if keep:
        kv_set(conn, "crowdsec_polls", json.dumps([entry, *h][:POLL_HISTORY]))
    conn.commit()
    return entry


def poll_wait(conn: sqlite3.Connection) -> int:
    """Seconds until a manual poll is allowed again (0 = now); the watcher's polls do not count."""
    last = next((p for p in poll_history(conn) if p.get("manual")), None)
    if last is None:
        return 0
    try:
        age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(last["ts"])).total_seconds()
    except (KeyError, TypeError, ValueError):
        return 0
    if age < 0:                     # a future ts (the clock jumped back) must not lock the button until it catches up
        return 0
    return max(0, min(POLL_MIN_GAP, int(POLL_MIN_GAP - age)))
