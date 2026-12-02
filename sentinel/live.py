"""Probe 2.0 live channel (design §6.3, §8.3, plan 04): the beat a probe posts every ~4 minutes.

`receive` parses the beat body, stores a cleaned summary in `probe_beats` (newest KEEP_BEATS per server), sets
`servers.last_beat_at`, then runs one registered part per top-level key it knows (`containers`, `events`, `sites`).
Every value of a beat is hostile: read only through `_s`, `_i`, `_f`, `_name`. The probe's own clock is never used
for a stored time: a sample's `at` is Sentinel's receive time. A part that fails loses only its own rows (ruling S8:
no SAVEPOINT; the beat row is committed before the parts run)."""
from __future__ import annotations

import datetime as dt
import json
import logging
import math
import re
import time
import unicodedata
from typing import Callable

from . import db, meta

MAX_RAW = 256 << 10          # a beat body, decompressed
MIN_INTERVAL = 120           # s between two beats of one server (429 below it)
KEEP_BEATS = 300             # probe_beats rows per server
SOURCE = "live"              # events.source of every live event
MAX_DEPTH = 12
KNOWN_KEYS = ("schema", "at", "probe", "host", "containers", "events", "events_truncated", "sites")
RE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

log = logging.getLogger("sentinel.live")

# name (top-level key of the beat) -> fn(conn, settings, server, data, at) -> result word
PARTS: dict[str, Callable] = {}


class BeatError(ValueError):
    """The beat body is not a JSON object Sentinel accepts."""


def register_part(name: str, fn: Callable) -> None:
    PARTS[name] = fn


# ---- hostile-value helpers ----

def _s(v, n: int) -> str:
    """v when a str (control characters removed, cut to n characters), else ""."""
    if not isinstance(v, str):
        return ""
    return "".join(ch for ch in v[:n * 4] if unicodedata.category(ch) != "Cc")[:n]


def _i(v, lo: int, hi: int) -> int | None:
    """v as an int when an int or a finite float (not a bool) inside [lo, hi], else None."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if isinstance(v, float) and not math.isfinite(v):
        return None
    return int(v) if lo <= v <= hi else None


def _f(v, lo: float, hi: float) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        v = float(v)
    except OverflowError:               # an int too big for a float
        return None
    return v if math.isfinite(v) and lo <= v <= hi else None


def _name(v) -> str:
    return v if isinstance(v, str) and RE_NAME.match(v) else ""


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def _l(v, n: int) -> list:
    return v[:n] if isinstance(v, list) else []


def iso(at: int) -> str:
    return dt.datetime.fromtimestamp(at, dt.timezone.utc).isoformat(timespec="seconds")


# ---- parse and store ----

def parse(raw: bytes) -> dict:
    """The beat body as a dict: UTF-8 JSON object nested at most MAX_DEPTH deep, else BeatError."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise BeatError(f"not JSON: {type(e).__name__}") from None
    if not isinstance(doc, dict):
        raise BeatError("not a JSON object")
    if meta._depth(doc) > MAX_DEPTH:
        raise BeatError(f"nested deeper than {MAX_DEPTH}")
    return doc


def _probe(v) -> dict:
    v = _d(v)
    out = _d(v.get("outbox"))
    last = _d(v.get("last"))
    runs = {}
    for kind in ("audit", "inventory"):
        r = _d(last.get(kind))
        if r:
            runs[kind] = {"at": _s(r.get("at"), 40), "seconds": _f(r.get("seconds"), 0, 86400),
                          "error": _s(r.get("error"), 300)}
    return {"version": _s(v.get("version"), 32), "seq": _i(v.get("seq"), 0, 10 ** 6),
            "rss_kib": _i(v.get("rss_kib"), 0, 1 << 24), "beat_seconds": _f(v.get("beat_seconds"), 0, 600),
            "outbox": {"files": _i(out.get("files"), 0, 2), "bytes": _i(out.get("bytes"), 0, 1 << 40)},
            "last": runs}


def _host(v) -> dict:
    v = _d(v)
    load = [x for x in (_f(x, 0, 10000) for x in _l(v.get("load"), 3)) if x is not None]
    disks = []
    for d in _l(v.get("disks"), 1000):
        d = _d(d)
        mount, pct = _s(d.get("mount"), 512), _i(d.get("used_pct"), 0, 100)
        if mount and pct is not None:
            disks.append({"mount": mount, "used_pct": pct})
        if len(disks) == 32:
            break
    return {"load": load, "mem_total": _i(v.get("mem_total"), 0, 1 << 50),
            "mem_avail": _i(v.get("mem_avail"), 0, 1 << 50), "disks": disks}


def receive(conn, settings, server, raw: bytes, now: int | None = None) -> dict:
    """Store one beat of `server` (BeatError when the body is refused); commits. -> {"ok": True, "parts": {...}}"""
    doc = parse(raw)
    at = int(now or time.time())
    sid = server["id"]
    summary = {"keys": sorted(k for k in doc if k in KNOWN_KEYS and k != "at"),
               "probe": _probe(doc.get("probe")), "host": _host(doc.get("host"))}
    conn.execute("INSERT OR REPLACE INTO probe_beats(server_id, at, data) VALUES(?, ?, ?)",
                 (sid, at, json.dumps(summary, separators=(",", ":"))))
    conn.execute("DELETE FROM probe_beats WHERE server_id = ? AND at < (SELECT at FROM probe_beats"
                 " WHERE server_id = ? ORDER BY at DESC LIMIT 1 OFFSET ?)", (sid, sid, KEEP_BEATS - 1))
    conn.execute("UPDATE servers SET last_beat_at = ? WHERE id = ?", (iso(at), sid))
    _back(conn, server, at)
    conn.commit()
    words = {}
    for name in sorted(PARTS):
        if name not in doc:
            continue
        try:
            words[name] = PARTS[name](conn, settings, server, doc[name], at)
            conn.commit()
        except Exception as e:      # an optional part never fails the beat (§3.5)
            conn.rollback()
            words[name] = "error"
            log.warning("beat part %s of server %s failed: %s", name, sid, type(e).__name__)
    return {"ok": True, "parts": words}


def last_beat(conn, server_id: int) -> dict | None:
    """The newest stored beat summary of the server plus its receive time "at", or None."""
    row = conn.execute("SELECT at, data FROM probe_beats WHERE server_id = ? ORDER BY at DESC LIMIT 1",
                       (server_id,)).fetchone()
    if row is None:
        return None
    try:
        data = json.loads(row["data"])
    except ValueError:
        data = {}
    return {**(data if isinstance(data, dict) else {}), "at": row["at"]}


# ---- part containers (§6.3) -> container_samples ----

MAX_CONTAINERS = 500
STATES = ("created", "running", "restarting", "paused", "exited", "dead")
HEALTHS = ("healthy", "unhealthy", "starting", "")


def _containers(conn, settings, server, data, at: int) -> str:
    """One container_samples row per valid entry (the first MAX_CONTAINERS valid ones), with Sentinel's `at`;
    kv live_containers:<server_id> = {name: {state, health}} of this beat."""
    sid, states = server["id"], {}
    for e in _l(data, 10 * MAX_CONTAINERS):
        e = _d(e)
        name = _name(e.get("name"))
        if not name or name in states:
            continue
        state, health = e.get("state"), e.get("health")
        states[name] = {"state": state if state in STATES else "", "health": health if health in HEALTHS else ""}
        conn.execute("INSERT OR REPLACE INTO container_samples(server_id, container, at, cpu, mem, mem_limit, rx,"
                     " tx, pids) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (sid, name, at, _f(e.get("cpu"), 0, 100000), _i(e.get("mem"), 0, 1 << 50),
                      _i(e.get("mem_limit"), 0, 1 << 50), _i(e.get("rx"), 0, 1 << 60), _i(e.get("tx"), 0, 1 << 60),
                      _i(e.get("pids"), 0, 1 << 22)))
        if len(states) == MAX_CONTAINERS:
            break
    db.kv_set(conn, f"live_containers:{sid}", json.dumps(states, separators=(",", ":")))
    return "ok" if states else "empty"


def container_states(conn, server_id: int) -> dict[str, dict]:
    """{name: {"state", "health"}} of the newest beat that carried containers ({} when none)."""
    try:
        v = json.loads(db.kv_get(conn, f"live_containers:{server_id}") or "{}")
    except ValueError:
        return {}
    return v if isinstance(v, dict) else {}


register_part("containers", _containers)


# ---- part events (§6.3) -> docker_events, container_died / container_oom / container_loop ----

ACTIONS = ("create", "start", "die", "oom", "kill", "destroy", "health_status")
MAX_EVENTS = 500
QUIET_EXITS = (0, 143)          # a normal stop / a `docker compose up -d` recreate (SIGTERM)
LOOP_DIES, LOOP_WINDOW, LOOP_EVERY = 5, 600, 3600
ACTION_BEFORE, ACTION_AFTER = 600, 60


def _now() -> int:
    return int(time.time())


def project_of_container(conn, server_id: int, name: str) -> str:
    row = conn.execute("SELECT project_key FROM containers WHERE server_id = ? AND name = ?"
                       " ORDER BY last_seen DESC LIMIT 1", (server_id, name)).fetchone()
    return (row["project_key"] or "") if row else ""


def in_action_window(conn, server_id: int, *, container: str | None = None, project: str | None = None,
                     at: int | None = None) -> bool:
    """True when an action of the server about that container (or project) was delivered in
    [at - 600, at + 60]: what it did (a restart, an update) is not news."""
    if not container and not project:
        return False
    at = _now() if at is None else at
    lo, hi = at - ACTION_BEFORE, at + ACTION_AFTER
    rows = conn.execute("SELECT params, delivered_at FROM actions WHERE server_id = ? AND delivered_at IS NOT NULL"
                        " AND delivered_at >= ? AND delivered_at <= ?",
                        (server_id, iso(lo - 86400)[:10], iso(hi + 86400))).fetchall()
    from .servers import parse_time
    for r in rows:
        t = parse_time(r["delivered_at"])
        if t is None or not lo <= t.timestamp() <= hi:
            continue
        try:
            p = json.loads(r["params"] or "{}")
        except ValueError:
            continue
        if not isinstance(p, dict):
            continue
        if container and p.get("container") == container:
            return True
        if project and isinstance(project, str) and p.get("project") == project:
            return True
    return False


def event_ref(server, project_key: str, container: str) -> str:
    from . import links
    if project_key:
        return links.container(server["slug"], project_key, container)
    return f"/s/{server['slug']}/host"


def _raise(conn, server, kind, severity, title, pkey, name, t) -> None:
    from . import hostaudit
    hostaudit.add_event(conn, SOURCE, kind, severity, title, ref=event_ref(server, pkey, name), ts=iso(t),
                        scope=pkey or "server", server_id=server["id"])


def _events(conn, settings, server, data, at: int) -> str:
    sid, stored = server["id"], 0
    for e in _l(data, MAX_EVENTS):
        e = _d(e)
        t = _i(e.get("t"), 0, 1 << 40)
        action = e.get("action")
        action = action.split(":", 1)[0].strip() if isinstance(action, str) else ""
        name = _name(e.get("container"))
        if t is None or action not in ACTIONS or not name:
            continue
        t = min(max(t, at - 86400), at + 300)
        code = _i(e.get("exit"), -1, 255)
        pkey = project_of_container(conn, sid, name)
        cur = conn.execute("INSERT OR IGNORE INTO docker_events(server_id, at, action, container, image, exit_code,"
                           " project_key) VALUES(?, ?, ?, ?, ?, ?, ?)",
                           (sid, t, action, name, _s(e.get("image"), 200), code, pkey))
        if cur.rowcount != 1:
            continue                    # this beat (or event) was seen already
        stored += 1
        if action == "oom":
            _raise(conn, server, "container_oom", "high", f"Container {name} ran out of memory", pkey, name, t)
        if action != "die" or code in QUIET_EXITS:
            continue
        if code is not None and not in_action_window(conn, sid, container=name, project=pkey or None, at=t):
            _raise(conn, server, "container_died", "medium", f"Container {name} stopped with exit code {code}",
                   pkey, name, t)
        n = conn.execute("SELECT COUNT(*) FROM docker_events WHERE server_id = ? AND container = ? AND action = 'die'"
                         " AND at >= ? AND (exit_code IS NULL OR exit_code NOT IN (0, 143))",
                         (sid, name, t - LOOP_WINDOW)).fetchone()[0]
        key = f"container_loop:{sid}:{name}"
        last = _i(_int_or_none(db.kv_get(conn, key)), 0, 1 << 40)
        if n >= LOOP_DIES and (last is None or last < t - LOOP_EVERY):
            _raise(conn, server, "container_loop", "high",
                   f"Container {name} keeps stopping ({n} times in 10 minutes)", pkey, name, t)
            db.kv_set(conn, key, str(t))
    return "ok" if stored else "empty"


def _int_or_none(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


register_part("events", _events)


# ---- part sites (§6.3) -> site_samples, site_down / site_up / cert_soon ----

RE_SITE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")
MAX_SITES = 120
DOWN_AFTER = 3          # bad samples in a row
CERT_DAYS = 14
CERT_EVERY = 7 * 86400


def site_name(v) -> str:
    v = v.lower() if isinstance(v, str) else ""
    return v if len(v) <= 253 and RE_SITE.fullmatch(v) else ""


def site_project(conn, server_id: int, site: str) -> str:
    """Key of the first project (not gone) whose facts.sites holds the site, else ""."""
    for r in conn.execute("SELECT key, facts FROM projects WHERE server_id = ? AND gone_at IS NULL ORDER BY key",
                          (server_id,)):
        try:
            sites = json.loads(r["facts"] or "{}").get("sites")
        except (ValueError, AttributeError):
            continue
        if isinstance(sites, list) and site in sites:
            return r["key"]
    return ""


def _site_event(conn, server, kind, severity, title, site, at, detail="") -> None:
    from . import hostaudit, links
    pkey = site_project(conn, server["id"], site)
    hostaudit.add_event(conn, SOURCE, kind, severity, title, detail=detail, ref=links.site(server["slug"], site),
                        ts=iso(at), scope=pkey or "server", server_id=server["id"])


def site_states(conn, server_id: int) -> dict:
    try:
        v = json.loads(db.kv_get(conn, f"live_sites:{server_id}") or "{}")
    except ValueError:
        return {}
    return v if isinstance(v, dict) else {}


def _sites(conn, settings, server, data, at: int) -> str:
    sid, rows = server["id"], {}
    for e in _l(data, MAX_SITES):
        e = _d(e)
        name = site_name(e.get("site"))
        if not name:
            continue
        ok = e.get("tls_ok")
        rows[name] = {"status": _i(e.get("status"), 0, 999), "ms": _i(e.get("ms"), 0, 600000),
                      "tls_ok": (1 if ok else 0) if isinstance(ok, bool) else None,
                      "tls_days": _i(e.get("tls_days"), -36500, 36500), "error": _s(e.get("error"), 300)}
    states = site_states(conn, sid)
    for name, r in rows.items():           # several rows of one site in one beat: the last wins
        conn.execute("INSERT OR REPLACE INTO site_samples(server_id, site, at, status, ms, tls_ok, tls_days, error)"
                     " VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                     (sid, name, at, r["status"], r["ms"], r["tls_ok"], r["tls_days"], r["error"]))
        st = states.get(name) if isinstance(states.get(name), dict) else {}
        bad, down, cert = _i(st.get("bad"), 0, 1 << 30) or 0, st.get("down") is True, _i(st.get("cert"), 0, 1 << 40)
        status = r["status"]
        if status is None or status == 0 or status >= 500:
            bad += 1
            if bad >= DOWN_AFTER and not down:
                down = True
                why = f"HTTP {status}" if status else (r["error"] or "no answer")
                _site_event(conn, server, "site_down", "high", f"Site {name} does not answer", name, at,
                            detail=f"{bad} checks in a row failed; last: {why}")
        else:
            bad = 0
            if down:
                down = False
                _site_event(conn, server, "site_up", "low", f"Site {name} answers again", name, at)
        if r["tls_ok"] == 1 and r["tls_days"] is not None and r["tls_days"] < CERT_DAYS \
                and (cert is None or cert < at - CERT_EVERY):
            cert = at
            _site_event(conn, server, "cert_soon", "medium",
                        f"Certificate of {name} expires in {r['tls_days']} days", name, at)
        states[name] = {"bad": bad, "down": down, "cert": cert}
    db.kv_set(conn, f"live_sites:{sid}", json.dumps(states, separators=(",", ":")))
    return "ok" if rows else "empty"


register_part("sites", _sites)


# ---- roll-ups, retention, site_slow (watcher, once per hour) ----

BATCH = 5000
BACKFILL_HOURS = 48
RETAIN = {"container_samples": 7 * 86400, "site_samples": 7 * 86400, "docker_events": 30 * 86400,
          "container_hours": 90 * 86400, "site_hours": 90 * 86400, "disk_usage": 90 * 86400}
_RETAIN_COL = {"container_samples": "at", "site_samples": "at", "docker_events": "at", "container_hours": "hour",
               "site_hours": "hour", "disk_usage": "day"}
SLOW_MS, SLOW_TIMES, SLOW_HISTORY, SLOW_MIN_ROWS, SLOW_EVERY = 1500, 4, 168, 24, 86400


def _retain(conn, now: int) -> int:
    """Rows past RETAIN, every server (archived too, S6), BATCH rows per statement, a commit after each."""
    gone = 0
    for table, keep in RETAIN.items():
        col = _RETAIN_COL[table]
        cut = iso(now - keep)[:10] if col == "day" else now - keep
        while True:
            n = conn.execute(f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {col} < ?"
                             f" LIMIT {BATCH})", (cut,)).rowcount
            conn.commit()
            gone += n
            if n < BATCH:
                break
    return gone


def _slow(conn, server, site: str, hour: int, ms_avg, now: int) -> bool:
    if ms_avg is None or ms_avg <= SLOW_MS:
        return False
    import statistics
    prev = [r[0] for r in conn.execute("SELECT ms_avg FROM site_hours WHERE server_id = ? AND site = ? AND hour < ?"
                                       " AND hour >= ? AND ms_avg IS NOT NULL",
                                       (server["id"], site, hour, hour - SLOW_HISTORY * 3600))]
    if len(prev) < SLOW_MIN_ROWS or ms_avg <= SLOW_TIMES * statistics.median(prev):
        return False
    key = f"site_slow:{server['id']}:{site}"
    last = _int_or_none(db.kv_get(conn, key))
    if last is not None and last > now - SLOW_EVERY:
        return False
    _site_event(conn, server, "site_slow", "medium", f"Site {site} is slow ({ms_avg} ms in the last hour)", site, now)
    db.kv_set(conn, key, str(now))
    return True


def rollup(conn, settings, now: int | None = None) -> dict:
    """Hourly roll-ups of the closed hours not done yet (at most the last 48), site_slow, then retention.
    Once per hour: kv live_rollup_hour = the start of the last hour rolled up."""
    from . import servers as servers_mod
    now = _now() if now is None else now
    now_hour = now - now % 3600
    last = _int_or_none(db.kv_get(conn, "live_rollup_hour"))
    first = now_hour - BACKFILL_HOURS * 3600
    if last is not None:
        first = max(last + 3600, first)
    out = {"hours": 0, "deleted": 0, "slow": 0}
    if first > now_hour - 3600:
        return out
    live_servers = {r["id"]: r for r in conn.execute("SELECT * FROM servers")
                    if not servers_mod.is_archived(r)}
    for hour in range(first, now_hour, 3600):
        n = conn.execute("INSERT OR REPLACE INTO container_hours(server_id, container, hour, n, cpu_avg, cpu_max, mem_avg,"
                     " mem_max) SELECT server_id, container, ?, COUNT(*), AVG(cpu), MAX(cpu),"
                     " CAST(AVG(mem) AS INTEGER), MAX(mem) FROM container_samples WHERE at >= ? AND at < ?"
                     " GROUP BY server_id, container", (hour, hour, hour + 3600)).rowcount
        n += conn.execute("INSERT OR REPLACE INTO site_hours(server_id, site, hour, n, ok, ms_avg, ms_max)"
                     " SELECT server_id, site, ?, COUNT(*), COALESCE(SUM(status BETWEEN 200 AND 499), 0),"
                     " CAST(AVG(ms) AS INTEGER), MAX(ms) FROM site_samples WHERE at >= ? AND at < ?"
                     " GROUP BY server_id, site", (hour, hour, hour + 3600)).rowcount
        for r in conn.execute("SELECT server_id, site, ms_avg FROM site_hours WHERE hour = ?", (hour,)).fetchall():
            srv = live_servers.get(r["server_id"])
            if srv is not None and _slow(conn, srv, r["site"], hour, r["ms_avg"], now):
                out["slow"] += 1
        out["hours"] += 1 if n > 0 else 0         # hours that had samples
        db.kv_set(conn, "live_rollup_hour", str(hour))
        conn.commit()
    out["deleted"] = _retain(conn, now)
    return out


# ---- silent probe (a 2.0 probe that stopped beating) and the health mute ----

SILENT_AFTER = 900
MUTED_BY_BEAT = ("container_stopped", "container_restarting", "oom_kill")


def silent(conn, settings, server, now: int | None = None) -> bool:
    """Raise probe_silent (high, once per silence: kv probe_silent:<server_id>) when a probe that beats has not
    beaten for SILENT_AFTER s. -> True when it raised now. Probes 1.x, paused or archived servers: never."""
    from . import hostaudit, servers
    if server is None or not servers.uses_probe(server) or servers.is_archived(server):
        return False
    info = servers.probe_info(server)
    now = _now() if now is None else now
    if (info.get("state") == "paused"
            or servers.health(server, dt.datetime.fromtimestamp(now, dt.timezone.utc))["paused"]
            or not servers.supports(info, "beat")):
        return False
    ref = server["last_beat_at"] or server["last_poll_at"]
    last = servers.parse_time(ref)
    if last is None or now - last.timestamp() <= SILENT_AFTER:
        return False
    key = f"probe_silent:{server['id']}"
    if db.kv_get(conn, key):
        return False
    hostaudit.add_event(conn, SOURCE, "probe_silent", "high", "Probe stopped sending its beat",
                        detail=f"No beat since {ref}. The probe beats every 4 minutes while it runs; check the server"
                               " and the sentinel-probe-poll timer.",
                        ref=event_ref(server, "", ""), ts=iso(now), scope="server", server_id=server["id"])
    db.kv_set(conn, key, ref)
    conn.commit()
    return True


def _back(conn, server, at: int) -> None:
    """A beat after probe_silent: probe_back (low) and the silence is over (no commit)."""
    key = f"probe_silent:{server['id']}"
    since = db.kv_get(conn, key)
    if not since:
        return
    from . import hostaudit
    hostaudit.add_event(conn, SOURCE, "probe_back", "low", "Probe is sending its beat again",
                        detail=f"Silent since {_s(since, 40)}.", ref=event_ref(server, "", ""), ts=iso(at),
                        scope="server", server_id=server["id"])
    conn.execute("DELETE FROM kv WHERE k = ?", (key,))


def beat_covers(conn, server, now: int | None = None) -> bool:
    """True when the newest beat (within SILENT_AFTER) carried containers: the live part watches them then."""
    from .servers import parse_time
    if server is None:
        return False
    last = parse_time(server["last_beat_at"])
    now = _now() if now is None else now
    if last is None or now - last.timestamp() > SILENT_AFTER:
        return False
    b = last_beat(conn, server["id"])
    return b is not None and "containers" in (b.get("keys") or [])


def filter_health(conn, server, events: list[tuple]) -> list[tuple]:
    """The audit's health events without the container ones a live beat already covers."""
    if server is None or not beat_covers(conn, server):
        return events
    return [e for e in events if e[0] not in MUTED_BY_BEAT]
