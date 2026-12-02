"""Compromise indicators sent by the probe (1.4+): indicators.json and samples/ of a bundle.

The probe reports facts (a rule matched, a file appeared, a hash changed); this module stores them per server,
raises events and keeps the few text samples of suspected webshells. Everything in a bundle is hostile input:
sizes, names and shapes are checked again here even though the receiver already bounded the members."""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import logging
import os
import re
import sqlite3
import time
from pathlib import Path

from . import hostaudit, intel, noise
from .config import Settings
from .db import now

log = logging.getLogger(__name__)

MAX_JSON = 1 << 20                 # indicators.json
MAX_SAMPLE = 64 << 10              # one sample
MAX_SAMPLES = 20                   # samples per bundle
SAMPLE_DAYS = 30                   # samples are kept this long
RE_SAMPLE_NAME = re.compile(r"[0-9a-f]{64}")

AREAS = ("crontab", "persistence", "system", "processes", "network", "webroot", "tmp", "logins", "magento_db",
         "javascript", "integrity")
SEVERITIES = ("high", "medium", "low")         # what the probe sends
# probe rules Sentinel raises to "critical" on import (Batch 17 #8, Batch 19 #4): the probe sends them as "high".
# Only the certain ones; heuristic or "looks like" rules stay high (obfuscation, encoded words, a web process that
# starts a shell, WebSocket + atob, ...):
# - PolyShell: `<?php` in pub/media/custom_options (APSB25-94), a webshell planted through a known Magento hole;
# - known-bad-hash: content the owner confirmed malicious from a sample (made here, see _bad_finding);
# - the known JS skimmer shape (probe 1.8): a card field read AND sent out, or a checkout-page check AND a send,
#   in a .js file or a script kept in the Magento DB (db- names);
# - process-socket-shell: a shell whose stdin and stdout are the same TCP connection (reverse shell);
# - process-miner: a crypto miner command line (stratum+tcp://, --donate-level, xmrig);
# - eval-request (probe 2.0.4): eval() of a request value or header, the one-line webshell (meridian demo, 2026-12).
CRITICAL_RULES = ("polyshell-custom-options", "known-bad-hash", "js-card-exfil", "js-checkout-gate-exfil",
                  "db-card-exfil", "db-checkout-gate-exfil", "process-socket-shell", "process-miner",
                  "eval-request")
ROW_SEVERITIES = ("critical",) + SEVERITIES      # what an indicators row holds
STATUSES = ("ok", "empty", "denied", "missing-tool", "error", "needs-root", "off")
SCOPES = ("all", "own-user")
PARTIAL = "partial: budget reached, continues next run"
CRITICAL_RULE = "critical-file-changed"
PAGE = "/host/indicators"          # where the events of this module link to (under /s/<slug>/)
# areas of things stored on disk or in the database: one that comes back after it was gone reopens with an event and
# without its acknowledgement; the others (processes, network, tmp, logins) reopen quietly (Alix, batch 14)
STORED_AREAS = ("webroot", "persistence", "crontab", "system", "magento_db", "javascript", "integrity")
# reason of the probe's webroot area when its files.json could not be used (probe/indicators.py area_webroot)
MEMORY_LOST = "web root memory "
MAX_FINDINGS = 500                 # per bundle: the probe sends at most 500
MAX_EVENTS = 50                    # events per bundle; the rest become one summary event
MAX_INT = 1 << 53
MAX_CRITICAL = 2000
MAX_PARTS = 20
RE_KEY = re.compile(r"[0-9a-f]{32}")
RE_SHA = re.compile(r"[0-9a-f]{64}")
RE_RULE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
# rows that are only for the page: no event (a busy shop talks to dozens of hosts on known ports every day), and
# once gone they are dropped after QUIET_DAYS so the table does not grow a row per host per day for ever
QUIET_RULES = ("network-outbound-known-port",)
QUIET_DAYS = 14
# <script src> from a host outside the probe's global allow-list; the server's own list (servers.ind_script_hosts)
# is applied here, at ingest, so changing it re-grades without a new probe config
SCRIPT_RULE = "db-external-script"
HOST_RULES = (SCRIPT_RULE, "db-external-iframe")      # probe 1.8: an <iframe src> host is graded by the same list
MAX_SCRIPT_HOSTS = 100
# labels cannot hold a dot, so the repetition has one way to match: linear
RE_HOSTNAME = re.compile(r"(?=[a-z0-9.-]{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}")


def samples_dir(settings: Settings, slug: str) -> Path:
    return settings.db_path.parent / "samples" / slug


def keep_samples(settings: Settings, slug: str, bundle: Path) -> int:
    """Moves the bundle's samples/<sha256> into data/samples/<slug>/ (dir 0700, files 0600). Returns how many."""
    src = bundle / "samples"
    if src.is_symlink() or not src.is_dir():
        return 0
    dest = samples_dir(settings, slug)
    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(dest, 0o700)
    os.chmod(dest.parent, 0o700)
    n = 0
    for p in sorted(src.iterdir())[:MAX_SAMPLES]:
        if not RE_SAMPLE_NAME.fullmatch(p.name) or p.is_symlink() or not p.is_file():
            continue
        os.chmod(p, 0o600)
        os.utime(p)                    # retention counts from receipt, not from the mtime in the tar
        os.replace(p, dest / p.name)
        n += 1
    return n


def sample_path(settings: Settings, slug: str, sha256: str) -> Path | None:
    """The stored sample, or None (bad name, absent, not a plain file)."""
    if not RE_SAMPLE_NAME.fullmatch(sha256 or ""):
        return None
    p = samples_dir(settings, slug) / sha256
    if p.is_symlink() or not p.is_file():
        return None
    return p


def retain_samples(settings: Settings, slug: str, now: float | None = None) -> None:
    """Samples older than SAMPLE_DAYS go."""
    d = samples_dir(settings, slug)
    if not d.is_dir():
        return
    limit = (now or time.time()) - SAMPLE_DAYS * 86400
    for p in d.iterdir():
        try:
            if p.lstat().st_mtime < limit:
                p.unlink()
        except OSError:
            pass




# ---------------------------------------------------------------- ingest

def _str(v, limit: int) -> str:
    return v[:limit] if isinstance(v, str) else ""


def _clean_finding(f) -> dict | None:
    """One probe finding with every field checked and cut; None when it is not a sane finding."""
    if not isinstance(f, dict):
        return None
    key, area, rule, sev = f.get("key"), f.get("area"), f.get("rule"), f.get("severity")
    if not (isinstance(key, str) and RE_KEY.fullmatch(key) and area in AREAS and isinstance(rule, str)
            and RE_RULE.fullmatch(rule) and sev in SEVERITIES):
        return None
    sha = f.get("sha256") if isinstance(f.get("sha256"), str) and RE_SHA.fullmatch(f.get("sha256")) else ""
    sample = f.get("sample") if isinstance(f.get("sample"), str) and RE_SHA.fullmatch(f.get("sample")) else None
    host = f.get("host").lower() if isinstance(f.get("host"), str) else ""
    return {"key": key, "area": area, "rule": rule, "severity": sev, "path": _str(f.get("path"), 1000),
            "sha256": sha, "snippet": _str(f.get("snippet"), 200), "detail": _str(f.get("detail"), 500),
            "baseline": f.get("baseline") is True, "sample": sample,
            "host": host if rule in HOST_RULES and RE_HOSTNAME.fullmatch(host) else None}


def _clean_area(a) -> dict:
    a = a if isinstance(a, dict) else {}
    parts = []
    for p in a.get("parts") if isinstance(a.get("parts"), list) else []:
        if isinstance(p, dict) and p.get("status") in STATUSES and isinstance(p.get("name"), str):
            parts.append({"name": p["name"][:200], "status": p["status"]})
    return {"status": a.get("status") if a.get("status") in STATUSES else "error",
            "reason": _str(a.get("reason"), 300), "scope": a.get("scope") if a.get("scope") in SCOPES else "all",
            "parts": parts[:MAX_PARTS]}


def read_json(bundle: Path) -> dict | None:
    """indicators.json of an unpacked bundle, or None (absent: probe before 1.4 or switched off; or not sane)."""
    path = bundle / "indicators.json"
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_JSON:
            return None
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("schema") != 1 or not isinstance(data.get("areas"), dict):
        return None
    return data


def scope_of(path: str, areas_map) -> str:
    """The project area whose directory holds the file, else 'server' (host-wide)."""
    best, size = "server", 0
    for key, root in areas_map or ():
        root = (root or "").rstrip("/")
        if root and (path == root or path.startswith(root + "/")) and len(root) > size:
            best, size = key, len(root)
    return best


def _critical_area(path: str) -> tuple[str, str]:
    """(area, severity) of a changed critical file: shop entry points and app/etc/*.php are high (the probe never
    flags them itself: hash only); crontab, dotfiles and system files the probe also reports by itself."""
    if path.startswith("crontab:") or "/cron" in path:
        return "crontab", "medium"
    if path.endswith(".php"):
        return "webroot", "high"
    if path.startswith("/etc/"):
        return "system", "medium"
    return "persistence", "medium"


def _int(v, default=None):
    """An int the probe sent, or default: bools, negatives and values sqlite cannot store are refused."""
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < MAX_INT else default


def _title(f: dict) -> str:
    where = f["path"] or f["area"]
    return f"Indicator {f['rule']} ({f['area']}): {where}"


def ingest(conn: sqlite3.Connection, server, data: dict, areas_map=()) -> dict:
    """Stores one bundle's indicators.json for a server: upserts findings, closes the ones an `ok` area no longer
    reports, diffs the critical hashes itself and raises events. Returns {new, gone, changed_critical}."""
    sid = server["id"]
    ts = now()
    areas = {name: _clean_area(data["areas"].get(name)) for name in AREAS if name in data["areas"]}
    user = _str(data.get("user"), 64)
    as_root = 1 if data.get("as_root") is True else 0
    collected = _str(data.get("collected_at"), 40)
    before = {r["area"]: r["status"] for r in
              conn.execute("SELECT area, status FROM indicator_areas WHERE server_id = ?", (sid,))}
    for name, a in areas.items():
        if name == "webroot" and a["status"] == "error" and a["reason"].startswith(MEMORY_LOST):
            # the probe's memory of the web roots was unreadable or too large: the next run is a new baseline,
            # so a file planted meanwhile would never be flagged as new. Every time, whatever the previous status
            hostaudit.add_event(conn, "indicators", "webroot-memory-lost", "high",
                                "Web root memory lost: the next run starts a new baseline", a["reason"], PAGE,
                                ts, "server", sid)
        elif a["status"] == "error" and before.get(name, "error") != "error":
            # a check that stopped working is worth knowing
            hostaudit.add_event(conn, "indicators", "area-error", "medium",
                                f"Indicators check failed: {AREA_NAMES.get(name, name)}", a["reason"], PAGE,
                                ts, "server", sid)
        conn.execute("INSERT INTO indicator_areas(server_id, area, status, scope, reason, parts, collected_at, user,"
                     " as_root) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(server_id, area) DO UPDATE SET"
                     " status = excluded.status, scope = excluded.scope, reason = excluded.reason,"
                     " parts = excluded.parts, collected_at = excluded.collected_at, user = excluded.user,"
                     " as_root = excluded.as_root",
                     (sid, name, a["status"], a["scope"], a["reason"], json.dumps(a["parts"]), collected, user,
                      as_root))
    findings = []
    for f in (data.get("findings") if isinstance(data.get("findings"), list) else [])[:MAX_FINDINGS]:
        f = _clean_finding(f)
        if f is not None:
            if f["rule"] in CRITICAL_RULES:
                f["severity"] = "critical"
            findings.append(f)
    out = {"new": 0, "gone": 0, "changed_critical": 0}
    held = {"sent": 0, "n": 0, "severity": "low"}
    clean = clean_hashes(conn, sid)

    def event(f: dict, scope: str, detail: str) -> None:
        if held["sent"] >= MAX_EVENTS:
            held["n"] += 1
            if ROW_SEVERITIES.index(f["severity"]) < ROW_SEVERITIES.index(held["severity"]):
                held["severity"] = f["severity"]
            return
        held["sent"] += 1
        hostaudit.add_event(conn, "indicators", f["rule"], f["severity"], _title(f), detail,
                            PAGE + "?project=" + scope if scope != "server" else PAGE, ts, scope, sid)

    def cleaned(f: dict) -> bool:
        """A finding on content marked clean on this server: acknowledged at once, no event (hash-bound: a
        changed file has another sha256 and is a finding again)."""
        if not f["sha256"] or f["rule"] == BAD_HASH_RULE:      # confirmed bad wins
            return False
        by = CLEAN_BY if f["sha256"] in clean else known_good(conn, f["sha256"], f["path"])
        if by is None:
            return False
        conn.execute("UPDATE indicators SET ack_by = ?, ack_at = ? WHERE server_id = ? AND key = ? AND ack_at IS NULL",
                     (by, ts, sid, f["key"]))
        return True

    def add(f: dict) -> None:
        scope = scope_of(f["path"], areas_map)
        row = conn.execute("SELECT id, gone_at FROM indicators WHERE server_id = ? AND key = ?",
                           (sid, f["key"])).fetchone()
        quiet = f["rule"] in QUIET_RULES and f["severity"] == "low"
        if row is not None and row["gone_at"] is None and f["rule"] != CRITICAL_RULE:
            conn.execute("UPDATE indicators SET last_seen = ?, severity = ?, snippet = ?, detail = ?,"
                         " scope = ?, sample = COALESCE(?, sample) WHERE id = ?",
                         (ts, f["severity"], f["snippet"], f["detail"], scope, f["sample"], row["id"]))
            return
        if row is not None and (f["rule"] == CRITICAL_RULE or f["area"] in STORED_AREAS):
            # a stored thing is back (same file, same content: a removed shell put back, a reverted fix), or a
            # critical file changed back to a content seen before (its row is keyed by that hash). Not a silent
            # reopen: the acknowledgement is cleared, it counts as new and raises an event like a new one
            conn.execute("UPDATE indicators SET last_seen = ?, gone_at = NULL, ack_by = NULL, ack_at = NULL,"
                         " baseline = 0, severity = ?, snippet = ?, detail = ?, scope = ?,"
                         " sample = COALESCE(?, sample) WHERE id = ?",
                         (ts, f["severity"], f["snippet"], f["detail"], scope, f["sample"], row["id"]))
            out["new"] += 1
            if quiet or cleaned(f):
                return
            why = ("Changed back to a content seen before." if f["rule"] == CRITICAL_RULE
                   else "Back after it was gone.")
            event(f, scope, " ".join(x for x in (why, f["detail"], f["snippet"]) if x))
            return
        if row is not None:
            # a process, a connection, a temporary file or a login that comes and goes: reopened quietly, an
            # acknowledgement stays (Alix, batch 14: no mail each time a known worker restarts)
            conn.execute("UPDATE indicators SET last_seen = ?, gone_at = NULL, severity = ?, snippet = ?,"
                         " detail = ?, scope = ?, sample = COALESCE(?, sample) WHERE id = ?",
                         (ts, f["severity"], f["snippet"], f["detail"], scope, f["sample"], row["id"]))
            return
        conn.execute("INSERT INTO indicators(server_id, key, area, rule, severity, path, sha256, snippet, detail,"
                     " sample, host, baseline, scope, first_seen, last_seen)"
                     " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (sid, f["key"], f["area"], f["rule"], f["severity"], f["path"], f["sha256"], f["snippet"],
                      f["detail"], f["sample"], f.get("host"), int(f["baseline"]), scope, ts, ts))
        out["new"] += 1
        # the baseline (first run) is shown on the page; only a high one is worth a mail
        if quiet or cleaned(f):
            return
        if not f["baseline"] or f["severity"] in ("critical", "high"):
            detail = " ".join(x for x in (f["detail"], f["snippet"]) if x)
            if f["baseline"]:
                detail = ("Found on the first run (baseline). " + detail).strip()
            event(f, scope, detail)

    try:                                  # plan 09: skimmer hosts, before the allow-list (check-decisions A6)
        from . import iocmatch
        iocmatch.scripts(conn, sid, [(scope_of(f["path"], areas_map), f["host"]) for f in findings if f["host"]])
    except Exception as e:  # noqa: BLE001 - an IOC error never loses the indicators bundle
        log.warning("ioc scripts: %s: %s", type(e).__name__, e)
    allowed = script_hosts(server)
    findings = [f for f in findings if not (f["host"] and host_allowed(f["host"], allowed))]   # closed below
    kept = []
    for f in findings:              # known false positives (sentinel/noise.py): never open, an open row is closed
        why = noise.reason(f)
        if why is None:
            kept.append(f)
        else:
            out["noise"] = out.get("noise", 0) + 1
            close_noise(conn, sid, f["key"], why, ts)
    findings = kept
    for f in findings:
        add(f)
    seen = {f["key"] for f in findings}
    overflow = _int(data.get("overflow"), 1)       # not a sane count: treat the list as trimmed
    if overflow == 0:          # a trimmed list says nothing about what is missing from it
        # only an area that ran to the end closes findings ("partial" may not have reached them)
        ok = [n for n, a in areas.items() if a["status"] == "ok" and not a["reason"].startswith("partial")]
        for row in conn.execute("SELECT id, key FROM indicators WHERE server_id = ? AND gone_at IS NULL"
                                f" AND rule NOT IN (?, ?) AND area IN ({','.join('?' * len(ok))})",
                                (sid, CRITICAL_RULE, BAD_HASH_RULE, *ok)).fetchall():
            if row["key"] not in seen:
                conn.execute("UPDATE indicators SET gone_at = ? WHERE id = ?", (ts, row["id"]))
                out["gone"] += 1
    _close_allowed(conn, sid, allowed, ts)       # also when the area was partial or the list was trimmed
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=QUIET_DAYS)).isoformat(timespec="seconds")
    conn.execute(f"DELETE FROM indicators WHERE server_id = ? AND rule IN ({','.join('?' * len(QUIET_RULES))})"
                 " AND gone_at IS NOT NULL AND gone_at < ?", (sid, *QUIET_RULES, cutoff))
    # Sentinel's own diff of the critical hashes: a wiped or faked probe baseline does not hide a change
    for c in (data.get("critical") if isinstance(data.get("critical"), list) else [])[:MAX_CRITICAL]:
        if not (isinstance(c, dict) and isinstance(c.get("path"), str) and c["path"]
                and isinstance(c.get("sha256"), str) and RE_SHA.fullmatch(c["sha256"])):
            continue
        path = c["path"][:1000]
        size = _int(c.get("size"))
        old = conn.execute("SELECT sha256 FROM indicator_hashes WHERE server_id = ? AND path = ?",
                           (sid, path)).fetchone()
        conn.execute("INSERT INTO indicator_hashes(server_id, path, sha256, size, seen_at) VALUES(?, ?, ?, ?, ?)"
                     " ON CONFLICT(server_id, path) DO UPDATE SET sha256 = excluded.sha256, size = excluded.size,"
                     " seen_at = excluded.seen_at", (sid, path, c["sha256"], size, ts))
        if old is not None and old["sha256"] != c["sha256"]:
            area, sev = _critical_area(path)
            key = hashlib.sha256(f"{area}|{path}|{CRITICAL_RULE}|{c['sha256']}".encode()).hexdigest()[:32]
            out["changed_critical"] += 1
            add({"key": key, "area": area, "rule": CRITICAL_RULE, "severity": sev, "path": path,
                 "sha256": c["sha256"], "snippet": "",
                 "detail": f"sha256 {old['sha256'][:12]}… → {c['sha256'][:12]}…" + (f", {size} bytes" if size else ""),
                 "baseline": False, "sample": None})
    out["outbound"] = _ingest_outbound(conn, sid, data, ts)
    try:                                  # plan 09: ioc_outbound
        from . import iocmatch
        iocmatch.outbound(conn, sid, since=ts)
    except Exception as e:  # noqa: BLE001
        log.warning("ioc outbound: %s: %s", type(e).__name__, e)
    for f in _ingest_hashes(conn, sid, data, ts):        # known-bad content (confirmed on any server)
        add(f)
        out["bad_hashes"] = out.get("bad_hashes", 0) + 1
    if held["n"]:
        hostaudit.add_event(conn, "indicators", "many-findings", held["severity"],
                            f"{held['n']} more new indicators on this server",
                            "Only the first events of one bundle are listed one by one: see the indicators page.",
                            PAGE, ts, "server", sid)
    # outbound connections to C2 / DROP / mining pools (threat intel lists; containers when the probe sends them)
    if n := intel.outbound(conn, server, findings, data.get("containers")):
        out["intel"] = n
    conn.commit()
    return out


# ---------------------------------------------------------------- outbound peers (probe 1.7)
#
# indicators.json "outbound": every remote ip:port the server (container '') and each container (as root: one
# /proc/<pid>/net/tcp per network namespace) talked to, as seen at collect time. Stored per server, container,
# ip and port with first/last seen; dropped OUTBOUND_DAYS after it was last seen. outbound_peers() is the one
# reader: a blocklist feed matches its ips without knowing anything about bundles.

OUTBOUND_MAX = 500
OUTBOUND_DAYS = 14
RE_CONTAINER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.() -]{0,199}")


def _ingest_outbound(conn: sqlite3.Connection, sid: int, data: dict, ts: str) -> int:
    """Upserts the bundle's outbound rows; 0 when the probe sent none (before 1.7: nothing is touched)."""
    rows = data.get("outbound")
    if not isinstance(rows, list):
        return 0
    n = 0
    for r in rows[:OUTBOUND_MAX]:
        if not isinstance(r, dict):
            continue
        try:
            ip = ipaddress.ip_address(r.get("ip") if isinstance(r.get("ip"), str) else "")
        except ValueError:
            continue
        port, container = _int(r.get("port")), r.get("container")
        container = container if isinstance(container, str) and (container == "" or RE_CONTAINER.fullmatch(
            container)) else None
        if not ip.is_global or port is None or not 0 < port < 65536 or container is None:
            continue
        conn.execute("INSERT INTO net_outbound(server_id, container, ip, port, first_seen, last_seen)"
                     " VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT(server_id, container, ip, port)"
                     " DO UPDATE SET last_seen = excluded.last_seen", (sid, container, str(ip), port, ts, ts))
        n += 1
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=OUTBOUND_DAYS)).isoformat(timespec="seconds")
    conn.execute("DELETE FROM net_outbound WHERE server_id = ? AND last_seen < ?", (sid, cutoff))
    return n


def outbound_peers(conn: sqlite3.Connection, server_id: int | None = None, since: str | None = None) -> list[dict]:
    """Outbound peers kept from the probes: [{server_id, container ('' = the host), ip, port, first_seen,
    last_seen}], newest first. `server_id` limits to one server, `since` (ISO UTC) to rows seen at or after it."""
    sql, args = "SELECT server_id, container, ip, port, first_seen, last_seen FROM net_outbound WHERE 1 = 1", []
    if server_id is not None:
        sql += " AND server_id = ?"
        args.append(server_id)
    if since:
        sql += " AND last_seen >= ?"
        args.append(since)
    return [dict(r) for r in conn.execute(sql + " ORDER BY last_seen DESC, server_id, container, ip, port", args)]


def receive(conn: sqlite3.Connection, settings: Settings, server, bundle: Path) -> dict | None:
    """Called by the receiver after the audit is ingested: keeps the samples and ingests indicators.json.
    What Sentinel switched off is dropped here whatever the probe's config.json says (indicators off: nothing;
    samples off: no sample kept). A bad indicators.json is logged and skipped: the audit must still count.
    Why a sent indicators.json was not stored is kept on the server (shown on the page) and the first drop is
    an event: the probe stays in baseline mode while Sentinel drops (review round 3 M3)."""
    sent = (bundle / "indicators.json").exists()
    if not _switch(server, "ind_enabled"):
        _dropped(conn, server, "switched off in Sentinel, but the probe's config.json still has them on: generate "
                               "a new key or edit the file on the server" if sent else "")
        return None
    try:
        if _switch(server, "ind_samples"):
            keep_samples(settings, server["slug"], bundle)
        data = read_json(bundle)
        if data is None:
            _dropped(conn, server, "indicators.json was not readable (not JSON, wrong schema or too large)"
                     if sent else "")
            return None
        try:
            from . import insights
            areas_map = [(a["key"], a["path"]) for a in insights.snapshot(conn, server["id"]).areas if a.get("path")]
        except Exception as e:      # noqa: BLE001 - no project map: everything is scoped to the server
            log.warning("indicators: no area map for %s: %s", server["slug"], e)
            areas_map = []
        out = ingest(conn, server, data, areas_map)
        if data.get("deploys"):          # deploy markers (sentinel/deploys.py): a label for nearby events
            from . import deploys
            deploys.record(conn, server["id"], data["deploys"])
            conn.commit()
        _dropped(conn, server, "")
        return out
    except Exception as e:          # noqa: BLE001 - never costs the audit of the same bundle
        conn.rollback()
        log.warning("indicators: %s: not ingested: %s", server["slug"], type(e).__name__)
        _dropped(conn, server, f"Sentinel failed to store them ({type(e).__name__}, see its log)")
        return None


def _dropped(conn: sqlite3.Connection, server, reason: str) -> None:
    """Keeps why indicators were not stored; an event when they stop being stored (not on every bundle)."""
    try:
        before = server["ind_dropped"] or ""
    except (KeyError, IndexError):
        return
    row = conn.execute("SELECT ind_dropped FROM servers WHERE id = ?", (server["id"],)).fetchone()
    before = (row[0] if row else before) or ""
    if before == reason:
        return
    conn.execute("UPDATE servers SET ind_dropped = ? WHERE id = ?", (reason, server["id"]))
    if reason and not before:
        hostaudit.add_event(conn, "indicators", "indicators-dropped", "medium", "Indicators are not being stored",
                            reason, PAGE, None, "server", server["id"])
    conn.commit()


def _switch(server, name: str) -> bool:
    try:
        return bool(server[name])
    except (KeyError, IndexError):
        return False


# ---------------------------------------------------------------- reading

def open_for(conn: sqlite3.Connection, server_id: int, scope: str | None = None) -> list[dict]:
    """Open (not gone, not acknowledged) findings, high first; scope limits them to one project area."""
    sql = "SELECT * FROM indicators WHERE server_id = ? AND gone_at IS NULL AND ack_at IS NULL"
    args: list = [server_id]
    if scope is not None:
        sql += " AND scope = ?"
        args.append(scope)
    sql += (" ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,"
            " baseline, last_seen DESC")
    return [dict(r) for r in conn.execute(sql + " LIMIT 500", args)]


def open_counts(conn: sqlite3.Connection, server_id: int, projects=None) -> tuple[int, int]:
    """(open, open high) for the menu badge; projects limits them to the host-wide ones and those projects."""
    n = h = 0
    for scope, sev, c in conn.execute("SELECT scope, severity, COUNT(*) FROM indicators WHERE server_id = ? AND "
                                      "gone_at IS NULL AND ack_at IS NULL GROUP BY scope, severity", (server_id,)):
        if projects is None or scope == "server" or scope in projects:
            n += c
            h += c if sev in ("critical", "high") else 0
    return n, h


def closed_for(conn: sqlite3.Connection, server_id: int, scope: str | None = None, limit: int = 200) -> list[dict]:
    """Acknowledged or gone findings, newest first."""
    sql = "SELECT * FROM indicators WHERE server_id = ? AND (gone_at IS NOT NULL OR ack_at IS NOT NULL)"
    args: list = [server_id]
    if scope is not None:
        sql += " AND scope = ?"
        args.append(scope)
    return [dict(r) for r in conn.execute(sql + " ORDER BY COALESCE(gone_at, ack_at) DESC LIMIT ?", (*args, limit))]


def availability(conn: sqlite3.Connection, server_id: int) -> list[tuple]:
    """(area, status, scope, reason, parts) of the latest bundle, in the probe's area order."""
    rows = {r["area"]: r for r in conn.execute("SELECT * FROM indicator_areas WHERE server_id = ?", (server_id,))}
    out = []
    for name in AREAS:
        r = rows.get(name)
        if r is None:
            continue
        try:
            parts = json.loads(r["parts"] or "[]")
        except ValueError:
            parts = []
        out.append((name, r["status"], r["scope"], r["reason"] or "", parts))
    return out


def probe_user(conn: sqlite3.Connection, server_id: int) -> tuple[str, bool] | None:
    """(user, as_root) of the latest indicators.json, or None before the first one."""
    r = conn.execute("SELECT user, as_root FROM indicator_areas WHERE server_id = ? LIMIT 1", (server_id,)).fetchone()
    return (r["user"] or "", bool(r["as_root"])) if r else None


def acknowledge(conn: sqlite3.Connection, server_id: int, iid: int, user: str) -> bool:
    """Marks one finding of this server as seen; the row stays (history) but leaves the open list."""
    cur = conn.execute("UPDATE indicators SET ack_by = ?, ack_at = ? WHERE id = ? AND server_id = ? AND ack_at IS NULL",
                       (user, now(), iid, server_id))
    conn.commit()
    return cur.rowcount == 1


def get(conn: sqlite3.Connection, server_id: int, iid: int) -> dict | None:
    r = conn.execute("SELECT * FROM indicators WHERE id = ? AND server_id = ?", (iid, server_id)).fetchone()
    return dict(r) if r else None


# ---------------------------------------------------------------- file hashes and verdicts (probe 1.8)
#
# indicators.json "hashes": sha256 of the web and JS files that are new or changed in this run (at most 5000; the
# probe skips its first run). Stored as the latest sha256 per server and path (web_hashes), so "seen on N servers"
# and a known-bad match need no file content. A verdict is bound to the content (sha256), never to a path:
# - clean: one server, the owner or a manager; its findings on that content are acknowledged (also when they come
#   back), a changed file is a finding again;
# - bad: the owner confirms a finding that has a sample; every server whose web root has that content gets a
#   critical known-bad-hash finding, now and whenever a probe reports it (Batch 19 #4: confirmed, so certain).

BAD_HASH_RULE = "known-bad-hash"
CLEAN_BY = "clean hash"
VERDICTS = ("clean", "bad")
MAX_HASHES = 5000                   # per bundle (the probe sends at most 5000)
MAX_HASH_ROWS = 100000              # per server: the oldest go first


def close_noise(conn: sqlite3.Connection, server_id: int, key: str, why: str, ts: str) -> bool:
    """Closes the open row of a finding that sentinel/noise.py recognises as a false positive (kept as history)."""
    return conn.execute("UPDATE indicators SET gone_at = ?, ack_by = COALESCE(ack_by, ?), ack_at = COALESCE(ack_at, ?)"
                        " WHERE server_id = ? AND key = ? AND gone_at IS NULL",
                        (ts, noise.label(why), ts, server_id, key)).rowcount == 1


def sweep_noise(conn: sqlite3.Connection) -> int:
    """Closes every open finding that noise.reason() now recognises (the rows stored before the filter); idempotent."""
    ts, n = now(), 0
    for r in conn.execute("SELECT server_id, key, rule, area, path, snippet, detail FROM indicators"
                          " WHERE gone_at IS NULL").fetchall():
        why = noise.reason(r)
        if why is not None and close_noise(conn, r["server_id"], r["key"], why, ts):
            n += 1
    conn.commit()
    return n


# file origins (audit 2026-12-02): a content is known good wherever a file with that sha256 sits at a path that
# ends in the same tail: vendor/<vendor>/<package>/<file> for Composer code, else the last three path parts. The
# tail keeps the binding narrow: phpunit's eval-stdin.php copied into pub/ is not the official file in its place.
ORIGIN_RESULTS = ("clean", "modified")


def tail_of(path: str) -> str:
    path = (path or "").strip()
    i = path.rfind("/vendor/")
    if i >= 0:
        return path[i + 1:]
    if path.startswith("vendor/"):
        return path
    return "/".join(path.rstrip("/").split("/")[-3:])


def _tail_matches(path: str, tail: str) -> bool:
    return bool(tail) and (path == tail or path.endswith("/" + tail))


def origin_label(row) -> str:
    if row["source"] == "package":
        return f"official package {row['note']}"[:200]
    return f"clean everywhere ({row['by_user']})"[:200]


def known_good(conn: sqlite3.Connection, sha: str | None, path: str | None) -> str | None:
    """The acknowledgement label when this content at this path is known good, else None."""
    if not sha or not path:
        return None
    for r in conn.execute("SELECT tail, source, note, by_user FROM file_origins WHERE sha256 = ? AND result = 'clean'",
                          (sha,)):
        if _tail_matches(path, r["tail"]):
            return origin_label(r)
    return None


def origins_for(conn: sqlite3.Connection, rows) -> dict:
    """(sha256, path) -> {"result", "label"} for the rows whose content has a recorded origin."""
    out = {}
    for row in rows:
        sha, path = row.get("sha256"), row.get("path") or ""
        if not sha:
            continue
        for r in conn.execute("SELECT tail, result, source, note, by_user FROM file_origins WHERE sha256 = ?", (sha,)):
            if _tail_matches(path, r["tail"]):
                out[(sha, path)] = {"result": r["result"], "label": origin_label(r) if r["result"] == "clean"
                                    else f"differs from {r['note']}"}
                break
    return out


def set_origin(conn: sqlite3.Connection, sha: str, tail: str, result: str, source: str, note: str, by: str) -> int:
    """Records an origin and, for a clean one, acknowledges the open findings on that content at that tail on every
    server. Returns how many it acknowledged. The caller commits."""
    if result not in ORIGIN_RESULTS or not RE_SHA.fullmatch(sha or "") or not tail:
        raise ValueError("bad origin")
    ts = now()
    conn.execute("INSERT INTO file_origins(sha256, tail, result, source, note, by_user, at) VALUES(?, ?, ?, ?, ?, ?, ?)"
                 " ON CONFLICT(sha256, tail) DO UPDATE SET result = excluded.result, source = excluded.source,"
                 " note = excluded.note, by_user = excluded.by_user, at = excluded.at",
                 (sha, tail, result, source, note[:200], by, ts))
    if result != "clean":
        return 0
    label = origin_label({"source": source, "note": note, "by_user": by})
    n = 0
    for r in conn.execute("SELECT id, path FROM indicators WHERE sha256 = ? AND ack_at IS NULL AND gone_at IS NULL"
                          " AND rule != ?", (sha, BAD_HASH_RULE)).fetchall():
        if _tail_matches(r["path"] or "", tail):
            conn.execute("UPDATE indicators SET ack_by = ?, ack_at = ? WHERE id = ?", (label, ts, r["id"]))
            n += 1
    return n


def clean_hashes(conn: sqlite3.Connection, server_id: int) -> set[str]:
    return {r[0] for r in conn.execute("SELECT sha256 FROM hash_verdicts WHERE server_id = ? AND verdict = 'clean'",
                                       (server_id,))}


def _bad_finding(path: str, sha: str, size, note: str = "") -> dict:
    key = hashlib.sha256(f"webroot|{path}|{BAD_HASH_RULE}|{sha}".encode()).hexdigest()[:32]
    detail = "This content was confirmed malicious from a sample" + (f": {note}" if note else "") + \
        (f"; {size} bytes" if size else "")
    return {"key": key, "area": "webroot", "rule": BAD_HASH_RULE, "severity": "critical", "path": path, "sha256": sha,
            "snippet": "", "detail": detail[:500], "baseline": False, "sample": None, "host": None}


def _ingest_hashes(conn: sqlite3.Connection, sid: int, data: dict, ts: str) -> list[dict]:
    """Stores the bundle's hashes; closes known-bad-hash rows whose path now has other content; returns the
    known-bad-hash findings of this bundle (the caller adds them)."""
    rows = data.get("hashes")
    if not isinstance(rows, list):
        return []
    got = {}
    for r in rows[:MAX_HASHES]:
        if isinstance(r, dict) and isinstance(r.get("path"), str) and r["path"] and isinstance(r.get("sha256"), str) \
                and RE_SHA.fullmatch(r["sha256"]):
            got[r["path"][:1000]] = (r["sha256"], _int(r.get("size")))
    if not got:
        return []
    conn.executemany("INSERT INTO web_hashes(server_id, path, sha256, size, seen_at) VALUES(?, ?, ?, ?, ?)"
                     " ON CONFLICT(server_id, path) DO UPDATE SET sha256 = excluded.sha256, size = excluded.size,"
                     " seen_at = excluded.seen_at", [(sid, p, h, size, ts) for p, (h, size) in got.items()])
    conn.execute("DELETE FROM web_hashes WHERE server_id = ? AND rowid IN (SELECT rowid FROM web_hashes WHERE"
                 " server_id = ? ORDER BY seen_at DESC LIMIT -1 OFFSET ?)", (sid, sid, MAX_HASH_ROWS))
    for r in conn.execute("SELECT id, path, sha256 FROM indicators WHERE server_id = ? AND rule = ? AND gone_at IS NULL",
                          (sid, BAD_HASH_RULE)).fetchall():
        if r["path"] in got and got[r["path"]][0] != r["sha256"]:
            conn.execute("UPDATE indicators SET gone_at = ? WHERE id = ?", (ts, r["id"]))
    bad = bad_hashes(conn, {h for h, _ in got.values()})
    return [_bad_finding(p, h, size, bad[h]) for p, (h, size) in got.items() if h in bad]


def bad_hashes(conn: sqlite3.Connection, shas) -> dict:
    """sha256 -> note, for those of `shas` confirmed malicious on any server."""
    shas = sorted(shas)
    out = {}
    for i in range(0, len(shas), 500):
        part = shas[i:i + 500]
        for r in conn.execute(f"SELECT sha256, note FROM hash_verdicts WHERE verdict = 'bad' AND sha256 IN"
                              f" ({','.join('?' * len(part))})", part):
            out[r["sha256"]] = r["note"] or ""
    return out


def seen_on(conn: sqlite3.Connection, shas) -> dict:
    """sha256 -> number of servers whose web hashes or findings have it."""
    shas = sorted({x for x in shas if x})
    out: dict = {}
    for i in range(0, len(shas), 400):
        part = shas[i:i + 400]
        q = ",".join("?" * len(part))
        for r in conn.execute(f"SELECT sha256, COUNT(DISTINCT server_id) n FROM (SELECT server_id, sha256 FROM"
                              f" web_hashes WHERE sha256 IN ({q}) UNION SELECT server_id, sha256 FROM indicators"
                              f" WHERE sha256 IN ({q})) GROUP BY sha256", part + part):
            out[r["sha256"]] = r["n"]
    return out


def verdicts(conn: sqlite3.Connection, server_id: int, shas) -> dict:
    """sha256 -> "bad" (any server) or "clean" (this server); bad wins."""
    shas = sorted({x for x in shas if x})
    out: dict = {}
    for i in range(0, len(shas), 400):
        part = shas[i:i + 400]
        for r in conn.execute(f"SELECT sha256, verdict, server_id FROM hash_verdicts WHERE sha256 IN"
                              f" ({','.join('?' * len(part))}) AND (verdict = 'bad' OR server_id = ?)",
                              part + [server_id]):
            if r["verdict"] == "bad" or r["sha256"] not in out:
                out[r["sha256"]] = r["verdict"]
    return out


def set_verdict(conn: sqlite3.Connection, server, sha: str, verdict: str, by: str, ip: str | None,
                note: str = "") -> int:
    """Records a verdict on one content and applies it at once. clean: acknowledges this server's open findings
    on it. bad: a known-bad-hash finding (with its event) on every server whose web hashes have it. Audited.
    Returns how many findings it acknowledged or opened."""
    from .db import audit
    if verdict not in VERDICTS or not RE_SHA.fullmatch(sha or ""):
        raise ValueError("bad verdict")
    ts = now()
    note = re.sub(r"[\x00-\x1f]", " ", note or "")[:200]
    conn.execute("INSERT INTO hash_verdicts(server_id, sha256, verdict, by_user, at, note) VALUES(?, ?, ?, ?, ?, ?)"
                 " ON CONFLICT(server_id, sha256) DO UPDATE SET verdict = excluded.verdict, by_user = excluded.by_user,"
                 " at = excluded.at, note = excluded.note", (server["id"], sha, verdict, by, ts, note))
    n = 0
    if verdict == "clean":
        n = conn.execute("UPDATE indicators SET ack_by = ?, ack_at = ? WHERE server_id = ? AND sha256 = ?"
                         " AND ack_at IS NULL AND gone_at IS NULL", (CLEAN_BY, ts, server["id"], sha)).rowcount
    else:
        for r in conn.execute("SELECT server_id, path, size FROM web_hashes WHERE sha256 = ? LIMIT 1000",
                              (sha,)).fetchall():
            f = _bad_finding(r["path"], sha, r["size"], note)
            if conn.execute("SELECT 1 FROM indicators WHERE server_id = ? AND key = ? AND gone_at IS NULL",
                            (r["server_id"], f["key"])).fetchone():
                continue
            conn.execute("INSERT INTO indicators(server_id, key, area, rule, severity, path, sha256, snippet, detail,"
                         " baseline, scope, first_seen, last_seen) VALUES(?, ?, 'webroot', ?, ?, ?, ?, '', ?, 0,"
                         " 'server', ?, ?) ON CONFLICT(server_id, key) DO UPDATE SET gone_at = NULL, ack_by = NULL,"
                         " ack_at = NULL, last_seen = excluded.last_seen, severity = excluded.severity",
                         (r["server_id"], f["key"], BAD_HASH_RULE, f["severity"], f["path"], sha, f["detail"], ts, ts))
            hostaudit.add_event(conn, "indicators", BAD_HASH_RULE, f["severity"], _title(f), f["detail"], PAGE, ts,
                                "server", r["server_id"])
            n += 1
    audit(conn, by, ip, f"hash marked {verdict}", f"{server['slug']}: {sha}" + (f" ({note})" if note else ""),
          server_id=server["id"])
    conn.commit()
    return n


def clean_everywhere(conn: sqlite3.Connection, server, row: dict, by: str, ip: str | None, note: str = "") -> int:
    """The owner's verdict "clean on every server": this content at this path tail (sentinel's file_origins) is
    acknowledged here and on every other server, now and when it comes back. Audited. Returns how many it acked."""
    from .db import audit
    tail = tail_of(row["path"])
    note = re.sub(r"[\x00-\x1f]", " ", note or "")[:200]
    n = set_origin(conn, row["sha256"], tail, "clean", "verdict", note, by)
    audit(conn, by, ip, "hash marked clean everywhere", f"{server['slug']}: {row['sha256']} {tail}"
          + (f" ({note})" if note else ""), server_id=server["id"])
    conn.commit()
    return n


def hash_rows(conn: sqlite3.Connection, server_id: int, limit: int = 100) -> list[dict]:
    """The newest web hashes of this server with "seen on N servers" and their verdict."""
    rows = [dict(r) for r in conn.execute("SELECT path, sha256, size, seen_at FROM web_hashes WHERE server_id = ?"
                                          " ORDER BY seen_at DESC, path LIMIT ?", (server_id, limit))]
    shas = [r["sha256"] for r in rows]
    seen, verdict = seen_on(conn, shas), verdicts(conn, server_id, shas)
    for r in rows:
        r["seen_on"] = seen.get(r["sha256"], 1)
        r["verdict"] = verdict.get(r["sha256"], "")
    return rows


# ---------------------------------------------------------------- the page section (A12)

TAGS = {"ok": ("checked", "ok"), "empty": ("checked", "ok"), "off": ("off", ""),
        "needs-root": ("not available without root", "needs-root"), "denied": ("not readable", "org"),
        "missing-tool": ("tool missing", "org"), "error": ("error", "warn")}
AREA_NAMES = {"crontab": "Crontabs", "persistence": "Login files and SSH keys", "system": "System files",
              "processes": "Processes", "network": "Network connections", "webroot": "Web roots",
              "tmp": "Temporary directories", "logins": "Logins", "magento_db": "Magento database content",
              "javascript": "JavaScript files (skimmers)", "integrity": "Package files and hidden persistence"}


def view(conn: sqlite3.Connection, settings: Settings, server, scope: str | None = None,
         samples: bool = False, projects=None) -> dict | None:
    """What the indicators section shows: None when this server never sent indicators. scope: one project area
    (its findings only, no availability list). samples: the viewer may download samples (links only then)."""
    sid = server["id"]
    who = probe_user(conn, sid)
    if who is None:
        return None
    rows = open_for(conn, sid, scope)
    closed = closed_for(conn, sid, scope, 50)
    if projects is not None:        # a user limited to some projects: theirs and the host-wide ones only
        rows = [r for r in rows if r["scope"] == "server" or r["scope"] in projects]
        closed = [r for r in closed if r["scope"] == "server" or r["scope"] in projects]
    from .yarascan import results as yara_results
    yara = yara_results(conn, sid)          # server-side YARA on the kept samples (optional)
    shas = [r["sha256"] for r in rows + closed if r.get("sha256")]
    seen, verdict = seen_on(conn, shas), verdicts(conn, sid, shas)
    origin = origins_for(conn, rows + closed)
    from .layouts import for_server, part_of
    parts_map = for_server(conn, sid)
    for r in rows + closed:
        r["origin"] = origin.get((r.get("sha256"), r.get("path") or ""))
        r["part"] = part_of(r.get("path") or "", parts_map.get(r.get("scope") or ""))
        r["has_sample"] = bool(samples and r.get("sample") and sample_path(settings, server["slug"], r["sample"]))
        r["yara"] = yara.get(r.get("sample") or "", [])
        r["seen_on"] = seen.get(r.get("sha256") or "", 0)
        r["verdict"] = verdict.get(r.get("sha256") or "", "")
    areas = []
    if scope is None:
        for area, status, ascope, reason, parts in availability(conn, sid):
            label, cls = TAGS.get(status, TAGS["error"])
            if status in ("ok", "empty") and ascope == "own-user":
                label = "own user only"
            areas.append({"area": area, "name": AREA_NAMES.get(area, area), "status": status, "label": label,
                          "cls": cls, "reason": reason,
                          "parts": [{**p, "label": TAGS.get(p["status"], TAGS["error"])[0],
                                     "cls": TAGS.get(p["status"], TAGS["error"])[1]} for p in parts]})
    try:
        stopped = server["ind_dropped"] or ""
    except (KeyError, IndexError):
        stopped = ""
    return {"rows": rows, "closed": closed, "areas": areas, "user": who[0], "as_root": who[1], "stopped": stopped,
            "counts": {s: sum(1 for r in rows if r["severity"] == s) for s in ROW_SEVERITIES}, "scope": scope,
            "script_hosts": script_hosts(server), "max_script_hosts": MAX_SCRIPT_HOSTS,
            "hashes": hash_rows(conn, sid) if scope is None and projects is None else []}


# ---------------------------------------------------------------- the switches (A13)

SWITCHES = {"ind_enabled": "indicators", "ind_samples": "samples", "ind_magento_db": "Magento database check"}


def set_switches(conn: sqlite3.Connection, server, enabled: bool, samples: bool, magento_db: bool,
                 by: str, ip: str | None) -> list[str]:
    """Saves the three switches of the server page; samples and the database check only with indicators on.
    Audited. Returns what changed ("samples on", ...)."""
    from .db import audit
    new = {"ind_enabled": int(bool(enabled)), "ind_samples": int(bool(enabled and samples)),
           "ind_magento_db": int(bool(enabled and magento_db))}
    changed = [f"{SWITCHES[k]} {'on' if v else 'off'}" for k, v in new.items() if int(server[k] or 0) != v]
    if not changed:
        return []
    conn.execute("UPDATE servers SET ind_enabled = ?, ind_samples = ?, ind_magento_db = ? WHERE id = ?",
                 (*new.values(), server["id"]))
    conn.commit()
    audit(conn, by, ip, "indicator switches", f"{server['slug']}: {', '.join(changed)}", server_id=server["id"])
    return changed


# ---------------------------------------------------------------- extra script hosts (batch 11)

# Names under which anybody can get a host of their own (public suffixes, shared hosting and storage, cloud apps):
# allowing one of them would allow every attacker's site too. Only a full subdomain below them can be allowed
# (acme.github.io, not github.io). A small built-in list, not the whole Public Suffix List.
SHARED_SUFFIXES = frozenset((
    # country code second levels
    "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "net.uk", "com.au", "net.au", "org.au",
    "co.nz", "org.nz", "co.jp", "ne.jp", "or.jp", "co.za", "org.za", "co.in", "net.in", "org.in", "com.br", "net.br",
    "com.mx", "com.ar", "com.tr", "com.cn", "net.cn", "org.cn", "com.hk", "com.sg", "com.my", "co.kr", "co.il",
    "com.ua", "com.pl", "net.pl", "org.pl", "com.ro", "org.ro", "info.ro", "co.id", "co.th", "com.vn", "com.tw",
    "com.es", "com.pt", "co.at", "or.at", "com.gr", "com.cy", "co.hu", "com.ru", "eu.com", "uk.com", "us.com",
    # shared hosting, storage and app platforms
    "github.io", "githubusercontent.com", "gitlab.io","herokuapp.com", "herokudns.com",
    "netlify.app", "netlify.com", "vercel.app", "now.sh", "pages.dev", "workers.dev", "r2.dev", "web.app",
    "firebaseapp.com", "firebaseio.com", "appspot.com", "cloudfunctions.net", "run.app", "googleapis.com",
    "googleusercontent.com", "storage.googleapis.com", "blogspot.com", "wordpress.com", "wpengine.com",
    "azurewebsites.net", "azureedge.net", "azurefd.net", "blob.core.windows.net", "web.core.windows.net",
    "cloudapp.net", "trafficmanager.net", "windows.net", "amazonaws.com", "s3.amazonaws.com", "cloudfront.net",
    "elasticbeanstalk.com", "awsapps.com", "amplifyapp.com", "on.aws", "digitaloceanspaces.com",
    "ondigitalocean.app", "fly.dev", "render.com", "onrender.com", "railway.app", "glitch.me", "repl.co",
    "replit.dev", "surge.sh", "neocities.org", "000webhostapp.com", "weebly.com", "wixsite.com", "squarespace.com",
    "myshopify.com", "shopifycdn.com", "webflow.io", "framer.app", "carrd.co", "deno.dev", "ngrok.io", "ngrok.app",
    "ngrok-free.app", "trycloudflare.com", "loca.lt", "serveo.net", "duckdns.org", "no-ip.org", "ddns.net",
    "hopto.org", "jsdelivr.net", "unpkg.com", "rawgit.com", "githack.com", "statically.io", "pastebin.com",
    # CDNs that give every customer a name of its own (review round 3 M2)
    "b-cdn.net", "global.ssl.fastly.net", "akamaized.net", "azurestaticapps.net", "kxcdn.com", "cdn77.org",
    "r2.cloudflarestorage.com",
))
# hosts that serve anybody's files under a path: allowing one allows every project published there
PATH_SHARED = frozenset(("cdn.jsdelivr.net", "fastly.jsdelivr.net", "raw.githubusercontent.com",
                         "gist.githubusercontent.com", "rawcdn.githack.com", "raw.githack.com", "cdn.statically.io",
                         "unpkg.com", "s3.amazonaws.com"))
RE_S3_REGION = re.compile(r"s3[.-][a-z0-9-]+\.amazonaws\.com")


def path_shared(host: str) -> bool:
    """A host anybody publishes files on under a path (jsDelivr, raw GitHub, S3 path style): allowing it is
    allowed, but it allows every attacker's file there too (the form warns)."""
    return host in PATH_SHARED or bool(RE_S3_REGION.fullmatch(host))


def too_broad(host: str) -> bool:
    """A name anybody can get a host under (SHARED_SUFFIXES): never allowed itself, only full subdomains of it."""
    return host in SHARED_SUFFIXES


def script_hosts(server) -> list[str]:
    """The server's own allowed script hosts (servers.ind_script_hosts, one per line); a shared suffix saved
    before it was refused is ignored."""
    try:
        raw = server["ind_script_hosts"] or ""
    except (KeyError, IndexError):
        return []
    return [h for h in raw.split("\n") if RE_HOSTNAME.fullmatch(h) and not too_broad(h)][:MAX_SCRIPT_HOSTS]


def host_allowed(host: str, hosts) -> bool:
    """The host or one of its parents is on the list (example.com allows cdn.example.com)."""
    host = host.lower().rstrip(".")
    return any(host == h or host.endswith("." + h) for h in hosts)


def parse_script_hosts(text: str) -> tuple[list[str], list[str]]:
    """(hosts, rejected) from the form: one per line (or comma/space separated), lower case, `*.` and a trailing
    dot dropped, duplicates removed. Hostnames only: no scheme, path, port or IP address, and no name anybody can
    get a host under (github.io, co.uk, ...: a full subdomain of it is fine)."""
    hosts, bad = [], []
    for word in re.split(r"[\s,;]+", (text or "")[:20000]):
        if not word:
            continue
        h = word.lower().rstrip(".")
        h = h[2:] if h.startswith("*.") else h
        if not RE_HOSTNAME.fullmatch(h):
            bad.append(word[:80])
        elif too_broad(h):
            bad.append(f"{h[:80]} (shared by many sites: give the full subdomain)")
        elif h not in hosts:
            hosts.append(h)
    return hosts, bad


def _close_allowed(conn: sqlite3.Connection, sid: int, hosts, ts: str) -> int:
    """Open db-external-script / db-external-iframe rows whose host is now allowed become gone (no commit)."""
    n = 0
    if not hosts:
        return 0
    for r in conn.execute("SELECT id, host FROM indicators WHERE server_id = ? AND rule IN (?, ?) AND gone_at IS NULL"
                          " AND host IS NOT NULL", (sid, *HOST_RULES)).fetchall():
        if host_allowed(r["host"], hosts):
            conn.execute("UPDATE indicators SET gone_at = ? WHERE id = ?", (ts, r["id"]))
            n += 1
    return n


def set_script_hosts(conn: sqlite3.Connection, server, hosts: list[str], by: str, ip: str | None) -> dict:
    """Saves the server's list (already parsed, at most MAX_SCRIPT_HOSTS), closes the open rows it now allows and
    audits the change. A host taken off the list comes back with the next bundle that still has it.
    Returns {added, removed, closed}."""
    from .db import audit
    if len(hosts) > MAX_SCRIPT_HOSTS:
        raise ValueError(f"at most {MAX_SCRIPT_HOSTS} hosts")
    old = script_hosts(server)
    added = [h for h in hosts if h not in old]
    removed = [h for h in old if h not in hosts]
    if not added and not removed:
        return {"added": [], "removed": [], "closed": 0}
    conn.execute("UPDATE servers SET ind_script_hosts = ? WHERE id = ?", ("\n".join(hosts), server["id"]))
    closed = _close_allowed(conn, server["id"], hosts, now())
    conn.commit()
    what = "; ".join(x for x in (("added " + ", ".join(added)) if added else "",
                                 ("removed " + ", ".join(removed)) if removed else "") if x)
    audit(conn, by, ip, "indicator script hosts", f"{server['slug']}: {what}"[:1000], server_id=server["id"])
    return {"added": added, "removed": removed, "closed": closed}


# ---------------------------------------------------------------- the probe itself (A11)

def _kv_key(name: str, server_id: int) -> str:
    return f"{name}:{server_id}"


def check_probe_file(conn: sqlite3.Connection, server, sha256) -> bool:
    """After an upload: a probe whose sha256 is neither the file shipped with this Sentinel nor a signed release
    was changed on the server (by hand, or by whoever runs as its user). One high event per unknown sha256.
    Only once signed releases exist: before that Sentinel has nothing to compare with. True when it raised one."""
    from . import servers
    from .db import kv_get, kv_set
    sha = sha256 if isinstance(sha256, str) and RE_SHA.fullmatch(sha256) else None
    if sha is None or servers.is_local(server):
        return False
    if conn.execute("SELECT 1 FROM probe_releases LIMIT 1").fetchone() is None:
        return False
    key = _kv_key("probe_sha_alerted", server["id"])
    known = sha == servers.release_sha256() or conn.execute(
        "SELECT 1 FROM probe_releases WHERE sha256 = ?", (sha,)).fetchone() is not None
    if known:
        if kv_get(conn, key):
            kv_set(conn, key, "")
            conn.commit()
        return False
    if kv_get(conn, key) == sha:
        return False
    hostaudit.add_event(conn, "indicators", "probe_file_changed", "high", "Probe file changed without a release",
                        f"The probe on this server reports sha256 {sha}, which is not a signed Sentinel release. "
                        "Someone changed /opt/sentinel-probe (or ~/.sentinel-probe) on the server.",
                        PAGE, None, "server", server["id"])
    kv_set(conn, key, sha)
    conn.commit()
    return True


def plain_user(conn: sqlite3.Connection, settings: Settings, server) -> bool:
    """The latest bundle came from a probe running as a plain user (its indicators or its capability report)."""
    got = probe_user(conn, server["id"])
    if got is not None:
        return not got[1]
    from . import probeapi
    caps = probeapi.capabilities(settings, server["slug"])
    return bool(caps) and caps.get("as_root") is False


def check_heartbeat(conn: sqlite3.Connection, settings: Settings, server, now=None) -> bool:
    """A plain-user probe whose uploads stopped (late like the Servers page says: 3 h) raises one high event: the
    user an attacker would have can also stop its cron lines. Once per late spell (a new upload re-arms it)."""
    from . import servers
    from .db import kv_get, kv_set
    if servers.is_local(server) or not server["last_upload_at"]:
        return False
    if not servers.health(server, now)["audit_stale"] or not plain_user(conn, settings, server):
        return False
    key = _kv_key("probe_late_alerted", server["id"])
    if kv_get(conn, key) == server["last_upload_at"]:
        return False
    hostaudit.add_event(conn, "indicators", "probe_late", "high", "Plain-user probe stopped reporting",
                        f"No upload since {server['last_upload_at']}. This probe runs as a plain user from cron: "
                        "that user (or someone with its rights) can stop it. Check the server.",
                        PAGE, None, "server", server["id"])
    kv_set(conn, key, server["last_upload_at"])
    conn.commit()
    return True
