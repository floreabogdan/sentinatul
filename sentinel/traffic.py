"""Web traffic (probe 2.0, plan 09, design §12): the access-log parser, path templates and the cleaned sample line.
One compiled pattern written here (never from data), linear on any input; a longer line than MAX_LINE is dropped
whole. The site of a request is the vhost of the log line only when that vhost is one of the server's known vhosts
(ruling A5): an attacker-chosen Host header never becomes a site. No raw line is ever stored."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import random
import re
import statistics
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote_plus, urlsplit

from . import dnsbl, hostaudit, intel, metaprobe, remotelogs, servers, trafficdict, traffictpl
from .db import kv_get, kv_set, now as db_now

MAX_LINE = 65_536          # a longer line is dropped whole (counted as skipped); 64 KiB keeps a 50,000-char path
MAX_HEAD = 300             # the text before " [" (vhost, address, ident, user)
MAX_PATH = 1000            # Req.path cut after the match
MAX_QUERY = 1000
MAX_UA = 400
TPL_MAX = 200
SAMPLE_MAX = 300
OWN_UA = "sentinel-probe/"  # lower-case prefix of our own probe's user agent: never counted

RE_REQ = re.compile(r'\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}) ([+-]\d{4})\] "([A-Za-z]{1,16}) (\S+) [^"]{0,32}" '
                    r'(\d{3}) (\d{1,15}|-)(?: "[^"]{0,4096}" "([^"]{0,2048})")?')
RE_HEX = re.compile(r"[0-9a-f]{8,}")
RE_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_CTRL = dict.fromkeys([*range(0x20), 0x7F])


@dataclass(frozen=True)
class Source:
    site: str = ""                         # the log source's site (metaprobe log_sources[*].site), "" when none
    vhosts: frozenset = frozenset()        # keys of hostaudit.vhost_scope(conn, server_id)


@dataclass(frozen=True)
class Req:
    ip: str
    ts: dt.datetime
    method: str
    path: str
    query: str
    status: int
    size: int
    ua: str
    site: str

    @property
    def hour(self) -> int:
        return int(self.ts.timestamp()) // 3600


def _ip(tok: str) -> str | None:
    try:
        return str(ipaddress.ip_address(tok))
    except ValueError:
        return None


def parse(line: str, source: Source) -> Req | None:
    if not isinstance(line, str) or len(line) > MAX_LINE:
        return None
    i = line.find(" [")
    if i < 0 or i > MAX_HEAD:
        return None
    toks = line[:i].split()
    if not toks:
        return None
    vhost = ""
    ip = _ip(toks[0])
    if ip is None:
        if len(toks) < 2:
            return None
        ip = _ip(toks[1])
        if ip is None:
            return None
        vhost = toks[0].lower()
        host, sep, port = vhost.rpartition(":")
        if sep and port.isdigit():
            vhost = host
    m = RE_REQ.search(line, i)
    if m is None:
        return None
    try:
        ts = dt.datetime.strptime(f"{m.group(1)} {m.group(2)}", "%d/%b/%Y:%H:%M:%S %z").astimezone(dt.timezone.utc)
    except ValueError:
        return None
    target = m.group(4)
    if target == "*":
        path, query = "*", ""
    elif target.startswith(("http://", "https://")):
        try:
            u = urlsplit(target)
        except ValueError:
            return None
        path, query = u.path or "/", u.query
    else:
        path, _, query = target.partition("?")
    size = m.group(6)
    ua = m.group(7) or ""
    if ua == "-":
        ua = ""
    site = vhost if vhost and vhost in source.vhosts else source.site
    return Req(ip=ip, ts=ts, method=m.group(3).upper(), path=path[:MAX_PATH], query=query[:MAX_QUERY],
               status=int(m.group(5)), size=0 if size == "-" else int(size), ua=ua[:MAX_UA], site=site)


def template(path: str) -> str:
    """The path with its variable parts replaced (design §12.5): digits {n}, hex ids / UUIDs {h}, long words {s}."""
    path = (path or "").lower().split("?", 1)[0]
    out = []
    for seg in path.split("/"):
        if not seg:
            out.append(seg)
        elif seg.isdigit():
            out.append("{n}")
        elif RE_HEX.fullmatch(seg) or RE_UUID.fullmatch(seg):
            out.append("{h}")
        elif len(seg) > 40:
            out.append("{s}")
        else:
            out.append(seg)
    return "/".join(out)[:TPL_MAX]


def sample_line(req: Req) -> str:
    """The one cleaned request line kept: query values replaced by …, control characters removed, capped."""
    q = ""
    if req.query:
        keys = [part.split("=", 1)[0] + ("=…" if "=" in part else "") for part in req.query.split("&") if part]
        q = "?" + "&".join(keys) if keys else ""
    line = f'{req.method} {req.path}{q} {req.status} "{req.ua}"'
    return line.translate(_CTRL)[:SAMPLE_MAX]


# --- score (design §12.4): additive points per request, the numbers verbatim ---------------------------------

SUSPICIOUS = 50
CAP = 100
P_AUTO, P_ANSWERED, P_INJECTION, P_TOOL, P_SCRIPTED, P_METHOD, P_INTEL, P_ELSEWHERE, P_GOOD = 20, 40, 35, 30, 10, 10, 15, 15, -40
INJECTION = ("union select", "../", "<script", "${jndi:", ";cat ", "base64_decode(", "/etc/passwd", "sleep(")
ATTACK_UA = ("sqlmap", "nikto", "nuclei", "wpscan", "masscan", "zgrab")
SCRIPTED_UA = ("curl/", "python-requests", "go-http-client", "libwww", "okhttp")
METHODS = ("GET", "HEAD", "POST", "OPTIONS")
HOUR_PROBE_REQS, HOUR_PROBE_SHARE, HOUR_PROBE_BONUS = 30, 0.8, 20
HOUR_CRAWL_PATHS = 200
HOUR_FLOOD_REQS = 1000


class Matcher:
    """The approved and auto patterns as plain structures; values are literals, nothing is ever compiled."""

    def __init__(self):
        self.exact: dict = {}
        self.prefix: list = []
        self.suffix: list = []
        self.contains: list = []
        self.ua: list = []
        self.approved_ids: frozenset = frozenset()

    @classmethod
    def of(cls, rows: list) -> "Matcher":
        m = cls()
        for r in rows or []:
            kind, value = r.get("kind"), r.get("value")
            if not trafficdict.valid(kind, value):
                continue
            if kind == "path":
                m.exact.setdefault(value, []).append(r)
            else:
                getattr(m, kind).append((value, r))
        m.approved_ids = frozenset(int(r["id"]) for r in rows or []
                                   if r.get("state") == "approved" and trafficdict.valid(r.get("kind"), r.get("value")))
        return m

    @classmethod
    def load(cls, conn) -> "Matcher":
        return cls.of(trafficdict.patterns(conn))

    def match(self, path: str, query: str, ua: str) -> list:
        out = list(self.exact.get(path, ()))
        out += [r for v, r in self.prefix if path.startswith(v)]
        out += [r for v, r in self.suffix if path.endswith(v)]
        if self.contains:
            full = path + "?" + query
            out += [r for v, r in self.contains if v in full]
        if ua:
            out += [r for v, r in self.ua if v in ua]
        return out


@dataclass(frozen=True)
class Facts:
    intel: bool = False       # intel.lookup(conn, ip) has a hit that is not .good
    elsewhere: bool = False   # traffic_ip_hours: score_max >= 50 for this ip on another server, last 168 hours
    good: bool = False        # intel.good(conn, ip) is not None


@dataclass(frozen=True)
class Scored:
    points: int
    pattern_ids: tuple = ()
    attack_ids: tuple = ()
    reasons: tuple = ()


def decoded(text: str) -> str:
    """unquote_plus at most twice (stops when unchanged), lower-case."""
    text = text or ""
    for _ in range(2):
        nxt = unquote_plus(text)
        if nxt == text:
            break
        text = nxt
    return text.lower()


def ua_class(ua: str) -> str:
    low = (ua or "").lower()
    if any(w in low for w in ATTACK_UA):
        return "tool"
    if not low:
        return "empty"
    if any(w in low for w in SCRIPTED_UA):
        return "scripted"
    return "browser"


def score(req: Req, m: Matcher, facts: Facts) -> Scored:
    path, query, ua = decoded(req.path), decoded(req.query), (req.ua or "").lower()
    rows = m.match(path, query, ua)
    points, reasons = 0, []
    ids = tuple(sorted({int(r["id"]) for r in rows}))
    attack = ()
    if rows:
        points += max(trafficdict.POINTS.get(r.get("severity"), 0) if r.get("state") == "approved"
                      else P_AUTO if r.get("state") == "auto" else 0 for r in rows)
        reasons.append("pattern")
        if 200 <= req.status < 300:
            attack = tuple(sorted({int(r["id"]) for r in rows if r.get("family") in trafficdict.ATTACK_FAMILIES}))
            if attack:
                points += P_ANSWERED
                reasons.append("answered")
    full = path + "?" + query
    if any(w in full for w in INJECTION):
        points += P_INJECTION
        reasons.append("injection")
    kind = ua_class(ua)
    if kind == "tool":
        points += P_TOOL
        reasons.append("tool-ua")
    elif kind in ("scripted", "empty"):
        points += P_SCRIPTED
        reasons.append("scripted-ua")
    if req.method not in METHODS:
        points += P_METHOD
        reasons.append("method")
    if facts.intel:
        points += P_INTEL
        reasons.append("intel")
    if facts.elsewhere:
        points += P_ELSEWHERE
        reasons.append("elsewhere")
    if facts.good:
        points += P_GOOD
        reasons.append("good-bot")
    return Scored(max(0, min(CAP, points)), ids, attack, tuple(reasons))


def hour_flags(reqs: int, s4: int, paths: int) -> tuple:
    """(bonus to score_max, "probe,crawl,flood" subset) of one IP hour; the probe share is of 4xx (s4)."""
    bonus, flags = 0, []
    if reqs >= HOUR_PROBE_REQS and s4 >= HOUR_PROBE_SHARE * reqs:
        bonus += HOUR_PROBE_BONUS
        flags.append("probe")
    if paths >= HOUR_CRAWL_PATHS:
        flags.append("crawl")
    if reqs >= HOUR_FLOOD_REQS:
        flags.append("flood")
    return bonus, ",".join(flags)


# --- run (design §12.3): the watcher step over the shipped web day files ---------------------------------------

WEB_TYPES = ("nginx", "apache2")
MAX_BYTES = 8 << 20                  # read per file per round (the rest next round)
KEEP_IP_DAYS, KEEP_SITE_DAYS, KEEP_SHAPE_DAYS, KEEP_HITS_DAYS = 14, 90, 2, 90
KEEP_SAMPLE_DAYS, KEEP_MARKED_DAYS = 7, 60
SAMPLES_PER_HOUR = 20                # traffic_samples rows per (server, site, hour, hot)
COLD_RATE = 0.05                     # share of cold 2xx/3xx requests offered to the sample
SCAN_WAVE_IPS = 20
SPIKE_FACTOR, SPIKE_MIN = 5, 2000
CATCH_ALL_PATTERNS, CATCH_ALL_DAYS = 5, 7
CLOSE_BACK_HOURS = 48                # hour close never looks further back (first run, long outage)
WAVE_IPS = 300          # addresses in the site-hour
WAVE_NEW = 0.7          # share of addresses with no row on this server+site in the 168 hours before
WAVE_SINGLE = 0.7       # share of addresses with reqs <= 2
WAVE_GROWTH = 3         # reqs > WAVE_GROWTH x median of the same hour over the 7 days before
WAVE_TPL = 0.4          # top template share of reqs ...
WAVE_UA = 0.6           # ... or top user-agent share of reqs
SHAPE_MAX = 200         # distinct values per (server, site, hour, kind); later values count under "*"
SHAPE_UA_MAX = 120      # user agent cut
HISTORY_HOURS = 168     # a site with no traffic_site_hours row older than hour - 168 gets no wave and no spike


def files(settings) -> list:
    base = remotelogs.logs_dir(settings)
    out = []
    for kind in WEB_TYPES:
        out += [(p.parent.parent.name, p) for p in sorted(base.glob(f"*/{kind}/*.log"))]
    return out


def read_new(conn, path: Path) -> list:
    """Complete lines appended since the stored offset (at most MAX_BYTES); a smaller file (truncated or replaced
    by rotation) is read again from 0. Moves the offset."""
    try:
        size = path.stat().st_size
    except OSError:
        return []
    row = conn.execute("SELECT offset FROM traffic_offsets WHERE path = ?", (str(path),)).fetchone()
    off = row["offset"] if row else 0
    if size < off:
        off = 0
    if size == off:
        return []
    try:
        with open(path, "rb") as f:
            f.seek(off)
            data = f.read(min(size - off, MAX_BYTES))
    except OSError:
        return []
    end = data.rfind(b"\n")
    if end < 0:
        return []
    data = data[: end + 1]
    conn.execute("INSERT INTO traffic_offsets(path, offset, seen_at) VALUES(?, ?, ?) ON CONFLICT(path) DO UPDATE"
                 " SET offset = excluded.offset, seen_at = excluded.seen_at", (str(path), off + len(data), db_now()))
    return data.decode("utf-8", "replace").splitlines()


def source_of(conn, settings, server, path: Path) -> Source:
    m = remotelogs.RE_DAY_FILE.match(path.name)
    src = m["src"] if m else ""
    view = metaprobe.view(conn, settings, server) or {}
    site = ""
    for r in view.get("log_sources") or []:
        if isinstance(r, dict) and r.get("id") == src:
            site = str(r.get("site") or "")
            break
    return Source(site, frozenset(hostaudit.vhost_scope(conn, server["id"])))


def facts_for(conn, server_id: int, ip: str, now_hour: int, cache: dict) -> Facts:
    key = (server_id, ip)
    if key not in cache:
        hits = intel.lookup(conn, ip)
        seen = conn.execute("SELECT 1 FROM traffic_ip_hours WHERE ip = ? AND server_id != ? AND hour >= ? "
                            "AND score_max >= 50 LIMIT 1", (ip, server_id, now_hour - 168)).fetchone()
        cache[key] = Facts(intel=any(not h.good for h in hits), elsewhere=seen is not None,
                           good=intel.good(conn, ip) is not None)
    return cache[key]


def _seen(conn, server_id: int, kind: str, ref: str) -> bool:
    return conn.execute("SELECT 1 FROM events WHERE server_id = ? AND kind = ? AND ref = ? LIMIT 1",
                        (server_id, kind, ref)).fetchone() is not None


def _event(conn, server_id, kind, sev, title, detail, ref, scope) -> int:
    if _seen(conn, server_id, kind, ref):
        return 0
    hostaudit.add_event(conn, "traffic", kind, sev, title, detail=detail, ref=ref, scope=scope or "server",
                        server_id=server_id)
    return 1


def _catch_all(conn, server_id: int, site: str, now: dt.datetime) -> bool:
    until = kv_get(conn, f"catch_all:{server_id}:{site}")
    if bool(until) and until > now.isoformat(timespec="seconds"):
        return True
    r = conn.execute("SELECT soft404 FROM exposure_sites WHERE server_id = ? AND site = ?",      # next6 plan 04
                     (server_id, site)).fetchone()
    return bool(r and r[0])


def run(settings, conn, now: dt.datetime | None = None, rng: random.Random | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    rng = rng or random.Random()
    now_hour = int(now.timestamp()) // 3600
    out = {"lines": 0, "requests": 0, "skipped": 0, "events": 0, "closed": 0}
    found = files(settings)
    live = {r["id"] for r in servers.enabled(conn)}
    matcher = None
    ip_h, site_h, hits, shapes = {}, {}, {}, {}
    tpl_counts, tpl_days = {}, {}                  # fleet templates (traffictpl)
    sample_n, facts_cache, cdn_cache = {}, {}, {}
    scopes, slugs = {}, {}
    for slug, path in found:
        server = servers.by_slug(conn, slug)
        if server is None or servers.is_archived(server) or server["id"] not in live:
            continue
        lines = read_new(conn, path)
        out["lines"] += len(lines)
        if not lines:
            continue
        sid = server["id"]
        slugs[sid] = slug
        if matcher is None:
            rows = trafficdict.patterns(conn)
            matcher = Matcher.of(rows)
        src = source_of(conn, settings, server, path)
        if sid not in scopes:
            scopes[sid] = hostaudit.vhost_scope(conn, sid)
        try:
            own = set(dnsbl.addresses(conn, server))
        except Exception:  # noqa: BLE001 - no snapshot yet: nothing is ours
            own = set()
        for text in lines:
            req = parse(text, src)
            if req is None:
                out["skipped"] += 1
                continue
            if req.ua.lower().startswith(OWN_UA) or req.ip in own:
                continue
            out["requests"] += 1
            sk = (sid, req.site, req.hour)
            sh = site_h.setdefault(sk, [0, 0, 0])
            sh[0] += 1
            if req.ip not in cdn_cache:
                cdn_cache[req.ip] = intel.cdn(conn, req.ip) is not None
            if cdn_cache[req.ip]:                 # a CDN edge: the site's volume only, never scored
                continue
            facts = facts_for(conn, sid, req.ip, now_hour, facts_cache)
            s = score(req, matcher, facts)
            if not facts.good and not set(s.pattern_ids) & matcher.approved_ids:     # fleet templates
                tk = template(req.path)
                cnt = tpl_counts.get(tk)
                if cnt is None:
                    cnt = tpl_counts[tk] = [0, 0, 0, sample_line(req)]
                cnt[0] += 1
                if 200 <= req.status < 400:
                    cnt[1] += 1
                elif 400 <= req.status < 500:
                    cnt[2] += 1
                if req.status >= 400:
                    dk = (tk, req.ts.date().isoformat(), sid, req.site)
                    tpl_days[dk] = tpl_days.get(dk, 0) + 1
            if 200 <= req.status < 400 and not facts.good:          # the shape of the hour (scrape waves)
                tpl, ua_key = shape_key(req)
                for kind, value in (("tpl", tpl), ("ua", ua_key)):
                    d = shapes.setdefault((sid, req.site, req.hour, kind), {})
                    d[value] = d.get(value, 0) + 1
            if s.points >= SUSPICIOUS:
                sh[1] += 1
            if s.attack_ids:
                sh[2] += 1
            ik = (sid, req.site, req.ip, req.hour)
            a = ip_h.setdefault(ik, {"reqs": 0, "s": [0, 0, 0, 0], "paths": set(), "max": 0, "sum": 0, "good": False})
            a["reqs"] += 1
            a["good"] = a["good"] or facts.good
            if 2 <= req.status // 100 <= 5:
                a["s"][req.status // 100 - 2] += 1
            a["paths"].add(req.path)
            a["max"] = max(a["max"], s.points)
            a["sum"] += s.points
            day = req.ts.date().isoformat()
            klass = f"{req.status // 100}xx"
            line = sample_line(req)
            pkey = scopes[sid].get(req.site, "")
            for pid in s.pattern_ids:
                h = hits.setdefault((sid, req.site, pid, day, klass), {"hits": 0, "ips": set(), "project": pkey})
                h["hits"] += 1
                h["ips"].add(req.ip)
                h.update(last_ip=req.ip, last_at=req.ts.isoformat(timespec="seconds"), sample=line)
            hot = 1 if s.points >= SUSPICIOUS else 0
            if hot or (200 <= req.status < 400 and rng.random() < COLD_RATE):
                key = (sid, req.site, req.hour, hot)
                if key not in sample_n:
                    lo, hi = req.hour * 3600, req.hour * 3600 + 3600
                    sample_n[key] = conn.execute(
                        "SELECT COUNT(*) FROM traffic_samples WHERE server_id = ? AND site = ? AND hot = ? "
                        "AND at >= ? AND at < ?", (sid, req.site, hot, _iso(lo), _iso(hi))).fetchone()[0]
                if sample_n[key] < SAMPLES_PER_HOUR:
                    sample_n[key] += 1
                    feats = list(s.reasons) + [f"tpl:{template(req.path)}", f"ua:{ua_class(req.ua)}",
                                               f"m:{req.method}", f"s:{req.status // 100}xx"]
                    conn.execute("INSERT INTO traffic_samples(server_id, site, at, line, score, hot, status, feats) "
                                 "VALUES(?, ?, ?, ?, ?, ?, ?, ?)", (sid, req.site, req.ts.isoformat(timespec="seconds"),
                                                                    line, s.points, hot, req.status, json.dumps(feats)))
    _flush(conn, ip_h, site_h, hits)
    _flush_shapes(conn, shapes)
    traffictpl.flush(conn, tpl_counts, tpl_days, now)
    out["events"] += _events(conn, now, site_h, ip_h, hits, scopes, slugs)
    before = kv_get(conn, "traffic_closed")
    out["events"] += close_hours(conn, now_hour)
    if before is not None:
        try:
            out["closed"] = max(0, now_hour - max(int(before) + 1, now_hour - CLOSE_BACK_HOURS))
        except ValueError:
            pass
    expire(conn, now, [str(p) for _, p in found])
    conn.commit()
    return out


def _iso(epoch: int) -> str:
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).isoformat(timespec="seconds")


def _flush(conn, ip_h: dict, site_h: dict, hits: dict) -> None:
    for (sid, site, ip, hour), a in ip_h.items():
        s2, s3, s4, s5 = a["s"]
        # paths: distinct paths of this round added to the stored count, an upper bound across rounds
        conn.execute(
            "INSERT INTO traffic_ip_hours(server_id, site, ip, hour, reqs, s2, s3, s4, s5, paths, score_max, score_sum) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(server_id, site, ip, hour) DO UPDATE SET "
            "reqs = reqs + excluded.reqs, s2 = s2 + excluded.s2, s3 = s3 + excluded.s3, s4 = s4 + excluded.s4, "
            "s5 = s5 + excluded.s5, paths = paths + excluded.paths, score_max = max(score_max, excluded.score_max), "
            "score_sum = score_sum + excluded.score_sum",
            (sid, site, ip, hour, a["reqs"], s2, s3, s4, s5, len(a["paths"]), a["max"], a["sum"]))
        row = conn.execute("SELECT reqs, s4, paths, score_max, flags FROM traffic_ip_hours WHERE server_id = ? "
                           "AND site = ? AND ip = ? AND hour = ?", (sid, site, ip, hour)).fetchone()
        bonus, flags = hour_flags(row["reqs"], row["s4"], row["paths"])
        old = set(filter(None, (row["flags"] or "").split(",")))
        new = set(filter(None, flags.split(","))) | old | ({"good"} if a.get("good") else set())
        smax = row["score_max"]
        if "probe" in new and "probe" not in old:
            smax = min(CAP, smax + bonus)
        joined = ",".join(f for f in ("probe", "crawl", "flood", "good") if f in new)
        if joined != row["flags"] or smax != row["score_max"]:
            conn.execute("UPDATE traffic_ip_hours SET flags = ?, score_max = ? WHERE server_id = ? AND site = ? "
                         "AND ip = ? AND hour = ?", (joined, smax, sid, site, ip, hour))
    for (sid, site, hour), (reqs, susp, att) in site_h.items():
        conn.execute(
            "INSERT INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips) "
            "VALUES(?, ?, ?, ?, ?, ?, 0) ON CONFLICT(server_id, site, hour) DO UPDATE SET reqs = reqs + excluded.reqs, "
            "suspicious = suspicious + excluded.suspicious, attack_hits = attack_hits + excluded.attack_hits",
            (sid, site, hour, reqs, susp, att))
        conn.execute("UPDATE traffic_site_hours SET ips = (SELECT COUNT(*) FROM traffic_ip_hours WHERE server_id = ? "
                     "AND site = ? AND hour = ?) WHERE server_id = ? AND site = ? AND hour = ?",
                     (sid, site, hour, sid, site, hour))
    for (sid, site, pid, day, klass), h in hits.items():
        conn.execute(
            "INSERT INTO traffic_hits(server_id, project_key, site, pattern_id, day, status_class, hits, ips, last_ip, "
            "last_at, sample) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(server_id, site, pattern_id, day, status_class) DO UPDATE SET hits = hits + excluded.hits, "
            "ips = ips + excluded.ips, last_ip = excluded.last_ip, last_at = excluded.last_at, "
            "sample = excluded.sample, project_key = excluded.project_key",
            (sid, h["project"], site, pid, day, klass, h["hits"], len(h["ips"]), h["last_ip"], h["last_at"],
             h["sample"]))


def shape_key(req: Req) -> tuple:
    return template(req.path), (req.ua or "")[:SHAPE_UA_MAX]


def _flush_shapes(conn, shapes: dict) -> None:
    """A stored value is incremented; a new one is inserted while the key has fewer than SHAPE_MAX values,
    else it counts under "*"."""
    for (sid, site, hour, kind), counts in shapes.items():
        stored = {r[0] for r in conn.execute("SELECT value FROM traffic_shape_hours WHERE server_id = ? AND site = ? "
                                             "AND hour = ? AND kind = ? AND value != '*'", (sid, site, hour, kind))}
        rest = 0
        for value, n in counts.items():
            if value == "*":
                rest += n
                continue
            if value not in stored:
                if len(stored) >= SHAPE_MAX:
                    rest += n
                    continue
                stored.add(value)
            conn.execute("INSERT INTO traffic_shape_hours(server_id, site, hour, kind, value, reqs) VALUES(?, ?, ?, ?, ?, ?) "
                         "ON CONFLICT(server_id, site, hour, kind, value) DO UPDATE SET reqs = reqs + excluded.reqs",
                         (sid, site, hour, kind, value, n))
        if rest:
            conn.execute("INSERT INTO traffic_shape_hours(server_id, site, hour, kind, value, reqs) VALUES(?, ?, ?, ?, '*', ?) "
                         "ON CONFLICT(server_id, site, hour, kind, value) DO UPDATE SET reqs = reqs + excluded.reqs",
                         (sid, site, hour, kind, rest))


def wave_of(row: dict, median: float, history: bool) -> bool:
    ips, reqs = row["ips"], row["reqs"]
    return bool(history and ips >= WAVE_IPS and row["new_ips"] >= WAVE_NEW * ips
                and row["single_ips"] >= WAVE_SINGLE * ips and reqs > WAVE_GROWTH * median
                and (row["top_tpl_reqs"] >= WAVE_TPL * reqs or row["top_ua_reqs"] >= WAVE_UA * reqs))


def _median_history(conn, server_id: int, site: str, hour: int) -> tuple:
    """(median reqs of the same hour on the 7 days before, missing = 0; a row older than hour - HISTORY_HOURS)."""
    got = dict(conn.execute(
        "SELECT hour, reqs FROM traffic_site_hours WHERE server_id = ? AND site = ? AND hour IN (?, ?, ?, ?, ?, ?, ?)",
        (server_id, site, *[hour - 24 * k for k in range(1, 8)])).fetchall())
    old = conn.execute("SELECT 1 FROM traffic_site_hours WHERE server_id = ? AND site = ? AND hour < ? LIMIT 1",
                       (server_id, site, hour - HISTORY_HOURS)).fetchone()
    return statistics.median([got.get(hour - 24 * k, 0) for k in range(1, 8)]), old is not None


def _top(conn, server_id, site, hour, kind) -> tuple:
    r = conn.execute("SELECT value, reqs FROM traffic_shape_hours WHERE server_id = ? AND site = ? AND hour = ? "
                     "AND kind = ? AND value != '*' ORDER BY reqs DESC, value LIMIT 1",
                     (server_id, site, hour, kind)).fetchone()
    return (r["value"], r["reqs"]) if r else ("", 0)


def close_site_hour(conn, server_id: int, site: str, hour: int, scope: str = "") -> int:
    """Fills new_ips, single_ips, ips, top template / user agent and wave of one site-hour; scrape_wave event."""
    new_ips = conn.execute(
        "SELECT COUNT(*) FROM traffic_ip_hours a WHERE a.server_id = ? AND a.site = ? AND a.hour = ? AND NOT EXISTS "
        "(SELECT 1 FROM traffic_ip_hours b WHERE b.server_id = a.server_id AND b.site = a.site AND b.ip = a.ip "
        "AND b.hour BETWEEN ? AND ?)", (server_id, site, hour, hour - 168, hour - 1)).fetchone()[0]
    ips, single = conn.execute("SELECT COUNT(*), COALESCE(SUM(reqs <= 2), 0) FROM traffic_ip_hours WHERE server_id = ? "
                               "AND site = ? AND hour = ?", (server_id, site, hour)).fetchone()
    top_tpl, tpl_n = _top(conn, server_id, site, hour, "tpl")
    top_ua, ua_n = _top(conn, server_id, site, hour, "ua")
    reqs = conn.execute("SELECT reqs FROM traffic_site_hours WHERE server_id = ? AND site = ? AND hour = ?",
                        (server_id, site, hour)).fetchone()[0]
    median, history = _median_history(conn, server_id, site, hour)
    row = {"ips": ips, "new_ips": new_ips, "single_ips": single, "reqs": reqs, "top_tpl_reqs": tpl_n,
           "top_ua_reqs": ua_n}
    wave = wave_of(row, median, history)
    conn.execute("UPDATE traffic_site_hours SET ips = ?, new_ips = ?, single_ips = ?, top_tpl = ?, top_tpl_reqs = ?, "
                 "top_ua = ?, top_ua_reqs = ?, wave = ? WHERE server_id = ? AND site = ? AND hour = ?",
                 (ips, new_ips, single, top_tpl, tpl_n, top_ua, ua_n, int(wave), server_id, site, hour))
    if not wave:
        return 0
    day = _iso(hour * 3600)[:10]
    detail = (f"{ips} addresses, {round(100 * new_ips / ips)}% new, {round(100 * single / ips)}% with one or two "
              f"requests; top template {top_tpl} ({tpl_n}); top user agent {top_ua} ({ua_n})")
    return _event(conn, server_id, "scrape_wave", "medium", f"{site or 'server'}: scrape wave of {ips} addresses",
                  detail, f"scrape_wave:{site}:{day}", scope)


def raise_attack_hits(conn, server_id: int, site: str, day: str, now) -> int:
    """The catch-all check, then one attack_hit per attack-family pattern answered 2xx on (server, site, day),
    from the stored traffic_hits rows. The live round (run) and the back-scan both call it: same refs, so a day is
    never reported twice."""
    raised = 0
    fams = ",".join("?" * len(trafficdict.ATTACK_FAMILIES))
    srv = servers.get(conn, server_id)
    label = site or (srv["slug"] if srv else "")
    scope = hostaudit.vhost_scope(conn, server_id).get(site, "")
    n = conn.execute(
        f"SELECT COUNT(DISTINCT h.pattern_id) FROM traffic_hits h JOIN traffic_patterns p ON p.id = h.pattern_id "
        f"WHERE h.server_id = ? AND h.site = ? AND h.day = ? AND h.status_class = '2xx' AND p.family IN ({fams})",
        (server_id, site, day, *trafficdict.ATTACK_FAMILIES)).fetchone()[0]
    if n >= CATCH_ALL_PATTERNS:                                 # catch-all first (ruling A13)
        kv_set(conn, f"catch_all:{server_id}:{site}",
               (now + dt.timedelta(days=CATCH_ALL_DAYS)).isoformat(timespec="seconds"))
        raised += _event(conn, server_id, "site_catch_all", "low",
                         f"{label} answers every path with 200: attack hits paused for 7 days",
                         f"{n} attack patterns answered 2xx on {day}", f"site_catch_all:{site}:{day}", scope)
    if _catch_all(conn, server_id, site, now):
        return raised
    for r in conn.execute(
            f"SELECT h.pattern_id, h.project_key, h.last_ip, h.sample, p.label, p.value FROM traffic_hits h "
            f"JOIN traffic_patterns p ON p.id = h.pattern_id WHERE h.server_id = ? AND h.site = ? AND h.day = ? "
            f"AND h.status_class = '2xx' AND p.family IN ({fams}) AND p.state IN ('approved', 'auto') "
            f"ORDER BY h.pattern_id", (server_id, site, day, *trafficdict.ATTACK_FAMILIES)).fetchall():
        raised += _event(conn, server_id, "attack_hit", "high",
                         f"{label}: {r['label'] or r['value']} answered with a 2xx status",
                         f"{r['sample']} from {r['last_ip']}", f"attack_hit:{site}:{r['pattern_id']}:{day}",
                         r["project_key"] or scope)
    return raised


def _events(conn, now, site_h, ip_h, hits, scopes, slugs) -> int:
    raised = 0
    for sid, site, day in sorted({(sid, site, day) for (sid, site, _pid, day, _k) in hits}):
        raised += raise_attack_hits(conn, sid, site, day, now)
    for sid, site, hour in sorted(site_h):
        n = conn.execute("SELECT COUNT(*) FROM traffic_ip_hours WHERE server_id = ? AND site = ? AND hour = ? "
                         "AND score_max >= 50", (sid, site, hour)).fetchone()[0]
        if n >= SCAN_WAVE_IPS:
            label = site or slugs.get(sid, "")
            raised += _event(conn, sid, "scan_wave", "medium", f"{label}: {n} scanning addresses in one hour",
                             f"hour {_iso(hour * 3600)}", f"scan_wave:{site}:{hour}", scopes.get(sid, {}).get(site, ""))
    return raised


def close_hours(conn, now_hour: int) -> int:
    """Closes the finished hours since the last close (at most CLOSE_BACK_HOURS back): traffic_spike events."""
    last = kv_get(conn, "traffic_closed")
    try:
        last = int(last) if last is not None else None
    except ValueError:
        last = None
    if last is None:
        kv_set(conn, "traffic_closed", str(now_hour - 1))           # the first run never floods
        return 0
    raised = 0
    scope_cache = {}
    for h in range(max(last + 1, now_hour - CLOSE_BACK_HOURS), now_hour):
        for r in conn.execute("SELECT server_id, site, reqs FROM traffic_site_hours WHERE hour = ?", (h,)).fetchall():
            sid, site, reqs = r["server_id"], r["site"], r["reqs"]
            if sid not in scope_cache:
                try:
                    scope_cache[sid] = hostaudit.vhost_scope(conn, sid)
                except Exception:  # noqa: BLE001
                    scope_cache[sid] = {}
            raised += close_site_hour(conn, sid, site, h, scope_cache[sid].get(site, ""))
            if reqs <= SPIKE_MIN:
                continue
            usual, history = _median_history(conn, sid, site, h)
            if not history or reqs <= SPIKE_FACTOR * usual:
                continue
            raised += _event(conn, sid, "traffic_spike", "medium",
                             f"{site or 'server'}: {reqs} requests in one hour, usual {int(usual)}",
                             f"hour {_iso(h * 3600)}", f"traffic_spike:{site}:{h}", scope_cache[sid].get(site, ""))
    kv_set(conn, "traffic_closed", str(now_hour - 1))
    return raised


def expire(conn, now: dt.datetime, present: list) -> None:
    now_hour = int(now.timestamp()) // 3600
    conn.execute("DELETE FROM traffic_ip_hours WHERE hour < ?", (now_hour - 24 * KEEP_IP_DAYS,))
    conn.execute("DELETE FROM traffic_site_hours WHERE hour < ?", (now_hour - 24 * KEEP_SITE_DAYS,))
    conn.execute("DELETE FROM traffic_shape_hours WHERE hour < ?", (now_hour - 24 * KEEP_SHAPE_DAYS,))
    # the design gives no period for traffic_hits: 90 days, the site-hours period
    conn.execute("DELETE FROM traffic_hits WHERE day < ?", ((now - dt.timedelta(days=KEEP_HITS_DAYS)).date().isoformat(),))
    conn.execute("DELETE FROM traffic_samples WHERE mark = '' AND at < ?",
                 ((now - dt.timedelta(days=KEEP_SAMPLE_DAYS)).isoformat(timespec="seconds"),))
    conn.execute("DELETE FROM traffic_samples WHERE mark != '' AND at < ?",
                 ((now - dt.timedelta(days=KEEP_MARKED_DAYS)).isoformat(timespec="seconds"),))
    keep = set(present)
    gone = [r[0] for r in conn.execute("SELECT path FROM traffic_offsets") if r[0] not in keep]
    conn.executemany("DELETE FROM traffic_offsets WHERE path = ?", [(g,) for g in gone])
