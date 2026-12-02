"""Automated scan detection ("an agent is at work") from the web access logs the probes ship (logs-part5).

LLM pentest agents (ARTEX and friends) drive nmap, nuclei, httpx, katana, ffuf, dalfox, sqlmap, curl and
headless Chromium through a pacing governor. Their trail in an access log: many different paths from one
address, a spike of 404/403, requests for secret files, tool user agents, retries after 429/503, steady
~1-3 req/s for a long time, then a request aimed at a CVE the recon found. Blocking the user agent does not
stop an agent; seeing it tells you one is working on the server.

The watcher calls run() every round. It reads only the bytes appended since the last round to the day files
<data>/remote-logs/<slug>/{nginx,apache2}/*.log (offsets in agent_offsets), keeps a small per-address state
for the last 2 hours (agent_state, idle rows deleted), scores each address it saw with plain reasons and
records flagged ones in agent_scans: one high event per server, address and day, one critical more when the
address went for a CVE that is an open finding of that server. Never bans: the Threats page offers "Propose a
ban" through the usual 2FA approval.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import re
import sqlite3
import statistics
from pathlib import Path
from urllib.parse import unquote

from .db import now as db_now

WEB_TYPES = ("nginx", "apache2")
MAX_BYTES = 8 << 20          # per file and round: a flood is caught up over the next rounds
MAX_AGE_DAYS = 2             # older lines (a first read of an old file) are skipped
STATE_TTL = 2 * 3600         # an address idle this long forgets its state
W_SHORT, W_LONG = 10, 120    # windows, minutes
MAX_PATHS, MAX_SENS, MAX_UAS, MAX_EXPLOITS = 400, 50, 30, 20
HIGH = 60
KEEP_DAYS = 90
RUN_MARGIN = dt.timedelta(minutes=5)
CDN_LINES = 500                          # lines a day from CDN edges before we say that real_ip is missing
CDN_NOTICE = dt.timedelta(days=30)       # ...and how often we say it

# --- user agents --------------------------------------------------------------------------------------
# (family, label, regex) checked in order; the first match wins.
UA_RULES = [
    ("ours", "Sentinel exposure check", r"Sentinel-ExposureCheck"),
    ("scanner", "Nuclei", r"nuclei"),
    ("scanner", "sqlmap", r"sqlmap"),
    ("scanner", "Nmap", r"nmap"),
    ("scanner", "ffuf", r"\bffuf|fuzz faster"),
    ("scanner", "dalfox", r"dalfox"),
    ("scanner", "katana", r"katana"),
    ("scanner", "httpx", r"projectdiscovery"),
    ("scanner", "Nikto", r"nikto"),
    ("scanner", "gobuster", r"gobuster"),
    ("scanner", "feroxbuster", r"feroxbuster"),
    ("scanner", "dirsearch", r"dirbuster|dirsearch"),
    ("scanner", "WPScan", r"wpscan"),
    ("scanner", "masscan", r"masscan"),
    ("scanner", "zgrab", r"zgrab"),
    ("scanner", "WhatWeb", r"whatweb"),
    ("scanner", "Acunetix", r"acunetix"),
    ("scanner", "Burp", r"burpsuite|burpcollaborator"),
    ("scanner", "OpenVAS", r"openvas|greenbone"),
    ("scanner", "Nessus", r"nessus"),
    ("scanner", "ZAP", r"owasp zap|\bzap/"),
    ("scanner", "ARTEX", r"artex"),
    ("headless", "HeadlessChrome", r"headlesschrome|headless"),
    ("headless", "PhantomJS", r"phantomjs"),
    ("headless", "Puppeteer", r"puppeteer|playwright|selenium|webdriver"),
    ("monitor", "uptime monitor", r"uptimerobot|pingdom|statuscake|uptime-kuma|uptime kuma|betteruptime"
     r"|better uptime|site24x7|freshping|hetrixtools|nodeping|updown\.io|checkly|ohdear"),
    ("crawler", "search/SEO crawler", r"googlebot|bingbot|applebot|duckduckbot|yandex|baiduspider|ahrefsbot"
     r"|semrushbot|mj12bot|dotbot|petalbot|facebookexternalhit|twitterbot|linkedinbot|slurp"),
    ("client", "Sentinel UA outside an exposure run", r"^spoofed-sentinel-ua$"),
    ("client", "curl", r"\bcurl/"),
    ("client", "Wget", r"wget"),
    ("client", "python-requests", r"python-requests|python-urllib|aiohttp|python-httpx|^python/"),
    ("client", "Go-http-client", r"go-http-client|^go/\d"),
    ("client", "libwww-perl", r"libwww-perl|lwp::"),
    ("client", "Java", r"^java/|apache-httpclient|okhttp"),
    ("client", "Node.js", r"node-fetch|axios|undici"),
    ("client", "Scrapy", r"scrapy"),
    ("client", "PHP", r"guzzlehttp|^php/"),
]
_UA_RX = [(f, lbl, re.compile(rx, re.I)) for f, lbl, rx in UA_RULES]
TOOL_POINTS = {"scanner": 40, "headless": 20, "client": 15}


def classify_ua(ua: str | None) -> tuple[str, str]:
    """(family, label): family in ours, scanner, headless, monitor, crawler, client, browser."""
    ua = (ua or "").strip()
    if ua in ("", "-"):
        return "client", "empty user agent"
    for fam, label, rx in _UA_RX:
        if rx.search(ua):
            return fam, label
    return "browser", ""


# --- paths --------------------------------------------------------------------------------------------
EXTRA_SENSITIVE = {
    "/wp-login.php", "/xmlrpc.php", "/wp-config.php", "/wp-config.php.bak", "/wp-admin/install.php",
    "/.aws/credentials", "/.env.bak", "/.env.local", "/.env.production", "/.svn/entries", "/.hg/hgrc",
    "/.htpasswd", "/web.config", "/config.php", "/config.json", "/configuration.php",
    "/id_rsa", "/.ssh/id_rsa", "/backup.tar", "/db.sql.gz", "/.vscode/sftp.json", "/sftp-config.json",
    "/actuator/env", "/api/v1/pods", "/telescope/requests", "/_profiler", "/shell.php", "/cmd.php",
    "/pma/", "/phpmyadmin/index.php", "/install.php", "/magmi/web/magmi.php", "/pub/errors/local.xml",
}
SENS_PREFIXES = ("/.git/", "/.svn/", "/.env", "/app/etc/", "/var/log/", "/var/backups/", "/dev/tests/", "/.aws/",
                 "/vendor/phpunit/")
_SENS: frozenset[str] | None = None

ASSET = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|otf|mp4|webm)$", re.I)

# Requests aimed at one CVE: the "exploit" step after recon. Matched on the raw and the decoded lower-cased
# target (log4shell also on the whole line: it rides in headers). Not Magento's checkout endpoints: the
# CosmicSting estimate-shipping-methods call is a normal shop request.
EXPLOITS = [
    ("CVE-2017-9841", "PHPUnit eval-stdin.php", r"phpunit/.*eval-stdin\.php"),
    ("CVE-2021-41773", "Apache path traversal", r"/(?:cgi-bin|icons)/(?:\.%2e|%2e%2e|\.\.)/"),
    ("CVE-2021-42013", "Apache path traversal", r"/(?:cgi-bin|icons)/\.?%%32%65"),
    ("CVE-2024-4577", "PHP-CGI argument injection", r"\.php\?.*%ad[a-z]"),
    ("CVE-2021-44228", "Log4Shell", r"\$\{jndi:|\$%7bjndi:"),
    ("CVE-2022-22965", "Spring4Shell", r"class\.module\.classloader"),
    ("CVE-2023-23752", "Joomla config leak", r"/api/index\.php/v1/config/application\?public=true"),
    ("CVE-2022-1388", "F5 BIG-IP iControl", r"/mgmt/tm/util/bash"),
    ("CVE-2018-20062", "ThinkPHP RCE", r"invokefunction&function=call_user_func_array"),
    ("CVE-2018-13379", "Fortinet SSL VPN path traversal", r"/remote/fgt_lang\?lang="),
    ("CVE-2019-11510", "Pulse Secure file read", r"/dana-na/.*\.\./"),
    ("CVE-2017-5638", "Struts2 OGNL", r"%\{\(#|%25%7b%28%23"),
]
_EXPLOIT_RX = [(cve, lbl, re.compile(rx, re.I)) for cve, lbl, rx in EXPLOITS]


def _sensitive_paths() -> frozenset[str]:
    """Paths only a prober asks for: the exposure check list minus the ordinary ones, plus common extras."""
    from . import exposure
    normal = {"/admin", "/media/", "/pub/media/", "/status", "/ping", "/rest/V1/store/storeConfigs",
              "/composer.json", "/magento_version"}
    return frozenset({c.path.lower() for c in exposure.CHECKS if c.path not in normal} | EXTRA_SENSITIVE)


def sensitive(target: str) -> bool:
    global _SENS
    if _SENS is None:
        _SENS = _sensitive_paths()
    p = target.split("?", 1)[0].lower()
    return p in _SENS or p.startswith(SENS_PREFIXES)


def exploit_of(target: str, line: str = "") -> tuple[str, str] | None:
    raw = target.lower()
    dec = unquote(raw)
    for cve, label, rx in _EXPLOIT_RX:
        if rx.search(raw) or rx.search(dec) or (line and cve == "CVE-2021-44228" and rx.search(line)):
            return cve, label
    return None


# --- parsing ------------------------------------------------------------------------------------------
RE_LINE = re.compile(r'\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}) ([+-]\d{4})\] "(\S+) (\S+)(?: [^"]*)?" (\d{3}) \S+'
                     r'(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)")?')


def parse(line: str) -> dict | None:
    """One combined / vhost_combined / nginx-proxy vhost line -> {ip, ts (UTC), method, target, status, ua}."""
    from .intel import host_of
    m = RE_LINE.search(line)
    if not m:
        return None
    toks = line.split(" ", 2)
    ip = host_of(toks[0]) or (host_of(toks[1]) if len(toks) > 1 else None)
    if not ip:
        return None
    try:
        ts = dt.datetime.strptime(m.group(1) + " " + m.group(2), "%d/%b/%Y:%H:%M:%S %z").astimezone(dt.timezone.utc)
    except ValueError:
        return None
    return {"ip": ip, "ts": ts, "method": m.group(3), "target": m.group(4)[:400], "status": int(m.group(5)),
            "ua": m.group(6) or ""}


# --- per-address state --------------------------------------------------------------------------------
def _h(s: str) -> str:
    return hashlib.blake2b(s.encode("utf-8", "replace"), digest_size=6).hexdigest()


def new_state() -> dict:
    """b: minute -> [requests, 4xx, misses (403/404/410), 5xx, retries]; p: request hash -> [minute, status];
    s: secret path -> minute; t: tool label -> family; u: user agent hashes; x: [cve, label, path, minute]."""
    return {"b": {}, "p": {}, "s": {}, "t": {}, "u": [], "x": [], "first": 0, "last": 0}


def add(st: dict, rec: dict, line: str = "") -> None:
    """Fold one parsed request into the state."""
    minute = int(rec["ts"].timestamp() // 60)
    st["first"] = min(st["first"], minute) if st["first"] else minute
    st["last"] = max(st["last"], minute)
    status, target = rec["status"], rec["target"]
    fam, label = classify_ua(rec["ua"])
    if fam in TOOL_POINTS:
        st["t"][label] = fam
    uh = _h(rec["ua"])
    if uh not in st["u"] and len(st["u"]) < MAX_UAS:
        st["u"].append(uh)
    b = st["b"].setdefault(str(minute), [0, 0, 0, 0, 0])
    b[0] += 1
    path = target.split("?", 1)[0]
    is_sens = sensitive(target)
    hit = exploit_of(target, line)
    if hit and len(st["x"]) < MAX_EXPLOITS and not any(x[0] == hit[0] for x in st["x"]):
        st["x"].append([hit[0], hit[1], path[:120], minute])
    if is_sens and (path[:120] in st["s"] or len(st["s"]) < MAX_SENS):
        st["s"][path[:120]] = minute
    if ASSET.search(path) and not is_sens and not hit:
        return                     # css/js/images: a page view, not a probe
    if 400 <= status < 500:
        b[1] += 1
    if status in (403, 404, 410):
        b[2] += 1
    if status >= 500:
        b[3] += 1
    k = _h(rec["method"] + " " + target)
    prev = st["p"].get(k)
    if prev and (prev[1] == 429 or prev[1] >= 500) and minute - prev[0] <= 5:
        b[4] += 1
    st["p"][k] = [minute, status]
    if len(st["p"]) > MAX_PATHS + MAX_PATHS // 4:      # trim in batches: a fuzzer sends thousands of paths
        for old in sorted(st["p"], key=lambda x: st["p"][x][0])[: len(st["p"]) - MAX_PATHS]:
            del st["p"][old]


def prune(st: dict) -> None:
    cut = st["last"] - W_LONG
    st["b"] = {m: v for m, v in st["b"].items() if int(m) > cut}
    st["p"] = {k: v for k, v in st["p"].items() if v[0] > cut}
    st["s"] = {k: v for k, v in st["s"].items() if v > cut}


def _sum(st: dict, minutes: int) -> list[int]:
    cut, tot = st["last"] - minutes, [0, 0, 0, 0, 0]
    for m, v in st["b"].items():
        if int(m) > cut:
            tot = [a + b for a, b in zip(tot, v)]
    return tot


def _pacing(st: dict) -> tuple[float, int] | None:
    """(req/s, minutes) when the address ran steady for half an hour or more, else None."""
    if not st["b"]:
        return None
    mins = sorted(int(m) for m in st["b"])
    span = mins[-1] - mins[0] + 1
    if span < 30 or len(mins) / span < 0.8:
        return None
    counts = [st["b"].get(str(m), [0])[0] for m in range(mins[0], mins[-1] + 1)]
    med, mean = statistics.median(counts), statistics.fmean(counts)
    if not 20 <= med <= 240 or statistics.pstdev(counts) / mean >= 0.6:
        return None
    return round(mean / 60, 1), span


def score(st: dict) -> dict:
    """{score, reasons [(points, text)], tool, probing, counters}. probing: evidence of probing (scanner tool,
    misses, secret paths, exploit); without it a busy integration (steady, many paths, curl) is never flagged."""
    reasons: list[tuple[int, str]] = []
    short, long_ = _sum(st, W_SHORT), _sum(st, W_LONG)
    distinct = sum(1 for v in st["p"].values() if v[0] > st["last"] - W_SHORT)
    tools, probing = st["t"], False
    for fam in ("scanner", "headless", "client"):
        names = sorted(n for n, f in tools.items() if f == fam)
        if names:
            what = "HTTP client" if fam == "client" else fam
            reasons.append((TOOL_POINTS[fam], f"{what} user agent: " + ", ".join(names[:4])))
            probing = fam == "scanner"
            break
    if distinct >= 40:
        reasons.append((35 if distinct >= 150 else 20, f"{distinct} different paths in {W_SHORT} min"))
    ratio = short[1] / short[0] if short[0] else 0
    if long_[2] >= 100:
        reasons.append((30, f"{long_[2]} not found/forbidden answers in 2 h"))
        probing = True
    elif short[2] >= 20 and ratio >= 0.5:
        reasons.append((25, f"{short[2]} not found/forbidden answers in {W_SHORT} min ({ratio:.0%} 4xx)"))
        probing = True
    if short[3] >= 10:
        reasons.append((10, f"{short[3]} server errors in {W_SHORT} min"))
    sens = sorted(st["s"])
    if len(sens) >= 2:
        reasons.append((40 if len(sens) >= 5 else 25, f"{len(sens)} secret/config paths: " + ", ".join(sens[:5])))
        probing = True
    if long_[4] >= 5:
        reasons.append((10, f"{long_[4]} retries after 429/5xx"))
    pace = _pacing(st)
    if pace:
        reasons.append((20, f"steady ~{pace[0]} req/s for {pace[1]} min (paced agent)"))
    if st["x"]:
        reasons.append((40, "exploit attempt: " + ", ".join(f"{x[0]} ({x[1]})" for x in st["x"][:3])))
        probing = True
    if len(st["u"]) >= 15 and not sens and not st["x"]:
        reasons.append((-30, f"{len(st['u'])} user agents: a shared address (NAT / proxy)"))
    named = sorted(n for n, f in tools.items() if f in ("scanner", "headless")) or \
        sorted(n for n, f in tools.items() if f == "client")
    return {"score": sum(p for p, _ in reasons), "reasons": reasons, "tool": ", ".join(named)[:80],
            "probing": probing, "requests": long_[0], "misses": long_[2], "paths": distinct,
            "sensitive": len(sens), "exploits": [x[0] for x in st["x"]]}


def flagged(res: dict) -> bool:
    return res["score"] >= HIGH and res["probing"]


# --- exemptions ---------------------------------------------------------------------------------------
class Exempt:
    """Never flagged: actions.protected (private ranges, trusted nets / Redwood VPN, office and redwood-staging,
    every watched server's address, Googlebot / Bingbot / Stripe ranges). Cached per round."""

    def __init__(self, settings, conn):
        self.settings, self.conn, self.cache = settings, conn, {}

    def __call__(self, ip: str, server=None) -> str | None:
        key = (ip, server["id"] if server is not None else None)
        if key not in self.cache:
            from . import actions
            try:
                net = ipaddress.ip_network(ip)
            except ValueError:
                self.cache[key] = "not an address"
            else:
                self.cache[key] = actions.protected(self.settings, net, server, self.conn)
        return self.cache[key]


class Cdn:
    """Is this address a CDN edge? Such a line says nothing about its client, so it is not scored; the lines are
    counted per server, because many of them mean the web server logs the CDN instead of the visitor."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn, self.cache, self.lines = conn, {}, {}

    def __call__(self, ip: str, server_id: int) -> bool:
        hit = self.cache.get(ip)
        if hit is None:
            from . import intel
            hit = self.cache[ip] = intel.cdn(self.conn, ip) is not None
        if hit:
            self.lines[server_id] = self.lines.get(server_id, 0) + 1
        return hit


def real_ip_notice(conn: sqlite3.Connection, server, lines: int, now: dt.datetime) -> bool:
    """Count today's CDN lines of one server; over CDN_LINES raise one event, at most every CDN_NOTICE."""
    from . import hostaudit
    from .db import kv_get, kv_set
    key = f"real_ip_notice:{server['id']}"
    st = json.loads(kv_get(conn, key) or "{}")
    day = now.date().isoformat()
    n = (st.get("lines", 0) if st.get("day") == day else 0) + lines
    last = st.get("at")
    due = n >= CDN_LINES and (not last or now - dt.datetime.fromisoformat(last) >= CDN_NOTICE)
    if due:
        hostaudit.add_event(
            conn, "host", "real_ip_missing", "medium", "Access log shows Cloudflare addresses, not visitors",
            f"{n} requests today came from Cloudflare's own addresses. The web server does not restore the "
            "visitor's address (nginx real_ip is not configured for Cloudflare), so attackers cannot be told "
            "apart or blocked. Fix: deploy/nginx-proxy-realip-cloudflare.conf.", "/host", server_id=server["id"])
        last = now.isoformat(timespec="seconds")
    kv_set(conn, key, json.dumps({"day": day, "lines": n, "at": last}))
    return due


def _utc(v: str | None) -> dt.datetime | None:
    try:
        d = dt.datetime.fromisoformat(v) if v else None
    except ValueError:
        return None
    return d.replace(tzinfo=dt.timezone.utc) if d and not d.tzinfo else d


def _runs(conn: sqlite3.Connection, server_id: int, now: dt.datetime) -> list[tuple[dt.datetime, dt.datetime]]:
    """Exposure runs of the last days as (start - margin, end + margin): Sentinel's own requests."""
    since = (now - dt.timedelta(days=MAX_AGE_DAYS + 1)).isoformat(timespec="seconds")
    out = []
    for r in conn.execute("SELECT started_at, finished_at FROM exposure_runs WHERE server_id = ? AND started_at >= ?",
                          (server_id, since)):
        a = _utc(r["started_at"])
        if a:
            out.append((a - RUN_MARGIN, (_utc(r["finished_at"]) or now) + RUN_MARGIN))
    return out


# --- the round ----------------------------------------------------------------------------------------
def _read_new(conn: sqlite3.Connection, path: Path) -> list[str]:
    """Complete lines appended since the stored offset (at most MAX_BYTES); moves the offset."""
    try:
        size = path.stat().st_size
    except OSError:
        return []
    row = conn.execute("SELECT offset FROM agent_offsets WHERE path = ?", (str(path),)).fetchone()
    off = row["offset"] if row else 0
    if size < off:                       # truncated / replaced
        off = 0
    if size == off:
        return []
    with open(path, "rb") as f:
        f.seek(off)
        data = f.read(min(size - off, MAX_BYTES))
    end = data.rfind(b"\n")
    if end < 0:
        return []
    data = data[: end + 1]
    conn.execute("INSERT INTO agent_offsets(path, offset, seen_at) VALUES(?, ?, ?) ON CONFLICT(path) DO UPDATE"
                 " SET offset = excluded.offset, seen_at = excluded.seen_at", (str(path), off + len(data), db_now()))
    return data.decode("utf-8", "replace").splitlines()


def files(settings) -> list[tuple[str, Path]]:
    """(server slug, path) of the plain web day files (archive/*.gz never match)."""
    from .remotelogs import logs_dir
    base = logs_dir(settings)
    if not base.is_dir():
        return []
    return [(f.parent.parent.name, f) for t in WEB_TYPES for f in sorted(base.glob(f"*/{t}/*.log")) if f.is_file()]


def ingest(conn: sqlite3.Connection, server, lines: list[str], states: dict, exempt, runs, now: dt.datetime,
           cdn=None) -> int:
    """Fold access lines of one server into states {(server_id, ip): state}. Returns the lines used."""
    oldest = now - dt.timedelta(days=MAX_AGE_DAYS)
    n = 0
    for line in lines:
        rec = parse(line)
        if rec is None or rec["ts"] < oldest:
            continue
        fam, _ = classify_ua(rec["ua"])
        if fam == "ours" and any(a <= rec["ts"] <= b for a, b in runs):
            continue                     # our own exposure check (outside a run the UA is spoofed)
        if fam in ("monitor", "crawler") and not sensitive(rec["target"]) and not exploit_of(rec["target"]):
            continue                     # uptime monitors / crawlers; real Googlebot ranges are exempt anyway
        if cdn is not None and cdn(rec["ip"], server["id"]):
            continue                     # a CDN edge, not a client
        if exempt(rec["ip"], server):
            continue
        if fam == "ours":
            rec["ua"] = "spoofed-sentinel-ua"      # counted as an HTTP client
        key = (server["id"], rec["ip"])
        st = states.get(key)
        if st is None:
            row = conn.execute("SELECT state FROM agent_state WHERE server_id = ? AND ip = ?", key).fetchone()
            st = states[key] = json.loads(row["state"]) if row else new_state()
        add(st, rec, line if "jndi" in line.lower() else "")
        n += 1
    return n


def open_cves(conn: sqlite3.Connection, server_id: int, ip: str, st: dict, day: str) -> list[str]:
    """CVEs this address went for (log signatures + CrowdSec alerts on this server since the day began) that
    are an open finding of the server: the recon -> exploit link."""
    from . import cshub
    cves = {x[0] for x in st["x"]}
    hub = cshub.index(conn)
    for r in conn.execute("SELECT DISTINCT scenario FROM cs_alerts WHERE server_id = ? AND ip = ? AND created_at >= ?",
                          (server_id, ip, day)):
        cves.update(cshub.cves_of(r["scenario"], hub))
    if not cves:
        return []
    marks = ",".join("?" * len(cves))
    return sorted(r[0] for r in conn.execute(
        f"SELECT DISTINCT vuln_id FROM v_findings WHERE server_id = ? AND vuln_id IN ({marks})",
        (server_id, *sorted(cves))))


def _iso(minute: int) -> str:
    return dt.datetime.fromtimestamp(minute * 60, dt.timezone.utc).isoformat(timespec="seconds")


def record(conn: sqlite3.Connection, server, ip: str, st: dict, res: dict, now: dt.datetime) -> str | None:
    """Store a flagged address; raise its event once per level, server, address and day (high, then critical
    if it escalates). Returns the level of the event raised, or None."""
    from .hostaudit import add_event
    from .intel import observe
    sid = server["id"]
    first, last = _iso(st["first"]), _iso(st["last"])
    day = last[:10]
    cves = open_cves(conn, sid, ip, st, day)
    level = "critical" if cves else "high"
    reasons = [t for _, t in sorted(res["reasons"], key=lambda r: -r[0])]
    if cves:
        reasons.insert(0, "went for " + ", ".join(cves) + ", an open finding of this server")
    row = conn.execute("SELECT * FROM agent_scans WHERE server_id = ? AND ip = ? AND day = ?", (sid, ip, day)).fetchone()
    keep = row is not None and row["score"] > res["score"] and (row["level"] == level or row["level"] == "critical")
    conn.execute(
        "INSERT INTO agent_scans(server_id, ip, day, first_ts, last_ts, score, level, tool, reasons, requests,"
        " misses, paths, sensitive, cves) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(server_id, ip, day) DO UPDATE SET last_ts = excluded.last_ts,"
        " requests = MAX(requests, excluded.requests), misses = MAX(misses, excluded.misses),"
        " paths = MAX(paths, excluded.paths), sensitive = MAX(sensitive, excluded.sensitive)"
        + ("" if keep else ", score = excluded.score, level = excluded.level, reasons = excluded.reasons,"
           " cves = excluded.cves, tool = CASE WHEN excluded.tool != '' THEN excluded.tool ELSE tool END"),
        (sid, ip, day, first, last, res["score"], level, res["tool"], json.dumps(reasons), res["requests"],
         res["misses"], res["paths"], res["sensitive"], ",".join(cves)))
    done = set(filter(None, (row["notified"] if row else "").split(",")))
    if level in done or (level == "high" and "critical" in done):
        return None
    if day < (now - dt.timedelta(days=1)).date().isoformat():
        return None                      # an old file read late: recorded, not announced
    title = f"Automated scan in progress from {ip} ({res['tool'] or 'unknown agent'})"
    if cves:
        title += f": went for {', '.join(cves)}, open on this server"
    add_event(conn, "intel", "agent_scan", level, title,
              f"Score {res['score']}: " + "; ".join(reasons) + f". Seen {first[11:16]}–{last[11:16]} UTC."
              " Threats > Automated scans can propose a block (approved with an authenticator code).",
              f"/ip/{ip}", server_id=sid)
    if quiet(conn, now):                 # quiet week: stored and shown on Threats, never mailed
        conn.execute("UPDATE events SET notified_at = ? WHERE rowid = last_insert_rowid()", (now.isoformat(),))
    observe(conn, sid, ip, "agent-scan", report=False)
    conn.execute("UPDATE agent_scans SET notified = ? WHERE server_id = ? AND ip = ? AND day = ?",
                 (",".join(sorted(done | {level})), sid, ip, day))
    return level


QUIET_DAYS = 7          # first week: scans show on Threats only, no mail, no bell (thresholds tuned on test data)
QUIET_KEY = "agentscan_quiet_until"


def quiet(conn: sqlite3.Connection, now: dt.datetime | None = None) -> bool:
    """True during the quiet week that starts with the first watcher round of this version."""
    from .db import kv_get
    until = kv_get(conn, QUIET_KEY)
    return until is not None and (now or dt.datetime.now(dt.timezone.utc)).isoformat() < until


def _start_quiet(conn: sqlite3.Connection, now: dt.datetime) -> None:
    from .db import kv_get, kv_set
    if kv_get(conn, QUIET_KEY) is None:
        kv_set(conn, QUIET_KEY, (now + dt.timedelta(days=QUIET_DAYS)).isoformat())


def run(settings, conn: sqlite3.Connection, now: dt.datetime | None = None) -> dict:
    """One watcher round: new lines -> states -> scores -> agent_scans + events. Commits. Returns counters."""
    now = now or dt.datetime.now(dt.timezone.utc)
    _start_quiet(conn, now)
    servers = conn.execute("SELECT * FROM servers").fetchall()
    by_slug, by_id = {s["slug"]: s for s in servers}, {s["id"]: s for s in servers}
    exempt = Exempt(settings, conn)
    cdn = Cdn(conn)
    states: dict[tuple[int, str], dict] = {}
    out = {"lines": 0, "flagged": 0, "events": 0}
    present = []
    for slug, path in files(settings):
        present.append(str(path))
        server = by_slug.get(slug)
        lines = _read_new(conn, path) if server is not None else []
        if lines:
            out["lines"] += ingest(conn, server, lines, states, exempt, _runs(conn, server["id"], now), now, cdn)
    for (sid, ip), st in states.items():
        prune(st)
        res = score(st)
        if flagged(res):
            out["flagged"] += 1
            out["events"] += bool(record(conn, by_id[sid], ip, st, res, now))
        conn.execute("INSERT INTO agent_state(server_id, ip, last_ts, state) VALUES(?, ?, ?, ?)"
                     " ON CONFLICT(server_id, ip) DO UPDATE SET last_ts = excluded.last_ts, state = excluded.state",
                     (sid, ip, st["last"] * 60, json.dumps(st, separators=(",", ":"))))
    for sid, n in cdn.lines.items():
        out["events"] += real_ip_notice(conn, by_id[sid], n, now)
    conn.execute("DELETE FROM agent_state WHERE last_ts < ?", (int(now.timestamp()) - STATE_TTL,))
    marks = ",".join("?" * len(present))
    conn.execute(f"DELETE FROM agent_offsets WHERE path NOT IN ({marks})" if present else "DELETE FROM agent_offsets",
                 present)
    conn.execute("DELETE FROM agent_scans WHERE day < ?", ((now - dt.timedelta(days=KEEP_DAYS)).date().isoformat(),))
    conn.commit()
    return out


# --- readers ------------------------------------------------------------------------------------------
def recent(conn: sqlite3.Connection, server_id: int, days: int = 7, ip: str | None = None) -> list[dict]:
    """Flagged addresses of ONE server (never another's), newest first, reasons decoded."""
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).date().isoformat()
    sql, args = "SELECT * FROM agent_scans WHERE server_id = ? AND day >= ?", [server_id, since]
    if ip:
        sql, args = sql + " AND ip = ?", args + [ip]
    rows = []
    for r in conn.execute(sql + " ORDER BY last_ts DESC LIMIT 200", args):
        d = dict(r)
        d["reasons"] = json.loads(d["reasons"] or "[]")
        d["cves"] = [c for c in (d["cves"] or "").split(",") if c]
        rows.append(d)
    return rows
