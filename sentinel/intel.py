"""Threat intel from public lists: which list an IP is on (lookup), and web shell file names.

Sentinel downloads the lists itself through the feeds registry (feeds.py: ETag, size cap, sanity guard, old
rows kept on error); nothing about the servers leaves. A list only labels and raises events for a human: no
list ever blocks anything. Direction matters: an attacker list says something about who connects TO a server,
a C2 or mining list about where a server connects TO (an inbound Feodo IP is just one more bot).

Storage: intel_nets(src, list, net, start, end, ...) with 16-byte keys (IPv4 v4-mapped, as geo.py). Nested
networks of one source are folded into the outer one, so each source holds disjoint ranges and one indexed
"last start <= ip" query per source answers ip -> lists.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import sqlite3
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from .db import now
from .feeds import Feed

MALTRAIL = "06d58d5be4ade8d0aac1e990170216545cbee3b5"    # stamparm/maltrail master of 2026-11-24 (MIT)
TRAILS = "e7d704c8c18f31eed28645cccb40fc53705f94be"      # stamparm/trails: the last MIT commit (2026-09-04);
#                                                          later commits are under the TCDL, not vendored
GH = "https://raw.githubusercontent.com/stamparm"
IPSUM_MIN = 3        # IPsum: stored from 3 lists up ("listed"), 4+ is "high"
IPSUM_HIGH = 4


@dataclass(frozen=True)
class ListInfo:
    label: str            # the chip
    kind: str             # bad | anon | scan | good | cdn
    direction: str        # in: says who connects to us; out: where we connect to; both
    about: str            # one line for titles and events


LISTS = {
    "ipsum": ListInfo("IPsum", "bad", "in", "on {score} public blocklists (IPsum)"),
    "drop": ListInfo("DROP", "bad", "both", "a hijacked or criminal network (Spamhaus DROP)"),
    "feodo": ListInfo("Feodo C2", "bad", "both", "a botnet command and control server (abuse.ch Feodo Tracker)"),
    "tor": ListInfo("Tor exit", "anon", "in", "a Tor exit node"),
    "scanner": ListInfo("mass scanner", "scan", "in", "a known internet-wide scanner (maltrail)"),
    "mining": ListInfo("crypto mining", "bad", "out", "a crypto mining pool (maltrail)"),
    "googlebot": ListInfo("Googlebot", "good", "in", "Googlebot (Google's published ranges)"),
    "bingbot": ListInfo("Bingbot", "good", "in", "Bingbot (Microsoft's published ranges)"),
    "stripe": ListInfo("Stripe", "good", "in", "Stripe (its published API and webhook IPs)"),
    "cdn": ListInfo("Cloudflare", "cdn", "in", "a Cloudflare edge address: the visitor is behind it"),
}
OUT_ALARM = ("drop", "feodo", "mining")        # outbound to these: high event; IPsum/scanner out: label only


@dataclass(frozen=True)
class Hit:
    list: str
    net: str
    score: int = 0
    note: str = ""

    @property
    def info(self) -> ListInfo:
        return LISTS[self.list]

    @property
    def label(self) -> str:
        return f"IPsum {self.score}" if self.list == "ipsum" else self.info.label

    @property
    def good(self) -> bool:
        return self.info.kind == "good"

    @property
    def high(self) -> bool:
        return self.list in OUT_ALARM or (self.list == "ipsum" and self.score >= IPSUM_HIGH)

    def about(self) -> str:
        return self.info.about.format(score=self.score) + (f" ({self.note})" if self.note else "")

    def says(self, direction: str = "in") -> str:
        """Direction-aware wording: inbound 'is a Tor exit node', outbound 'talks to a botnet C2 server'."""
        about = self.about()
        if direction == "out":
            return "connects to " + ("an IP " if about.startswith("on ") else "") + about
        return "is " + about

    def css(self) -> str:
        """The chip colour (existing .tag classes): red for C2/DROP/IPsum 4+, orange IPsum 3, violet Tor, green
        good bots and gateways, plain for scanners."""
        if self.good:
            return "ok"
        if self.list == "tor":
            return "vio"
        if self.list == "scanner":
            return ""
        return "kev" if self.high else "org"

    def shown(self, direction: str) -> bool:
        """Chips are direction-aware: who connects to us (in) shows attacker, Tor, scanner and good lists; where we
        connect to (out) shows only the lists that mean something there (C2, DROP, mining, IPsum)."""
        if direction == "out":
            return self.info.direction != "in" or self.list == "ipsum"
        return self.info.direction != "out"


def alarming(hits: list[Hit], direction: str) -> list[Hit]:
    """The hits that make an event: a sign-in from any bad/Tor/scanner list; outbound only DROP/Feodo/mining."""
    if direction == "out":
        return [h for h in hits if h.list in OUT_ALARM]
    return [h for h in hits if not h.good and h.info.direction != "out"]


def _key(ip) -> bytes:
    a = ip if isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ipaddress.ip_address(ip)
    if a.version == 4:
        a = ipaddress.IPv6Address(b"\0" * 10 + b"\xff\xff" + a.packed)
    return a.packed


def host_of(value: str, with_port: bool = False) -> str | None:
    """'1.2.3.4', '1.2.3.4:443', '[::1]:22' -> the address; None if not an IP. with_port: the value surely
    ends in ':port' (probe netstat rows write IPv6 unbracketed: '2001:db8::1:443')."""
    v = (value or "").strip()
    cut = v.rsplit(":", 1)[0].strip("[]") if ":" in v else v
    for cand in ((cut, v) if with_port else (v, v.strip("[]"), cut)):
        try:
            return str(ipaddress.ip_address(cand))
        except ValueError:
            continue
    return None


# --- parsers: text -> [(net, score, note)] --------------------------------------------------------------

def _lines(text: str):
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield line


def parse_ipsum(text: str) -> list[tuple]:
    out = []
    for line in _lines(text):
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit() and int(parts[1]) >= IPSUM_MIN:
            out.append((parts[0], int(parts[1]), ""))
    return out


def parse_drop(text: str) -> list[tuple]:
    out = []
    for line in _lines(text):
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if isinstance(r, dict) and r.get("cidr"):
            out.append((r["cidr"], 0, r.get("sblid") or ""))
    return out


def parse_feodo(text: str) -> list[tuple]:
    rows = json.loads(text or "[]")
    return [(r["ip_address"], 0, r.get("malware") or "") for r in rows if isinstance(r, dict) and r.get("ip_address")]


def parse_plain(text: str) -> list[tuple]:
    """One IP per line (Tor bulk exit list)."""
    return [(line.split()[0], 0, "") for line in _lines(text)]


def parse_scanner(text: str) -> list[tuple]:
    """maltrail mass_scanner.txt: 'ip # reverse name' (the name may be missing)."""
    out = []
    for line in _lines(text):
        ip, _, name = line.partition("#")
        if ip.strip():
            out.append((ip.strip(), 0, name.strip()[:80]))
    return out


def parse_mining(text: str) -> list[tuple]:
    """trails crypto_mining.txt: pool IPs as 'ip:port' (domains skipped: we match addresses)."""
    out = []
    for line in _lines(text):
        ip = host_of(line.split()[0])
        if ip:
            out.append((ip, 0, ""))
    return out


def parse_prefixes(text: str) -> list[tuple]:
    """googlebot.json / bingbot.json: {"prefixes": [{"ipv4Prefix": ...} | {"ipv6Prefix": ...}]}."""
    data = json.loads(text)
    return [(p.get("ipv4Prefix") or p.get("ipv6Prefix"), 0, "") for p in data.get("prefixes") or []
            if p.get("ipv4Prefix") or p.get("ipv6Prefix")]


def parse_stripe(text: str) -> list[tuple]:
    """ips_api.json {"API": [...]}, ips_webhooks.json {"WEBHOOKS": [...]}."""
    data = json.loads(text)
    return [(ip, 0, key.lower()) for key, ips in data.items() if isinstance(ips, list) for ip in ips]


def parse_sslbl(text: str) -> list[tuple]:
    """abuse.ch SSLBL sslblacklist.csv: 'Listingdate,SHA1,Listingreason' -> [(sha1, reason)]."""
    out = []
    for line in _lines(text):
        parts = line.split(",", 2)
        if len(parts) == 3 and re.fullmatch(r"[0-9a-f]{40}", parts[1].strip().lower()):
            out.append((parts[1].strip().lower(), parts[2].strip()[:80]))
    return out


def parse_webshells(text: str) -> list[str]:
    """trails web_shells.txt: '/wso.php', '/webshell/shell.php'; domain entries are skipped."""
    return sorted({line.split()[0].lower() for line in _lines(text) if line.startswith("/") and len(line) > 2})


# --- store --------------------------------------------------------------------------------------------------

def store(conn: sqlite3.Connection, src: str, lst: str, entries: list[tuple]) -> int:
    """Replace the rows of one source; nested networks fold into the outer one (keeping the top score).
    first_seen survives for networks already listed. Returns the number of rows."""
    items = []
    for net, score, note in entries:
        try:
            n = ipaddress.ip_network(str(net).strip(), strict=False)
        except ValueError:
            continue
        items.append((_key(n.network_address), _key(n.broadcast_address), n, score, note))
    items.sort(key=lambda x: (x[0], bytes(255 - b for b in x[1])))     # start up, wider first
    kept: list[list] = []
    for start, end, n, score, note in items:
        if kept and start <= kept[-1][1]:          # CIDRs never overlap partly: this one is inside the last
            kept[-1][3] = max(kept[-1][3], score)
            continue
        kept.append([start, end, n, score, note])
    old = dict(conn.execute("SELECT net, first_seen FROM intel_nets WHERE src = ?", (src,)).fetchall())
    conn.execute("DELETE FROM intel_nets WHERE src = ?", (src,))
    ts = now()
    conn.executemany("INSERT INTO intel_nets(src, list, net, start, end, score, note, first_seen, last_seen)"
                     " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     [(src, lst, str(n), s, e, score, note, old.get(str(n), ts), ts) for s, e, n, score, note in kept])
    return len(kept)


def store_paths(conn: sqlite3.Connection, src: str, paths: list[str]) -> int:
    old = dict(conn.execute("SELECT path, first_seen FROM intel_paths WHERE src = ?", (src,)).fetchall())
    conn.execute("DELETE FROM intel_paths WHERE src = ?", (src,))
    ts = now()
    conn.executemany("INSERT INTO intel_paths(src, path, first_seen, last_seen) VALUES(?, ?, ?, ?)",
                     [(src, p, old.get(p, ts), ts) for p in paths])
    return len(paths)


def store_hashes(conn: sqlite3.Connection, src: str, rows: list[tuple]) -> int:
    """Replace the (hash, note) rows of one source (certificate SHA1s, key fingerprints); first_seen survives."""
    old = dict(conn.execute("SELECT hash, first_seen FROM intel_hashes WHERE src = ?", (src,)).fetchall())
    conn.execute("DELETE FROM intel_hashes WHERE src = ?", (src,))
    ts, uniq = now(), dict(rows)
    conn.executemany("INSERT INTO intel_hashes(src, hash, note, first_seen, last_seen) VALUES(?, ?, ?, ?, ?)",
                     [(src, h, n, old.get(h, ts), ts) for h, n in uniq.items()])
    return len(uniq)


def hashes(conn: sqlite3.Connection, src: str) -> dict[str, str]:
    """hash -> note of one source (SSLBL: ~11k certificate SHA1s, small enough to hold in memory per run)."""
    return dict(conn.execute("SELECT hash, note FROM intel_hashes WHERE src = ?", (src,)).fetchall())


# --- the feeds ----------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Source:
    feed: str             # feed_state name and intel_nets.src
    list: str
    url: str
    file: str
    parse: object         # text -> entries


SOURCES = [
    Source("intel-ipsum", "ipsum", f"{GH}/ipsum/master/ipsum.txt", "ipsum.txt", parse_ipsum),
    Source("intel-drop-v4", "drop", "https://www.spamhaus.org/drop/drop_v4.json", "drop_v4.json", parse_drop),
    Source("intel-drop-v6", "drop", "https://www.spamhaus.org/drop/drop_v6.json", "drop_v6.json", parse_drop),
    Source("intel-feodo", "feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.json", "feodo.json",
           parse_feodo),
    Source("intel-tor", "tor", "https://check.torproject.org/torbulkexitlist", "tor-exits.txt", parse_plain),
    Source("intel-scanner", "scanner", f"{GH}/maltrail/{MALTRAIL}/data/mass_scanner.txt",
           "mass_scanner.txt", parse_scanner),
    Source("intel-mining", "mining", f"{GH}/trails/{TRAILS}/suspicious/crypto_mining.txt", "crypto_mining.txt",
           parse_mining),
    Source("intel-googlebot", "googlebot", "https://developers.google.com/static/search/apis/ipranges/googlebot.json",
           "googlebot.json", parse_prefixes),
    Source("intel-bingbot", "bingbot", "https://www.bing.com/toolbox/bingbot.json", "bingbot.json", parse_prefixes),
    Source("intel-stripe-api", "stripe", "https://stripe.com/files/ips/ips_api.json", "stripe_api.json",
           parse_stripe),
    Source("intel-stripe-webhooks", "stripe", "https://stripe.com/files/ips/ips_webhooks.json",
           "stripe_webhooks.json", parse_stripe),
]
WEBSHELLS = Source("intel-webshells", "webshell", f"{GH}/trails/{TRAILS}/suspicious/web_shells.txt",
                   "web_shells.txt", parse_webshells)
# abuse.ch SSL Blacklist (CC0, abuse.ch terms §3.4): its botnet C2 IP lists were deprecated on 2025-01-03 (served
# empty since) and the JA3 list is frozen since 2021; the certificate SHA1 list is alive. Sentinel sees a certificate
# only where it connects itself: the outside check of our sites (exposure.tls_info), so a site of ours serving a
# known C2 certificate is a critical exposure finding.
SSLBL = Source("intel-sslbl", "sslbl", "https://sslbl.abuse.ch/blacklist/sslblacklist.csv", "sslblacklist.csv",
               parse_sslbl)
# CDN edges (Cloudflare publishes its ranges). Not in SOURCES on purpose: an address here is neither bad nor good,
# it is nobody. It is never looked up for the "listed as ..." labels; cdn() is asked where a source address is
# judged (agent scans, the outside check).
CDN = [Source("intel-cloudflare-v4", "cdn", "https://www.cloudflare.com/ips-v4", "cloudflare-v4.txt", parse_plain),
       Source("intel-cloudflare-v6", "cdn", "https://www.cloudflare.com/ips-v6", "cloudflare-v6.txt", parse_plain)]
CDN_SRCS = tuple(s.feed for s in CDN)
# Feodo Tracker lists only C2s online right now; abuse.ch has served an empty list for weeks at a time (Batch 17 #5):
# 0 rows is the truth, not a broken download, so the guard accepts it and Status stays green.
ALLOW_EMPTY = ("intel-feodo",)
# Tor exits churn within hours (Batch 17 #6): fetched every 6 h by the watcher (feeds.start_frequent_if_due)
EVERY = {"intel-tor": dt.timedelta(hours=6)}
GOOD_SRCS = tuple(s.feed for s in SOURCES if LISTS[s.list].kind == "good")


def _parse_nets(src: Source, conn: sqlite3.Connection, path: Path) -> int:
    return store(conn, src.feed, src.list, src.parse(path.read_text(encoding="utf-8", errors="replace")))


def _parse_paths(src: Source, conn: sqlite3.Connection, path: Path) -> int:
    return store_paths(conn, src.feed, src.parse(path.read_text(encoding="utf-8", errors="replace")))


def _has(table: str, src: str, conn: sqlite3.Connection) -> bool:
    return conn.execute(f"SELECT 1 FROM {table} WHERE src = ? LIMIT 1", (src,)).fetchone() is not None


def feeds() -> list[Feed]:
    out = [Feed(s.feed, s.url, s.file, partial(_parse_nets, s), partial(_has, "intel_nets", s.feed), guard=True,
                allow_empty=s.feed in ALLOW_EMPTY, min_age=EVERY.get(s.feed))
           for s in SOURCES + CDN]
    w = WEBSHELLS
    out.append(Feed(w.feed, w.url, w.file, partial(_parse_paths, w), partial(_has, "intel_paths", w.feed), guard=True))
    s = SSLBL
    out.append(Feed(s.feed, s.url, s.file, partial(_parse_hashes, s), partial(_has, "intel_hashes", s.feed), guard=True))
    return out


def _parse_hashes(src: Source, conn: sqlite3.Connection, path: Path) -> int:
    return store_hashes(conn, src.feed, src.parse(path.read_text(encoding="utf-8", errors="replace")))


# --- lookup -------------------------------------------------------------------------------------------------

def _span(value) -> tuple[bytes, bytes]:
    if isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return _key(value.network_address), _key(value.broadcast_address)
    k = _key(value)
    return k, k


def lookup(conn: sqlite3.Connection, ip, srcs=None) -> list[Hit]:
    """Every list the address (or any part of a network) is on: one indexed query per source, the ranges of a
    source being disjoint. [] for anything that is not an IP."""
    try:
        lo, hi = _span(ip)
    except ValueError:
        return []
    hits: dict[str, Hit] = {}
    for src in srcs or [s.feed for s in SOURCES]:
        r = conn.execute("SELECT list, net, end, score, note FROM intel_nets WHERE src = ? AND start <= ?"
                         " ORDER BY start DESC LIMIT 1", (src, hi)).fetchone()
        if r and r[2] >= lo and r[0] not in hits:
            hits[r[0]] = Hit(r[0], r[1], r[3], r[4])
    return sorted(hits.values(), key=lambda h: (h.good, not h.high, list(LISTS).index(h.list)))


def good(conn: sqlite3.Connection, ip) -> Hit | None:
    """A published good bot or payment gateway range holding ip, or overlapping the network (never blocked)."""
    hits = lookup(conn, ip, GOOD_SRCS)
    return hits[0] if hits else None


def cdn(conn: sqlite3.Connection, ip) -> Hit | None:
    """The CDN range holding ip: the address is the CDN's edge, the real client is unknown."""
    hits = lookup(conn, ip, CDN_SRCS)
    return hits[0] if hits else None


def webshell_paths(conn: sqlite3.Connection) -> frozenset[str]:
    return frozenset(r[0] for r in conn.execute("SELECT path FROM intel_paths"))


def webshell_match(path: str, names: frozenset[str]) -> str | None:
    """The listed web shell a request path ends with ('/wp-content/uploads/wso.php' -> '/wso.php'), or None."""
    p = (path or "").split("?", 1)[0].split("#", 1)[0].lower()
    if not p.startswith("/"):
        return None
    i = 0
    while i != -1:
        if p[i:] in names:
            return p[i:]
        i = p.find("/", i + 1)
    return None


# --- observed indicators (what our servers saw) and the retro match ----------------------------------------

RETRO_DAYS = 90
KEEP_DAYS = 400          # observed IPs not seen for this long are forgotten (at the next retro match)
# where an observation comes from -> its direction; only the EVENT_SOURCES make events (an alert or failed-login
# IP is an attacker already: a list adds a label, not news)
DIRECTION = {"ssh-login": "in", "login": "in", "alert": "in", "failed": "in", "outbound": "out"}
EVENT_SOURCES = ("ssh-login", "login", "outbound")
SEEN_AS = {"ssh-login": "SSH login", "login": "Sentinel sign-in", "outbound": "outbound connection",
           "alert": "attack", "failed": "failed login",
           "agent-scan": "automated scan"}


def observe(conn: sqlite3.Connection, server_id: int, value: str, source: str, ts: str | None = None,
            kind: str = "ip", report: bool = True) -> list[Hit]:
    """Record that a server saw value (count goes up when ts is newer than the last sighting). Returns the
    alarming hits not reported yet for this row (and marks them reported): the caller raises the event.
    report=False (a baseline, an old sighting) only records: the next retro match tells about it."""
    if kind == "ip":
        value = host_of(value) or ""
        if not value:
            return []
    ts = ts or now()
    conn.execute("INSERT INTO observed(server_id, kind, value, source, first_seen, last_seen) VALUES(?, ?, ?, ?, ?, ?)"
                 " ON CONFLICT(server_id, kind, value, source) DO UPDATE SET"
                 " count = count + (excluded.last_seen > last_seen), first_seen = min(first_seen, excluded.first_seen),"
                 " last_seen = max(last_seen, excluded.last_seen)", (server_id, kind, value, source, ts, ts))
    if kind != "ip" or source not in EVENT_SOURCES or not report:
        return []
    return _unreported(conn, server_id, kind, value, source, alarming(lookup(conn, value), DIRECTION[source]))


def _unreported(conn, server_id, kind, value, source, hits: list[Hit]) -> list[Hit]:
    row = conn.execute("SELECT listed FROM observed WHERE server_id = ? AND kind = ? AND value = ? AND source = ?",
                       (server_id, kind, value, source)).fetchone()
    done = set(filter(None, (row[0] if row else "").split(",")))
    new = [h for h in hits if h.list not in done]
    if new:
        conn.execute("UPDATE observed SET listed = ? WHERE server_id = ? AND kind = ? AND value = ? AND source = ?",
                     (",".join(sorted(done | {h.list for h in new})), server_id, kind, value, source))
    return new


def labels_of(hits: list[Hit]) -> str:
    return ", ".join(h.label for h in hits)


def retro_match(conn: sqlite3.Connection, days: int = RETRO_DAYS) -> int:
    """After a list update: every IP our servers saw in the last `days` (sign-ins, SSH logins, outbound) that a
    list now holds and nobody was told about yet -> one event per sighting. Returns the number of events."""
    from .hostaudit import add_event
    import datetime as dt
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")
    names = dict(conn.execute("SELECT id, name FROM servers").fetchall())
    raised = 0
    rows = conn.execute("SELECT server_id, kind, value, source, last_seen FROM observed WHERE last_seen >= ?"
                        f" AND kind = 'ip' AND source IN ({','.join('?' * len(EVENT_SOURCES))})",
                        (since, *EVENT_SOURCES)).fetchall()
    for sid, kind, value, source, last in rows:
        hits = alarming(lookup(conn, value), DIRECTION[source])
        new = _unreported(conn, sid, kind, value, source, hits) if hits else []
        if not new:
            continue
        add_event(conn, "intel", "intel_retro", "high",
                  f"IP {value} seen on {names.get(sid, f'server {sid}')} on {last[:10]} is now listed as {labels_of(new)}",
                  f"{SEEN_AS[source]}: {value} " + "; ".join(h.says(DIRECTION[source]) for h in new),
                  f"/ip/{value}", server_id=sid)
        raised += 1
    keep = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=KEEP_DAYS)).isoformat(timespec="seconds")
    conn.execute("DELETE FROM observed WHERE kind = 'ip' AND last_seen < ?", (keep,))   # paths stay: dedupe
    conn.commit()
    return raised


# --- rules that raise events at import time ------------------------------------------------------------------

def signin(conn: sqlite3.Connection, username: str, ip: str) -> int:
    """A Sentinel sign-in: from a listed IP or Tor -> one high event on the Sentinel server. Returns 0/1."""
    from .db import LOCAL_SERVER
    from .hostaudit import add_event
    hits = observe(conn, LOCAL_SERVER, ip, "login")
    if hits:
        add_event(conn, "intel", "intel_signin", "high",
                  f"{username} signed in to Sentinel from {ip}, listed as {labels_of(hits)}",
                  f"{ip} " + "; ".join(h.says() for h in hits), f"/ip/{ip}", server_id=LOCAL_SERVER)
    conn.commit()
    return 1 if hits else 0


NET_RULES = ("network-outbound-known-port", "network-unusual-outbound")   # probe area_network, path "ip:port"
MAX_OUTBOUND = 2000


def _remotes(findings, containers) -> list[tuple[str, str]]:
    """(remote 'ip:port', where) from the probe's host netstat findings and, when the probe sends them
    (1.7+), container sockets: containers = [{"name": "web-1", "remote": ["1.2.3.4:443", ...]}] or
    [{"name": ..., "sockets": [{"remote": "1.2.3.4:443", "process": "php-fpm"}, ...]}] (also "connections")."""
    out = [(f["path"], f.get("detail") or "") for f in findings or []
           if isinstance(f, dict) and f.get("area") == "network" and f.get("rule") in NET_RULES and f.get("path")]
    for c in containers if isinstance(containers, list) else []:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "?")[:80]
        socks = c.get("remote") or c.get("sockets") or c.get("connections") or []
        for x in socks[:500] if isinstance(socks, list) else []:
            remote = x if isinstance(x, str) else str(x.get("remote") or x.get("raddr") or "") if isinstance(x, dict) else ""
            proc = x.get("process") if isinstance(x, dict) else None
            if remote:
                out.append((remote[:100], f"container {name}" + (f", process {str(proc)[:60]}" if proc else "")))
    seen, uniq = set(), []          # a container's unusual port is also a network finding: one event per remote
    for remote, where in out:
        if remote not in seen:
            seen.add(remote)
            uniq.append((remote, where))
    return uniq[:MAX_OUTBOUND]


def _name(server) -> str:
    try:
        return server["name"]
    except (KeyError, IndexError):
        return f"server {server['id']}"


def _public(ip: str) -> bool:
    return ipaddress.ip_address(ip).is_global


def outbound(conn: sqlite3.Connection, server, findings, containers=None) -> int:
    """Outbound connections of a server (host netstat + container sockets) to DROP / Feodo / mining: one high
    event per IP and list (IPsum or scanner IPs only label). Returns the number of events. No commit."""
    from .hostaudit import add_event
    n = 0
    for remote, where in _remotes(findings, containers):
        ip = host_of(remote, with_port=True)
        if not ip or not _public(ip):
            continue
        hits = observe(conn, server["id"], ip, "outbound")
        if hits:
            add_event(conn, "intel", "intel_outbound", "high",
                      f"{_name(server)} connects to {remote}, listed as {labels_of(hits)}",
                      (f"{where}; " if where else "") + f"{ip} " + "; ".join(h.says("out") for h in hits),
                      f"/ip/{ip}", server_id=server["id"])
            n += 1
    return n


RE_REQUEST = re.compile(r'"(?:GET|POST|HEAD|PUT|PATCH|DELETE|OPTIONS) (\S+) HTTP/[\d.]+" (\d{3})\b')
CATCH_ALL = 5            # one client got 2xx for this many shell names in one batch: a catch-all site, not shells
MAX_SHELL_EVENTS = 3     # per batch, the rest in one line


def _ip_ref(client: str) -> str:
    return f"/ip/{client}" if host_of(client) else "/host"


def webshells(conn: sqlite3.Connection, server, web_lines: list[tuple[str, list[str]]]) -> int:
    """Shipped nginx/apache2 access lines: a request for a known web shell name answered 2xx -> critical event
    (once per server and path; a 404 is only probing). A client answered 2xx for CATCH_ALL names or more in one
    batch is a site that answers everything: one high event instead. Returns the number of events. No commit."""
    from .hostaudit import add_event
    names = webshell_paths(conn)
    if not names:
        return 0
    found: dict[str, tuple] = {}                  # path -> (shell, status, client, file)
    by_client: dict[str, set] = {}
    for file, lines in web_lines:
        for line in lines:
            m = RE_REQUEST.search(line)
            if not m or not m.group(2).startswith("2"):
                continue
            shell = webshell_match(m.group(1), names)
            if not shell:
                continue
            path = m.group(1).split("?", 1)[0].lower()[:300]
            client = host_of(line.split(" ", 1)[0]) or host_of((line.split(" ") + ["", ""])[1]) or "?"
            found.setdefault(path, (shell, m.group(2), client, file))
            by_client.setdefault(client, set()).add(path)
    sid, n = server["id"], 0
    new = [p for p in found if not conn.execute("SELECT 1 FROM observed WHERE server_id = ? AND kind = 'path'"
                                                 " AND value = ? AND source = 'webshell'", (sid, p)).fetchone()]
    for p in found:
        observe(conn, sid, p, "webshell", kind="path")
    loud = {c for c, ps in by_client.items() if len(ps) >= CATCH_ALL}
    for c in sorted(loud):
        ps = sorted(p for p in by_client[c] if p in new)
        if ps:
            add_event(conn, "intel", "intel_webshell_catchall", "high",
                      f"{_name(server)} answered 2xx to {len(by_client[c])} web shell names from {c}",
                      "Probably a site that answers every URL (check one by hand): " + ", ".join(ps[:10]),
                      _ip_ref(c), server_id=sid)
            n += 1
    quiet = [p for p in new if found[p][2] not in loud]
    for p in quiet[:MAX_SHELL_EVENTS]:
        shell, status, client, file = found[p]
        add_event(conn, "intel", "intel_webshell", "critical",
                  f"Web shell {p} answered {status} on {_name(server)}",
                  f"{client} requested {p} ({shell} is a known web shell name, maltrail); log {file}",
                  _ip_ref(client), server_id=sid)
        n += 1
    if len(quiet) > MAX_SHELL_EVENTS:
        add_event(conn, "intel", "intel_webshell", "critical",
                  f"{len(quiet) - MAX_SHELL_EVENTS} more web shell paths answered 2xx on {_name(server)}",
                  ", ".join(quiet[MAX_SHELL_EVENTS:MAX_SHELL_EVENTS + 20]), "/host", server_id=sid)
        n += 1
    return n


def sightings(conn: sqlite3.Connection, ip: str, server_ids) -> list[dict]:
    """Where the fleet saw ip (observed store), restricted to server_ids (the caller's host_view servers)."""
    ids = list(server_ids)
    if not ids:
        return []
    return [{**dict(r), "seen_as": SEEN_AS.get(r["source"], r["source"])} for r in conn.execute(
        "SELECT o.server_id, s.slug, s.name, o.source, o.first_seen, o.last_seen, o.count FROM observed o"
        f" JOIN servers s ON s.id = o.server_id WHERE o.kind = 'ip' AND o.value = ? AND o.server_id IN"
        f" ({','.join('?' * len(ids))}) ORDER BY o.last_seen DESC LIMIT 200", (ip, *ids))]
