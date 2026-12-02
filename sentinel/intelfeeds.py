"""Threat-intel feeds of probe 2.0 (plan 09, design §12.1): Sansec research articles and malware IOCs, URLhaus
hosts and ThreatFox IOCs. Every parser has a byte cap and reads values only through fixed, linear patterns;
nothing from a feed is ever compiled or run. Rows go to intel_articles / intel_iocs."""
from __future__ import annotations

import csv
import datetime as dt
import ipaddress
import re
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Callable
from urllib.parse import unquote, urlsplit

from .feeds import Feed

SANSEC_ATOM = "https://sansec.io/atom.xml"
SANSEC_MALWARE = "https://sansec.io/malware"
ATOM_MAX = 2 << 20
MALWARE_MAX = 1 << 20
MALWARE_MIN = 10                       # fewer values = the page changed shape: feed failure, old rows kept
SIX_HOURS = dt.timedelta(hours=6)
KEEP_DAYS = {"sansec": 365, "urlhaus": 2, "threatfox": 30}   # rows of a source not seen for this long are deleted
RE_HOST = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
RE_GTM = re.compile(r"^GTM-[A-Z0-9]{4,10}$")
RE_MALWARE_LINK = re.compile(r'href="/malware/([^"<>\s]{1,200})"')
RE_LOCAL = re.compile(r"^[a-z0-9._%+-]{1,64}$")
DROP_MAIL_DOMAINS = ("domain.com",)    # plus every domain whose first label is "example"
ATOM = "{http://www.w3.org/2005/Atom}"
RE_DTD = re.compile(rb"<!(DOCTYPE|ENTITY)", re.I)


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def kind_of(value: str) -> tuple[str, str] | None:
    """("ip" | "domain" | "gtm" | "email", stored value) for one feed value, or None when it is none of these."""
    v = unquote(str(value)).strip()
    if not v or len(v) > 253 + 65:
        return None
    try:
        ip = ipaddress.ip_address(v)
        if ip.version == 4 and not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
            return ("ip", v)
        return None
    except ValueError:
        pass
    if RE_GTM.match(v.upper()):
        return ("gtm", v.upper())
    low = v.lower()
    if low.count("@") == 1:
        local, domain = low.split("@")
        if (RE_LOCAL.match(local) and RE_HOST.match(domain) and domain not in DROP_MAIL_DOMAINS
                and domain.split(".")[0] != "example"):
            return ("email", low)
        return None
    if RE_HOST.match(low):
        return ("domain", low)
    return None


def upsert_ioc(conn: sqlite3.Connection, source: str, kind: str, value: str, threat: str, ts: str) -> None:
    conn.execute("INSERT INTO intel_iocs(source, kind, value, threat, first_seen, last_seen) VALUES(?, ?, ?, ?, ?, ?) "
                 "ON CONFLICT(source, kind, value) DO UPDATE SET last_seen = excluded.last_seen, "
                 "threat = excluded.threat", (source, kind, value, threat, ts, ts))


def drop_stale(conn: sqlite3.Connection, source: str, ts: str) -> int:
    """Delete the rows of source not seen for KEEP_DAYS[source] days before ts."""
    cut = (dt.datetime.fromisoformat(ts) - dt.timedelta(days=KEEP_DAYS[source])).isoformat(timespec="seconds")
    return conn.execute("DELETE FROM intel_iocs WHERE source = ? AND last_seen < ?", (source, cut)).rowcount


def _read(path: Path, cap: int) -> bytes:
    with open(path, "rb") as fh:
        data = fh.read(cap + 1)
    if len(data) > cap:
        raise ValueError("too large")
    return data


def parse_atom(conn: sqlite3.Connection, path: Path) -> int:
    """Sansec research Atom feed -> intel_articles (teaser as body). Returns the entries read."""
    data = _read(path, ATOM_MAX)
    if RE_DTD.search(data):
        raise ValueError("refused: DTD or entity in feed")
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        raise ValueError("not an Atom feed") from None
    if root.tag != f"{ATOM}feed":
        raise ValueError("not an Atom feed")
    ts, n = _now(), 0
    for entry in root.findall(f"{ATOM}entry"):
        n += 1
        url = ""
        for link in entry.findall(f"{ATOM}link"):
            if link.get("rel") in (None, "alternate"):
                url = (link.get("href") or "").strip()
                break
        if not url.startswith("https://sansec.io/") or len(url) > 500:
            continue
        title = (entry.findtext(f"{ATOM}title") or "").strip()[:300]
        published = (entry.findtext(f"{ATOM}published") or entry.findtext(f"{ATOM}updated") or "").strip()[:40]
        body = (entry.findtext(f"{ATOM}content") or entry.findtext(f"{ATOM}summary") or "").strip()[:300]
        conn.execute("INSERT INTO intel_articles(source, url, title, published, body, fetched_at) "
                     "VALUES('sansec', ?, ?, ?, ?, ?) ON CONFLICT(url) DO NOTHING", (url, title, published, body, ts))
    return n


def parse_malware(conn: sqlite3.Connection, path: Path) -> int:
    """Sansec malware page: values only from href="/malware/<v>" links. Returns the values stored."""
    text = _read(path, MALWARE_MAX).decode("utf-8", "replace")
    got: dict[tuple[str, str], None] = {}
    for m in RE_MALWARE_LINK.finditer(text):
        k = kind_of(m.group(1))
        if k:
            got[k] = None
    if len(got) < MALWARE_MIN:
        raise ValueError(f"sansec malware page: only {len(got)} values")
    ts = _now()
    for kind, value in got:
        upsert_ioc(conn, "sansec", kind, value, "magecart", ts)
    drop_stale(conn, "sansec", ts)
    return len(got)


URLHAUS = "https://urlhaus-api.abuse.ch/v2/files/exports/<KEY>/hostfile.txt"
THREATFOX = "https://threatfox-api.abuse.ch/v2/files/exports/<KEY>/recent.csv"
ABUSE_MAX = 32 << 20
LINE_MAX = 2000                         # longer lines are skipped
ROWS_MAX = 200_000
TF_COLS = ("ioc_value", "ioc_type", "threat_type", "malware_printable")


def abusech(url: str) -> Callable[..., str]:
    """Feed.resolve for an abuse.ch export: "<KEY>" replaced by settings.abusech_key; "" (feed off) without a key."""
    def resolve(settings) -> str:
        key = getattr(settings, "abusech_key", "") or ""
        return url.replace("<KEY>", key) if key else ""
    return resolve


def _lines(path: Path):
    """Decoded lines of a capped file, each at most LINE_MAX characters (longer ones skipped)."""
    with open(path, "rb") as fh:
        for raw in fh:
            if len(raw) > LINE_MAX + 2:
                continue
            yield raw.decode("utf-8", "replace").rstrip("\r\n")


def parse_urlhaus(conn: sqlite3.Connection, path: Path) -> int:
    """URLhaus hostfile: "127.0.0.1<TAB>host" lines -> intel_iocs domain rows. Returns rows stored."""
    if path.stat().st_size > ABUSE_MAX:
        raise ValueError("too large")
    ts, n = _now(), 0
    for line in _lines(path):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2 or parts[0] not in ("127.0.0.1", "0.0.0.0"):
            continue
        host = parts[1].lower()
        if not RE_HOST.match(host):
            continue
        upsert_ioc(conn, "urlhaus", "domain", host, "malware_download", ts)
        n += 1
        if n >= ROWS_MAX:
            break
    drop_stale(conn, "urlhaus", ts)
    return n


def _ip(text: str):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _threatfox_ioc(value: str, typ: str) -> tuple[str, str] | None:
    if typ == "domain":
        host = value.strip().lower()
        return ("domain", host) if RE_HOST.match(host) else None
    if typ == "ip:port":
        ip, _, port = value.strip().rpartition(":")
        if _ip(ip) is not None and port.isdigit() and 1 <= int(port) <= 65535:
            return ("ipport", f"{ip}:{int(port)}")
        return None
    if typ == "url":
        try:
            u = urlsplit(value.strip())
            host, port = (u.hostname or "").lower(), u.port
        except ValueError:
            return None
        if RE_HOST.match(host):
            return ("domain", host)
        if _ip(host) is not None:
            port = port or {"https": 443, "http": 80}.get(u.scheme.lower())
            return ("ipport", f"{host}:{port}") if port else None
    return None


def parse_threatfox(conn: sqlite3.Connection, path: Path) -> int:
    """ThreatFox recent.csv -> intel_iocs domain / ipport rows (hashes and other types skipped)."""
    if path.stat().st_size > ABUSE_MAX:
        raise ValueError("too large")
    header = None
    for line in _lines(path):
        if line.startswith("#") and "ioc_value" in line:
            header = line
    cols = next(csv.reader([header.lstrip("#").strip()], skipinitialspace=True)) if header else []
    if not all(k in cols for k in TF_COLS):
        raise ValueError("threatfox: header not found")
    at = {k: cols.index(k) for k in TF_COLS}
    ts, n = _now(), 0
    for line in _lines(path):
        if not line.strip() or line.startswith("#"):
            continue
        try:
            row = next(csv.reader([line], skipinitialspace=True))
        except (csv.Error, StopIteration):
            continue
        if len(row) != len(cols):
            continue
        ioc = _threatfox_ioc(row[at["ioc_value"]], row[at["ioc_type"]].strip())
        if not ioc:
            continue
        threat = f"{row[at['threat_type']].strip()}:{row[at['malware_printable']].strip()}"[:100]
        upsert_ioc(conn, "threatfox", ioc[0], ioc[1], threat, ts)
        n += 1
        if n >= ROWS_MAX:
            break
    drop_stale(conn, "threatfox", ts)
    return n


FEEDS: list[Feed] = [
    Feed("sansec-research", SANSEC_ATOM, "sansec-atom.xml", parse_atom, guard=True, max_bytes=ATOM_MAX,
         min_age=SIX_HOURS),
    Feed("sansec-malware", SANSEC_MALWARE, "sansec-malware.html", parse_malware, guard=True, max_bytes=MALWARE_MAX,
         min_age=SIX_HOURS),
    Feed("urlhaus-hosts", URLHAUS, "urlhaus-hostfile.txt", parse_urlhaus, guard=True, max_bytes=ABUSE_MAX,
         min_age=SIX_HOURS, resolve=abusech(URLHAUS)),
    Feed("threatfox-recent", THREATFOX, "threatfox-recent.csv", parse_threatfox, guard=True, allow_empty=True,
         max_bytes=ABUSE_MAX, min_age=SIX_HOURS, resolve=abusech(THREATFOX)),
]
