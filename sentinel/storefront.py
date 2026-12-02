"""Storefront script and form-action inventory (exposure check phase 2, research idea #3).

Once a night, per site, the exposure check reads the home page (already fetched by the path checks) and ONE cart
page — no crawling, the same one-request-a-second limiter. From the HTML it keeps only:
  * the hosts of external <script src> URLs (a Magecart skimmer is almost always one of these),
  * a sha256 of each inline <script> (shown on the site page only: Magento's inline scripts carry form keys and
    nonces, so their hashes change every night and would only make noise as events),
  * the hosts of <form action> URLs (a fake checkout form posts elsewhere).
The body itself is never stored.

A host is judged against:
  * the frozen Magecart list (sentinel/vendor/maltrail/magentocore.txt, maltrail Trails at the MIT baseline
    e7d704c, decision Batch 16 Q1): host or parent listed, or the script URL starts with a listed URL → critical,
    even when the host was accepted;
  * known-good hosts (SCRIPT_HOSTS, the server's allowed script hosts, the hosts accepted for the site, the
    server's own sites): a punycode name or a near miss (Damerau-Levenshtein, same name on another TLD,
    "stripe-js.com") → high;
  * DNS: a script or form domain that does not exist (NXDOMAIN) → high (anybody can register it and serve code);
  * otherwise a host nobody accepted yet → medium, until an owner or manager clicks "Accept host".
The first inventory of a site is a baseline: its hosts are accepted as "baseline" (a running shop must not start
with forty "new host" findings); the list, look-alike and DNS checks still run on it.
"""
from __future__ import annotations

import hashlib
import json
import re
import socket
from functools import lru_cache
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from .db import now as db_now
from .indicators import SHARED_SUFFIXES, host_allowed, script_hosts

LIST_FILE = Path(__file__).parent / "vendor" / "maltrail" / "magentocore.txt"
LIST_COMMIT = "e7d704c"
CART_PATH = "/checkout/cart/"
PAGE_BYTES = 1024 * 1024        # an HTML page is read up to 1 MiB (only hosts and hashes are kept)
MAX_HOSTS = 80                  # per site and kind
MAX_INLINE = 60

# Third-party script hosts a shop commonly uses (a copy of probe/indicators.py SCRIPT_HOSTS; the test keeps them
# equal) SIBLINGS: other real hosts of the same companies, so the look-alike test does not flag them (they are
# not allowed by themselves: storage.googleapis.com serves anybody's files).
SCRIPT_HOSTS = ("google-analytics.com", "googletagmanager.com", "www.google.com", "apis.google.com", "www.gstatic.com",
                "gstatic.com", "ajax.googleapis.com",
                "maps.googleapis.com", "fonts.googleapis.com",
                "googleadservices.com", "doubleclick.net", "facebook.net", "hotjar.com", "stripe.com", "paypal.com",
                "paypalobjects.com", "braintreegateway.com", "klarna.com", "cookiebot.com", "cookielaw.org",
                "onetrust.com", "trustpilot.com", "bing.com", "clarity.ms", "tiktok.com", "pinterest.com",
                "cdnjs.cloudflare.com", "challenges.cloudflare.com", "code.jquery.com", "youtube.com", "vimeo.com",
                "recaptcha.net", "hcaptcha.com", "adobe.com", "typekit.net", "fontawesome.com", "zendesk.com",
                "tawk.to", "mollie.com", "adyen.com", "checkout.com", "sentry.io", "newrelic.com", "nr-data.net")
SIBLINGS = ("facebook.com", "google.com", "googleapis.com", "googlesyndication.com", "youtube-nocookie.com",
            "ytimg.com", "stripe.network", "js.stripe.com", "klarnaservices.com", "klarnacdn.net", "paypal.me",
            "adyen.net", "cloudflare.com", "jsdelivr.net", "unpkg.com")

RE_SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.I | re.S)
RE_FORM = re.compile(r"<form\b([^>]*)>", re.I)
RE_SRC = re.compile(r"""(?:^|\s)src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", re.I)
RE_ACTION = re.compile(r"""(?:^|\s)action\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", re.I)
RE_HOST = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")
RE_IP = re.compile(r"[0-9.]+|[0-9a-f:]+")


# ---------------------------------------------------------------- the frozen Magecart list

@lru_cache(maxsize=1)
def magecart() -> tuple[frozenset[str], tuple[str, ...]]:
    """(hosts, url_prefixes) of the vendored list. A plain host or IP matches itself and its subdomains; a
    host/path entry (mostly a hacked legitimate shop) matches only URLs that start with it. Bare paths and
    regular expressions are skipped."""
    hosts, prefixes = set(), []
    for line in LIST_FILE.read_text("utf-8", "replace").splitlines():
        t = line.split("#", 1)[0].strip().lower()
        if not t or t.startswith("/"):
            continue
        t = re.sub(r"^https?://", "", t)
        if "/" in t:
            prefixes.append(t)
            continue
        if t.startswith("["):                      # [v6]:port
            t = t[1:].split("]", 1)[0]
        elif t.count(":") == 1:                    # v4:port
            t = t.split(":", 1)[0]
        if RE_HOST.fullmatch(t) or RE_IP.fullmatch(t):
            hosts.add(t)
    return frozenset(hosts), tuple(prefixes)


def parents(host: str) -> list[str]:
    parts = host.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)] or [host]


def magecart_hit(url: str) -> str:
    """The list entry a URL matches ('' if none)."""
    hosts, prefixes = magecart()
    sp = urlsplit(url)
    host = (sp.hostname or "").lower().rstrip(".")
    for p in parents(host):
        if p in hosts:
            return p
    hp = host + (sp.path or "")
    return next((p for p in prefixes if hp.startswith(p)), "")


# ---------------------------------------------------------------- names

def registrable(host: str) -> str:
    """example.com of www.shop.example.com; three labels under a shared suffix (shop.co.uk)."""
    parts = host.lower().rstrip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SHARED_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _name_tld(reg: str) -> tuple[str, str]:
    name, _, tld = reg.partition(".")
    return name, tld


def dl_distance(a: str, b: str, cap: int = 3) -> int:
    """Damerau-Levenshtein distance (optimal string alignment), cut at `cap`."""
    if abs(len(a) - len(b)) >= cap:
        return cap
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
        if min(prev) >= cap:
            return cap
    return min(prev[-1], cap)


def lookalike(host: str, known) -> str:
    """Why host looks like a known-good host but is not one ('' when it does not)."""
    host = host.lower().rstrip(".")
    if host_allowed(host, known):
        return ""
    if any(lbl.startswith("xn--") for lbl in host.split(".")):
        return "a punycode (internationalised) name, a classic trick to imitate a known host"
    reg = registrable(host)
    name, tld = _name_tld(reg)
    for k in known:
        kreg = registrable(k)
        if reg == kreg:
            return ""
    for k in known:
        kreg = registrable(k)
        kname, ktld = _name_tld(kreg)
        if len(kname) < 4:
            continue
        if name == kname and tld != ktld:
            return f"same name as {kreg} on another domain ending (.{tld})"
        limit = 0 if len(kname) < 6 else 1 if len(kname) < 10 else 2
        if limit and 0 < dl_distance(reg, kreg) <= limit:
            return f"one or two letters away from {kreg}"
        if "-" in name and kname in name.split("-") and not kname.count("-"):
            return f"{kname} with a word added ({reg})"
    return ""


def dns_status(host: str) -> str:
    """'ok', 'nxdomain' (the name does not exist) or 'error' (any other failure: not judged)."""
    try:
        socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        return "ok"
    except socket.gaierror as e:
        gone = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}
        return "nxdomain" if e.errno in gone else "error"
    except (OSError, UnicodeError):
        return "error"


# ---------------------------------------------------------------- extraction

def _attr(rx: re.Pattern, attrs: str) -> str | None:
    m = rx.search(attrs)
    if not m:
        return None
    return next((g for g in m.groups() if g is not None), "")


def extract(html: str, page_url: str) -> dict:
    """{"scripts": [absolute urls], "inline": [sha256], "forms": [absolute urls]} of one page."""
    scripts, inline, forms = [], [], []
    for m in RE_SCRIPT.finditer(html):
        src = _attr(RE_SRC, m.group(1))
        if src is None:
            body = m.group(2).strip()
            if body:
                inline.append(hashlib.sha256(body.encode("utf-8", "replace")).hexdigest())
        elif src.strip():
            scripts.append(urljoin(page_url, src.strip()))
    for m in RE_FORM.finditer(html):
        act = _attr(RE_ACTION, m.group(1))
        if act and act.strip() and not act.strip().lower().startswith(("javascript:", "#")):
            forms.append(urljoin(page_url, act.strip()))
    return {"scripts": scripts, "inline": inline, "forms": forms}


def first_party(host: str, site: str) -> bool:
    return not host or registrable(host) == registrable(site)


def _host(url: str) -> str:
    sp = urlsplit(url)
    if sp.scheme not in ("http", "https", ""):
        return ""
    return (sp.hostname or "").lower().rstrip(".")


def inventory(site: str, pages: list[tuple[str, str]]) -> dict:
    """The inventory of a site from its fetched pages [(url, html)]: external script/form hosts with the first
    URL seen ({host: url}), inline-script hashes, the pages read."""
    scripts: dict[str, str] = {}
    forms: dict[str, str] = {}
    inline: list[str] = []
    for url, html in pages:
        got = extract(html, url)
        for u in got["scripts"]:
            h = _host(u)
            if h and not first_party(h, site) and len(scripts) < MAX_HOSTS:
                scripts.setdefault(h, u[:300])
        for u in got["forms"]:
            h = _host(u)
            if h and not first_party(h, site) and len(forms) < MAX_HOSTS:
                forms.setdefault(h, u[:300])
        inline += [x for x in got["inline"] if x not in inline]
    return {"scripts": scripts, "forms": forms, "inline": inline[:MAX_INLINE], "pages": [u for u, _ in pages]}


# ---------------------------------------------------------------- judging

KIND_LABEL = {"script": "Script", "form": "Form"}


def judge(site: str, inv: dict, allowed, accepted: set[tuple[str, str]], dns) -> list[dict]:
    """Findings of one site's inventory. allowed: good hosts (with their subdomains: no "new host" finding);
    look-alikes are judged against allowed + SIBLINGS; accepted: {(kind, host)} accepted for this site."""
    known = list(allowed) + list(SIBLINGS)
    out = []
    cache: dict[str, str] = {}

    def add(key, sev, title, detail, kind, host, url):
        out.append({"check_key": key, "severity": sev, "title": title, "detail": detail,
                    "evidence": {"url": url, "host": host, "kind": kind, "checked_at": db_now()}})

    for kind, hosts in (("script", inv.get("scripts") or {}), ("form", inv.get("forms") or {})):
        noun = "script" if kind == "script" else "form target"
        for host, url in sorted(hosts.items()):
            hit = magecart_hit(url)
            if hit:
                add(f"{kind}-magecart:{host}", "critical", f"Known Magecart {noun} host: {host}",
                    f"{url} matches the Magecart list entry {hit} (maltrail, frozen at {LIST_COMMIT})",
                    kind, host, url)
                continue
            why = "" if (kind, host) in accepted else lookalike(host, known)
            if why:
                add(f"{kind}-lookalike:{host}", "high", f"{KIND_LABEL[kind]} host looks like a known one: {host}",
                    why, kind, host, url)
            if RE_HOST.fullmatch(host):
                if host not in cache:
                    cache[host] = dns(host)
                if cache[host] == "nxdomain":
                    add(f"{kind}-nxdomain:{host}", "high", f"{KIND_LABEL[kind]} domain does not exist: {host}",
                        "the name does not resolve (NXDOMAIN): whoever registers it serves code to your shop",
                        kind, host, url)
            if not why and (kind, host) not in accepted and not host_allowed(host, allowed):
                add(f"{kind}-new:{host}", "medium", f"New {noun} host on the storefront: {host}",
                    f"first seen on {url}; accept it if your shop really uses it", kind, host, url)
    return out


# ---------------------------------------------------------------- storage

def allowed_hosts(srv, sites: list[str]) -> list[str]:
    """Hosts no "new host" finding is raised for: SCRIPT_HOSTS, the server's allowed script hosts (Indicators
    settings) and the server's own sites."""
    return list(SCRIPT_HOSTS) + script_hosts(srv) + list(sites)


def accepted(conn, sid: int, site: str) -> set[tuple[str, str]]:
    return {(r["kind"], r["host"]) for r in conn.execute(
        "SELECT kind, host FROM exposure_hosts WHERE server_id = ? AND site = ? AND accepted_at IS NOT NULL",
        (sid, site))}


def has_baseline(conn, sid: int, site: str) -> bool:
    return conn.execute("SELECT 1 FROM exposure_hosts WHERE server_id = ? AND site = ? LIMIT 1",
                        (sid, site)).fetchone() is not None


def store(conn, sid: int, site: str, inv: dict, findings: list[dict]) -> None:
    """Remember the hosts seen (first/last seen). The first inventory of a site accepts its hosts as the
    baseline, except the ones on the Magecart list, look-alikes and dead domains."""
    now = db_now()
    baseline = not has_baseline(conn, sid, site)
    bad = {(f["evidence"]["kind"], f["evidence"]["host"]) for f in findings if "-new:" not in f["check_key"]}
    for kind, hosts in (("script", inv.get("scripts") or {}), ("form", inv.get("forms") or {})):
        for host, url in hosts.items():
            conn.execute("INSERT INTO exposure_hosts(server_id, site, kind, host, url, first_seen, last_seen)"
                         " VALUES(?, ?, ?, ?, ?, ?, ?) ON CONFLICT(server_id, site, kind, host)"
                         " DO UPDATE SET last_seen = excluded.last_seen, url = excluded.url",
                         (sid, site, kind, host, url[:300], now, now))
            if baseline and (kind, host) not in bad:
                conn.execute("UPDATE exposure_hosts SET accepted_by = 'baseline', accepted_at = ? WHERE server_id = ?"
                             " AND site = ? AND kind = ? AND host = ?", (now, sid, site, kind, host))
    if baseline:
        findings[:] = [f for f in findings if not ("-new:" in f["check_key"]
                                                   and (f["evidence"]["kind"], f["evidence"]["host"]) not in bad)]


def hosts(conn, sid: int, site: str) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT * FROM exposure_hosts WHERE server_id = ? AND site = ? ORDER BY kind DESC, accepted_at IS NOT NULL,"
        " host", (sid, site))]


def accept(conn, sid: int, site: str, kind: str, host: str, username: str) -> bool:
    """Mark a host accepted for the site; False when it was never seen there."""
    cur = conn.execute("UPDATE exposure_hosts SET accepted_by = ?, accepted_at = ? WHERE server_id = ? AND site = ?"
                       " AND kind = ? AND host = ?", (username, db_now(), sid, site, kind, host))
    return cur.rowcount > 0


def snapshot_json(inv: dict) -> str:
    return json.dumps({k: inv.get(k) for k in ("scripts", "forms", "inline", "pages")}, sort_keys=True)
