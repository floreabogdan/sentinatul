"""Nightly intel steps of `sentinel sync` (probe 2.0, plan 09): article bodies of the verified article feeds, then
(later tasks) nuclei proposals, IOC matches and the AI extraction. Every step runs in its own try and never stops
the others; `nightly` never raises.
"""
from __future__ import annotations

import re
import time
from html.parser import HTMLParser
from urllib.parse import urlsplit

import httpx

from . import feeds

SOURCES = [{"source": "sansec", "host": "sansec.io", "feed": "sansec-research"}]  # one row per verified article feed
BODY_PER_NIGHT = 20
BODY_MAX_BYTES = 1 << 20
BODY_GAP = 2.0                 # seconds between two article downloads
BODY_CHARS = 30_000
TEASER_MAX = 300               # a body this short is still the Atom teaser

_DROP = {"script", "style", "noscript", "nav", "header", "footer", "form", "svg"}
_BREAK = {"p", "div", "li", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "br", "tr"}
_SPACES = re.compile(r"[ \t\r\f\v]+")
_NEWLINES = re.compile(r"\n{4,}")
_SPACE_NL = re.compile(r" *\n *")


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.size = 0
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in _DROP:
            self.skip += 1
        elif tag == "br":
            self._add("\n\n")

    def handle_startendtag(self, tag, attrs):
        if tag == "br":
            self._add("\n\n")

    def handle_endtag(self, tag):
        if tag in _DROP:
            self.skip = max(0, self.skip - 1)
        elif tag in _BREAK:
            self._add("\n\n")

    def handle_data(self, data):
        if not self.skip:
            self._add(data)

    def _add(self, s: str) -> None:
        if self.size <= BODY_CHARS * 4:         # enough text: the rest is never kept
            self.parts.append(s)
            self.size += len(s)


def text_of(html: str) -> str:
    p = _Text()
    try:
        p.feed(html)
        p.close()
    except Exception:       # noqa: BLE001 - a broken page keeps the text read so far
        pass
    text = _SPACES.sub(" ", "".join(p.parts))
    text = _SPACE_NL.sub("\n", text)
    text = _NEWLINES.sub("\n\n\n", text)
    return text.strip()[:BODY_CHARS]


def _host_of(source: str) -> str | None:
    return next((s["host"] for s in SOURCES if s["source"] == source), None)


def _download(client, url: str) -> str | None:
    with client.stream("GET", url, follow_redirects=False) as r:
        if r.status_code != 200 or "html" not in r.headers.get("content-type", ""):
            return None
        buf = bytearray()
        for chunk in r.iter_bytes():
            buf += chunk
            if len(buf) > BODY_MAX_BYTES:
                break
        return bytes(buf[:BODY_MAX_BYTES]).decode("utf-8", errors="replace")


def fetch_bodies(conn, settings, client, sleep=time.sleep) -> int:
    names = [s["source"] for s in SOURCES]
    q = ",".join("?" * len(names))
    rows = conn.execute(f"SELECT id, source, url FROM intel_articles WHERE state = 'new' AND length(body) <= ? "
                        f"AND source IN ({q}) ORDER BY id LIMIT ?", (TEASER_MAX, *names, BODY_PER_NIGHT)).fetchall()
    stored, asked = 0, False
    for row in rows:
        try:
            u = urlsplit(row["url"])
            if u.scheme != "https" or u.hostname != _host_of(row["source"]):
                continue
            if asked:
                sleep(BODY_GAP)
            asked = True
            html = _download(client, row["url"])
            if html is None:
                continue
            body = text_of(html)
            if len(body) > TEASER_MAX:
                conn.execute("UPDATE intel_articles SET body = ? WHERE id = ?", (body, row["id"]))
                stored += 1
        except Exception:   # noqa: BLE001 - one failed article never stops the others
            continue
    return stored


NUCLEI_BLOB = "https://github.com/projectdiscovery/nuclei-templates/blob/main/"
NUCLEI_RAW = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/"
NUCLEI_PER_NIGHT = 200                  # downloads a day, kv "nuclei_count:<YYYY-MM-DD>"
NUCLEI_MAX_BYTES = 256 << 10
RE_FILE = re.compile(r"[A-Za-z0-9._/-]{1,200}\.ya?ml")
RE_BASEURL = re.compile(r"\{\{BaseURL\}\}(/[^\s\"'{}<>]{1,200})")
RE_RAWLINE = re.compile(r"^\s*(?:GET|POST)\s+(/[^\s{}]{1,200})\s+HTTP/")
COMMON = ("/", "/index.php", "/login", "/admin", "/api", "/wp-login.php")   # too common to mean an attack
_RE_CVE_FILE = re.compile(r"[A-Za-z0-9._-]{1,80}")


def raw_url(url: str) -> str | None:
    if not isinstance(url, str) or not url.startswith(NUCLEI_BLOB):
        return None
    rest = url[len(NUCLEI_BLOB):]
    if ".." in rest or not RE_FILE.fullmatch(rest):
        return None
    return NUCLEI_RAW + rest


def template_paths(text: str) -> list[tuple[str, str]]:
    from . import trafficdict
    out: list[tuple[str, str]] = []
    for line in text.splitlines():
        if len(line) > 2000:
            continue
        found = [m.group(1) for m in RE_BASEURL.finditer(line)]
        m = RE_RAWLINE.match(line)
        if m:
            found.append(m.group(1))
        for v in found:
            v = v.lower().split("#", 1)[0]
            item = ("contains" if "?" in v else "path", v)
            if trafficdict.valid(*item) and v not in COMMON and item not in out:
                out.append(item)
                if len(out) >= 20:
                    return out
    return out


def _get_template(client, url: str) -> str | None:
    with client.stream("GET", url, follow_redirects=False) as r:
        if r.status_code != 200:
            return None
        buf = bytearray()
        for chunk in r.iter_bytes():
            buf += chunk
            if len(buf) > NUCLEI_MAX_BYTES:
                return None
        return bytes(buf).decode("utf-8", errors="replace")


def nuclei_paths(conn, settings, client) -> int:
    from pathlib import Path

    from . import trafficdict
    from .db import kv_get, kv_set, now
    cache = Path(settings.db_path).parent / "nuclei-cache"
    key = f"nuclei_count:{now()[:10]}"
    rows = conn.execute(
        "SELECT DISTINCT vuln_id, url FROM exploits WHERE source = 'nuclei' AND url IS NOT NULL AND "
        "(vuln_id IN (SELECT vuln_id FROM findings WHERE resolved_at IS NULL) OR "
        "vuln_id IN (SELECT vuln_id FROM vuln_meta WHERE kev = 1)) ORDER BY vuln_id DESC").fetchall()
    proposed = 0
    for row in rows:
        cve = row["vuln_id"]
        try:
            if not _RE_CVE_FILE.fullmatch(cve or ""):
                continue
            path = cache / f"{cve}.yaml"
            if path.exists():
                text = path.read_text(errors="replace")[:NUCLEI_MAX_BYTES]
            else:
                url = raw_url(row["url"])
                count = int(kv_get(conn, key, "0") or 0)
                if url is None or count >= NUCLEI_PER_NIGHT:
                    continue
                kv_set(conn, key, str(count + 1))
                text = _get_template(client, url)
                if text is None:
                    continue
                cache.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            for kind, value in template_paths(text):
                if trafficdict.propose(conn, kind, value, "other", f"Nuclei template {cve}", "nuclei", ref=cve,
                                       severity="high"):
                    proposed += 1
        except Exception:   # noqa: BLE001 - one bad template never stops the others
            continue
    return proposed


KIND_WORDS = {"magento2": ("magento", "adobe commerce", "mage-os"), "magento1": ("magento", "openmage"),
              "wordpress": ("wordpress", "woocommerce"), "laravel": ("laravel",), "drupal": ("drupal",),
              "joomla": ("joomla",), "prestashop": ("prestashop",), "shopware": ("shopware",),
              "symfony": ("symfony",)}      # projects.kind -> product words; a kind not listed gives none
GENERIC_IMAGES = ("nginx", "httpd", "apache", "mysql", "mariadb", "redis", "postgres", "php", "node", "alpine",
                  "debian", "ubuntu", "busybox", "traefik", "caddy")
_RE_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def _add(words: list[str], w: str) -> None:
    if w and w not in words:
        words.append(w)


def words_of(conn) -> dict[tuple[int, str], list[str]]:
    """(server_id, project key) -> inventory words; archived servers and gone projects skipped."""
    out: dict[tuple[int, str], list[str]] = {}
    for p in conn.execute("SELECT p.server_id, p.key, p.kind FROM projects p JOIN servers s ON s.id = p.server_id "
                          "WHERE p.gone_at IS NULL AND s.archived_at IS NULL ORDER BY p.server_id, p.key"):
        words: list[str] = []
        for w in KIND_WORDS.get(p["kind"], ()):
            _add(words, w.lower())
        tids = [r["id"] for r in conn.execute("SELECT id FROM targets WHERE server_id = ? AND project = ?",
                                              (p["server_id"], p["key"]))]
        if tids:
            q = ",".join("?" * len(tids))
            for r in conn.execute(f"SELECT DISTINCT name FROM target_packages WHERE target_id IN ({q}) "
                                  f"AND name LIKE '%/%' ORDER BY name", tids):
                _add(words, r["name"].lower())
            for r in conn.execute(f"SELECT DISTINCT vuln_id FROM findings WHERE target_id IN ({q}) "
                                  f"AND resolved_at IS NULL ORDER BY vuln_id", tids):
                if _RE_CVE.fullmatch((r["vuln_id"] or "").upper()):
                    _add(words, r["vuln_id"].upper())
        for r in conn.execute("SELECT DISTINCT image FROM containers WHERE server_id = ? AND project_key = ? "
                              "AND gone_at IS NULL ORDER BY image", (p["server_id"], p["key"])):
            base = (r["image"] or "").rsplit("/", 1)[-1].split("@", 1)[0].split(":", 1)[0].lower()
            if len(base) >= 4 and base not in GENERIC_IMAGES:
                _add(words, base)
        out[(p["server_id"], p["key"])] = words
    return out


def _matches(word: str, text: str) -> bool:
    # only our own inventory words are compiled, escaped: never article text
    return re.search(r"(?<![a-z0-9])" + re.escape(word.lower()) + r"(?![a-z0-9])", text) is not None


def match(conn, article: dict) -> list[dict]:
    import json
    text = (str(article.get("title") or "") + "\n" + str(article.get("body") or "")).lower()
    slugs = {r["id"]: r["slug"] for r in conn.execute("SELECT id, slug FROM servers")}
    out = []
    for (sid, key), words in words_of(conn).items():
        hits = [w for w in words if _matches(w, text)][:3]
        if not hits:
            continue
        why = ", ".join(hits)[:120]
        out.append({"server": slugs.get(sid, str(sid)), "project": key, "why": why})
    conn.execute("UPDATE intel_articles SET applies = ?, state = ? WHERE id = ?",
                 (json.dumps(out), "matched" if out else "none", article["id"]))
    return out


def match_new(conn) -> int:
    from . import hostaudit
    ids = {r["slug"]: r["id"] for r in conn.execute("SELECT id, slug FROM servers")}
    n = 0
    for row in conn.execute("SELECT * FROM intel_articles WHERE state = 'new' ORDER BY id").fetchall():
        art = dict(row)
        applies = match(conn, art)
        if applies:
            n += 1
        for a in applies:
            sev = "medium" if _RE_CVE.search(a["why"].upper()) else "low"
            hostaudit.add_event(conn, "intel", "intel_news", sev, f"{a['project']}: {art['title']}"[:300],
                                detail=f"{a['why']}\n{art['url']}", ref=f"/project/{a['project']}",
                                scope=a["project"], server_id=ids.get(a["server"], 1))
    return n


def _templates(conn) -> dict:
    from . import traffictpl    # plan 09 Task 18: fleet templates before the AI step
    return traffictpl.refresh(conn)


def _queue_ai(conn, settings) -> int:
    from . import intelai       # intelai imports this module: imported here, not at the top
    return intelai.queue_articles(conn, settings)


def _queue_pathlabels(conn, settings) -> int:
    from . import intelai       # plan 09 Task 19
    return intelai.queue_pathlabels(conn, settings)


def nightly(conn, settings, client=None, sleep=time.sleep) -> dict:
    own = client is None
    if own:
        client = httpx.Client(timeout=feeds.TIMEOUT, headers={"User-Agent": feeds.user_agent(settings.smtp_from)})
    out: dict = {}
    steps = [("bodies", lambda: fetch_bodies(conn, settings, client, sleep=sleep)),
             ("nuclei", lambda: nuclei_paths(conn, settings, client)),
             ("match", lambda: match_new(conn)),
             ("templates", lambda: _templates(conn)),
             ("ai", lambda: _queue_ai(conn, settings)),
             ("pathlabel", lambda: _queue_pathlabels(conn, settings))]
    try:
        for name, step in steps:
            try:
                out[name] = step()
                conn.commit()
            except Exception as e:      # noqa: BLE001
                conn.rollback()
                out[name] = f"error: {type(e).__name__}"
    finally:
        if own:
            client.close()
    return out
