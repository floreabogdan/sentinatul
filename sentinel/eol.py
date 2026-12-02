"""End of life: endoflife.date release branches matched against what Sentinel already knows.

Sources of versions (no new collection): the OS Trivy reports for the host and for every scanned image
(targets.os), the host PRETTY_NAME (runs.meta "os") as a fallback, the tag of images of well known
products, and the Magento version the collector reads from composer.lock (runs.meta projects).
A version is matched to a release branch only when one branch name is a dotted prefix of it; anything
else is "unknown" rather than a guess.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
from pathlib import Path
from urllib.parse import quote

from .feeds import Feed

SOURCE = "endoflife"
SOON = dt.timedelta(days=183)

# Trivy OS family / PRETTY_NAME first word -> endoflife.date product
OS_PRODUCTS = {
    "debian": "debian", "ubuntu": "ubuntu", "alpine": "alpine-linux", "redhat": "rhel", "rhel": "rhel",
    "red hat": "rhel", "centos": "centos", "centos stream": "centos-stream", "rocky": "rocky-linux", "alma": "almalinux", "almalinux": "almalinux",
    "amazon": "amazon-linux", "oracle": "oracle-linux", "fedora": "fedora", "opensuse.leap": "opensuse",
    "opensuse": "opensuse", "sles": "sles",
}
# last path component of an image name -> endoflife.date product
IMAGE_PRODUCTS = {
    "mysql": "mysql", "mysql-server": "mysql", "mariadb": "mariadb", "redis": "redis", "valkey": "valkey",
    "nginx": "nginx", "php": "php", "node": "nodejs", "postgres": "postgresql", "postgresql": "postgresql",
    "elasticsearch": "elasticsearch", "opensearch": "opensearch", "rabbitmq": "rabbitmq", "mongo": "mongodb",
    "mongodb": "mongodb", "memcached": "memcached", "httpd": "apache-http-server", "haproxy": "haproxy",
    "traefik": "traefik", "python": "python", "composer": "composer",
}
VERSION = re.compile(r"^v?(\d+(?:\.\d+)*)")
# namespaces whose images carry the upstream version in their tag, like the Docker official images
# (bitnami, and the vendors' own images: opensearchproject/opensearch, mysql/mysql-server, valkey/valkey)
TRUSTED_NAMESPACES = {"bitnami", "opensearchproject", "mysql", "valkey"}
DOCKER_HUB = {"docker.io", "index.docker.io", "registry-1.docker.io"}
# vendor registries outside Docker Hub: the exact repositories whose tag is the upstream version
TRUSTED_REPOS = {"docker.elastic.co/elasticsearch/elasticsearch"}


def _str(v) -> str | None:
    return v if isinstance(v, str) and v else None


def parse(conn: sqlite3.Connection, path: Path) -> int:
    data = json.loads(path.read_text(encoding="utf-8"))
    products = data.get("result")
    if not isinstance(products, list) or not products:
        raise ValueError("no products in the file")
    rows = []
    for p in products:
        # built, never taken from the feed: only links to endoflife.date reach an href
        link = f"https://endoflife.date/{quote(str(p['name']), safe='-._')}"
        for r in p.get("releases") or []:
            latest = r.get("latest") or {}
            rows.append((SOURCE, p["name"], str(r["name"]), _str(r.get("label")), _str(p.get("label")),
                         _str(r.get("releaseDate")), _str(latest.get("name")), _str(latest.get("date")),
                         _str(r.get("eoasFrom")), _str(r.get("eolFrom")), int(bool(r.get("isEol"))),
                         int(bool(r.get("isLts"))), link))
    conn.execute("DELETE FROM product_versions WHERE source = ?", (SOURCE,))
    conn.executemany("INSERT OR REPLACE INTO product_versions(source, product, branch, label, product_label,"
                     " released, latest, latest_date, support_until, eol, is_eol, lts, link)"
                     " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    return len(rows)


def _has_rows(conn: sqlite3.Connection) -> bool:
    return conn.execute("SELECT 1 FROM product_versions WHERE source = ? LIMIT 1", (SOURCE,)).fetchone() is not None


FEEDS = [Feed("endoflife", "https://endoflife.date/api/v1/products/full", "endoflife.json", parse, _has_rows)]


def _mageos_feed() -> Feed:     # defined below parse_mageos; weekly, guarded (an empty answer keeps the old map)
    return Feed(MAGEOS_FEED, MAGEOS_URL, "mageos-product-community-edition.json", parse_mageos,
                lambda conn: conn.execute("SELECT 1 FROM kv WHERE k = ?", (MAGEOS_KV,)).fetchone() is not None,
                guard=True, min_age=dt.timedelta(days=7))


# ---------- matching ----------
def branch_of(version: str, branches: list[str]) -> str | None:
    """The longest branch name that equals the version or is a dotted prefix of it."""
    hits = [b for b in branches if version == b or version.startswith(b + ".")]
    return max(hits, key=len) if hits else None


def status_of(row, today: dt.date) -> str:
    if row is None:
        return "unknown"
    if row["eol"]:
        try:
            end = dt.date.fromisoformat(row["eol"])
        except ValueError:
            return "eol" if row["is_eol"] else "unknown"
        if end <= today:
            return "eol"
        return "ending" if end - today <= SOON else "supported"
    return "eol" if row["is_eol"] else "supported"


def os_of(text: str | None) -> tuple[str, str] | None:
    """('debian', '12.8') from a Trivy label 'debian 12.8' or a PRETTY_NAME 'Debian GNU/Linux 12 (bookworm)'."""
    if not text:
        return None
    low = text.lower().strip()
    fam = next((k for k in sorted(OS_PRODUCTS, key=len, reverse=True)
                if low == k or low.startswith(k + " ") or low.startswith(k + "linux")), None)
    if fam is None:
        return None
    m = re.search(r"(\d+(?:\.\d+)*)", low[len(fam):])
    return (OS_PRODUCTS[fam], m.group(1)) if m else None


def image_of(image: str) -> tuple[str, str | None] | None:
    """('mysql', '8.0.36') for 'docker.io/library/mysql:8.0.36-debian'; version None for 'latest' or no tag."""
    name = image.split("@", 1)[0]
    repo, _, tag = name.rpartition(":") if ":" in name.rsplit("/", 1)[-1] else (name, "", "")
    product = IMAGE_PRODUCTS.get(repo.rsplit("/", 1)[-1].lower())
    if product is None:
        return None
    m = VERSION.match(tag)
    return product, (m.group(1) if m else None)


def official_image(image: str) -> bool:
    """True for Docker Hub official images ('mysql', 'library/mysql', 'docker.io/library/mysql'), the
    trusted namespaces and TRUSTED_REPOS; 'acme/php' or 'registry.example.com/php' are someone's own build
    whose tag may mean anything."""
    name = image.split("@", 1)[0]
    if ":" in name.rsplit("/", 1)[-1]:
        name = name.rsplit(":", 1)[0]
    if name.lower() in TRUSTED_REPOS:
        return True
    path = name.lower().split("/")
    if len(path) > 1 and ("." in path[0] or ":" in path[0] or path[0] == "localhost"):
        if path[0] not in DOCKER_HUB:
            return False
        path = path[1:]
    return len(path) == 1 or (len(path) == 2 and (path[0] == "library" or path[0] in TRUSTED_NAMESPACES))


# Mage-OS release -> the Magento Open Source release it is built on (extra.magento_version of
# mage-os/product-community-edition). Source: https://repo.mage-os.org/p2/mage-os/product-community-edition.json
# (checked 2026-11-24; the same "Upstream:" line is in https://github.com/mage-os/mageos-magento2/releases).
# Exact versions only: a release not listed here gets no EOL claim (status unknown) until it is added.
# Batch 17 #9: the same metadata is fetched weekly (feed "mageos-upstream", stored in kv MAGEOS_KV); this hand
# table stays as the fallback when the fetch never worked or a release is missing from it.
MAGEOS_UPSTREAM = {
    "1.0.0": "2.4.6-p2", "1.0.1": "2.4.6-p3", "1.0.2": "2.4.7-p1", "1.0.3": "2.4.7-p1", "1.0.4": "2.4.7-p2",
    "1.0.5": "2.4.7-p3", "1.0.6": "2.4.7-p4", "1.1.0": "2.4.8", "1.1.1": "2.4.8", "1.2.0": "2.4.8-p1",
    "1.3.0": "2.4.8-p2", "1.3.1": "2.4.8-p2", "2.0.0": "2.4.8-p3", "2.1.0": "2.4.8-p3", "2.2.0": "2.4.8-p4",
    "2.2.1": "2.4.8-p4", "2.2.2": "2.4.8-p4", "2.3.0": "2.4.8-p5", "3.0.0": "2.4.9", "3.1.0": "2.4.9",
    "3.2.0": "2.4.9", "3.3.0": "2.4.9", "3.4.0": "2.4.9", "3.5.0": "2.4.9", "3.6.0": "2.4.9", "4.0.0": "2.4.9",
}


MAGEOS_URL = "https://repo.mage-os.org/p2/mage-os/product-community-edition.json"
MAGEOS_FEED = "mageos-upstream"
MAGEOS_KV = "mageos_upstream"
RE_MAGEOS_V = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}")               # stable Mage-OS releases only
RE_MAGENTO_V = re.compile(r"2\.4\.\d{1,2}(?:-p\d{1,2})?")             # a Magento Open Source GA / patch release
_fetched: dict[str, str] = {}      # the last fetched map, loaded from kv by load_mageos (per process)


def parse_mageos_meta(data: dict) -> dict[str, str]:
    """Mage-OS release -> extra.magento_version from Composer p2 metadata (expanded when 'minified'); only
    stable releases with a plain Magento version."""
    rows = ((data or {}).get("packages") or {}).get("mage-os/product-community-edition") or []
    out, cur = {}, {}
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        if data.get("minified") == "composer/2.0":       # Composer's MetadataMinifier: each entry is a diff
            cur = {k: v for k, v in {**cur, **r}.items() if v != "__unset"}
        else:
            cur = r
        v = str(cur.get("version") or "").lstrip("vV")
        extra = cur.get("extra") if isinstance(cur.get("extra"), dict) else {}
        up = str(extra.get("magento_version") or "")
        if RE_MAGEOS_V.fullmatch(v) and RE_MAGENTO_V.fullmatch(up):
            out[v] = up
    return out


def parse_mageos(conn: sqlite3.Connection, path: Path) -> int:
    m = parse_mageos_meta(json.loads(path.read_text(encoding="utf-8")))
    conn.execute("INSERT INTO kv(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                 (MAGEOS_KV, json.dumps(m, sort_keys=True)))
    _fetched.clear()
    _fetched.update(m)
    return len(m)


def load_mageos(conn: sqlite3.Connection) -> None:
    """Reload the fetched map (another process may have fetched it); a broken value keeps the hand table only."""
    row = conn.execute("SELECT v FROM kv WHERE k = ?", (MAGEOS_KV,)).fetchone()
    try:
        m = json.loads(row[0]) if row else {}
    except ValueError:
        m = {}
    _fetched.clear()
    _fetched.update({k: v for k, v in (m.items() if isinstance(m, dict) else ())
                     if isinstance(k, str) and isinstance(v, str) and RE_MAGEOS_V.fullmatch(k)
                     and RE_MAGENTO_V.fullmatch(v)})


def mageos_map() -> dict[str, str]:
    """The hand table with the fetched map over it (the fetched one wins on a disagreement: it is upstream's)."""
    return {**MAGEOS_UPSTREAM, **_fetched}


def mageos_upstream(version: str | None) -> str | None:
    """'3.6.0' -> '2.4.9' (the Magento release it tracks); None for a version in neither map."""
    return mageos_map().get((version or "").strip().lstrip("vV"))


def magento_of(text: str | None) -> tuple[str | None, str] | None:
    """'magento/product-community-edition 2.4.7-p3' -> ('magento', '2.4.7-p3'); Mage-OS -> (None, version)."""
    if not text:
        return None
    pkg, _, version = text.strip().rpartition(" ")
    if not pkg:
        pkg, version = version, ""
    if pkg.startswith("magento/"):
        return "magento", version
    if pkg.startswith("mage-os/"):
        return None, version
    return None


def _branches(conn: sqlite3.Connection) -> dict[str, dict[str, sqlite3.Row]]:
    """Release branches of the products Sentinel can match (not the whole ~10k-row feed)."""
    wanted = sorted(set(OS_PRODUCTS.values()) | set(IMAGE_PRODUCTS.values()) | {"magento"})
    out: dict[str, dict[str, sqlite3.Row]] = {}
    for r in conn.execute(f"SELECT * FROM product_versions WHERE source = ? AND product IN"
                          f" ({', '.join('?' * len(wanted))})", (SOURCE, *wanted)):
        out.setdefault(r["product"], {})[r["branch"]] = r
    return out


STATUS_ORDER = {"eol": 0, "ending": 1, "unknown": 2, "supported": 3}


def items(conn: sqlite3.Connection, snap, today: dt.date | None = None) -> list[dict]:
    """One row per thing with a lifecycle on the server of `snap` (an insights.Snapshot)."""
    today = today or dt.date.today()
    known = _branches(conn)
    loaded = bool(known) or _has_rows(conn)
    load_mageos(conn)
    out: list[dict] = []

    def add(kind: str, item: str, where: str, project: str | None, product: str | None, version: str | None,
            note: str = "", match: str | None = None, label: str | None = None, *, tid: int | None = None,
            area: str | None = None) -> None:
        rel = None
        prod_label = item
        if product and version:
            branches = known.get(product) or {}
            b = branch_of(match or version, list(branches))
            rel = branches.get(b) if b else None
        if product and product in known:
            any_row = next(iter(known[product].values()))
            prod_label = any_row["product_label"] or item
        prod_label = label or prod_label
        if product and product not in known and not note:
            note = "no data for this product yet" if not loaded else "not on endoflife.date"
        if product and version and product in known and rel is None and not note:
            note = "version not matched to a release branch"
        out.append({"kind": kind, "item": prod_label, "where": where, "project": project, "version": version,
                    "branch": rel["branch"] if rel else None, "eol": rel["eol"] if rel else None,
                    "support_until": rel["support_until"] if rel else None,
                    "latest": rel["latest"] if rel else None, "status": status_of(rel, today),
                    "link": rel["link"] if rel else None, "note": note, "tid": tid, "area": area})

    project_of, key_of = {}, {}
    for a in snap.areas:
        for c in a["containers"]:
            if c.get("tid"):
                project_of.setdefault(c["tid"], a["name"])
                key_of.setdefault(c["tid"], a["key"])

    hosts = snap.targets_of("host")
    host_os = next((os_of(t["os"]) for t in hosts if os_of(t["os"])), None)
    if host_os is None:
        meta_os = snap.meta.get("os")
        pretty = meta_os.get("pretty_name") if isinstance(meta_os, dict) else meta_os
        host_os = os_of(pretty if isinstance(pretty, str) else None)
        if host_os is None and pretty:
            add("os", "Host OS", "host", None, None, None, note=f"{pretty}: no mapping")
    if host_os:
        add("os", host_os[0], "host", None, host_os[0], host_os[1])

    for t in sorted(snap.targets_of("image"), key=lambda t: t["name"]):
        project = t["project"] or project_of.get(t["id"])
        prod = image_of(t["name"])
        if prod and not official_image(t["name"]):
            add("app", prod[0], t["name"], project, None, prod[1], note="not an official image: tag not trusted", tid=t["id"], area=key_of.get(t["id"]))
        elif prod:
            add("app", prod[0], t["name"], project, prod[0], prod[1],
                note="" if prod[1] else "no version in the image tag", tid=t["id"], area=key_of.get(t["id"]))
        parsed = os_of(t["os"])
        if parsed:
            add("image-os", parsed[0], t["name"], project, parsed[0], parsed[1], tid=t["id"], area=key_of.get(t["id"]))
        elif t["os"]:
            add("image-os", t["os"], t["name"], project, None, None, note="OS or version not recognised", tid=t["id"], area=key_of.get(t["id"]))

    for a in snap.areas:
        m = magento_of(a.get("magento"))
        if m is None:
            continue
        product, version = m
        if product:   # security patch releases 2.4.7-p3 belong to the 2.4.7 branch
            add("app", product, a["name"], a["name"], product, version, match=re.sub(r"-p\d+$", "", version), area=a["key"])
            continue
        upstream = mageos_upstream(version)    # Mage-OS follows the support of the Magento line it is built on
        if upstream:
            line = re.sub(r"-p\d+$", "", upstream)
            add("app", "Mage-OS", a["name"], a["name"], "magento", version, match=line,
                label=f"Mage-OS {version} (Magento {line} line)", area=a["key"])
        else:
            add("app", "Mage-OS", a["name"], a["name"], None, version,
                note="Mage-OS version not mapped to a Magento line" if version else "no Mage-OS version", area=a["key"])

    out.sort(key=lambda r: (STATUS_ORDER[r["status"]], r["eol"] or "9999", r["item"].lower(), r["where"]))
    return out
