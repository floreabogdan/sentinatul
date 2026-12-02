"""Magento core security advisories (GitHub Advisory Database via OSV.dev) matched to each project's version.

GHSA files Magento core advisories under `magento/community-edition` (and the project-/product- variants), while a
shop's composer.lock holds `magento/product-community-edition` or `mage-os/product-community-edition` plus the
framework and module packages: Trivy matches packages by name, so it never reports them. Sentinel already knows
each project's Magento / Mage-OS version (runs.meta projects[].magento, read by the collector from composer.lock);
this module evaluates the advisory ranges against it and writes ordinary findings (source 'magento-advisory') on
the project's composer.lock target, so Vulnerabilities, the fix plan, Today, priorities, KEV/EPSS (by CVE alias)
and accepted risks all apply unchanged.

Mage-OS: a release is checked as the Magento release it is built on (eol.mageos_map: repo.mage-os.org's metadata,
fetched weekly, over the hand table eol.MAGEOS_UPSTREAM). A release missing from
that list is checked like the nearest lower listed one and its findings say "probable" with the reason.

Extension advisories that OSV has (algolia, fastly, klaviyo, cart2quote, ...) are filed under the composer name a
lockfile holds, so Trivy already matches them; nothing is added for them here.

Only the public feed is downloaded (by Sentinel, never by the probe); no client data leaves.
"""
from __future__ import annotations

import json
import math
import re
import sqlite3
import zipfile
from pathlib import Path

from .db import now
from .eol import load_mageos, magento_of, mageos_map, mageos_upstream
from .feeds import Feed
from .fixplan import version_key

URL = "https://osv-vulnerabilities.storage.googleapis.com/Packagist/all.zip"
FEED = "osv-magento"
SOURCE = "magento-advisory"
ATTRIBUTION = "Advisory data: GitHub Advisory Database (CC-BY 4.0), via OSV.dev"
# the composer names GHSA uses for the Magento 2 core (magento/core, magento1ce/ee are Magento 1)
CORE_PACKAGES = frozenset({"magento/community-edition", "magento/project-community-edition",
                           "magento/product-community-edition", "magento/magento2-base", "magento/framework"})
SEVERITY = {"LOW": "LOW", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "HIGH": "HIGH", "CRITICAL": "CRITICAL"}


# ---------- feed ----------
def feeds() -> list[Feed]:
    return [Feed(FEED, URL, "osv-packagist-all.zip", parse, has_rows)]


def has_rows(conn: sqlite3.Connection) -> bool:
    return conn.execute("SELECT 1 FROM magento_advisories LIMIT 1").fetchone() is not None


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3(vector: str | None) -> float | None:
    """Base score of a CVSS v3.x vector ('CVSS:3.1/AV:N/AC:L/...'); None when it is not one."""
    if not vector or not vector.startswith("CVSS:3"):
        return None
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    try:
        changed = m["S"] == "C"
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
        ac = {"L": .77, "H": .44}[m["AC"]]
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        ui = {"N": .85, "R": .62}[m["UI"]]
        c, i, a = ({"H": .56, "L": .22, "N": 0.0}[m[k]] for k in ("C", "I", "A"))
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    expl = 8.22 * av * ac * pr * ui
    return _roundup(min(1.08 * (impact + expl), 10) if changed else min(impact + expl, 10))


def ranges_of(entry: dict) -> list[list]:
    """The affected ranges of the Magento core packages as [introduced, fixed|None, last_affected|None];
    an explicit version listed without a range becomes [v, None, v]."""
    out: list[list] = []
    for a in entry.get("affected") or []:
        if (a.get("package") or {}).get("name") not in CORE_PACKAGES:
            continue
        got = False
        for r in a.get("ranges") or []:
            if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            cur = None
            for ev in r.get("events") or []:
                if "introduced" in ev:
                    if cur:
                        out.append(cur)
                    cur = [ev["introduced"], None, None]
                elif cur and "fixed" in ev:
                    cur[1] = ev["fixed"]
                elif cur and "last_affected" in ev:
                    cur[2] = ev["last_affected"]
            if cur:
                out.append(cur)
                got = True
        if not got:
            out += [[v, None, v] for v in a.get("versions") or []]
    uniq: list[list] = []
    for r in out:
        if r not in uniq:
            uniq.append(r)
    return uniq


def row_of(entry: dict) -> tuple | None:
    """One magento_advisories row, or None for an entry without Magento core ranges or a withdrawn one."""
    if entry.get("withdrawn"):
        return None
    ranges = ranges_of(entry)
    if not ranges:
        return None
    aid = entry["id"]
    aliases = [a for a in entry.get("aliases") or [] if isinstance(a, str)]
    cve = next((a for a in aliases if a.startswith("CVE-")), None)
    vectors = {s.get("type"): s.get("score") for s in entry.get("severity") or []}
    sev = SEVERITY.get(str((entry.get("database_specific") or {}).get("severity") or "").upper(), "UNKNOWN")
    refs = [r["url"] for r in entry.get("references") or [] if isinstance(r, dict) and r.get("url")]
    refs = [u for u in refs if "adobe.com" in u][:2] + [u for u in refs if "adobe.com" not in u][:3]
    url = f"https://github.com/advisories/{aid}" if aid.startswith("GHSA-") else f"https://osv.dev/vulnerability/{aid}"
    return (aid, cve, json.dumps(aliases), sev, cvss3(vectors.get("CVSS_V3")),
            (entry.get("summary") or entry.get("details") or "")[:300], entry.get("published"),
            entry.get("modified"), url, json.dumps(refs), json.dumps(ranges, separators=(",", ":")))


def parse(conn: sqlite3.Connection, path: Path) -> int:
    """OSV's Packagist all.zip -> magento_advisories (replaced as a whole, inside the feed's transaction), and
    its MAL- reports (malicious Composer packages, malpkg.py) from the same file."""
    from . import malpkg
    rows, mal = [], []
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            raw = z.read(name)
            if name.startswith("MAL-"):
                mal += malpkg.rows_of(json.loads(raw))
                continue
            if b'"magento/' not in raw:      # most of the 7k entries: skip without parsing them
                continue
            row = row_of(json.loads(raw))
            if row:
                rows.append(row)
    if not rows:
        raise ValueError("no Magento advisories in the file")      # keep the previous rows
    malpkg.replace(conn, "Packagist", mal)
    conn.execute("DELETE FROM magento_advisories")
    conn.executemany("INSERT OR REPLACE INTO magento_advisories(id, cve, aliases, severity, cvss, summary, published,"
                     " modified, url, refs, ranges) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    return len(rows)


# ---------- version ranges ----------
def _key(v: str | None):
    return version_key(v) if v else None


def hit(ranges: list[list], version: str) -> tuple[bool, str]:
    """(affected, fixed version) of a Magento version against an advisory's ranges. Composer-style compare
    (2.4.6-p3 < 2.4.6-p10 < 2.4.7, 2.4.7-beta1 < 2.4.7). The fix is the 'fixed' of a matching range (the same
    release line) when one has it, else ''."""
    return _hit(ranges, version)[:2]


def exact_only(ranges: list[list], version: str) -> bool:
    """True when only a bare 'this exact version' entry (no range) lists the version as affected: GHSA has such
    entries for releases that did not exist yet when the advisory was written (SessionReaper lists '2.4.9'
    while Adobe's bulletin says 2.4.9-alpha2 and earlier), so the match is reported as probable."""
    return _hit(ranges, version)[2]


def _hit(ranges: list[list], version: str) -> tuple[bool, str, bool]:
    k = version_key(version)
    if k is None:
        return False, "", False
    found, fix, ranged = False, "", False
    for intro, fixed, last in ranges:
        lo, hi, top = _key(intro), _key(fixed), _key(last)
        if intro not in (None, "", "0") and (lo is None or k < lo):
            continue
        if fixed and (hi is None or k >= hi):
            continue
        if last and (top is None or k > top):
            continue
        found = True
        ranged = ranged or not (fixed is None and last and intro == last)
        if fixed and (not fix or version_key(fixed) < version_key(fix)):
            fix = fixed
    return found, fix, found and not ranged


def line_of(version: str | None) -> str:
    return re.sub(r"-p\d+$", "", version or "")


def next_fix(ranges: list[list], version: str, top: str | None) -> str:
    """The first patch release of the version's line above it that the advisory does not list (GHSA Magento
    entries mostly say 'last affected 2.4.6-p12', not 'fixed in'), never past `top` (the newest release of
    the line that is known to exist); '' when there is none."""
    m = re.fullmatch(r"(\d+\.\d+\.\d+)(?:-p(\d+))?", version or "")
    if not m or not top or line_of(top) != m.group(1):
        return ""
    for i in range(int(m.group(2) or 0) + 1, _pnum(top) + 1):
        cand = f"{m.group(1)}-p{i}"
        if not hit(ranges, cand)[0]:
            return cand
    return ""


def line_tops(conn: sqlite3.Connection, advs: list[dict]) -> dict[str, str]:
    """Release line -> newest release known to exist: endoflife.date's latest of the branch, raised to the
    highest version any advisory names (fixed / last affected / listed) in that line."""
    tops: dict[str, str] = {}

    def see(v):
        if v and re.fullmatch(r"\d+\.\d+\.\d+(?:-p\d+)?", v):
            cur = tops.get(line_of(v))
            if cur is None or version_key(v) > version_key(cur):
                tops[line_of(v)] = v
    for r in conn.execute("SELECT latest FROM product_versions WHERE product = 'magento'"):
        see(r["latest"])
    for adv in advs:
        for r in adv["ranges"]:
            see(r[1])
            see(r[2])
    return tops


def mageos_base(version: str) -> tuple[str, str] | None:
    """(Magento version, status) a Mage-OS release is checked as: exact from eol.mageos_map(), else the
    nearest lower listed release marked 'probable: ...'; None when no listed release is lower."""
    v = (version or "").strip().lstrip("vV")
    up = mageos_upstream(v)
    if up:
        return up, f"Mage-OS {v} is built on Magento {up}"
    k = version_key(v)
    table = mageos_map()
    lower = [r for r in table if k is not None and version_key(r) <= k]
    if not lower:
        return None
    near = max(lower, key=version_key)
    up = table[near]
    return up, f"probable: Mage-OS {v} is not in Sentinel's release list; checked as Magento {up} like Mage-OS {near}"


def mageos_fix(ranges: list[list], version: str) -> str:
    """The first listed Mage-OS release above `version` whose Magento base is not affected; '' when none."""
    k = version_key(version)
    table = mageos_map()
    for r in sorted(table, key=version_key):
        if k is not None and version_key(r) > k and not hit(ranges, table[r])[0]:
            return r
    return ""


def checked_as(magento: str | None) -> dict:
    """What a project's version is checked as: {'pkg', 'installed', 'base' (Magento version or None),
    'mageos' (bool), 'status'}; None-ish fields when the version is unknown."""
    m = magento_of(magento)
    if m is None or not m[1]:
        return {"pkg": None, "installed": None, "base": None, "mageos": False, "status": "version unknown"}
    pkg = magento.strip().rpartition(" ")[0] or None
    product, version = m
    if product:
        status = "checked as Magento Open Source (Adobe Commerce has the same core)" \
            if "enterprise" in (pkg or "") else "affected"
        return {"pkg": pkg, "installed": version, "base": version, "mageos": False, "status": status}
    base = mageos_base(version)
    return {"pkg": pkg, "installed": version, "base": base[0] if base else None, "mageos": True,
            "status": base[1] if base else f"Mage-OS {version} is not mapped to a Magento release"}


def advisories(conn: sqlite3.Connection) -> list[dict]:
    return [{**dict(r), "ranges": json.loads(r["ranges"])} for r in conn.execute("SELECT * FROM magento_advisories")]


def matches(advs: list[dict], magento: str | None, tops: dict[str, str] | None = None) -> list[dict]:
    """The advisories that hit a project's version (a runs.meta projects[].magento text), as finding dicts.
    `tops` (line_tops) bounds the suggested patch release to ones known to exist. The status says what the
    version was checked as and 'probable: ...' when the match is not certain."""
    c = checked_as(magento)
    if not c["base"]:
        return []
    out = []
    for adv in advs:
        affected, fix, exact = _hit(adv["ranges"], c["base"])
        if not affected:
            continue
        if c["mageos"]:
            fix = mageos_fix(adv["ranges"], c["installed"])
        elif not fix:
            fix = next_fix(adv["ranges"], c["base"], (tops or {}).get(line_of(c["base"])))
        notes = [adv["id"]] + ([c["status"]] if c["status"] != "affected" else [])
        if exact:
            notes.append(f"probable: the advisory lists Magento {c['base']} only as a single version, without a"
                         " range (check Adobe's bulletin)")
        out.append({"vuln_id": adv["cve"] or adv["id"], "pkg": c["pkg"], "installed": c["installed"], "fixed": fix,
                    "status": "; ".join(notes), "severity": adv["severity"] or "UNKNOWN", "cvss": adv["cvss"],
                    "title": adv["summary"] or adv["id"], "url": adv["url"], "published": adv["published"],
                    "advisory": adv["id"]})
    return out


# ---------- findings ----------
def _lockfiles(conn: sqlite3.Connection, server_id: int) -> list[tuple[str, int]]:
    """(magento text, composer.lock target id) per Magento project of the server's newest run: the projects
    and their lockfiles exactly as the project pages group them (insights), the shortest composer.lock path
    when a project has several."""
    from .insights import Snapshot      # late: insights is heavy and not needed by the feed parser
    out = []
    for a in Snapshot(conn, server_id).areas:
        locks = sorted((l for l in a["lockfiles"] if l["name"].lower().endswith("composer.lock")),
                       key=lambda l: (len(l["name"]), l["name"]))
        if a.get("magento") and locks:
            out.append((a["magento"], locks[0]["tid"]))
    return out


def rematch(conn: sqlite3.Connection, server_id: int | None = None) -> dict:
    """Write the Magento advisory findings of one server (None: every server) from its newest run and the
    advisories in the DB. Per composer.lock target: what matches now is opened (or kept), its other open
    advisory findings are resolved (the version changed). A project whose version is unknown this time keeps
    its findings, like a failed scan. Does not commit."""
    advs = advisories(conn)
    if not advs:
        return {"skipped": "no advisories loaded"}
    load_mageos(conn)
    sids = [server_id] if server_id is not None else \
        [r[0] for r in conn.execute("SELECT DISTINCT server_id FROM runs ORDER BY server_id")]
    ts, opened, total, tops = now(), 0, 0, line_tops(conn, advs)
    for sid in sids:
        for magento, tid in _lockfiles(conn, sid):
            if not checked_as(magento)["base"]:
                continue        # version unknown this time: keep what it had, like a failed scan
            keep = set()
            for f in matches(advs, magento, tops):
                if (f["vuln_id"], f["pkg"], f["installed"]) in keep:
                    continue
                keep.add((f["vuln_id"], f["pkg"], f["installed"]))
                total += 1
                first = conn.execute(
                    "INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, status, severity, cvss, title,"
                    " url, published, source, first_seen, last_seen)"
                    " VALUES(:t, :vuln_id, :pkg, :installed, :fixed, :status, :severity, :cvss, :title, :url,"
                    " :published, :source, :ts, :ts)"
                    " ON CONFLICT(target_id, vuln_id, pkg, installed) DO UPDATE SET"
                    " fixed = excluded.fixed, status = excluded.status, severity = excluded.severity,"
                    " cvss = excluded.cvss, title = excluded.title, url = excluded.url, source = excluded.source,"
                    " last_seen = excluded.last_seen, resolved_at = NULL RETURNING first_seen",
                    {**f, "t": tid, "ts": ts, "source": SOURCE}).fetchone()[0]
                opened += first == ts
            gone = [r for r in conn.execute("SELECT id, vuln_id, pkg, installed FROM findings WHERE target_id = ?"
                                            " AND source = ? AND resolved_at IS NULL", (tid, SOURCE))
                    if (r["vuln_id"], r["pkg"], r["installed"]) not in keep]
            conn.executemany("UPDATE findings SET resolved_at = ? WHERE id = ?", [(ts, r["id"]) for r in gone])
    return {"findings": total, "new": opened}


def latest_in_branch(conn: sqlite3.Connection, version: str | None) -> str | None:
    """The newest known release of a Magento version's line (2.4.6-p3 -> 2.4.6-p8), see line_tops."""
    return line_tops(conn, advisories(conn)).get(line_of(version)) if version else None


def _pnum(v: str) -> int:
    m = re.search(r"-p(\d+)$", v or "")
    return int(m.group(1)) if m else 0


def behind_of(conn: sqlite3.Connection, c: dict) -> str:
    """'2.4.6-p3 → 2.4.6-p13 available (10 patch releases behind)' / 'Mage-OS 1.0.1 → 4.0.0 available' for a
    checked_as() dict; '' when it is the newest known release of its line or unknown."""
    if c["mageos"] and c["installed"]:
        load_mageos(conn)
        newest = max(mageos_map(), key=version_key)
        k = version_key(c["installed"])
        return f"Mage-OS {c['installed']} → {newest} available" if k is not None and version_key(newest) > k else ""
    if not c["base"]:
        return ""
    latest = latest_in_branch(conn, c["base"])
    if not latest or version_key(latest) <= version_key(c["base"]):
        return ""
    n = _pnum(latest) - _pnum(c["base"])
    return f"{c['base']} → {latest} available" + (f" ({n} patch release{'s' if n != 1 else ''} behind)" if n > 0 else "")


def vuln_info(conn: sqlite3.Connection, vuln_id: str, rows) -> dict | None:
    """The vuln page's Magento advisory box: None unless one of the (already scoped) rows comes from it."""
    mine = [r for r in rows if r["source"] == SOURCE]
    if not mine:
        return None
    adv = conn.execute("SELECT * FROM magento_advisories WHERE cve = ? OR id = ? ORDER BY id LIMIT 1",
                       (vuln_id, vuln_id)).fetchone()
    seen, behind = set(), []
    for r in mine:
        text = f"{r['pkg']} {r['installed']}"
        if text not in seen:
            seen.add(text)
            b = behind_of(conn, checked_as(text))
            if b:
                behind.append(b)
    return {"id": adv["id"] if adv else None, "url": adv["url"] if adv else None,
            "refs": json.loads(adv["refs"] or "[]") if adv else [], "behind": behind, "attribution": ATTRIBUTION}


def coverage(conn: sqlite3.Connection, area: dict) -> dict | None:
    """The project page's note: None for a project that is not Magento / Mage-OS. Else {'checked': bool, 'text',
    'loaded' (feed rows exist), 'open' (open advisory findings on its targets), 'behind' ('2.4.6-p3 → 2.4.6-p8
    available' or ''), 'probable' (bool)}."""
    if not area.get("magento"):
        return None
    load_mageos(conn)
    c = checked_as(area["magento"])
    loaded = has_rows(conn)
    label = ("Mage-OS " if c["mageos"] else "Magento ") + (c["installed"] or "")
    if not c["base"]:
        text = "Magento advisories: version unknown" if not c["installed"] else \
            f"Magento advisories: {label} is not mapped to a Magento release"
    elif c["mageos"]:
        text = f"Magento advisories checked against Magento {c['base']} ({label})"
    else:
        text = f"Magento advisories checked against {c['base']}"
    behind = behind_of(conn, c)
    tids = area.get("tids") or []
    n_open = conn.execute(f"SELECT COUNT(DISTINCT vuln_id) FROM v_findings WHERE source = ? AND target_id IN"
                          f" ({','.join('?' * len(tids)) or 'NULL'})", (SOURCE, *tids)).fetchone()[0]
    return {"checked": bool(c["base"]) and loaded, "text": text, "loaded": loaded, "open": n_open, "behind": behind,
            "probable": c["status"].startswith("probable"), "status": c["status"]}
