"""Known-malicious npm and Composer packages (OpenSSF malicious-packages, via OSV) against our lockfiles.

The OpenSSF malicious-packages project (github.com/ossf/malicious-packages, Apache-2.0) publishes reports of
malicious packages in OSV format with `MAL-` ids; OSV.dev ingests them, so its per-ecosystem exports carry them:
- Packagist: the `MAL-` entries of the Packagist all.zip that magentoadv.py downloads anyway (no second download);
- npm: npm/all.zip is ~220 MB, so it is downloaded weekly in full, and every day the list of what changed
  (npm/modified_id.csv, ~9 MB) names the new or updated `MAL-` reports, which are fetched one by one
  (npm/<id>.json, at most MAX_RECENT a day; the rest wait for the next day or the weekly file).

The packages each lockfile (or image) holds come from its Trivy report (target_packages, written by the
importer). A match is a CRITICAL finding with source 'malicious-package' and a critical event: whoever ran an
install with that package should treat the machine as compromised. Only public files are downloaded; package
names never leave. Never acts on its own.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
import zipfile
from pathlib import Path
from urllib.parse import unquote

from .db import kv_get, kv_set, now
from .feeds import Feed

SOURCE = "malicious-package"
ATTRIBUTION = "Malicious package reports: OpenSSF malicious-packages (Apache-2.0), via OSV.dev"
BASE = "https://osv-vulnerabilities.storage.googleapis.com"
NPM_ZIP = f"{BASE}/npm/all.zip"
NPM_RECENT = f"{BASE}/npm/modified_id.csv"
RECORD = BASE + "/{eco}/{id}.json"
ECOSYSTEMS = ("npm", "Packagist")
# Trivy result Type -> OSV ecosystem (lockfiles; the libraries found in images too)
ECO_OF = {"npm": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm", "node-pkg": "npm",
          "composer": "Packagist", "composer-vendor": "Packagist"}
# Trivy drops the npm scope of packages it reads from a CycloneDX file (the probe's image libraries): the package
# URL still has it. '@babel/compat-data' and the unscoped 'compat-data' are two different packages.
RE_NPM_PURL = re.compile(r"^pkg:npm/((?:%40|@)[^/@]+)/([^@?#]+)@")
# what npm publishes in place of a package it removed: empty, harmless, and matched by "every version"
PLACEHOLDER = "0.0.1-security"
MAX_RECENT = 3000
MAX_RECORD = 1 << 20
SINCE, PENDING = "malpkg_npm_since", "malpkg_npm_pending"
ADVICE = ("Any computer that installed this package should be considered compromised: rotate the secrets it could"
          " read from a different machine, remove the package and rebuild from a clean lockfile.")


def feeds() -> list[Feed]:
    return [Feed("osv-mal-npm", NPM_ZIP, "osv-npm-all.zip", parse_npm, has_npm, guard=True,
                 max_bytes=400 << 20, deadline=1800, min_age=dt.timedelta(days=6, hours=20)),
            Feed("osv-mal-npm-recent", NPM_RECENT, "osv-npm-modified_id.csv", parse_recent, has_npm)]


def has_npm(conn: sqlite3.Connection) -> bool:
    return conn.execute("SELECT 1 FROM mal_packages WHERE eco = 'npm' LIMIT 1").fetchone() is not None


# ---------- OSV entries ----------
def _ts(s: str | None) -> str:
    """OSV 'modified' as a comparable string (the fraction has 0-9 digits)."""
    s = (s or "").rstrip("Z")
    head, _, frac = s.partition(".")
    return f"{head}.{frac:0<9}" if head else ""


def ranges_of(affected: dict) -> list[list]:
    """[introduced, fixed|None, last_affected|None] ranges of one affected package; listed versions become
    [v, None, v]; nothing at all means every version."""
    out: list[list] = []
    for r in affected.get("ranges") or []:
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
    out += [[v, None, v] for v in affected.get("versions") or [] if isinstance(v, str)]
    return out or [["0", None, None]]


def rows_of(entry: dict) -> list[tuple]:
    """mal_packages rows (eco, name, id, ranges, summary, modified) of one OSV entry: MAL- reports only."""
    aid = entry.get("id") or ""
    if not aid.startswith("MAL-") or entry.get("withdrawn"):
        return []
    out = []
    for a in entry.get("affected") or []:
        p = a.get("package") or {}
        if p.get("ecosystem") in ECOSYSTEMS and p.get("name"):
            out.append((p["ecosystem"], p["name"], aid, json.dumps(ranges_of(a), separators=(",", ":")),
                        (entry.get("summary") or "")[:300], entry.get("modified")))
    return out


def affected(ranges: list[list], version: str) -> bool:
    from .magentoadv import hit
    if version.startswith(PLACEHOLDER):
        return False                    # npm's empty placeholder for a removed package
    if any(r[0] in (None, "", "0") and not r[1] and not r[2] for r in ranges):
        return True                     # every version: the whole package is malicious
    return any(version == r[0] and r[0] == r[2] for r in ranges) or hit(ranges, version)[0]


def _put(conn: sqlite3.Connection, rows: list[tuple]) -> None:
    conn.executemany("INSERT OR REPLACE INTO mal_packages(eco, name, id, ranges, summary, modified)"
                     " VALUES(?, ?, ?, ?, ?, ?)", rows)


def replace(conn: sqlite3.Connection, eco: str, rows: list[tuple]) -> int:
    conn.execute("DELETE FROM mal_packages WHERE eco = ?", (eco,))
    _put(conn, rows)
    return len(rows)


def parse_npm(conn: sqlite3.Connection, path: Path) -> int:
    """The weekly npm all.zip -> every npm MAL- row (replaced as a whole, inside the feed's transaction)."""
    rows, newest = [], ""
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if not name.startswith("MAL-") or not name.endswith(".json"):
                continue
            entry = json.loads(z.read(name))
            rows += rows_of(entry)
            newest = max(newest, _ts(entry.get("modified")))
    replace(conn, "npm", rows)
    kv_set(conn, SINCE, newest)
    kv_set(conn, PENDING, "[]")
    return len(rows)


def parse_recent(conn: sqlite3.Connection, path: Path) -> int:
    """npm/modified_id.csv ('<modified>,<id>' lines) -> the MAL- ids changed since the full file that are not
    stored at that version yet (kv PENDING; fetch_pending downloads them). Returns how many are pending."""
    since = kv_get(conn, SINCE)
    if not since:
        return 0                        # the weekly file comes first
    have = {r[0]: _ts(r[1]) for r in conn.execute("SELECT id, MAX(modified) FROM mal_packages WHERE eco = 'npm'"
                                                    " GROUP BY id")}
    pending = []
    for line in path.read_text(errors="replace").splitlines():
        mod, _, aid = line.strip().partition(",")
        t = _ts(mod)
        if aid.startswith("MAL-") and t > since and have.get(aid, "") < t:
            pending.append(aid)
    kv_set(conn, PENDING, json.dumps(pending[:MAX_RECENT]))
    return len(pending)


def fetch_pending(conn: sqlite3.Connection, client) -> dict:
    """Download the pending npm MAL- reports one by one; stops at the first failure (the rest stay pending)."""
    ids = json.loads(kv_get(conn, PENDING) or "[]")
    done = 0
    for aid in ids:
        r = client.get(RECORD.format(eco="npm", id=aid))
        if r.status_code not in (200, 404) or len(r.content) > MAX_RECORD:
            break
        conn.execute("DELETE FROM mal_packages WHERE id = ? AND eco = 'npm'", (aid,))
        if r.status_code == 200:
            _put(conn, [x for x in rows_of(r.json()) if x[0] == "npm"])
        done += 1
    kv_set(conn, PENDING, json.dumps(ids[done:]))
    conn.commit()
    return {"fetched": done, "pending": len(ids) - done}


# ---------- what our lockfiles hold ----------
def _name(eco: str, p: dict) -> str:
    name = str(p["Name"])
    if eco == "npm" and not name.startswith("@"):
        m = RE_NPM_PURL.match(str((p.get("Identifier") or {}).get("PURL") or ""))
        if m and unquote(m.group(2)) == name:
            return f"{unquote(m.group(1))}/{name}"
    return name


def packages_of(report: dict) -> set[tuple[str, str, str]]:
    """(ecosystem, name, version) of the npm / Composer packages in one Trivy report."""
    out = set()
    for res in report.get("Results") or []:
        eco = ECO_OF.get(res.get("Type") or "")
        if not eco:
            continue
        for p in res.get("Packages") or []:
            if isinstance(p, dict) and p.get("Name") and p.get("Version"):
                out.add((eco, _name(eco, p), str(p["Version"])))
    return out


def store_packages(conn: sqlite3.Connection, target_id: int, pkgs: set[tuple[str, str, str]]) -> None:
    conn.execute("DELETE FROM target_packages WHERE target_id = ?", (target_id,))
    conn.executemany("INSERT OR IGNORE INTO target_packages(target_id, eco, name, version) VALUES(?, ?, ?, ?)",
                     [(target_id, *p) for p in sorted(pkgs)])


# ---------- findings ----------
def rematch(conn: sqlite3.Connection, server_id: int | None = None) -> dict:
    """Open a CRITICAL finding (and a critical event the first time) for every stored package that a MAL-
    report covers; resolve the ones no longer there. Does not commit."""
    from . import escalate, hostaudit
    if not conn.execute("SELECT 1 FROM mal_packages LIMIT 1").fetchone():
        return {"skipped": "no malicious package list loaded"}
    where, args = ("AND t.server_id = ?", (server_id,)) if server_id is not None else ("", ())
    rows = conn.execute(
        "SELECT p.target_id, t.server_id, t.name AS target, p.eco, p.name, p.version, m.id, m.ranges, m.summary"
        " FROM target_packages p JOIN targets t ON t.id = p.target_id"
        f" JOIN mal_packages m ON m.eco = p.eco AND m.name = p.name WHERE t.active = 1 {where}", args).fetchall()
    ts, keep, new = now(), set(), []
    for r in rows:
        key = (r["target_id"], r["id"], r["name"], r["version"])
        if key in keep or not affected(json.loads(r["ranges"]), r["version"]):
            continue
        keep.add(key)
        title = f"Malicious package: {r['summary'] or r['name']}"
        conn.execute("INSERT INTO vuln_text(vuln_id, description) VALUES(?, ?) ON CONFLICT(vuln_id) DO NOTHING",
                     (r["id"], f"{r['summary'] or r['name']}. {ADVICE} ({ATTRIBUTION})"))
        was = conn.execute("SELECT 1 FROM findings WHERE target_id = ? AND vuln_id = ? AND pkg = ? AND installed = ?"
                           " AND resolved_at IS NULL", key).fetchone()
        conn.execute(
            "INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, status, severity, cvss, title, url,"
            " source, first_seen, last_seen) VALUES(?, ?, ?, ?, '', 'malicious package', 'CRITICAL', 10.0, ?, ?, ?, ?, ?)"
            " ON CONFLICT(target_id, vuln_id, pkg, installed) DO UPDATE SET status = excluded.status,"
            " severity = excluded.severity, cvss = excluded.cvss, title = excluded.title, url = excluded.url,"
            " source = excluded.source, last_seen = excluded.last_seen, resolved_at = NULL",
            (r["target_id"], r["id"], r["name"], r["version"], title[:300], f"https://osv.dev/vulnerability/{r['id']}",
             SOURCE, ts, ts))
        if not was:
            new.append(r)           # new, or back after it was resolved
    gone = [x for x in conn.execute(
        "SELECT f.id, f.target_id, f.vuln_id, f.pkg, f.installed FROM findings f JOIN targets t ON t.id = f.target_id"
        f" WHERE f.source = ? AND f.resolved_at IS NULL {where}", (SOURCE, *args))
        if (x["target_id"], x["vuln_id"], x["pkg"], x["installed"]) not in keep]
    conn.executemany("UPDATE findings SET resolved_at = ? WHERE id = ?", [(ts, x["id"]) for x in gone])
    names = {s["id"]: s["name"] or s["slug"] for s in conn.execute("SELECT id, name, slug FROM servers")}
    cache: dict = {}
    for r in new:
        sid = r["server_id"]
        hostaudit.add_event(
            conn, "intel", "malicious_package", "critical",
            f"Malicious package {r['name']} {r['version']} in {r['target']} on {names.get(sid, sid)}",
            f"{r['summary'] or r['id']}. {ADVICE}", f"/vuln/{r['id']}", ts,
            escalate._scope(conn, sid, r["id"], cache), sid)       # the projects that hold it
    return {"findings": len(keep), "new": len(new), "resolved": len(gone)}
