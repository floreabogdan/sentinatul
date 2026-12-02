"""Import one collector run (meta.json + Trivy JSON reports) into SQLite."""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
from pathlib import Path

from . import magentoadv, malpkg, stats
from .db import LOCAL_SERVER, now
from .fixplan import fix_candidates


def _cvss(v: dict) -> float | None:
    scores = [s.get(k) for s in (v.get("CVSS") or {}).values() for k in ("V40Score", "V3Score")]
    scores = [s for s in scores if isinstance(s, (int, float))]
    return max(scores) if scores else None


def parse_report(report: dict) -> tuple[list[dict], int, str | None, bool]:
    """Return (findings, package count, OS label, OS end-of-support) for one Trivy report."""
    findings, pkgs = [], 0
    for res in report.get("Results") or []:
        pkgs += len(res.get("Packages") or [])
        for v in res.get("Vulnerabilities") or []:
            findings.append({
                "vuln_id": v["VulnerabilityID"],
                "pkg": v.get("PkgName") or v.get("PkgID") or "?",
                "installed": v.get("InstalledVersion") or "",
                "fixed": ", ".join(fix_candidates(v.get("FixedVersion") or "")),   # ", " alone is no fix
                "status": v.get("Status"),
                "severity": (v.get("Severity") or "UNKNOWN").upper(),
                "cvss": _cvss(v),
                "title": (v.get("Title") or v.get("Description") or "")[:300],
                "url": v.get("PrimaryURL"),
                "description": (v.get("Description") or "")[:2000],
                "published": v.get("PublishedDate"),
                "path": (v.get("PkgPath") or None) if isinstance(v.get("PkgPath"), str) else None,
            })
    os_meta = (report.get("Metadata") or {}).get("OS") or {}
    os_label = " ".join(filter(None, [os_meta.get("Family"), os_meta.get("Name")])) or None
    return findings, pkgs, os_label, bool(os_meta.get("EOSL"))


def run_server(conn: sqlite3.Connection, run_dir: Path, meta: dict) -> tuple[int, str]:
    """(server id, runs.dir) of a run. A run in a server's dir (inbox/<slug>/) must name that server in
    meta.json; one without `server` is the local server's, whose runs sit in the inbox root."""
    slug = meta.get("server")
    parent = run_dir.parent.name
    if slug != parent and conn.execute("SELECT 1 FROM servers WHERE slug = ?", (parent,)).fetchone():
        raise ValueError(f"run in {run_dir.parent} is of server {slug!r} per its meta.json, expected {parent!r}")
    if slug is None:
        return LOCAL_SERVER, run_dir.name
    row = conn.execute("SELECT id, collector FROM servers WHERE slug = ?", (slug,)).fetchone()
    if row is None:
        raise ValueError(f"unknown server {slug!r} in {run_dir / 'meta.json'}")
    if row["id"] == LOCAL_SERVER:
        # staging-on-probe A7: once redwood-staging uses the probe, its runs come from the probe like a remote
        # server's (inbox/redwood-staging/<stamp>, made by `--rescan-remote`); the old collector's stay in the root
        probe = parent == slug and row["collector"] == "probe"
        return LOCAL_SERVER, f"{slug}/{run_dir.name}" if probe else run_dir.name
    if run_dir.parent.name != slug:
        raise ValueError(f"run of server {slug!r} found in {run_dir.parent}, expected .../{slug}/")
    return row["id"], f"{slug}/{run_dir.name}"


def import_run(conn: sqlite3.Connection, run_dir: Path, force: bool = False) -> dict:
    """Import a run directory. Idempotent unless force=True. Returns a short summary."""
    run_dir = run_dir.resolve()
    meta = json.loads((run_dir / "meta.json").read_text())
    server_id, dir_key = run_server(conn, run_dir, meta)
    if not force and conn.execute("SELECT 1 FROM runs WHERE dir = ?", (dir_key,)).fetchone():
        return {"skipped": True, "run": dir_key}
    try:     # all or nothing: a bad report must not leave half a run behind
        return _import(conn, run_dir, meta, server_id, dir_key)
    except BaseException:
        conn.rollback()
        raise


BRIDGE_DAYS = 3     # an images-only run younger than this owns the image targets of the local server


def images_only(meta: dict) -> bool:
    """A run of `sentinel-collect.py --local-images`: Docker images of this host only (libraries included),
    the bridge until the probe scans libraries inside images (1.6)."""
    return bool(meta.get("images_only"))


def bridge_alive(conn: sqlite3.Connection, now_: dt.datetime | None = None) -> bool:
    """The local server has an images-only run from the last BRIDGE_DAYS days."""
    last = conn.execute("SELECT MAX(collected_at) FROM runs WHERE server_id = ?"
                        " AND json_extract(meta, '$.images_only') = 1", (LOCAL_SERVER,)).fetchone()[0]
    try:
        t = dt.datetime.fromisoformat(str(last).replace("Z", "+00:00"))
    except ValueError:
        return False
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return (now_ or dt.datetime.now(dt.timezone.utc)) - t < dt.timedelta(days=BRIDGE_DAYS)


def owned_kinds(conn: sqlite3.Connection, meta: dict, server_id: int, dir_key: str) -> tuple[str, ...] | None:
    """The target kinds a run speaks for (None: all). Two sources feed redwood-staging once it uses the probe:
    the probe's run (host, kernel, lockfiles, images by OS packages) and, while the bridge lives, the local
    images-only run (images with their libraries). Each keeps to its kinds, so neither marks the other's
    targets gone nor resolves the other's findings."""
    if server_id != LOCAL_SERVER:
        return None
    if images_only(meta):
        return ("image",)
    if "/" in dir_key and bridge_alive(conn):           # a probe run while the local image scan still runs
        return ("host", "kernel", "lockfile")
    return None


def _import(conn: sqlite3.Connection, run_dir: Path, meta: dict, server_id: int, dir_key: str) -> dict:
    kinds = owned_kinds(conn, meta, server_id, dir_key)
    ts = now()
    conn.execute("DELETE FROM runs WHERE dir = ?", (dir_key,))
    run_id = conn.execute(
        "INSERT INTO runs(dir, hostname, collected_at, imported_at, meta, server_id) VALUES(?, ?, ?, ?, ?, ?)",
        (dir_key, meta.get("hostname"), meta.get("collected_at"), ts, json.dumps(meta), server_id)).lastrowid

    seen_targets, new_findings, total = set(), 0, 0
    # probe 1.6: an image can have two result files (OS packages, libraries from its SBOM) on one target;
    # the target row and the resolving of gone findings wait until every file of the target is read
    joined: dict[int, dict] = {}
    for scan in meta.get("scans", []):
        kind, name = scan["kind"], scan["name"]
        if kinds is not None and kind not in kinds:
            continue
        conn.execute(
            "INSERT INTO targets(server_id, kind, name, project) VALUES(?, ?, ?, ?)"
            " ON CONFLICT(server_id, kind, name) DO NOTHING",
            (server_id, kind, name, scan.get("project")))
        target_id = conn.execute("SELECT id FROM targets WHERE server_id = ? AND kind = ? AND name = ?",
                                 (server_id, kind, name)).fetchone()[0]
        seen_targets.add(target_id)
        j = joined.setdefault(target_id, {"errors": [], "ok": 0, "pkgs": 0, "os": None, "eosl": False,
                                          "project": None, "current": set(),
                                          "packages": set()})
        if not scan.get("ok"):
            j["errors"].append(scan.get("error") or "scan failed")
            continue

        report = json.loads((run_dir / scan["file"]).read_text())
        findings, pkgs, os_label, eosl = parse_report(report)
        j["packages"] |= malpkg.packages_of(report)
        j["ok"] += 1
        j["pkgs"] += pkgs
        j["os"] = j["os"] or os_label
        j["eosl"] = j["eosl"] or eosl
        j["project"] = j["project"] or scan.get("project")
        current = j["current"]
        conn.executemany("INSERT INTO vuln_text(vuln_id, description) VALUES(?, ?)"
                         " ON CONFLICT(vuln_id) DO UPDATE SET description = excluded.description",
                         list({f["vuln_id"]: f["description"] for f in findings if f["description"]}.items()))
        for f in findings:
            key = (f["vuln_id"], f["pkg"], f["installed"])
            if key in current:
                continue
            current.add(key)
            total += 1
            cur = conn.execute(
                "INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, status, severity, cvss, title,"
                " url, published, path, first_seen, last_seen)"
                " VALUES(:t, :vuln_id, :pkg, :installed, :fixed, :status, :severity, :cvss, :title, :url,"
                " :published, :path, :ts, :ts)"
                " ON CONFLICT(target_id, vuln_id, pkg, installed) DO UPDATE SET"
                " fixed = excluded.fixed, status = excluded.status, severity = excluded.severity,"
                " cvss = excluded.cvss, title = excluded.title, url = excluded.url,"
                " path = COALESCE(excluded.path, path), last_seen = excluded.last_seen, resolved_at = NULL"
                " RETURNING first_seen",
                {**f, "t": target_id, "ts": ts})
            if cur.fetchone()[0] == ts:
                new_findings += 1

    for target_id, j in joined.items():
        error = "; ".join(j["errors"]) or None
        if not j["ok"]:
            # keep the previous findings of a target whose scan failed this time
            conn.execute("UPDATE targets SET active = 1, last_run_id = ?, last_seen = ?, error = ? WHERE id = ?",
                         (run_id, ts, error, target_id))
            continue
        conn.execute(
            "UPDATE targets SET active = 1, last_run_id = ?, last_seen = ?, error = ?, pkg_count = ?,"
            " os = ?, eosl = ?, project = COALESCE(?, project) WHERE id = ?",
            (run_id, ts, error, j["pkgs"], j["os"], int(j["eosl"]), j["project"], target_id))
        # whatever this target had before and is gone now has been fixed; when one of its files failed
        # (e.g. the library scan of an image) nothing is resolved: the missing half may still be there
        if not j["errors"]:
            malpkg.store_packages(conn, target_id, j["packages"])      # what malpkg.rematch checks
            conn.execute("UPDATE findings SET resolved_at = ? WHERE target_id = ? AND resolved_at IS NULL"
                         " AND last_seen <> ? AND source IS NULL", (ts, target_id, ts))

    # targets of this server that are no longer present (removed container, deleted project) stop counting
    if seen_targets:
        marks = ",".join("?" * len(seen_targets))
        only = f" AND kind IN ({','.join('?' * len(kinds))})" if kinds is not None else ""
        conn.execute(f"UPDATE targets SET active = 0 WHERE server_id = ? AND id NOT IN ({marks}){only}",
                     (server_id, *seen_targets, *(kinds or ())))
    # Magento core advisories against the projects' versions of this run (opened / closed on version change)
    magentoadv.rematch(conn, server_id)
    malpkg.rematch(conn, server_id)         # known-malicious npm / Composer packages: critical findings
    stats.write_day(conn, server_id, run_id, ts[:10])     # the Fleet trend's row of this day
    conn.commit()
    return {"skipped": False, "run": dir_key, "targets": len(seen_targets),
            "findings": total, "new": new_findings}


def latest_run_dir(inbox: Path, slug: str | None = None) -> Path | None:
    """Newest run of one server: the local one in inbox/, a remote one in inbox/<slug>/."""
    base = inbox / slug if slug else inbox
    latest = base / "latest"
    if latest.exists():
        return latest.resolve()
    runs = sorted(p for p in base.glob("*T*Z") if (p / "meta.json").exists())
    return runs[-1] if runs else None


def latest_runs(conn: sqlite3.Connection, inbox: Path) -> list[Path]:
    """Newest run of the local server and of every enabled remote server that has one. A local server on the
    probe has two: its probe run (inbox/<slug>/) and the images-only run of the inbox root (the bridge)."""
    found = [latest_run_dir(inbox)]
    local = conn.execute("SELECT slug FROM servers WHERE id = ? AND collector = 'probe'", (LOCAL_SERVER,)).fetchone()
    if local is not None and (inbox / local["slug"]).is_dir():
        found.insert(0, latest_run_dir(inbox, local["slug"]))
    for s in conn.execute("SELECT slug FROM servers WHERE id <> ? AND enabled = 1 ORDER BY id", (LOCAL_SERVER,)):
        if (inbox / s["slug"]).is_dir():
            found.append(latest_run_dir(inbox, s["slug"]))
    return [p for p in found if p is not None]
