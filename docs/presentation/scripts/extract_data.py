"""Headline numbers for the slides, from the copy of the live database → build/data.json.

    .venv/bin/python docs/presentation/scripts/extract_data.py [db] [repo]

Defaults: db = .superpowers/live-data/sentinel.db, repo = the checkout; `now` = the moment of the copy, read from
the data (the newest import or CrowdSec alert): the file's mtime moves whenever the local app writes to the copy. The vulnerability numbers come from sentinel.insights.snapshot, the
same object the Overview, Fleet and the mails read (accepted risks excluded, each CVE counted once per server at
its best priority), so the slides match the screenshots.

Keys (source):
  snapshot_date        `now` as "27 noiembrie 2026"
  servers_total        servers WHERE enabled = 1
  vulns_open_fleet     distinct open CVEs over all servers (each CVE once)
  p1_open_fleet        distinct CVEs that are P1 on at least one server (= Fleet / Urgent everywhere,
                       fleet.distinct_totals: a CVE on two servers counts once)
  p2_open_fleet        same, P2
  kev_open_fleet       distinct open CVEs on the CISA KEV list
  projects_fleet       sum over servers of len(snapshot.areas)   (Projects pages added up)
  packages_fleet       SUM(targets.pkg_count) over active targets of enabled servers (what Trivy inventoried)
  rs_name              servers.name of the star server (slug redwood-staging)
  rs_vulns_open        star server: snapshot.total.total
  rs_p1_open           star server: snapshot.total.counts[1]   (Overview "P1")
  rs_p2_open           star server: snapshot.total.counts[2]
  rs_kev_open          star server: len(snapshot.kev)
  rs_projects          star server: len(snapshot.areas)         (the Projects page, one card per area)
  rs_containers        star server: containers in the newest run's meta
  rs_images            star server: active targets of kind 'image'
  rs_ssh_keys          star server: ssh_keys still present (removed_at IS NULL)
  rs_attack_ips_24h    star server: distinct IPs in cs_alerts in the 24 h before `now` (threats.stats() counts
                       the same thing over days, relative to the wall clock, hence the SQL here)
  fleet_attack_ips_24h every server: same
  rs_attack_ips_all    star server: distinct IPs in cs_alerts since the first alert (collection is younger than 7 days)
  rs_alerts_all        star server: rows in cs_alerts
  fleet_attack_ips_all every server: distinct IPs in cs_alerts
  fleet_alerts_all     every server: rows in cs_alerts
  project_days         days from the first commit to `now`, both counted
  project_commits      git rev-list --count HEAD
  python_lines         lines in sentinel/*.py
  tests_count          pytest --collect-only -q (the "N tests collected" line)
"""
from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRESENTATION = HERE.parent
REPO = PRESENTATION.parent.parent
sys.path.insert(0, str(REPO))

from sentinel import db as sdb, insights  # noqa: E402

STAR_SLUG = "redwood-staging"
MONTHS = ["ianuarie", "februarie", "martie", "aprilie", "mai", "iunie", "iulie", "august", "septembrie",
          "octombrie", "noiembrie", "decembrie"]


def romanian_date(d: dt.date) -> str:
    return f"{d.day} {MONTHS[d.month - 1]} {d.year}"


def repo_stats(repo: Path, now: dt.datetime) -> dict:
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True,  # noqa: E731
                                    check=True).stdout.strip()
    first = dt.date.fromisoformat(git("log", "--reverse", "--format=%cs").splitlines()[0])
    lines = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in (repo / "sentinel").glob("*.py"))
    return {"project_days": (now.date() - first).days + 1, "project_commits": int(git("rev-list", "--count", "HEAD")),
            "python_lines": lines}


def count_tests(repo: Path) -> int:
    out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
                         cwd=repo, capture_output=True, text=True).stdout
    m = re.search(r"(\d+) tests? collected", out)
    if not m:
        raise RuntimeError("pytest --collect-only printed no 'N tests collected' line")
    return int(m.group(1))


def snapshot_time(db: Path) -> dt.datetime:
    conn = sdb.connect(db)
    last = conn.execute("SELECT MAX(t) FROM (SELECT MAX(imported_at) t FROM runs"
                        " UNION ALL SELECT MAX(created_at) FROM cs_alerts)").fetchone()[0]
    conn.close()
    t = dt.datetime.fromisoformat(last.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def extract(db: Path, repo: Path, now: dt.datetime) -> dict[str, int | str]:
    conn = sdb.connect(db)
    since = (now - dt.timedelta(hours=24)).astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    servers = conn.execute("SELECT id, slug, name FROM servers WHERE enabled = 1 ORDER BY id").fetchall()
    fleet = {1: set(), 2: set(), 3: set(), 4: set()}
    kev: set = set()
    areas = 0
    star = None
    for s in servers:
        snap = insights.snapshot(conn, s["id"])
        for v, p in snap.total.vulns.items():      # same walk as fleet.distinct_totals
            fleet[p].add(v)
        kev |= set(snap.kev) & set(snap.total.vulns)
        areas += len(snap.areas)
        if s["slug"] == STAR_SLUG:
            star = (s, snap)
    if star is None:
        raise RuntimeError(f"no enabled server with slug {STAR_SLUG!r} in {db}")
    s, snap = star
    sid = s["id"]
    ips = lambda where, *a: conn.execute(  # noqa: E731
        f"SELECT COUNT(DISTINCT ip) FROM cs_alerts WHERE created_at >= ?{where}", (since, *a)).fetchone()[0]
    out: dict[str, int | str] = {
        "snapshot_date": romanian_date(now.date()),
        "servers_total": len(servers),
        "vulns_open_fleet": len(set().union(*fleet.values())),
        "p1_open_fleet": len(fleet[1]), "p2_open_fleet": len(fleet[2]), "kev_open_fleet": len(kev),
        "projects_fleet": areas,
        "packages_fleet": conn.execute("SELECT COALESCE(SUM(t.pkg_count), 0) FROM targets t JOIN servers s"
                                       " ON s.id = t.server_id WHERE t.active = 1 AND s.enabled = 1").fetchone()[0],
        "rs_name": s["name"],
        "rs_vulns_open": snap.total.total, "rs_p1_open": snap.total.counts[1], "rs_p2_open": snap.total.counts[2],
        "rs_kev_open": len(snap.kev),
        "rs_projects": len(snap.areas),
        "rs_containers": len(snap.meta.get("containers") or []),
        "rs_images": len(snap.targets_of("image")),
        "rs_ssh_keys": conn.execute("SELECT COUNT(*) FROM ssh_keys WHERE server_id = ? AND removed_at IS NULL",
                                    (sid,)).fetchone()[0],
        "rs_attack_ips_24h": ips(" AND server_id = ?", sid),
        "fleet_attack_ips_24h": ips(""),
        "rs_attack_ips_all": conn.execute("SELECT COUNT(DISTINCT ip) FROM cs_alerts WHERE server_id = ?",
                                          (sid,)).fetchone()[0],
        "rs_alerts_all": conn.execute("SELECT COUNT(*) FROM cs_alerts WHERE server_id = ?", (sid,)).fetchone()[0],
        "fleet_attack_ips_all": conn.execute("SELECT COUNT(DISTINCT ip) FROM cs_alerts").fetchone()[0],
        "fleet_alerts_all": conn.execute("SELECT COUNT(*) FROM cs_alerts").fetchone()[0],
    }
    conn.close()
    out |= repo_stats(repo, now)
    out["tests_count"] = count_tests(repo)
    return out


def main(argv: list[str]) -> int:
    db = Path(argv[1]) if len(argv) > 1 else REPO / ".superpowers" / "live-data" / "sentinel.db"
    repo = Path(argv[2]) if len(argv) > 2 else REPO
    now = snapshot_time(db)
    data = extract(db, repo, now)
    out = PRESENTATION / "build" / "data.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
