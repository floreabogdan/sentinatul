"""Parity of the probe with the old collector on redwood-staging (staging-on-probe A4/A5, spec §3.4-3.5).

During the shadow week the old collector (sentinel-audit + the local Trivy collect) keeps feeding server 1 while
a probe installed with the rs-shadow config feeds the shadow server. `compare()` puts the two side by side: scan
targets and findings per kind, the host checks, SSH keys, logins, certificates, Lynis, fail2ban/firewall/ports.
Read-only: nothing here changes a server or the data, only the checklist table (tick/untick, owner only).
"""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
from pathlib import Path
from typing import NamedTuple

from . import hostaudit, servers
from .config import Settings
from .db import LOCAL_SERVER, audit, now


class Row(NamedTuple):
    id: str          # the checklist item it feeds ("" = information only)
    label: str
    local: str       # the old collector (server 1)
    probe: str       # the probe (rs-shadow during the shadow week)
    ok: bool | None  # None = cannot be judged yet
    note: str = ""


PKG_TOLERANCE = 0.02       # host packages ±2 %
LYNIS_TOLERANCE = 2        # hardening index ±2
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


# ---------------------------------------------------------------- scan targets

def _targets(conn: sqlite3.Connection, sid: int, kind: str) -> dict[str, sqlite3.Row]:
    return {t["name"]: t for t in conn.execute(
        "SELECT * FROM targets WHERE server_id = ? AND kind = ? AND active = 1 ORDER BY name", (sid, kind))}


def _open(conn: sqlite3.Connection, tid: int) -> list[sqlite3.Row]:
    return conn.execute("SELECT vuln_id, pkg, installed, severity FROM findings WHERE target_id = ?"
                        " AND resolved_at IS NULL", (tid,)).fetchall()


def _sev(rows) -> str:
    """'C1 H4 M2' from findings rows or plain severity strings."""
    n: dict[str, int] = {}
    for r in rows:
        s = r if isinstance(r, str) else (r["severity"] or "UNKNOWN")
        s = s if s in SEVERITIES else "UNKNOWN"
        n[s] = n.get(s, 0) + 1
    return " ".join(f"{s[0]}{n[s]}" for s in SEVERITIES if n.get(s))


def _names(names, limit: int = 6) -> str:
    names = sorted(names)
    return ", ".join(names[:limit]) + (f" (+{len(names) - limit})" if len(names) > limit else "")


def _os_findings(conn: sqlite3.Connection, settings: Settings, target) -> list[str] | None:
    """Severities of an image's OS-package findings, from its Trivy report: the collector's `trivy image` also
    finds application libraries, the probe (until 1.6) only OS packages, so only those compare. None when the
    report is gone (pruned run)."""
    run = conn.execute("SELECT dir, meta FROM runs WHERE id = ?", (target["last_run_id"],)).fetchone()
    if run is None:
        return None
    scan = next((s for s in json.loads(run["meta"] or "{}").get("scans") or []
                 if s.get("kind") == "image" and s.get("name") == target["name"] and s.get("file")), None)
    try:
        report = json.loads((Path(settings.inbox) / run["dir"] / scan["file"]).read_text()) if scan else None
    except (OSError, ValueError):
        report = None
    if report is None:
        return None
    seen, out = set(), []
    for res in report.get("Results") or []:
        if res.get("Class") != "os-pkgs":
            continue
        for v in res.get("Vulnerabilities") or []:
            key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"))
            if key not in seen:
                seen.add(key)
                out.append((v.get("Severity") or "UNKNOWN").upper())
    return out


def _target_rows(conn, settings, a: int, b: int | None) -> list[Row]:
    out = []
    host_a, host_b = _targets(conn, a, "host"), _targets(conn, b, "host") if b else {}
    ta, tb = next(iter(host_a.values()), None), next(iter(host_b.values()), None)
    if ta is None or tb is None:
        out.append(Row("host-packages", "Host packages", _pkgs(ta), _pkgs(tb), False, "no host scan on one side"))
    else:
        pa, pb = ta["pkg_count"] or 0, tb["pkg_count"] or 0
        fa, fb = _open(conn, ta["id"]), _open(conn, tb["id"])
        ok = abs(pa - pb) <= PKG_TOLERANCE * max(pa, pb, 1) and _sev(fa) == _sev(fb)
        out.append(Row("host-packages", "Host packages", f"{pa} pkgs, {_sev(fa) or 'no findings'}",
                       f"{pb} pkgs, {_sev(fb) or 'no findings'}", ok,
                       "" if ok else f"packages ±{PKG_TOLERANCE:.0%} and the same findings expected"))

    ka, kb = _targets(conn, a, "kernel"), _targets(conn, b, "kernel") if b else {}
    cves_a = {f["vuln_id"] for t in ka.values() for f in _open(conn, t["id"])}
    cves_b = {f["vuln_id"] for t in kb.values() for f in _open(conn, t["id"])}
    ok = bool(ka) and set(ka) == set(kb) and cves_a == cves_b
    note = "" if ok else ("no kernel scan on either side" if not ka and not kb else
                          "no kernel scan on one side" if not ka or not kb else
                          "kernel differs" if set(ka) != set(kb) else
                          f"CVEs only collector: {_names(cves_a - cves_b)}; only probe: {_names(cves_b - cves_a)}")
    out.append(Row("kernel", "Kernel", f"{_names(ka) or '-'} ({len(cves_a)} CVEs)",
                   f"{_names(kb) or '-'} ({len(cves_b)} CVEs)", ok, note))

    ia, ib = _targets(conn, a, "image"), _targets(conn, b, "image") if b else {}
    diff, gone = [], False
    for name in sorted(set(ia) & set(ib)):
        sa, sb = _os_findings(conn, settings, ia[name]), _os_findings(conn, settings, ib[name])
        if sa is None or sb is None:
            gone = True
        elif _sev(sa) != _sev(sb):
            diff.append(f"{name} ({_sev(sa) or '0'} vs {_sev(sb) or '0'})")
    notes = []
    if set(ia) - set(ib):
        notes.append(f"only collector: {_names(set(ia) - set(ib))}")
    if set(ib) - set(ia):
        notes.append(f"only probe: {_names(set(ib) - set(ia))}")
    if diff:
        notes.append(f"OS findings differ: {_names(diff, 4)}")
    if gone:
        notes.append("some Trivy reports are gone (old runs pruned): not compared")
    out.append(Row("images", "Docker images (OS packages)", f"{len(ia)} images", f"{len(ib)} images",
                   bool(ia) and not notes, "; ".join(notes)))

    la, lb = _targets(conn, a, "lockfile"), _targets(conn, b, "lockfile") if b else {}
    diff = [n for n in sorted(set(la) & set(lb))
            if {(f["vuln_id"], f["pkg"]) for f in _open(conn, la[n]["id"])}
            != {(f["vuln_id"], f["pkg"]) for f in _open(conn, lb[n]["id"])}]
    notes = []
    if set(la) - set(lb):
        notes.append(f"only collector: {_names(set(la) - set(lb))}")
    if set(lb) - set(la):
        notes.append(f"only probe: {_names(set(lb) - set(la))}")
    if diff:
        notes.append(f"findings differ: {_names(diff, 4)}")
    fa = sum(len(_open(conn, t["id"])) for t in la.values())
    fb = sum(len(_open(conn, t["id"])) for t in lb.values())
    out.append(Row("lockfiles", "Lockfiles", f"{len(la)} files, {fa} findings", f"{len(lb)} files, {fb} findings",
                   bool(la) and not notes, "; ".join(notes)))
    return out


# ---------------------------------------------------------------- libraries inside images (probe 1.6, plan C7)

LIBS_TOLERANCE = 0.05      # libraries per image ±5 %
HIGH = ("CRITICAL", "HIGH")


def _latest_run(conn: sqlite3.Connection, sid: int, want) -> tuple[sqlite3.Row, list[dict]] | None:
    """The newest run of server `sid` with scans for which want(scan) holds: (run row, those scans)."""
    for run in conn.execute("SELECT dir, meta FROM runs WHERE server_id = ? ORDER BY collected_at DESC, id DESC"
                            " LIMIT 50", (sid,)):
        try:
            meta = json.loads(run["meta"] or "{}")
        except ValueError:
            continue
        scans = [x for x in meta.get("scans") or [] if isinstance(x, dict) and want(meta, x)]
        if scans:
            return run, scans
    return None


def _libs(settings: Settings, run, scan: dict, lang_only: bool) -> dict | None:
    """{"count": libraries or None (report without --list-all-pkgs), "high": {(vuln, pkg)} high/critical} of one
    Trivy report; `lang_only` keeps the library results of a `trivy image` report (not its OS packages)."""
    try:
        report = json.loads((Path(settings.inbox) / run["dir"] / scan["file"]).read_text())
    except (OSError, ValueError, KeyError, TypeError):
        return None
    count, high = None, set()
    for res in report.get("Results") or []:
        if lang_only and res.get("Class") != "lang-pkgs":
            continue
        if "Packages" in res:
            count = (count or 0) + len(res.get("Packages") or [])
        for v in res.get("Vulnerabilities") or []:
            if (v.get("Severity") or "").upper() in HIGH:
                high.add((v.get("VulnerabilityID"), v.get("PkgName")))
    return {"count": count, "high": high}


def _image_libs_row(conn: sqlite3.Connection, settings: Settings, local: int, probe_srv) -> Row:
    """The probe's SBOM scans (`trivy sbom`, image-libs--*.json) vs the local `--local-images` run (`trivy image`):
    per image the library count within LIBS_TOLERANCE and the same high/critical findings, else listed by name."""
    label = "Libraries inside images"
    side_b = _latest_run(conn, probe_srv["id"], lambda m, x: x.get("part") == "libs" and x.get("ok")) \
        if probe_srv else None
    if side_b is None:
        return Row("image-libs", label, "trivy image", "-", None,
                   "waits for probe 1.6 on redwood-staging (no library scan of an image yet)")
    side_a = _latest_run(conn, local, lambda m, x: m.get("images_only") and x.get("kind") == "image" and x.get("ok"))
    if side_a is None:
        return Row("image-libs", label, "no --local-images run", f"{len(side_b[1])} images", None,
                   "nothing to compare with: no local --local-images run")
    a = {x["name"]: _libs(settings, side_a[0], x, True) for x in side_a[1]}
    b = {x["name"]: _libs(settings, side_b[0], x, False) for x in side_b[1]}
    notes, same = [], sorted(set(a) & set(b))
    if set(a) - set(b):
        notes.append(f"only trivy image: {_names(set(a) - set(b))}")
    if set(b) - set(a):
        notes.append(f"only probe: {_names(set(b) - set(a))}")
    for name in same:
        la, lb = a[name], b[name]
        if la is None or lb is None:
            notes.append(f"{name}: report gone")
            continue
        if la["count"] is not None and lb["count"] is not None and \
                abs(la["count"] - lb["count"]) > LIBS_TOLERANCE * max(la["count"], lb["count"], 1):
            notes.append(f"{name}: {la['count']} vs {lb['count']} libraries")
        if la["high"] != lb["high"]:
            only_a = {p for _, p in la["high"] - lb["high"]}
            only_b = {p for _, p in lb["high"] - la["high"]}
            notes.append(f"{name}: high/critical only trivy image: {_names(only_a) or '-'}; only probe: "
                         f"{_names(only_b) or '-'}")

    def side(d):
        n = sum((v or {}).get("count") or 0 for v in d.values())
        return f"{len(d)} images, {n} libraries, {len({h for v in d.values() if v for h in v['high']})} high/critical"
    return Row("image-libs", label, side(a), side(b), bool(same) and not notes, "; ".join(notes[:8]))


def _pkgs(t) -> str:
    return "-" if t is None else f"{t['pkg_count'] or 0} pkgs"


# ---------------------------------------------------------------- host audit

def _hour(ts: str | None) -> str:
    return (ts or "")[:13]


def _audit_rows(settings: Settings, local, da: dict | None, db: dict | None) -> list[Row]:
    if not da or not db:
        miss = "the collector's audit.json" if not da else "the probe's audit.json (data/host/servers/rs-shadow/)"
        return [Row(i, label, "-" if not da else "present", "-" if not db else "present", False, f"missing: {miss}")
                for i, label in AUDIT_ITEMS]
    out = []
    # both judged with server 1's expected ports: the same host
    ca = {c["key"] or c["title"]: c["level"] for c in hostaudit.checks(da, settings, local) if c["key"] != "audit-age"}
    cb = {c["key"] or c["title"]: c["level"] for c in hostaudit.checks(db, settings, local) if c["key"] != "audit-age"}
    diff = [f"{k} ({ca.get(k, '-')} vs {cb.get(k, '-')})" for k in sorted(set(ca) | set(cb)) if ca.get(k) != cb.get(k)]
    out.append(Row("checks", "Host checks", f"{len(ca)} checks", f"{len(cb)} checks", not diff, _names(diff, 5)))

    ka = {(k["user"], k["fingerprint"]) for k in da.get("ssh_keys") or [] if k.get("fingerprint")}
    kb = {(k["user"], k["fingerprint"]) for k in db.get("ssh_keys") or [] if k.get("fingerprint")}
    ua = {fp: (u.get("last") or "")[:10] for fp, u in ((da.get("logins") or {}).get("by_key") or {}).items()}
    ub = {fp: (u.get("last") or "")[:10] for fp, u in ((db.get("logins") or {}).get("by_key") or {}).items()}
    notes = []
    if ka != kb:
        notes.append(f"keys only collector: {_names(f'{u}:{f[:16]}' for u, f in ka - kb)}; "
                     f"only probe: {_names(f'{u}:{f[:16]}' for u, f in kb - ka)}")
    if ua != ub:
        notes.append(f"last use differs: {_names(f[:16] for f in set(ua) | set(ub) if ua.get(f) != ub.get(f))}")
    out.append(Row("ssh-keys", "SSH keys and their last use", f"{len(ka)} keys", f"{len(kb)} keys", not notes,
                   "; ".join(notes)))

    # logins: only what both audits could see (from the later start to the earlier audit)
    la, lb = da.get("logins") or {}, db.get("logins") or {}
    end = min(da.get("collected_at") or "", db.get("collected_at") or "")
    acc_a = [x for x in la.get("accepted") or [] if x.get("ts", "") <= end]
    acc_b = [x for x in lb.get("accepted") or [] if x.get("ts", "") <= end]
    start = max(min((x["ts"] for x in acc_a), default=""), min((x["ts"] for x in acc_b), default=""))
    sa = {(x["user"], x["ip"], x["ts"]) for x in acc_a if x["ts"] >= start}
    sb = {(x["user"], x["ip"], x["ts"]) for x in acc_b if x["ts"] >= start}
    ha = dict(map(tuple, (la.get("failed") or {}).get("hourly_24h") or []))
    hb = dict(map(tuple, (lb.get("failed") or {}).get("hourly_24h") or []))
    hours = {h for h in set(ha) & set(hb) if h < _hour(end)}       # full hours both saw
    fdiff = sorted(h for h in hours if ha[h] != hb[h])
    notes = []
    if sa != sb:
        notes.append(f"accepted logins differ ({len(sa - sb)} only collector, {len(sb - sa)} only probe)")
    if fdiff:
        notes.append(f"failed logins differ in {len(fdiff)} hour(s): {_names(fdiff, 3)}")
    out.append(Row("logins", "SSH logins (accepted / failed per hour)",
                   f"{len(sa)} accepted, {sum(ha.get(h, 0) for h in hours)} failed",
                   f"{len(sb)} accepted, {sum(hb.get(h, 0) for h in hours)} failed", not notes, "; ".join(notes)))

    ca_ = {c["cn"] for c in da.get("certs") or []}
    cb_ = {c["cn"] for c in db.get("certs") or []}
    out.append(Row("certs", "Certificates", f"{len(ca_)} certs", f"{len(cb_)} certs", bool(ca_) and ca_ == cb_,
                   "" if ca_ == cb_ else f"only collector: {_names(ca_ - cb_)}; only probe: {_names(cb_ - ca_)}"))

    ya, yb = (da.get("lynis") or {}).get("hardening_index"), (db.get("lynis") or {}).get("hardening_index")
    ok = ya is not None and yb is not None and abs(ya - yb) <= LYNIS_TOLERANCE
    out.append(Row("lynis", "Lynis hardening index", str(ya if ya is not None else "-"),
                   str(yb if yb is not None else "-"), ok,
                   "" if ok else ("no Lynis report on one side" if ya is None or yb is None
                                  else f"index differs by more than {LYNIS_TOLERANCE}")))

    def f2b(d):
        return sorted(j.get("jail") or j.get("name") or "?" for j in (d.get("fail2ban") or {}).get("jails") or [])

    def fw(d):
        f = d.get("firewall") or {}
        return ("ufw active" if "Status: active" in (f.get("ufw") or "") else "ufw off",
                f.get("iptables_input_policy"), f.get("nft_input_policy"))

    def ports(d):
        return sorted({f"{l['proto']}/{l['port']}" for l in d.get("listeners") or [] if l.get("public")})

    notes = [what for what, x, y in (("fail2ban jails", f2b(da), f2b(db)), ("firewall", fw(da), fw(db)),
                                     ("public ports", ports(da), ports(db))) if x != y]
    out.append(Row("fail2ban-firewall-ports", "fail2ban, firewall, public ports",
                   f"{len(f2b(da))} jails, {len(ports(da))} ports", f"{len(f2b(db))} jails, {len(ports(db))} ports",
                   not notes, ("differ: " + ", ".join(notes)) if notes else ""))
    return out


AUDIT_ITEMS = (("checks", "Host checks"), ("ssh-keys", "SSH keys and their last use"),
               ("logins", "SSH logins (accepted / failed per hour)"), ("certs", "Certificates"),
               ("lynis", "Lynis hardening index"), ("fail2ban-firewall-ports", "fail2ban, firewall, public ports"))


# ---------------------------------------------------------------- uploads and canary

UPLOADS_DAYS = 7


def _probe_side(conn: sqlite3.Connection, shadow: str):
    """The server whose probe the auto items judge: redwood-staging once it runs the probe, else the shadow."""
    local = servers.get(conn, LOCAL_SERVER)
    return local if servers.uses_probe(local) else servers.by_slug(conn, shadow)


def _uploads_row(srv, now_: dt.datetime) -> Row:
    if srv is None or not srv["last_upload_at"]:
        return Row("uploads-7d", f"{UPLOADS_DAYS} days of hourly uploads", "-", "no upload yet", False)
    # only upload gaps count: a new probe release installed during the week does not restart it (batch 10)
    since = servers.parse_time(srv["upload_streak_since"])
    gap = srv["upload_streak_gap"]
    fresh = not servers._stale(srv["last_upload_at"], servers.AUDIT_STALE, now_)
    days = (now_ - since).total_seconds() / 86400 if since and fresh else 0
    ok = days >= UPLOADS_DAYS
    note = "" if ok else ("; ".join(filter(None, [
        "last upload older than 3 h: the count restarts at the next upload" if not fresh else "",
        f"{days:.1f} of {UPLOADS_DAYS} days without a gap over 3 h" if fresh else "",
        f"restarted {srv['upload_streak_since'][:16]} after a gap of {gap // 3600} h {gap % 3600 // 60} min"
        if fresh and gap else ""])))
    return Row("uploads-7d", f"{UPLOADS_DAYS} days of hourly uploads", "-",
               f"{days:.1f} days without a gap over 3 h", ok, note)


def _canary_row(conn: sqlite3.Connection) -> Row:
    from . import probeupdates
    ids = [s["id"] for s in probeupdates.canary_servers(conn)]
    marks = ",".join("?" * len(ids)) or "NULL"
    row = conn.execute(f"SELECT seq, recorded_at FROM probe_updates WHERE server_id IN ({marks})"
                       " AND state = 'confirmed' ORDER BY seq DESC LIMIT 1", ids).fetchone()
    return Row("canary", "A release taken with Update now on redwood-staging, confirmed", "-",
               f"seq {row['seq']} confirmed {row['recorded_at'][:16]}" if row else "none yet", row is not None,
               "" if row else "press Update now on redwood-staging when the next release (1.4.0) is published")


# ---------------------------------------------------------------- the report

def compare(conn: sqlite3.Connection, settings: Settings, local: int = LOCAL_SERVER,
            shadow: str = servers.SHADOW_SLUG, now_: dt.datetime | None = None) -> list[Row]:
    """Collector (server `local`) vs probe (`shadow`), one Row per comparison."""
    now_ = now_ or dt.datetime.now(dt.timezone.utc)
    srv_a, srv_b = servers.get(conn, local), servers.by_slug(conn, shadow)
    rows = _target_rows(conn, settings, local, srv_b["id"] if srv_b else None)
    rows += _audit_rows(settings, srv_a, hostaudit.load(settings, srv_a),
                        hostaudit.load(settings, srv_b) if srv_b else None)
    rows.insert(next((i for i, r in enumerate(rows) if r.id == "lockfiles"), len(rows)),
                _image_libs_row(conn, settings, local, _probe_side(conn, shadow)))
    rows.append(_uploads_row(_probe_side(conn, shadow), now_))
    rows.append(_canary_row(conn))
    if srv_b is None:
        rows = [r._replace(note=f"no {shadow} server yet (python -m sentinel server add-shadow)") if r.id not in
                ("canary", "image-libs") else r for r in rows]
    return rows


def table(rows: list[Row]) -> str:
    """The plain-text report of `python -m sentinel parity`."""
    mark = {True: "ok", False: "DIFF", None: "wait"}
    head = ("item", "collector", "probe", "state", "note")
    lines = [(r.id or "-", r.local, r.probe, mark[r.ok], r.note) for r in rows]
    width = [max(len(x[i]) for x in [head, *lines]) for i in range(4)]
    out = ["  ".join(h.ljust(w) for h, w in zip(head[:4], width)) + "  note"]
    for x in lines:
        out.append("  ".join(v.ljust(w) for v, w in zip(x[:4], width)) + ("  " + x[4] if x[4] else ""))
    diffs = sum(1 for r in rows if r.ok is False)
    out.append(f"{diffs} difference(s)" if diffs else "no differences")
    return "\n".join(out)


# ---------------------------------------------------------------- the written checklist (A5, spec §3.5)

class Item(NamedTuple):
    id: str
    label: str
    auto: bool       # the parity report gives a verdict next to the tick box


CHECKLIST = (
    Item("host-packages", "Host packages: the same target, package count within 2 %", True),
    Item("kernel", "Kernel: the same version, the same CVEs", True),
    Item("images", "Docker images: the same images (about 34), OS-package findings by severity", True),
    Item("image-libs", "Libraries inside images: probe 1.6 finds what `trivy image` finds (within 5 % per image, "
                       "the same high/critical findings or the differences explained)", True),
    Item("lockfiles", "Lockfiles: the same targets (about 12), the same findings", True),
    Item("checks", "Every host check (hostaudit.checks) has the same status", True),
    Item("ssh-keys", "The same SSH keys (fingerprints) and the same last use", True),
    Item("logins", "Accepted and failed SSH logins in the same intervals", True),
    Item("certs", "The same certificates (about 19) from /var/www/utils/nginxProxy/certs", True),
    Item("lynis", "The Lynis report is there, with the same score within 2", True),
    Item("fail2ban-firewall-ports", "fail2ban, firewall and open ports look the same", True),
    Item("act-ban", "A test IP banned through nginx-proxy, then unbanned, by the probe", False),
    Item("act-restart", "A test container restarted by the probe", False),
    Item("act-update", "A test container updated by the probe (or an attempt with no effect)", False),
    Item("act-key", "A test SSH key removed by the probe", False),
    Item("uploads-7d", "7 days in a row: hourly uploads on time, no errors", True),
    Item("canary", "A new probe release taken with Update now on redwood-staging and confirmed", True),
    Item("alix", "Alix confirms: the old collector can be removed", False),
)
ITEMS = {i.id: i for i in CHECKLIST}
LAST = "alix"


class ChecklistError(ValueError):
    pass


def ticks(conn: sqlite3.Connection) -> dict[str, sqlite3.Row]:
    return {r["item"]: r for r in conn.execute("SELECT * FROM parity_checklist")}


def tick(conn: sqlite3.Connection, item: str, by: str, note: str = "", ip: str | None = None) -> None:
    """Tick one item (the owner; the route checks). The last one only when every other is ticked."""
    if item not in ITEMS:
        raise KeyError(item)
    done = ticks(conn)
    if item == LAST and any(i.id not in done for i in CHECKLIST if i.id != LAST):
        raise ChecklistError("Tick every other item first: this one says the old collector can go.")
    conn.execute("INSERT INTO parity_checklist(item, ticked_by, ticked_at, note) VALUES(?, ?, ?, ?)"
                 " ON CONFLICT(item) DO UPDATE SET ticked_by = excluded.ticked_by, ticked_at = excluded.ticked_at,"
                 " note = excluded.note", (item, by, now(), (note or "")[:300]))
    audit(conn, by, ip, "parity ticked", f"{item}{': ' + note[:200] if note else ''}", server_id=LOCAL_SERVER)


def untick(conn: sqlite3.Connection, item: str, by: str, ip: str | None = None) -> None:
    """Untick one item; unticking any item also unticks the last one (it no longer holds)."""
    if item not in ITEMS:
        raise KeyError(item)
    gone = [item] + ([LAST] if item != LAST and LAST in ticks(conn) else [])
    conn.executemany("DELETE FROM parity_checklist WHERE item = ?", [(i,) for i in gone])
    audit(conn, by, ip, "parity unticked", ", ".join(gone), server_id=LOCAL_SERVER)


def green(conn: sqlite3.Connection) -> bool:
    """Every item ticked: the old collector may be removed (a later branch)."""
    return set(ITEMS) <= set(ticks(conn))


def section(conn: sqlite3.Connection, settings: Settings, report: bool = False) -> dict:
    """What templates/_parity.html shows: the checklist with tick state and, when asked (`report`), the report's
    verdict per auto item. The report reads Trivy files and both audits, so the page computes it only on demand
    (review M1); once the list is green the page shows a one-line summary."""
    done = ticks(conn)
    is_green = green(conn)
    found = {r.id: r for r in compare(conn, settings)} if report and not is_green else {}
    rows = [{"item": i, "tick": done.get(i.id), "report": found.get(i.id) if i.auto else None}
            for i in CHECKLIST]
    others_done = all(i.id in done for i in CHECKLIST if i.id != LAST)
    return {"rows": rows, "green": is_green, "last_open": others_done, "report": bool(found),
            "done": sum(1 for i in CHECKLIST if i.id in done), "total": len(CHECKLIST),
            "shadow": servers.by_slug(conn, servers.SHADOW_SLUG)}
