"""One page per site (next6 design §5): what Sentinel knows about one site, as blocks. build() returns a dict; a
block without data is None and the template shows nothing for it. The route checks first that the site exists and
that the user may see it (sentinel/routes/exposure.py site_or_404)."""
from __future__ import annotations

import datetime as dt
import importlib.util
import time
from urllib.parse import urlencode

from . import access, exposure, hostaudit, links, live, storefront, trafficdict, trafficpages, verdict

HOST_AREAS = ("", "server")        # area keys of a site that belongs to no project
DAYS = 7                           # the window of the traffic and attack blocks
TOP = 20                           # rows of the attack block


def _manages(conn, user, srv) -> bool:
    """Owner or manager of the server: the rule of can_run in sentinel/routes/exposure.py."""
    return access.member_role(conn, user, srv["id"]) in (access.SUPERUSER, "manager")


def _identity(conn, user, srv, site: str, state: dict | None) -> dict:
    area = (hostaudit.vhost_scope(conn, srv["id"]) or {}).get(site) or ""
    project = "" if area in HOST_AREAS else area
    scope = access.view_scope(conn, user, srv, show_all=True)
    sees = bool(project) and (scope.projects is None or project in scope.projects)
    return {"project": project, "project_url": links.project(srv["slug"], project) if sees else "",
            "area": area, "live": state}


def _exposure(conn, user, srv, site: str, row: dict) -> dict:
    rows = exposure.open_findings(conn, srv["id"], {site})
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["severity"]] = counts.get(r["severity"], 0) + 1
    return {"rows": rows, "counts": counts, "checked_at": row.get("checked_at"),
            "soft404_at": row.get("soft404_at"), "can_run": _manages(conn, user, srv)}


def _hosts(conn, user, srv, site: str, row: dict) -> dict:
    return {"rows": storefront.hosts(conn, srv["id"], site), "headers": row.get("headers") or {},
            "inventory": row.get("inventory") or {}, "list_commit": storefront.LIST_COMMIT,
            "can_accept": _manages(conn, user, srv)}


def _traffic(conn, srv, site: str, soft: bool, now_hour: int) -> dict | None:
    r = conn.execute("SELECT COALESCE(SUM(reqs), 0), COALESCE(SUM(suspicious), 0), COALESCE(SUM(attack_hits), 0), "
                     "COALESCE(SUM(wave), 0), COUNT(*) FROM traffic_site_hours "
                     "WHERE server_id = ? AND site = ? AND hour >= ? AND hour <= ?",
                     (srv["id"], site, now_hour - DAYS * 24 + 1, now_hour)).fetchone()
    if not r[4]:
        return None
    return {"reqs": r[0], "share": round(100 * r[1] / r[0], 1) if r[0] else 0.0, "attack_hits": r[2], "waves": r[3],
            "not_counted": soft,
            "url": links._sp(srv["slug"], trafficpages.PAGE) + "?" + urlencode({"period": "7d", "site": site})}


def _attacks(conn, srv, site: str, host: bool, today: dt.date) -> list[dict] | None:
    since = (today - dt.timedelta(days=DAYS - 1)).isoformat()
    q = ",".join("?" * len(trafficdict.ATTACK_FAMILIES))
    out = []
    for r in conn.execute(
            f"SELECT p.label, p.value, p.family, p.severity, SUM(h.hits) AS hits, MAX(h.day) AS last_day, "
            f"MAX(h.sample) AS sample FROM traffic_hits h JOIN traffic_patterns p ON p.id = h.pattern_id "
            f"WHERE h.server_id = ? AND h.site = ? AND h.status_class = '2xx' AND h.day >= ? AND p.family IN ({q}) "
            f"AND p.state IN ('approved', 'auto') "
            f"GROUP BY p.id ORDER BY hits DESC, p.id LIMIT ?",
            (srv["id"], site, since, *trafficdict.ATTACK_FAMILIES, TOP)).fetchall():
        label = r["label"] or r["value"]
        known = host and conn.execute("SELECT 1 FROM cs_alerts WHERE server_id = ? AND label = ? LIMIT 1",
                                      (srv["id"], label)).fetchone() is not None
        out.append({"label": label, "family": r["family"], "severity": r["severity"], "hits": r["hits"],
                    "last_day": r["last_day"], "sample": r["sample"] or "",
                    "url": links.attack(srv["slug"], label) if known else ""})
    return out or None


def _has_ct() -> bool:
    """Plan 03 (Certificate Transparency watch) is installed: the module sentinel/ctwatch.py exists."""
    return importlib.util.find_spec("sentinel.ctwatch") is not None


def _issued(conn, server_id: int, site: str) -> list[dict] | None:
    if not _has_ct():
        return None
    from . import ctwatch                       # plan 03; imported here so this module loads without it
    return ctwatch.for_site(conn, server_id, site, limit=20) or None


def _tls_days(conn, server_id: int, site: str) -> int | None:
    """Days until the served certificate expires, from the newest probe sample (as sentinel/livepages.py reads it).
    live.site_states()[site]["cert"] is the time of the last cert_soon event, not days."""
    r = conn.execute("SELECT tls_days FROM site_samples WHERE server_id = ? AND site = ? ORDER BY at DESC LIMIT 1",
                     (server_id, site)).fetchone()
    return r[0] if r else None


def _cert(conn, srv, site: str, days: int | None) -> dict | None:
    issued = _issued(conn, srv["id"], site)
    if days is None and not issued:
        return None
    return {"days": days, "issued": issued}


def build(conn, settings, user, srv, site: str) -> dict:
    row = exposure.site_row(conn, srv["id"], site) or {}
    soft = bool(row.get("soft404"))
    state = live.site_states(conn, srv["id"]).get(site)
    exp = _exposure(conn, user, srv, site, row)
    days = _tls_days(conn, srv["id"], site)
    cert = _cert(conn, srv, site, days)
    traffic = None
    attacks = None
    sees_traffic = site in trafficpages.sites_for(conn, user, srv)          # the user may see this site's traffic
    if sees_traffic:
        traffic = _traffic(conn, srv, site, soft, int(time.time()) // 3600)
        if not soft:
            attacks = _attacks(conn, srv, site, access.can(conn, user, srv, "host_view"),
                               dt.datetime.now(dt.timezone.utc).date())
    v = verdict.site(findings=exp["counts"], down=bool((state or {}).get("down")),
                     cert_days=days, soft404=soft,
                     attacks_2xx=len(attacks or []) if sees_traffic else None,
                     waves=(traffic or {}).get("waves", 0) if sees_traffic else None)
    return {"site": site, "soft404": soft, "verdict": v,
            "identity": _identity(conn, user, srv, site, state), "exposure": exp, "cert": cert,
            "traffic": traffic, "attacks": attacks, "hosts": _hosts(conn, user, srv, site, row)}
