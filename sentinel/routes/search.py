"""The Ctrl-K palette search (ui-v2-backend-needs C.10): GET /search.json?q=&on=<slug> -> {"jump", "data"},
entries {kind, title, sub, url}. Every section is cut to what the user may open: servers.visible, the
permission scope of each server for projects, CVEs and packages, the ai_key_ok rule for IPs (the owner;
others only with host_view on every server holding alerts for it), people only for staff who administer
users (the owner, managers). A miss looks the same as a thing that does not exist."""
from __future__ import annotations

import sqlite3
from urllib.parse import quote

from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse

from .. import access as useraccess
from .. import auth, insights, ipdossier, links, menu, nav, servers, software
from ..db import LOCAL_SERVER
from . import exposure as exposure_routes
from .members import admin_users

MIN_LEN = 2
PER_SECTION = 5
SCAN = 200          # grouped rows read for CVE / package before folding them per name


def _entry(kind: str, title: str, sub: str, url: str) -> dict:
    return {"kind": kind, "title": title, "sub": sub, "url": url}


def _pages(conn, user, visible, on_srv, needle: str) -> list[dict]:
    groups = list(menu.home_menu(conn, user, visible))
    if on_srv is not None:
        groups += menu.server_menu(conn, user, on_srv,
                                   {"host_view": useraccess.can(conn, user, on_srv, "host_view")})
    groups += menu.admin_menu(conn, user)
    out, seen = [], set()
    for g in groups:
        for i in g.items:
            if i.key.startswith("srv:") or i.url in seen or needle not in i.label.lower():
                continue
            seen.add(i.url)
            where = servers.label(on_srv) if on_srv is not None and i.url.startswith(nav.server_path(on_srv["slug"], "/")) \
                else (g.label or "Home")
            out.append(_entry("page", i.label, where, i.url))
    return out[:PER_SECTION]


def _grouped(conn, sql: str, params: tuple, srvs, scopes, on_srv) -> list[tuple[str, int, list]]:
    """Rows (name, server_id, n) folded per name: (name, total n, servers in srvs order, the on server first)."""
    by_id = {s["id"]: s for s in srvs}
    mine = " OR ".join(f"(server_id = {int(sid)} AND {useraccess.tid_sql(sc)})" for sid, sc in scopes.items())
    folded: dict[str, list] = {}
    for name, sid, n in conn.execute(sql.format(ids=",".join("?" * len(by_id)), mine=mine),
                                     (*by_id, *params, SCAN)):
        f = folded.setdefault(name, [0, []])
        f[0] += n
        f[1].append(by_id[sid])
    order = {s["id"]: (s["id"] != (on_srv["id"] if on_srv is not None else None), i) for i, s in enumerate(srvs)}
    return [(name, n, sorted(ss, key=lambda s: order[s["id"]])) for name, (n, ss) in folded.items()]


def _where(ss: list) -> str:
    return servers.label(ss[0]) if len(ss) == 1 else f"{len(ss)} servers"


def _infra(conn, user, srvs, scopes, needle: str) -> tuple[list, list, list]:
    """Containers, images and site names matching needle, from the restricted snapshot of every server in srvs."""
    cont, imgs, doms = [], {}, []
    for s in srvs:
        sites = None
        for a in insights.snapshot(conn, s["id"]).restrict(scopes[s["id"]]).areas:
            for c in a.get("containers") or []:
                name, image = c.get("name") or "", c.get("image") or ""
                if name and needle in name.lower():
                    cont.append(_entry("container", name, f"container · {a['name']} · {servers.label(s)}",
                                       links.container(s["slug"], a["key"], name)))
                if image and needle in image.lower():
                    i = imgs.setdefault(image, {"n": 0, "srvs": []})
                    i["n"] += 1
                    if s not in i["srvs"]:
                        i["srvs"].append(s)
            for vh in list(a.get("vhosts") or []) + list(a.get("vhosts_internal") or []):
                if needle not in vh.lower():
                    continue
                if sites is None:
                    sites = set((exposure_routes.section(conn, user, s, None) or {}).get("sites") or [])
                doms.append(_entry("domain", vh, f"site · {a['name']}", links.site(s["slug"], vh) if vh in sites
                                   else links.project(s["slug"], a["key"], "sites")))
    images = [_entry("image", image, f"image · {i['n']} container{'' if i['n'] == 1 else 's'} · {_where(i['srvs'])}",
                     links.image(i["srvs"][0]["slug"], image)) for image, i in imgs.items()]
    return cont[:PER_SECTION], images[:PER_SECTION], doms[:PER_SECTION]


def _keys(conn, user, srvs, needle: str) -> list:
    """SSH keys whose fingerprint, account or comment matches, on servers where the user has host_view."""
    out = []
    for s in srvs:
        if not useraccess.can(conn, user, s, "host_view"):
            continue
        for r in conn.execute("SELECT DISTINCT fingerprint, user FROM ssh_keys WHERE server_id = ? AND removed_at IS NULL"
                              " AND (instr(lower(fingerprint), ?) OR instr(lower(user), ?)"
                              " OR instr(lower(coalesce(comment, '')), ?)) ORDER BY fingerprint LIMIT ?",
                              (s["id"], needle, needle, needle, PER_SECTION)):
            out.append(_entry("sshkey", r["fingerprint"][7:19] + "…", f"SSH key · {r['user']} · {servers.label(s)}",
                              links.sshkey(s["slug"], r["fingerprint"])))
    return out[:PER_SECTION]


def search(conn: sqlite3.Connection, user, q: str, on: str = "") -> dict:
    q = (q or "").strip()[:100]
    if len(q) < MIN_LEN or not user:
        return {"jump": [], "data": []}
    needle = q.lower()
    visible = servers.visible(conn, user)
    on_srv = next((s for s in visible if s["slug"] == on), None)
    srvs = ([on_srv] if on_srv is not None else []) + [s for s in visible if on_srv is None or s["id"] != on_srv["id"]]
    scopes = {s["id"]: useraccess.perm_scope(conn, user, s) for s in srvs}

    jump = _pages(conn, user, visible, on_srv, needle)
    jump += [_entry("server", s["name"] or s["slug"], f"server · {s['slug']}", nav.server_path(s["slug"], "/"))
             for s in srvs if needle in f"{s['name'] or ''} {s['slug']} {s['alias'] or ''}".lower()][:PER_SECTION]
    projects = []
    for s in srvs:
        for a in insights.snapshot(conn, s["id"]).restrict(scopes[s["id"]]).areas:
            if needle in a["name"].lower() or needle in a["key"].lower():
                projects.append(_entry("project", a["name"], f"project · {servers.label(s)}",
                                       links.project(s["slug"], a["key"])))
    jump += projects[:PER_SECTION]
    for part in _infra(conn, user, srvs, scopes, needle):
        jump += part
    jump += _keys(conn, user, srvs, needle)

    data: list[dict] = []
    if srvs:
        cve = q.upper()     # a prefix range on vuln_id: the findings_vuln index
        for vid, n, ss in _grouped(conn, "SELECT vuln_id, server_id, COUNT(DISTINCT target_id) FROM v_findings_due"
                                         " WHERE server_id IN ({ids}) AND vuln_id >= ? AND vuln_id < ? AND ({mine})"
                                         " GROUP BY vuln_id, server_id ORDER BY vuln_id LIMIT ?",
                                   (cve, cve + "\U0010ffff"), srvs, scopes, on_srv)[:PER_SECTION]:
            data.append(_entry("cve", vid, f"{n} target(s) · {_where(ss)}", links.cve(ss[0]["slug"], vid)))
        for pkg, n, ss in _grouped(conn, "SELECT pkg, server_id, COUNT(DISTINCT vuln_id) FROM v_findings"
                                         " WHERE server_id IN ({ids}) AND pkg LIKE ? ESCAPE '\\' AND ({mine})"
                                         " GROUP BY pkg, server_id ORDER BY pkg LIMIT ?",
                                   (software.like(q),), srvs, scopes, on_srv)[:PER_SECTION]:
            url = (links.pkg(on_srv["slug"], pkg) if on_srv is not None and any(s["id"] == on_srv["id"] for s in ss)
                   else "/software?q=" + quote(pkg, safe=''))
            data.append(_entry("package", pkg, f"package · {n} vulnerabilit{'y' if n == 1 else 'ies'} · {_where(ss)}", url))
    ip = ipdossier.parse(q)
    if ip and _ip_ok(conn, user, visible, ip):
        at = on_srv if on_srv is not None else next((s for s in visible if s["id"] == LOCAL_SERVER), None)
        if at is not None:
            data.append(_entry("ip", ip, "IP dossier", links.ip(at["slug"], ip)))
    if auth.is_staff(user) and useraccess.is_manager_anywhere(conn, user):
        people = [u for u in admin_users(conn, user)
                  if needle in f"{u['username']} {u['email'] or ''}".lower()][:PER_SECTION]
        data += [_entry("person", u["username"], u["email"] or "", f"/admin/users/{u['id']}") for u in people]
    return {"jump": jump, "data": data}


def _ip_ok(conn, user, visible, ip: str) -> bool:
    """The threat: rule of ai_key_ok: the owner always; others host_view on every server with alerts for ip."""
    if useraccess.member_role(conn, user, LOCAL_SERVER) == useraccess.SUPERUSER:
        return True
    vis = {s["id"]: s for s in visible}
    sids = {r[0] for r in conn.execute("SELECT DISTINCT server_id FROM cs_alerts WHERE ip = ?", (ip,))}
    return bool(sids) and all(sid in vis and useraccess.can(conn, user, vis[sid], "host_view") for sid in sids)


def register(app: FastAPI, h) -> None:
    @app.get("/search.json")
    def search_json(q: str = "", on: str = "", user=Depends(h.current_user),
                    conn: sqlite3.Connection = Depends(h.db)):
        return JSONResponse(search(conn, user, q, on))
