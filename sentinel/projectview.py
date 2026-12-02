"""Project facts of meta/projects.json (plan 03) as the project pages show them."""
from __future__ import annotations

import re

DOC_TEXT_MAX = 20000
COMPONENTS_SHOWN = 30


def project_of(hub) -> dict | None:
    """The `projects` row of the hub's area (facts parsed), None for a pseudo-area."""
    row = hub.area.get("project")
    return row if isinstance(row, dict) else None


def _git(g) -> dict | None:
    if not isinstance(g, dict) or not (g.get("head") or g.get("state")):
        return None
    return {"state": g.get("state") or "", "branch": g.get("branch") or "", "head12": (g.get("head") or "")[:12],
            "head_at": g.get("head_at") or "", "dirty": g.get("dirty"), "behind": g.get("behind"),
            "ahead": g.get("ahead")}


def _manifest(m) -> dict | None:
    m = m if isinstance(m, dict) else {}
    for k in ("composer", "package"):
        x = m.get(k)
        if isinstance(x, dict) and (x.get("name") or x.get("description")):
            return {"name": x.get("name") or "", "description": x.get("description") or ""}
    return None


def facts_view(hub) -> dict | None:
    """What the Overview's "About this project" card shows; None without a `projects` row."""
    row = getattr(hub, "project", None) or project_of(hub)
    if not row:
        return None
    f = row.get("facts") or {}
    env = f.get("env") if isinstance(f.get("env"), dict) else {}
    docs = [{"name": r["name"], "text": (r["text"] or "")[:DOC_TEXT_MAX]} for r in hub.conn.execute(
        "SELECT name, text FROM project_docs WHERE server_id = ? AND key = ? ORDER BY name",
        (hub.srv["id"], row["key"]))]
    return {
        "kind": row.get("kind") or "unknown", "path": row.get("path") or "",
        "found_by": list(f.get("found_by") or []), "kinds": list(f.get("kinds") or []),
        "components": [{"rel": c.get("rel") or "", "kind": c.get("kind") or "unknown"}
                       for c in (f.get("components") or [])[:COMPONENTS_SHOWN] if isinstance(c, dict)],
        "git": _git(f.get("git")), "manifest": _manifest(f.get("manifests")),
        "stores": [{k: s.get(k) or "" for k in ("store", "role", "host", "port", "target")}
                   for s in f.get("stores") or [] if isinstance(s, dict)],
        "env_keys": len(env.get("keys") or []), "env_values": dict(env.get("values") or {}),
        "docs": docs,
    }


def discovery(conn, user, srv) -> dict:
    """The /discovery page: how each project was found, what is in no project (host viewers), and (owner)
    project assignments whose project is gone."""
    import json

    from . import access, db, insights, servers
    scope = access.view_scope(conn, user, srv)
    full = insights.snapshot(conn, srv["id"])
    snap = full.restrict(scope)
    projects = sorted(({"key": a["key"], "name": a["name"], "path": a["path"], "kind": a["kind"] or "unknown",
                        "found_by": a["found_by"], "meta_only": a["meta_only"]} for a in snap.areas if a.get("project")),
                      key=lambda p: (p["name"].lower(), p["key"]))
    pseudo = sorted(({"key": a["key"], "name": a["name"], "containers": [c.get("name") for c in a["containers"]]}
                     for a in snap.areas if not a.get("project")), key=lambda p: (p["name"].lower(), p["key"]))
    unassigned = None
    if scope.host:
        try:
            unassigned = json.loads(db.kv_get(conn, servers.kv_key("project_unassigned", srv), "") or "null")
        except ValueError:
            unassigned = None
        unassigned = unassigned if isinstance(unassigned, dict) else {"containers": [], "sites": [], "marker_dirs": [],
                                                                         "folders": [], "mounts": []}
    stale = None
    if access.member_role(conn, user, srv["id"]) == access.SUPERUSER:
        stale = [{"user": r["username"], "item": r["item"]} for r in conn.execute(
            "SELECT u.username, p.item FROM user_projects p JOIN users u ON u.id = p.user_id WHERE p.server_id = ?"
            " AND p.item NOT IN ('*', 'server') ORDER BY u.username, p.item", (srv["id"],))
            if r["item"] not in full.areas_by_key]
    has_model = conn.execute("SELECT 1 FROM projects WHERE server_id = ? LIMIT 1", (srv["id"],)).fetchone() is not None
    return {"projects": projects, "pseudo": pseudo, "unassigned": unassigned, "stale": stale, "has_model": has_model,
            "site_links": linkable_sites(conn, user, srv)}


def map_tab(request, hub) -> dict:
    """Context of the Map tab: the project diagram, None when no topology has arrived."""
    from . import projecthub, projectmap
    m = projecthub.memo(hub, "map", lambda: projectmap.build(hub))
    return {"m": m if m["nodes"] else None}


def _facts_of(row) -> dict:
    import json
    try:
        f = json.loads(row["facts"] or "{}")
    except ValueError:
        return {}
    return f if isinstance(f, dict) else {}


def _port_text(p: dict) -> str:
    inner = f'{p.get("port")}/{p.get("proto")}'
    if p.get("host_port"):
        return f'{p.get("host_ip") or "0.0.0.0"}:{p["host_port"]}→{inner}'
    return inner


def containers_of(hub) -> list[dict]:
    """The `containers` rows of the hub's project (meta/topology.json), stopped ones too, name order."""
    from . import projecthub

    def load():
        listed = {c.get("name") for c in hub.area.get("containers") or []}
        out = []
        for r in hub.conn.execute("SELECT name, state, health, image, image_id, facts FROM containers"
                                  " WHERE server_id = ? AND project_key = ? AND gone_at IS NULL ORDER BY name",
                                  (hub.srv["id"], hub.area["key"])):
            f = _facts_of(r)
            iid = (r["image_id"] or "").split(":", 1)[-1]
            out.append({"name": r["name"], "state": r["state"], "health": r["health"], "image": r["image"],
                        "image_id12": iid[:12], "restarts": f.get("restarts"), "exit": f.get("exit"),
                        "oom_killed": f.get("oom_killed"), "mem_limit": f.get("mem_limit"),
                        "started": f.get("started") or "", "finished": f.get("finished") or "",
                        "service": (f.get("compose") or {}).get("service") or "",
                        "ports": [_port_text(p) for p in f.get("ports") or [] if isinstance(p, dict)],
                        "networks": [n.get("name") for n in f.get("networks") or [] if isinstance(n, dict)],
                        "in_snapshot": r["name"] in listed})
        return out
    return projecthub.memo(hub, "containers_of", load)


def container_context(hub, name: str) -> dict:
    """The cleaned facts of one container and the server's edges touching it; a container of a project the user
    may not see is shown as "another project", without a link."""
    from . import links
    conn, sid, slug = hub.conn, hub.srv["id"], hub.srv["slug"]
    r = conn.execute("SELECT facts FROM containers WHERE server_id = ? AND name = ? AND gone_at IS NULL",
                     (sid, name)).fetchone()
    owners = {x["name"]: x["project_key"] for x in conn.execute(
        "SELECT name, project_key FROM containers WHERE server_id = ?", (sid,))}
    visible = hub.snap.areas_by_key
    site_links = linkable_sites(conn, hub.user, hub.srv)
    edges = []
    for e in conn.execute("SELECT kind, src, dst, detail FROM edges WHERE server_id = ? AND (src = ? OR dst = ?"
                          " OR (kind = 'proxy' AND detail = ?)) ORDER BY kind, src, dst, detail",
                          (sid, name, name, name)):
        if e["kind"] == "proxy" and e["detail"] == name and e["dst"] != name:
            pairs = [("in", e["src"]), ("out", e["dst"])]
        else:
            pairs = [("out", e["dst"])] if e["src"] == name else [("in", e["src"])]
        for d, other in pairs:
            href = None
            if other in owners:
                key = owners[other]
                if key not in visible:
                    other = "another project"
                else:
                    href = links.container(slug, key, other)
            elif e["kind"] == "proxy" and d == "in" and other in site_links:
                href = links.site(slug, other)
            edges.append({"kind": e["kind"], "dir": d, "other": other,
                          "detail": "" if e["kind"] == "proxy" else e["detail"], "href": href})
    return {"row": _facts_of(r) if r else None, "edges": edges}


def container_part(request, hub, c) -> dict:
    return container_context(hub, c["name"])


GIT_HISTORY = 20


def git_tab(request, hub) -> dict:
    """Context of the Git tab; a non-staff viewer gets no author name (ruling S14)."""
    from . import links
    staff = links.viewer(hub.conn, hub.user).staff
    g = hub.area.get("git")
    if isinstance(g, dict) and not staff:
        g = {**g, "authors": [], "n_authors": len(g.get("authors") or []),
             "log": [{k: v for k, v in x.items() if k != "an"} for x in g.get("log") or []]}
    history = [{"at": r["at"], "branch": r["branch"], "head12": (r["head"] or "")[:12], "dirty": r["dirty"],
                "behind": r["behind"]}
               for r in hub.conn.execute("SELECT at, branch, head, dirty, behind FROM project_git WHERE server_id = ?"
                                         " AND key = ? ORDER BY at DESC LIMIT ?",
                                         (hub.srv["id"], hub.area["key"], GIT_HISTORY))]
    return {"g": g if isinstance(g, dict) else None, "staff": staff, "history": history}


def git_badge(hub) -> str | None:
    g = hub.area.get("git")
    return str(g["dirty"]) if isinstance(g, dict) and g.get("dirty") else None


def linkable_sites(conn, user, srv) -> set:
    """Sites whose page opens for this user: a checked exposure row and inside his allowed sites (else 404)."""
    from .routes.exposure import allowed_sites
    rows = {r["site"] for r in conn.execute("SELECT site FROM exposure_sites WHERE server_id = ?", (srv["id"],))}
    allowed = allowed_sites(conn, user, srv)
    return rows if allowed is None else rows & set(allowed)


_RAISED = re.compile(r"^(\S+) on .+? (is now P|\(P)([1-4])\)?: (.+)$", re.S)


def _raised_detail(r: dict, reason: str) -> str:
    """The sub-line of an escalation event without the reason the title already says: the packages."""
    said = {x.strip().lower() for x in reason.split(";")} | {reason.lower()}
    lines = [x.strip() for x in (r.get("detail") or "").splitlines() if x.strip()]
    return " · ".join(x for x in lines if x.lower() not in said)


def history_rows(rows: list[dict]) -> list[dict]:
    """The History tab rows, easier to scan. An escalation event ("<CVE> on <server> is now P<n>: <reason>", or
    "… (P<n>): <reason>" when the priority stayed) gets its priority (`prio`), a short title and the packages as
    sub-line; neighbours of the same minute, priority and reason become one row with `n` and `items`
    [{id, href, detail}] (the first row keeps its time and icon)."""
    out: list[dict] = []
    for r in rows:
        m = _RAISED.match(r.get("title") or "") if r.get("type") == "event" else None
        if not m:
            out.append(r)
            continue
        vid, up, prio, reason = m.group(1), m.group(2).startswith("is"), int(m.group(3)), m.group(4).strip()
        item = {"id": vid, "href": r.get("href"), "detail": _raised_detail(r, reason)}
        key = (r["ts"][:16], up, prio, reason)
        last = out[-1] if out else None
        if last is not None and last.get("group") == key:
            last["items"].append(item)
            n = len(last["items"])
            last.update(n=n, href=None, eid=None, detail=reason if up else f"the priority stays P{prio}",
                        title=f"{n} vulnerabilities are now P{prio}" if up else f"{n} vulnerabilities: {reason}")
            continue
        out.append({**r, "group": key, "prio": prio, "n": 1, "items": [item],
                    "title": f"{vid} is now P{prio}" if up else f"{vid}: {reason}",
                    "detail": " · ".join(x for x in ((reason if up else ""), item["detail"]) if x)})
    return out
