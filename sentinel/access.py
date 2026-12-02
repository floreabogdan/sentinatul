"""Who may see and do what, per server. Every check of the web app is decided here; deny by default.

The owner (auth.SUPERADMIN_EMAIL) is superuser: every server, every action, no rows needed. Anyone
else has a role per server in server_members (manager / developer / viewer; no row = not a member,
the server does not exist for him) and assigned projects in user_projects (an area key, '*' all
projects, 'server' the host). user_scopes is only the mail list (which projects he is mailed about);
it is never read as projects. user_servers and users.role are left from before roles (rollback).
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass

from .auth import is_superadmin
from .db import LOCAL_SERVER, audit, now

ALL, HOST = "*", "server"
ROLES = ("manager", "developer", "viewer")


# ---- membership store: server_members (role per server) and user_projects (assigned projects) ----

def memberships(conn: sqlite3.Connection, uid: int) -> dict[int, str]:
    """server_id → role. The owner has none (he is superuser everywhere)."""
    return {r[0]: r[1] for r in conn.execute(
        "SELECT server_id, role FROM server_members WHERE user_id = ? ORDER BY server_id", (uid,))}


def members(conn: sqlite3.Connection, sid: int) -> list[sqlite3.Row]:
    return conn.execute("SELECT u.id, u.username, u.email, m.role FROM server_members m"
                        " JOIN users u ON u.id = m.user_id WHERE m.server_id = ? ORDER BY u.username",
                        (sid,)).fetchall()


def set_member(conn: sqlite3.Connection, uid: int, sid: int, role: str, by: str) -> None:
    if role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}")
    if not conn.execute("SELECT 1 FROM server_members WHERE user_id = ? AND server_id = ?", (uid, sid)).fetchone():
        from . import mailkinds     # a new developer starts with urgent alerts + the weekly digest
        mailkinds.new_member(conn, uid, sid, role)
    conn.execute("INSERT INTO server_members(user_id, server_id, role, added_by, added_at) VALUES(?, ?, ?, ?, ?)"
                 " ON CONFLICT(user_id, server_id) DO UPDATE SET role = excluded.role",
                 (uid, sid, role, by, now()))
    conn.commit()


def remove_member(conn: sqlite3.Connection, uid: int, sid: int) -> bool:
    """Drops the role and the assigned projects on that server; the mail list (user_scopes) is kept
    but no longer used while the user is not a member (mailer reads members only)."""
    cur = conn.execute("DELETE FROM server_members WHERE user_id = ? AND server_id = ?", (uid, sid))
    conn.execute("DELETE FROM user_projects WHERE user_id = ? AND server_id = ?", (uid, sid))
    conn.commit()
    return cur.rowcount > 0


def projects(conn: sqlite3.Connection, uid: int, sid: int) -> set[str]:
    return {r[0] for r in conn.execute("SELECT item FROM user_projects WHERE user_id = ? AND server_id = ?",
                                       (uid, sid))}


def visible_servers(conn: sqlite3.Connection, user) -> list[sqlite3.Row]:
    """The one gate for every server-scoped page: the owner every enabled server, anyone else the
    enabled servers where he is a member. Local first, then by id. No user → nothing."""
    from .servers import enabled
    if not user:
        return []
    if is_superadmin(user):
        return enabled(conn)
    return conn.execute(
        "SELECT s.* FROM servers s JOIN server_members m ON m.server_id = s.id WHERE m.user_id = ?"
        " AND ((s.enabled = 1 AND s.shadow_of IS NULL) OR s.id = ?) ORDER BY s.id", (user["id"], LOCAL_SERVER)).fetchall()


def set_projects(conn: sqlite3.Connection, uid: int, sid: int, items, by: str) -> None:
    """Replace the assigned projects of a user on a server."""
    conn.execute("DELETE FROM user_projects WHERE user_id = ? AND server_id = ?", (uid, sid))
    ts = now()
    conn.executemany("INSERT INTO user_projects(user_id, server_id, item, assigned_by, assigned_at)"
                     " VALUES(?, ?, ?, ?, ?)", [(uid, sid, it, by, ts) for it in sorted(set(items))])
    conn.commit()


# ---- policy: every permission and visibility decision is made here, deny by default ----

SUPERUSER = "superuser"
PERMS = ("host_view", "host_act", "container_act", "accept", "ai", "members", "audit_server",
         "server_settings", "probe_key", "probe_pause")
PERMS += ("logs", "datastore")      # probe 2.0 reads (plan 05, rulings S2/S10)
PERMS += ("fix_order",)          # plan 10: "Order a fix PR"


@dataclass(frozen=True)
class Scope:
    """What a user sees on one server. tids None = every target; host = host pages and host events;
    projects None = every project, else the area keys in scope."""
    tids: frozenset[int] | None
    host: bool
    projects: frozenset[str] | None

    @property
    def limited(self) -> bool:
        return self.tids is not None


FULL = Scope(None, True, None)
NOTHING = Scope(frozenset(), False, frozenset())


def member_role(conn: sqlite3.Connection, user, sid: int) -> str | None:
    """'superuser' for the owner, else the user's role on that server, None = not a member."""
    if not user:
        return None
    if is_superadmin(user):
        return SUPERUSER
    row = conn.execute("SELECT role FROM server_members WHERE user_id = ? AND server_id = ?",
                       (user["id"], sid)).fetchone()
    return row[0] if row and row[0] in ROLES else None


def is_manager_anywhere(conn: sqlite3.Connection, user) -> bool:
    """The owner, or a manager of at least one server he can see (managed_servers is not empty): opens
    Users and the user pages, and lifts the AI quota. A manager role on a disabled server gives nothing."""
    return bool(managed_servers(conn, user))


def _snap(conn: sqlite3.Connection, sid: int):
    from .insights import snapshot
    return snapshot(conn, sid)


def _keys(snap, items: set[str]) -> set[str]:
    """Assigned items → the area keys that exist now ('*' = every project)."""
    return set(snap.areas_by_key) if ALL in items else {i for i in items if i in snap.areas_by_key}


def _assigned(conn: sqlite3.Connection, user, sid: int, host: bool) -> Scope:
    """The scope of a user's assigned projects (plus the host targets when host)."""
    items = projects(conn, user["id"], sid)
    snap = _snap(conn, sid)
    keys = _keys(snap, items)
    tids = snap.scope_tids(keys | ({HOST} if host else set()))     # no '*' in it: never None
    return Scope(frozenset(tids or ()), host, frozenset(keys))


def view_scope(conn: sqlite3.Connection, user, srv, show_all: bool = False) -> Scope:
    """What the user sees on srv. Owner/manager: everything. Developer: everything, or only his
    projects (+ host) when show_all is off and he has projects. Viewer: only his projects; the host
    only with 'server'; show_all ignored. Not a member: nothing."""
    role = member_role(conn, user, srv["id"]) if srv else None
    if role in (SUPERUSER, "manager"):
        return FULL
    if role == "developer":
        items = projects(conn, user["id"], srv["id"])
        if show_all or not items or ALL in items:
            return FULL
        return _assigned(conn, user, srv["id"], host=True)
    if role == "viewer":
        items = projects(conn, user["id"], srv["id"])
        return _assigned(conn, user, srv["id"], host=HOST in items) if items else NOTHING
    return NOTHING


def perm_scope(conn: sqlite3.Connection, user, srv) -> Scope:
    """The most a user may see on srv (for 404 decisions on direct links)."""
    return view_scope(conn, user, srv, show_all=True)


def own_scope(conn: sqlite3.Connection, user, srv) -> Scope:
    """The user's own assigned projects on srv (for acting): owner/manager everything, developer his
    projects + host targets (none without projects), viewer nothing."""
    role = member_role(conn, user, srv["id"]) if srv else None
    if role in (SUPERUSER, "manager"):
        return FULL
    if role == "developer":
        items = projects(conn, user["id"], srv["id"])
        return _assigned(conn, user, srv["id"], host=True) if items else NOTHING
    return NOTHING


def _own_keys(conn: sqlite3.Connection, user, sid: int) -> tuple[object, set[str]]:
    snap = _snap(conn, sid)
    return snap, _keys(snap, projects(conn, user["id"], sid))


def can(conn: sqlite3.Connection, user, srv, perm: str, *, container: str | None = None,
        target_id: int | None = None, project: str | None = None) -> bool:
    """May the user do perm on srv? container: for container_act; target_id: for accept (None = a
    risk accepted on every target)."""
    if perm not in PERMS:
        raise ValueError(f"unknown permission {perm!r}")
    role = member_role(conn, user, srv["id"]) if srv else None
    if role is None:
        return False
    if role == SUPERUSER:
        return True
    if perm == "server_settings":
        return False
    if role == "manager" or perm == "ai":
        return True
    if perm == "datastore":             # owner and manager only (returned above)
        return False
    if perm == "host_view":
        return role == "developer" or HOST in projects(conn, user["id"], srv["id"])
    if role != "developer":
        return False
    if perm == "logs":                  # a developer: a container or a project of his assignment
        if container:
            snap, keys = _own_keys(conn, user, srv["id"])
            return any(c.get("name") == container for k in keys for c in snap.areas_by_key[k]["containers"])
        if project:
            return project in _own_keys(conn, user, srv["id"])[1]
        return False
    if perm == "fix_order":
        return bool(project) and project in _own_keys(conn, user, srv["id"])[1]
    if perm == "container_act":
        if project is not None:      # a project action (S2): the project must be one of his assigned ones
            return project in _own_keys(conn, user, srv["id"])[1]
        if not container:
            return False
        snap, keys = _own_keys(conn, user, srv["id"])
        return any(c.get("name") == container for k in keys for c in snap.areas_by_key[k]["containers"])
    if perm == "accept":
        if target_id is None:
            return False
        snap, keys = _own_keys(conn, user, srv["id"])
        return any(target_id in snap.areas_by_key[k]["tids"] for k in keys)
    return False         # host_act, members, audit_server, probe_key, probe_pause


def tid_sql(scope: Scope, col: str = "target_id") -> str:
    """SQL condition limiting rows to the scope's targets: '1' everything, '0' nothing."""
    if scope.tids is None:
        return "1"
    if not scope.tids:
        return "0"
    return f"{col} IN ({','.join(str(int(t)) for t in sorted(scope.tids))})"


def scope_containers(conn: sqlite3.Connection, sid: int, scope: Scope) -> set[str] | None:
    """Container names of the scope's projects; None = every container (an unlimited scope)."""
    if not scope.limited:
        return None
    snap = _snap(conn, sid)
    keys = set(snap.areas_by_key) if scope.projects is None else set(scope.projects)
    return {c["name"] for k in keys if k in snap.areas_by_key
            for c in snap.areas_by_key[k]["containers"] if c.get("name")}


CONTAINER_KINDS = ("restart_container", "update_container", "stop_container", "start_container",
                   "rollback_container", "isolate_container", "reconnect_container")
PROJECT_KINDS = ("stop_project", "start_project", "deploy_commit", "run_recipe")


def action_target(kind: str, params: dict) -> dict:
    """What an action acts on: {"container": name}, {"project": area key}, or {} (the host: IP blocks, key
    removal, a recipe of the server itself, an unknown kind)."""
    params = params or {}
    if kind in CONTAINER_KINDS:
        return {"container": str(params.get("container") or "")}
    if kind in PROJECT_KINDS and params.get("project"):
        return {"project": str(params["project"])}
    return {}


def action_perm(kind: str, params: dict) -> tuple[str, dict]:
    """The permission (and can() keywords) proposing, approving or rejecting an action needs: a
    container action that container's container_act, a project action its project's container_act (S2),
    anything else (IP blocks, key removal, an unknown kind) host_act."""
    target = action_target(kind, params)
    return ("container_act", target) if target else ("host_act", {})


def may_act(conn: sqlite3.Connection, user, srv, kind: str, params: dict) -> bool:
    perm, kw = action_perm(kind, params)
    return can(conn, user, srv, perm, **kw)


def sees_event(scope: Scope, event_scope: str | None) -> bool:
    """An event's scope is area keys (comma separated) or NULL/'server' (the host): a limited scope sees
    the events of its projects, and the host's only when it has the host."""
    if not scope.limited:
        return True
    allowed = set(scope.projects or ()) | ({HOST} if scope.host else set())
    return bool(allowed & set((event_scope or HOST).split(",")))


def sees_action(scope: Scope, kind: str, params: dict, names: set[str] | None) -> bool:
    """May a scope see an action: container actions on its projects' containers (`names` from
    scope_containers), every other kind (IP blocks, key removal) only with the host."""
    if not scope.limited:
        return True
    if kind in CONTAINER_KINDS:
        return names is not None and params.get("container") in names
    if kind in PROJECT_KINDS and (params or {}).get("project"):
        return scope.projects is None or params["project"] in scope.projects
    return scope.host


def managed_servers(conn: sqlite3.Connection, user) -> list[sqlite3.Row]:
    """Servers whose members `user` may change: the owner every enabled one, a manager his own."""
    from . import servers   # local import: servers imports this module
    if not user:
        return []
    if is_superadmin(user):
        return servers.enabled(conn)
    mine = {sid for sid, r in memberships(conn, user["id"]).items() if r == "manager"}
    return [s for s in visible_servers(conn, user) if s["id"] in mine]


def effective_mail(mail: set[str], assigned: set[str], keys: set[str]) -> set[str]:
    """What a viewer is mailed about on a server: his mail list cut to what he may see there.
    `keys` = the server's project (area) keys. In `mail`, '*' is every project and the host; in
    `assigned`, '*' is every project (the host only with 'server'). A stale subscription never leaks."""
    want = (set(keys) | {HOST} if ALL in mail else set()) | (set(mail) - {ALL})
    may = (set(keys) if ALL in assigned else set()) | (set(assigned) - {ALL})
    return want & may


def scopes(conn: sqlite3.Connection, uid: int, sid: int) -> set[str]:
    """The user's mail list on one server (user_scopes)."""
    return {r[0] for r in conn.execute("SELECT scope FROM user_scopes WHERE user_id = ? AND server_id = ?",
                                       (uid, sid))}


def all_scopes(conn: sqlite3.Connection, uid: int) -> dict[int, set[str]]:
    out: dict[int, set[str]] = {}
    for r in conn.execute("SELECT server_id, scope FROM user_scopes WHERE user_id = ?", (uid,)):
        out.setdefault(r[0], set()).add(r[1])
    return out


def set_scopes(conn: sqlite3.Connection, uid: int, sid: int, want) -> None:
    conn.execute("DELETE FROM user_scopes WHERE user_id = ? AND server_id = ?", (uid, sid))
    conn.executemany("INSERT INTO user_scopes(user_id, server_id, scope) VALUES(?, ?, ?)",
                     [(uid, sid, sc) for sc in sorted(set(want))])


def _invite_entry(role: str, items) -> dict:
    items = sorted({str(x) for x in items})
    return {"role": role, "projects": [ALL] + ([HOST] if HOST in items else []) if ALL in items else items}


def parse_invite(raw: str | None, invite_role: str = "viewer",
                 enabled_ids=(LOCAL_SERVER,)) -> dict[int, dict]:
    """invites.access → {server_id: {"role": r, "projects": [...]}}.
    Also reads the part-2 shape {sid: [scopes]} (role from the invite: admin → manager, viewer →
    viewer). NULL (before part 2): redwood-staging as viewer; an old admin invite: manager on every
    enabled server (`enabled_ids`). Unknown roles become viewer: an invite never grants more by error."""
    old_role = "manager" if invite_role == "admin" else "viewer"
    base = {sid: _invite_entry(old_role, []) for sid in (enabled_ids if invite_role == "admin" else (LOCAL_SERVER,))}
    if not raw:
        return base
    try:
        data = json.loads(raw)
        out = {}
        for k, v in data.items():
            if isinstance(v, dict):
                role = v.get("role") if v.get("role") in ROLES else "viewer"
                out[int(k)] = _invite_entry(role, v.get("projects") or [])
            else:
                out[int(k)] = _invite_entry(old_role, v or [])
        if out and all(isinstance(v, list) for v in data.values()) and invite_role == "admin":
            return {**base, **out}
        return out or base
    except (ValueError, TypeError, AttributeError):
        return base


def apply_invite(conn: sqlite3.Connection, uid: int, parsed: dict[int, dict], by: str = "invite") -> None:
    """Invite accepted: role and projects per server; the projects are also the first mail list."""
    known = {r[0] for r in conn.execute("SELECT id FROM servers")}
    for sid, x in parsed.items():
        if sid not in known:
            continue
        set_member(conn, uid, sid, x["role"], by)
        set_projects(conn, uid, sid, x["projects"], by)
        set_scopes(conn, uid, sid, x["projects"])
    conn.commit()


def describe(conn: sqlite3.Connection, uid: int, server_id: int | None = None) -> str:
    """Short audit text: 'redwood-staging: developer [alpha], meridian: viewer [*]'. With server_id only that
    server: the audit row is read by that server's managers, who must not learn the user's other servers."""
    roles = memberships(conn, uid)
    parts = []
    for r in conn.execute("SELECT id, slug FROM servers ORDER BY id"):
        if r[0] in roles and server_id in (None, r[0]):
            parts.append(f"{r[1]}: {roles[r[0]]} [{','.join(sorted(projects(conn, uid, r[0]))) or '-'}]")
    return ", ".join(parts) or ("no servers" if server_id is None else "none")


def log(conn: sqlite3.Connection, by: str, ip: str | None, action: str, target: str, uid: int,
        server_id: int | None = None) -> None:
    audit(conn, by, ip, action, f"{target}: {describe(conn, uid, server_id)}", server_id=server_id)
