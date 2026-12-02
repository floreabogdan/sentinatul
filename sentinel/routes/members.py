"""Users, invitations, /me and access requests (members-ui). Routes are added in register()."""
from __future__ import annotations

import datetime as dt
import hashlib
import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import accessreq, auth, geo, insights, invites, keyowners, loginips, mailer, mailkinds, servers
from .. import access as useraccess
from .. import pwned
from ..db import LOCAL_SERVER, audit, is_staff_email, now
from ..status import age_text
from .. import apitokens                     # next6 plan 02
from . import metokens                       # next6 plan 02: the agent-token section of /me


# ---------- helpers (no request state; servers-admin gets them through h) ----------
def managed(conn: sqlite3.Connection, user) -> dict[int, sqlite3.Row]:
    """The servers this account manages (the owner: every server), by id."""
    return {s["id"]: s for s in useraccess.managed_servers(conn, user)}


def admin_users(conn: sqlite3.Connection, user) -> list[sqlite3.Row]:
    """Accounts this admin may open: the owner all; a manager the members of his servers and himself."""
    if auth.is_superadmin(user):
        return conn.execute("SELECT * FROM users ORDER BY username").fetchall()
    ids = ",".join(str(i) for i in managed(conn, user)) or "NULL"
    return conn.execute(f"SELECT * FROM users WHERE id = ? OR id IN (SELECT user_id FROM server_members"
                        f" WHERE server_id IN ({ids})) ORDER BY username", (user["id"],)).fetchall()


def server_areas(conn: sqlite3.Connection, sid: int) -> list[dict]:
    return sorted(insights.snapshot(conn, sid).areas, key=lambda a: a["name"].lower())


def project_rows(conn: sqlite3.Connection, sid: int, exclude: int | None = None) -> list[dict]:
    """The projects of a server for the role and mail tables: name, path, domains, risk and who else sees
    each one (developers and managers see every project; a viewer his ticked ones). The owner is left out."""
    members = conn.execute("SELECT m.user_id, u.username, m.role FROM server_members m JOIN users u ON u.id = m.user_id"
                           " WHERE m.server_id = ? ORDER BY u.username", (sid,)).fetchall()
    ticked: dict[int, set] = {}
    for r in conn.execute("SELECT user_id, item FROM user_projects WHERE server_id = ?", (sid,)):
        ticked.setdefault(r[0], set()).add(r[1])
    out = []
    for a in server_areas(conn, sid):
        people = [{"name": m["username"], "role": m["role"]} for m in members if m["user_id"] != exclude and (
            m["role"] != "viewer" or ticked.get(m["user_id"], set()) & {"*", a["key"]})]
        out.append({"key": a["key"], "name": a["name"], "path": a.get("path") or "", "counts": a["counts"],
                    "score": a["score"], "level": a.get("level"), "urls": sorted(set(a.get("vhosts") or []))[:3],
                    "n_urls": len(set(a.get("vhosts") or [])), "internal": sorted(set(a.get("vhosts_internal") or []))[:2], "containers": len(a.get("containers") or []),
                    "people": people})
    return out


def signins(conn: sqlite3.Connection, settings, u) -> list[dict]:
    """Where this account logs in from (login_ips: one row per network, with country and status), plus the
    addresses that only typed wrong passwords or codes (from the audit log)."""
    bad: dict[str, dict] = {}
    for r in conn.execute("SELECT ip, COUNT(*) n, MIN(ts) first, MAX(ts) last FROM audit WHERE username = ?"
                          " AND action IN ('2fa failed', 'login failed') AND ip IS NOT NULL AND ip <> ''"
                          " GROUP BY ip", (u["username"],)):
        b = bad.setdefault(loginips.net_key(r["ip"]) or r["ip"], {"n": 0, "ip": r["ip"], "first": r["first"], "last": r["last"]})
        b["n"] += r["n"]
        b["first"], b["last"] = min(b["first"], r["first"]), max(b["last"], r["last"])
    out = []
    for r in loginips.for_user(conn, u["id"]):
        b = bad.pop(r["net"], None)
        cc = r["country"] or geo.country(settings, r["ip"])
        out.append({"id": r["id"], "ip": r["ip"], "net": r["net"], "country": geo.country_name(cc), "cc": cc,
                    "first": r["first_seen"], "last": r["last_seen"], "n": r["count"], "bad": b["n"] if b else 0,
                    "status": r["status"], "mail_error": r["mail_error"]})
    for net, b in bad.items():
        cc = geo.country(settings, b["ip"])
        out.append({"id": None, "ip": b["ip"], "net": net, "country": geo.country_name(cc), "cc": cc,
                    "first": b["first"], "last": b["last"], "n": 0, "bad": b["n"], "status": "failed"})
    out.sort(key=lambda x: x["last"] or "", reverse=True)
    return out[:50]


def activity(conn: sqlite3.Connection, u, actor, server_ids) -> list[dict]:
    """What the account did, newest first. A manager sees what happened on his servers and the sign-ins."""
    if auth.is_superadmin(actor):
        q, args = "", ()
    else:
        ids = ",".join(str(int(i)) for i in server_ids) or "NULL"
        q, args = f" AND (server_id IN ({ids}) OR action IN ('login', 'logout', '2fa enrolled', '2fa failed'))", ()
    return [dict(r) for r in conn.execute(
        f"SELECT a.*, s.name AS server_name FROM audit a LEFT JOIN servers s ON s.id = a.server_id"
        f" WHERE a.username = ?{q} ORDER BY a.id DESC LIMIT 40", (u["username"], *args))]


def parse_inv(conn: sqlite3.Connection, inv) -> dict[int, dict]:
    return useraccess.parse_invite(inv["access"], inv["role"], [s["id"] for s in servers.enabled(conn)])


def target_user(conn: sqlite3.Connection, uid: int, actor=None) -> sqlite3.Row:
    """The user an admin page is about; 404 when the actor may not open that account."""
    u = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if u is None or (actor is not None and u["id"] not in {x["id"] for x in admin_users(conn, actor)}):
        raise HTTPException(404, "Unknown user.")
    return u


def managed_target(conn: sqlite3.Connection, user, uid: int, server_id: int):
    """(target user, server) for a per-server change; 404 unless the actor manages that server and
    may open the account (a manager: members of his servers; adding someone new goes by invite)."""
    u = target_user(conn, uid, user)
    srv = managed(conn, user).get(server_id)
    if srv is None:
        raise HTTPException(404, "Unknown server.")
    return u, srv


def access_rows(conn: sqlite3.Connection, u: sqlite3.Row, srvs) -> list[dict]:
    """One row per server in `srvs`: the user's role, assigned projects and mail list there."""
    roles, mail = useraccess.memberships(conn, u["id"]), useraccess.all_scopes(conn, u["id"])
    out = []
    for s in srvs:
        names = {a["key"]: a["name"] for a in insights.snapshot(conn, s["id"]).areas}

        def named(items):
            return sorted(((k, names.get(k, k)) for k in items - {"*", "server"}), key=lambda x: x[1].lower())
        proj, ml = useraccess.projects(conn, u["id"], s["id"]), mail.get(s["id"], set())
        out.append({"s": s, "role": "owner" if auth.is_superadmin(u) else roles.get(s["id"]),
                    "assigned": proj, "all": "*" in proj, "host": "server" in proj, "projects": named(proj),
                    "mail": ml, "mail_all": "*" in ml, "mail_host": "server" in ml, "mail_projects": named(ml)})
    return out


def valid_invite(conn: sqlite3.Connection, token: str) -> sqlite3.Row | None:
    inv = conn.execute("SELECT * FROM invites WHERE token_hash = ?",
                       (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
    if inv is None or inv["used_at"] or inv["expires"] <= now():
        return None
    return inv


def back(request: Request, uid: int) -> RedirectResponse:
    """Return to the page the action came from (list or user page)."""
    return RedirectResponse(f"/admin/users/{uid}" if request.query_params.get("from") == "user"
                            else "/admin/users", status_code=303)


def register(app: FastAPI, h) -> None:
    """Add this module's routes to app. h: the helpers namespace built by web.create_app."""
    from ..web import EMAIL_RE, USERNAME_RE      # web is fully loaded when create_app calls us
    settings, render, flash, check_csrf, client_ip = h.settings, h.render, h.flash, h.check_csrf, h.client_ip
    db, current_user, superuser_user, user_admin = h.db, h.current_user, h.superuser_user, h.user_admin
    h.target_user, h.admin_users, h.managed = target_user, admin_users, managed
    h.server_areas, h.parse_inv, h.invite_text = server_areas, parse_inv, invites.describe

    def owner_locked(request: Request, u: sqlite3.Row, actor: sqlite3.Row) -> bool:
        """The owner account (auth.SUPERADMIN_EMAIL) can only be changed by itself."""
        if auth.is_superadmin(u) and u["id"] != actor["id"]:
            flash(request, f"{u['username']} is the owner account: only they can change it.", "bad")
            return True
        return False

    def make_invite(conn, request, admin, username: str, email: str, reset: bool,
                    grants: dict[int, dict] | None = None, role: str = "viewer") -> str:
        """grants: {server_id: {"role", "projects"}}; None for an access reset (memberships stay)."""
        link, sent = invites.create(conn, settings, admin["username"], client_ip(request), username, email,
                                    grants, reset=reset, role=role)
        flash(request, ("Access reset" if reset else "Invitation") + f" for {username} created" + (
            f" and mailed to {sent}." if sent else ". Send this one-time link to the person:"), link=link)
        return link

    @app.get("/admin/users", response_class=HTMLResponse)
    def users_page(request: Request, on: str = "", user=Depends(user_admin), conn: sqlite3.Connection = Depends(db)):
        mine = managed(conn, user)
        users = admin_users(conn, user)
        open_invites = conn.execute("SELECT * FROM invites WHERE used_at IS NULL AND expires > ?"
                                    " ORDER BY created DESC", (now(),)).fetchall()
        if not auth.is_superadmin(user):     # a manager sees the invitations to his servers only
            open_invites = [i for i in open_invites if set(parse_inv(conn, i)) & set(mine)]
        # ?on=<server id>: only that server's members (a server the admin manages; any other value is ignored)
        on_srv = mine.get(int(on)) if on.isdigit() else None
        if on_srv:
            users = [u for u in users if on_srv["id"] in useraccess.memberships(conn, u["id"])]
            open_invites = [i for i in open_invites if on_srv["id"] in parse_inv(conn, i)]
        names = {s["id"]: servers.label(s) for s in conn.execute("SELECT id, slug, name, alias FROM servers")}
        roles_of = {u["id"]: [(names.get(sid, f"#{sid}"), r) for sid, r in
                              sorted(useraccess.memberships(conn, u["id"]).items())
                              if sid in mine or auth.is_superadmin(user)]
                    for u in users}
        invite_access = {i["id"]: [(names.get(sid, f"#{sid}"), x["role"], len(x["projects"]))
                                   for sid, x in sorted(parse_inv(conn, i).items())
                                   if sid in mine or auth.is_superadmin(user)] for i in open_invites}
        return render(request, "users.html", user, conn=conn, users=users, invites=open_invites, on_srv=on_srv,
                      roles_of=roles_of, invite_access=invite_access,
                      invite_servers=[{"s": s, "areas": server_areas(conn, s["id"])} for s in mine.values()],
                      mail_ok=bool(settings.smtp_host and settings.smtp_from), owner=auth.is_superadmin(user),
                      roles=useraccess.ROLES, hours=settings.invite_hours, now_iso=now(),
                      waiting=len(accessreq.pending_for(conn, user)))

    @app.get("/admin/users/invite", response_class=HTMLResponse)
    def invite_page(request: Request, user=Depends(user_admin), conn: sqlite3.Connection = Depends(db)):
        """The invitation wizard: who, access (a role per server the admin manages), review and send."""
        mine = managed(conn, user)
        return render(request, "user_invite.html", user, conn=conn,
                      invite_servers=[{"s": s, "areas": server_areas(conn, s["id"])} for s in mine.values()],
                      projects={s["id"]: project_rows(conn, s["id"]) for s in mine.values()},
                      mail_ok=bool(settings.smtp_host and settings.smtp_from), roles=useraccess.ROLES,
                      hours=settings.invite_hours)

    @app.get("/admin/roles", response_class=HTMLResponse)
    def roles_page(request: Request, user=Depends(user_admin), conn: sqlite3.Connection = Depends(db)):
        """What each role can do on a server (it was the first card of the Users page)."""
        return render(request, "roles.html", user, conn=conn)

    @app.post("/admin/users/invite")
    def invite_user(request: Request, username: str = Form(""), email: str = Form(""),
                    roles: list[str] = Form([]), proj: list[str] = Form([]), csrf: str = Form(""),
                    user=Depends(user_admin), conn: sqlite3.Connection = Depends(db)):
        """Form: username, email, roles = '<server id>:<role>' (one select per server; 'none' skips it)
        and proj = '<server id>:<item>' for the projects there. Only the admin's own servers count."""
        check_csrf(request, csrf)
        username, email = username.strip().lower(), email.strip()
        picked = dict(str(v).partition(":")[::2] for v in roles)
        grants: dict[int, dict] = {}
        for sid, s in managed(conn, user).items():
            role = picked.get(str(sid), "none")
            if role not in useraccess.ROLES:
                continue
            valid = {"*", "server"} | set(insights.snapshot(conn, sid).areas_by_key)
            items = {v.partition(":")[2] for v in proj if v.partition(":")[0] == str(sid)} & valid
            grants[sid] = {"role": role, "projects": sorted(items)}
            if "*" in items:            # all projects (and the host if ticked) replaces a list
                grants[sid]["projects"] = ["*"] + (["server"] if "server" in items else [])
        if not USERNAME_RE.match(username):
            flash(request, "Username: 2–32 characters, lowercase letters, digits, dot, dash, underscore.", "bad")
        elif email and not EMAIL_RE.match(email):
            flash(request, "That e-mail address does not look right.", "bad")
        elif email.lower() == auth.SUPERADMIN_EMAIL:
            flash(request, "That address belongs to the owner account.", "bad")
        elif not grants:
            flash(request, "Pick a role on at least one server.", "bad")
        elif conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            flash(request, f"User {username} already exists." + (" Give them a role on their user page." if
                  auth.is_superadmin(user) else " Ask the owner to add them to your server."), "bad")
        else:
            make_invite(conn, request, user, username, email, reset=False, grants=grants)
            return RedirectResponse("/admin/users#pending", status_code=303)
        return RedirectResponse("/admin/users/invite", status_code=303)      # the wizard again, with the message

    @app.get("/admin/users/{uid}", response_class=HTMLResponse)
    def user_page(request: Request, uid: int, on: int = 0, user=Depends(user_admin),
                  conn: sqlite3.Connection = Depends(db)):
        u = target_user(conn, uid, user)
        mine = list(managed(conn, user).values())
        rows = access_rows(conn, u, mine)
        # the server whose mail list the form edits: ?on=<id>, else the first one the user is a member of
        cur = next((r for r in rows if r["s"]["id"] == on and r["role"]), None) \
            or next((r for r in rows if r["role"]), None)
        ids = [s["id"] for s in mine]
        return render(request, "user.html", user, conn=conn, who=u, rows=rows, cur=cur, roles=useraccess.ROLES,
                      kinds=mailkinds.get(conn, u["id"], cur["s"]["id"]) if cur else None, KINDS=mailkinds.KINDS,
                      areas={s["id"]: server_areas(conn, s["id"]) for s in mine},
                      projects={s["id"]: project_rows(conn, s["id"], u["id"]) for s in mine},
                      signins=signins(conn, settings, u), acts=activity(conn, u, user, ids),
                      keys=keyowners.for_user(conn, u["id"], ids), maybe=keyowners.maybe_theirs(conn, u, ids),
                      mail_ok=bool(settings.smtp_host and settings.smtp_from), now_iso=now(),
                      owner=auth.is_superadmin(u), me_owner=auth.is_superadmin(user), mail_to=settings.mail_to)

    @app.post("/admin/users/{uid}/login-ips/{lid}/remove")
    def remove_login_ip(request: Request, uid: int, lid: int, csrf: str = Form(""),
                        user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        """Owner only: forget one login network of a user (it stops naming him)."""
        check_csrf(request, csrf)
        u = target_user(conn, uid)
        r = loginips.remove(conn, uid, lid)
        if r is None:
            raise HTTPException(404)
        audit(conn, user["username"], client_ip(request), "login ip removed", f"{r['ip']} of {u['username']}")
        flash(request, f"{r['ip']} removed from {u['username']}'s sign-ins.")
        return RedirectResponse(f"/admin/users/{uid}#signins", status_code=303)

    @app.post("/admin/users/{uid}/staff")
    def set_staff(request: Request, uid: int, staff: str = Form(""), csrf: str = Form(""),
                  user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        """Owner only: Redwood staff (sees every person's name next to an IP) or an external client."""
        check_csrf(request, csrf)
        u = target_user(conn, uid)
        if auth.is_superadmin(u):
            raise HTTPException(404)
        on = staff == "1"
        conn.execute("UPDATE users SET staff = ? WHERE id = ?", (int(on), uid))
        conn.commit()
        audit(conn, user["username"], client_ip(request), "user staff on" if on else "user staff off", u["username"])
        flash(request, f"{u['username']} is now {'Redwood staff' if on else 'an external client'}.")
        return RedirectResponse(f"/admin/users/{uid}#account", status_code=303)

    def my_mail_choices(conn, user, sid: int) -> tuple[bool, list[dict], bool]:
        """What this user may tick in his own mail list on server `sid`: (Everything, areas, Server).
        A viewer only his assigned projects (Server only when assigned); a developer or manager all."""
        areas = server_areas(conn, sid)
        if useraccess.memberships(conn, user["id"]).get(sid) != "viewer":
            return True, areas, True
        mine = useraccess.projects(conn, user["id"], sid)
        return False, [a for a in areas if "*" in mine or a["key"] in mine], "server" in mine

    @app.get("/me", response_class=HTMLResponse)
    def my_page(request: Request, on: int = 0, user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """The sidebar user: the owner gets his full user page, everyone else his roles (read-only)
        and his own mail list on one server (`on`, default the first he sees)."""
        if auth.is_superadmin(user):
            return RedirectResponse(f"/admin/users/{user['id']}", status_code=303)
        me = {k: user[k] for k in ("username", "email", "created", "last_login")}   # never the secrets
        rows = access_rows(conn, user, servers.visible(conn, user))
        cur = next((r for r in rows if r["s"]["id"] == on), rows[0] if rows else None)
        everything, areas, host = my_mail_choices(conn, user, cur["s"]["id"]) if cur else (False, [], False)
        return render(request, "me.html", user, conn=conn, me=me, rows=rows, totp=bool(user["totp_secret"]),
                      kinds=mailkinds.get(conn, user["id"], cur["s"]["id"]) if cur else None, KINDS=mailkinds.KINDS,
                      cur=cur, mail_everything=everything, mail_areas=areas, mail_host=host,
                      mail_ok=bool(settings.smtp_host and settings.smtp_from),
                      can_request=accessreq.can_request(conn, user), signins=signins(conn, settings, user),
                      agent=metokens.section(conn, user))

    @app.post("/me/mail")
    def my_mail(request: Request, server_id: int = Form(0), scope: list[str] = Form([]), csrf: str = Form(""),
                k_high: str = Form(""), k_medium: str = Form(""), k_digest: str = Form(""), k_approvals: str = Form(""),
                user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """A member picks his own mail list on one of his servers, never beyond what he may see there."""
        check_csrf(request, csrf)
        srv = next((s for s in servers.visible(conn, user) if s["id"] == server_id), None)
        if srv is None or auth.is_superadmin(user):      # the owner edits his mail on his user page
            raise HTTPException(404, "Unknown server.")
        keys = {a["key"] for a in insights.snapshot(conn, srv["id"]).areas}
        if useraccess.memberships(conn, user["id"]).get(srv["id"]) == "viewer":
            want = useraccess.effective_mail(set(scope), useraccess.projects(conn, user["id"], srv["id"]), keys)
        else:
            want = set(scope) & ({"*", "server"} | keys)
            if "*" in want:
                want = {"*"}
        useraccess.set_scopes(conn, user["id"], srv["id"], want)
        kinds = mailkinds.from_form({"k_high": k_high, "k_medium": k_medium, "k_digest": k_digest, "k_approvals": k_approvals})
        mailkinds.put(conn, user["id"], srv["id"], kinds, commit=False)
        conn.commit()
        audit(conn, user["username"], client_ip(request), "mail list changed",
              f"{user['username']} on {srv['slug']} (self): {', '.join(sorted(want)) or 'none'}", server_id=srv["id"])
        flash(request, f"Your mail from {servers.label(srv)}: " + (
            "all" if "*" in want else f"{len(want)} selection(s)" if want else "none") + "."
              + ("" if user["email"] else " You have no e-mail address yet, so nothing is sent."))
        return RedirectResponse(f"/me?on={srv['id']}#mail", status_code=303)

    @app.post("/admin/users/{uid}/member")
    def set_member(request: Request, uid: int, server_id: int = Form(...), role: str = Form(...),
                   csrf: str = Form(""), next: str = Form(""), user=Depends(user_admin),
                   conn: sqlite3.Connection = Depends(db)):
        """The user's role on one server (manager/developer/viewer), or 'none' to take the server."""
        check_csrf(request, csrf)
        u, srv = managed_target(conn, user, uid, server_id)
        if role not in (*useraccess.ROLES, "none"):
            raise HTTPException(400, "Unknown role.")
        if auth.is_superadmin(u):
            raise HTTPException(400, "The owner sees every server; he has no role to change.")
        before = useraccess.memberships(conn, uid).get(srv["id"])
        if role == "none":
            if useraccess.remove_member(conn, uid, srv["id"]):
                useraccess.log(conn, user["username"], client_ip(request), "member removed",
                               f"{u['username']} -{srv['slug']}", uid, server_id=srv["id"])
            flash(request, f"{u['username']} no longer sees {servers.label(srv)}."
                  + ("" if useraccess.memberships(conn, uid) else
                     " They have no server left: they only see a 'No servers yet' page."),
                  "ok" if useraccess.memberships(conn, uid) else "bad")
        elif role != before:
            useraccess.set_member(conn, uid, srv["id"], role, user["username"])
            useraccess.log(conn, user["username"], client_ip(request), "member set",
                           f"{u['username']} on {srv['slug']}: {before or 'none'} → {role}", uid, server_id=srv["id"])
            flash(request, f"{u['username']} is now {role} on {servers.label(srv)}.")
        if uid == user["id"] and not useraccess.managed_servers(conn, user):
            return RedirectResponse("/", status_code=303)
        if next.startswith(f"/s/{srv['slug']}/settings/"):                # the Members tab of the server settings
            return RedirectResponse(next, status_code=303)
        if uid not in {x["id"] for x in admin_users(conn, user)}:          # no longer on his servers
            return RedirectResponse("/admin/users", status_code=303)
        return RedirectResponse(f"/admin/users/{uid}?on={srv['id']}#servers", status_code=303)

    @app.post("/admin/users/{uid}/projects")
    def set_projects(request: Request, uid: int, server_id: int = Form(...), items: list[str] = Form([]),
                     csrf: str = Form(""), user=Depends(user_admin), conn: sqlite3.Connection = Depends(db)):
        """The user's assigned projects on one server: what a viewer sees, where a developer may act."""
        check_csrf(request, csrf)
        u, srv = managed_target(conn, user, uid, server_id)
        if auth.is_superadmin(u):
            raise HTTPException(400, "The owner sees every project.")
        if srv["id"] not in useraccess.memberships(conn, uid):
            raise HTTPException(400, f"{u['username']} is not a member of {servers.label(srv)}: give them a role first.")
        valid = {"*", "server"} | set(insights.snapshot(conn, srv["id"]).areas_by_key)
        if set(items) - valid:
            raise HTTPException(400, "Unknown project.")
        want = {"*"} | (set(items) & {"server"}) if "*" in items else set(items)
        useraccess.set_projects(conn, uid, srv["id"], want, user["username"])
        useraccess.log(conn, user["username"], client_ip(request), "projects assigned",
                       f"{u['username']} on {srv['slug']}", uid, server_id=srv["id"])
        flash(request, f"Projects of {u['username']} on {servers.label(srv)} saved.")
        return RedirectResponse(f"/admin/users/{uid}?on={srv['id']}#servers", status_code=303)

    @app.post("/admin/users/{uid}/notify")
    def set_notify(request: Request, uid: int, scope: list[str] = Form([]), server_id: int = Form(LOCAL_SERVER),
                   k_high: str = Form(""), k_medium: str = Form(""), k_digest: str = Form(""), k_approvals: str = Form(""),
                   csrf: str = Form(""), user=Depends(user_admin), conn: sqlite3.Connection = Depends(db)):
        """The user's mail list on one server (a viewer is only mailed within his assigned projects)."""
        check_csrf(request, csrf)
        u, srv = managed_target(conn, user, uid, server_id)
        back_to = f"/admin/users/{uid}?on={srv['id']}#mail"
        if owner_locked(request, u, user):
            return RedirectResponse(back_to, status_code=303)
        if not auth.is_superadmin(u) and srv["id"] not in useraccess.memberships(conn, uid):
            flash(request, f"{u['username']} has no access to {servers.label(srv)}: give them a role first.", "bad")
            return RedirectResponse(back_to, status_code=303)
        valid = {"*", "server"} | {a["key"] for a in insights.snapshot(conn, srv["id"]).areas}
        want = set(scope) & valid
        if "*" in want:
            want = {"*"}
        useraccess.set_scopes(conn, uid, srv["id"], want)
        mailkinds.put(conn, uid, srv["id"], mailkinds.from_form(
            {"k_high": k_high, "k_medium": k_medium, "k_digest": k_digest, "k_approvals": k_approvals}), commit=False)
        conn.commit()
        audit(conn, user["username"], client_ip(request), "mail list changed",
              f"{u['username']} on {srv['slug']}: {', '.join(sorted(want)) or 'none'}", server_id=srv["id"])
        flash(request, f"Mail of {u['username']} on {servers.label(srv)}: " + (
            "all" if "*" in want else f"{len(want)} selection(s)" if want else "none") + "."
              + ("" if u["email"] else " They have no e-mail address yet, so nothing is sent."))
        return RedirectResponse(back_to, status_code=303)

    @app.post("/admin/users/{uid}/email")
    def set_email(request: Request, uid: int, email: str = Form(""), csrf: str = Form(""),
                  user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        u = target_user(conn, uid)
        email = email.strip()
        if auth.is_superadmin(u):
            flash(request, "The owner's e-mail is fixed in the code.", "bad")
        elif email and not EMAIL_RE.match(email):
            flash(request, "That e-mail address does not look right.", "bad")
        elif email.lower() == auth.SUPERADMIN_EMAIL:
            flash(request, "That address belongs to the owner account.", "bad")
        else:
            conn.execute("UPDATE users SET email = ? WHERE id = ?", (email or None, uid))
            conn.commit()
            audit(conn, user["username"], client_ip(request), "e-mail changed", f"{u['username']}: {email or '-'}")
            flash(request, f"E-mail of {u['username']} saved.")
        return RedirectResponse(f"/admin/users/{uid}", status_code=303)

    def own_step_up(request: Request, conn, user, u, code: str, what: str) -> bool:
        """Resetting one's own access or 2FA hands a new link / a new pairing to whoever holds this session, so a
        stolen session could take the account over: it needs a fresh 2FA code (auth.step_up, with its lockout).
        Resetting someone else does not."""
        if u["id"] != user["id"]:
            return True
        checked = auth.step_up(conn, user, client_ip(request), code, "own reset refused", what,
                                 session=request.session)
        if checked != "ok":
            flash(request, f"{auth.STEP_UP_TEXT[checked]} Nothing was reset.", "bad")
        return checked == "ok"

    @app.post("/admin/users/{uid}/reset")
    def reset_user(request: Request, uid: int, code: str = Form(""), csrf: str = Form(""),
                   user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        u = target_user(conn, uid)
        if not owner_locked(request, u, user) and own_step_up(request, conn, user, u, code, "access reset"):
            make_invite(conn, request, user, u["username"], u["email"] or "", reset=True, role=u["role"])
        return back(request, uid)

    @app.post("/admin/users/{uid}/reset-2fa")
    def reset_2fa(request: Request, uid: int, code: str = Form(""), csrf: str = Form(""),
                  user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        u = target_user(conn, uid)
        if owner_locked(request, u, user) or not own_step_up(request, conn, user, u, code, "2fa reset"):
            return back(request, uid)
        auth.reset_totp(conn, u["username"])
        conn.execute("UPDATE users SET session_token = NULL WHERE id = ?", (uid,))
        conn.commit()
        audit(conn, user["username"], client_ip(request), "2fa reset", u["username"])
        flash(request, f"2FA of {u['username']} reset: they pair a new authenticator at the next login.")
        if uid == user["id"]:
            request.session.clear()
            return RedirectResponse("/login", status_code=303)
        return back(request, uid)

    @app.post("/admin/users/{uid}/delete")
    def delete_user(request: Request, uid: int, csrf: str = Form(""), user=Depends(superuser_user),
                    conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        u = target_user(conn, uid)
        if uid == user["id"]:
            flash(request, "You cannot delete your own account.", "bad")
        elif auth.is_superadmin(u):
            flash(request, f"{u['username']} is the owner account and cannot be deleted.", "bad")
        else:
            conn.execute("DELETE FROM users WHERE id = ?", (uid,))
            conn.execute("DELETE FROM invites WHERE username = ?", (u["username"],))
            apitokens.revoke_user(conn, uid)          # next6 plan 02: his tokens die with him (SQLite reuses the id)
            conn.commit()
            audit(conn, user["username"], client_ip(request), "user deleted", u["username"])
            flash(request, f"User {u['username']} deleted.")
        return RedirectResponse("/admin/users", status_code=303)

    @app.post("/admin/invites/{iid}/revoke")
    def revoke_invite(request: Request, iid: int, csrf: str = Form(""), user=Depends(user_admin),
                      conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        inv = conn.execute("SELECT * FROM invites WHERE id = ?", (iid,)).fetchone()
        # a manager revokes only invitations that are all about his servers
        if inv and (auth.is_superadmin(user) or set(parse_inv(conn, inv)) <= set(managed(conn, user))):
            conn.execute("DELETE FROM invites WHERE id = ?", (iid,))
            conn.commit()
            audit(conn, user["username"], client_ip(request), "invite revoked", inv["username"])
            flash(request, f"Invitation for {inv['username']} revoked.")
        elif inv:
            raise HTTPException(404, "Unknown invitation.")
        return RedirectResponse("/admin/users", status_code=303)

    # ---------- access requests (developers and managers ask; managers of that server, or the owner, decide) ----------
    def request_mail(conn, request, by: str, server_id: int, send) -> None:
        """Send one request mail after the DB change is committed; a failure is audited, never raised."""
        if not (settings.smtp_host and settings.smtp_from):
            return
        try:
            send(servers.get(conn, server_id) or {"name": f"server {server_id}"})
        except Exception as e:      # noqa: BLE001 — the request itself is done; the mail is a courtesy
            audit(conn, by, client_ip(request), "request mail failed", str(e)[:300], server_id=server_id)

    def decidable(conn, user, rid: int):
        """The request if this user may decide it; 404 otherwise (unknown, or another manager's server)."""
        req = accessreq.get(conn, rid)
        if not accessreq.may_decide(conn, user, req):
            raise HTTPException(404, "Unknown request.")
        return req

    @app.get("/requests", response_class=HTMLResponse)
    def requests_page(request: Request, user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        asker, pending = accessreq.can_request(conn, user), accessreq.pending_for(conn, user)
        mine = accessreq.mine(conn, user)
        own_open = any(r["status"] == "pending" for r in mine)    # demoted since: he can still cancel it
        if not (asker or pending or own_open or auth.is_superadmin(user)):
            raise HTTPException(404, "Not found.")
        at = dt.datetime.now(dt.timezone.utc)
        waiting = [{"r": r, "age": age_text(at - dt.datetime.fromisoformat(r["created_at"])),
                    "areas": server_areas(conn, r["server_id"])} for r in pending]
        return render(request, "requests.html", user, conn=conn, asker=asker, waiting=waiting,
                      mine=mine, requestable=accessreq.requestable(conn, user),
                      roles=useraccess.ROLES, request_roles=accessreq.REQUEST_ROLES, note_max=accessreq.NOTE_MAX)

    @app.post("/requests")
    def request_create(request: Request, server_id: int = Form(0), role: str = Form(""), note: str = Form(""),
                       csrf: str = Form(""), user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        if not accessreq.can_request(conn, user):
            raise HTTPException(404, "Not found.")
        if accessreq.archived(conn, server_id):
            raise HTTPException(409, servers.ARCHIVED_TEXT)
        try:
            rid = accessreq.create(conn, user, server_id, role, note)
        except accessreq.RequestError as e:
            flash(request, str(e), "bad")
            return RedirectResponse("/requests", status_code=303)
        req = accessreq.get(conn, rid)
        audit(conn, user["username"], client_ip(request), "access requested",
              f"{user['username']} on {req['slug']}: {role}", server_id=server_id)
        to = [u["email"] for u in accessreq.approvers(conn, server_id) if u["email"]]
        if to:
            request_mail(conn, request, user["username"], server_id, lambda srv: mailer.send_access_request(
                settings, to, user["username"], srv, role, req["note"] or "", f"{settings.base_url}/requests"))
        flash(request, f"Request sent: {role} on {accessreq.server_label(req)}.")
        return RedirectResponse("/requests", status_code=303)

    @app.post("/requests/{rid}/cancel")
    def request_cancel(request: Request, rid: int, csrf: str = Form(""), user=Depends(current_user),
                       conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        req = accessreq.get(conn, rid)
        if req is None or req["user_id"] != user["id"]:
            raise HTTPException(404, "Unknown request.")
        try:
            accessreq.cancel(conn, rid, user)
        except accessreq.RequestError as e:
            flash(request, str(e), "bad")
            return RedirectResponse("/requests", status_code=303)
        audit(conn, user["username"], client_ip(request), "access request cancelled",
              f"{req['username']} on {req['slug']}: {req['role']}", server_id=req["server_id"])
        flash(request, "Request cancelled.")
        return RedirectResponse("/requests", status_code=303)

    @app.post("/requests/{rid}/approve")
    def request_approve(request: Request, rid: int, role: str = Form(""), items: list[str] = Form([]),
                        csrf: str = Form(""), user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        req = decidable(conn, user, rid)
        if accessreq.archived(conn, req["server_id"]):
            raise HTTPException(409, servers.ARCHIVED_TEXT)
        try:
            accessreq.decide(conn, rid, user, True, role, items)
        except accessreq.RequestError as e:
            flash(request, str(e), "bad")
            return RedirectResponse("/requests", status_code=303)
        audit(conn, user["username"], client_ip(request), "access request approved",
              f"{req['username']} on {req['slug']}: {role}", server_id=req["server_id"])
        if req["email"]:
            request_mail(conn, request, user["username"], req["server_id"], lambda srv: mailer.send_request_decision(
                settings, req["email"], srv, True, role))
        flash(request, f"{req['username']} is now {role} on {accessreq.server_label(req)}.")
        return RedirectResponse("/requests", status_code=303)

    @app.post("/requests/{rid}/reject")
    def request_reject(request: Request, rid: int, csrf: str = Form(""), user=Depends(current_user),
                       conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        req = decidable(conn, user, rid)
        try:
            accessreq.decide(conn, rid, user, False)
        except accessreq.RequestError as e:
            flash(request, str(e), "bad")
            return RedirectResponse("/requests", status_code=303)
        audit(conn, user["username"], client_ip(request), "access request rejected",
              f"{req['username']} on {req['slug']}: {req['role']}", server_id=req["server_id"])
        if req["email"]:
            request_mail(conn, request, user["username"], req["server_id"], lambda srv: mailer.send_request_decision(
                settings, req["email"], srv, False, None))
        flash(request, f"Request of {req['username']} rejected.")
        return RedirectResponse("/requests", status_code=303)

    # ---------- accepting an invitation (no login: the token is the credential) ----------
    @app.get("/invite/{token}", response_class=HTMLResponse)
    def invite_form(request: Request, token: str, conn: sqlite3.Connection = Depends(db)):
        inv = valid_invite(conn, token)
        if inv is None:
            return render(request, "invite.html", invalid=True, status_code=410)
        reset = conn.execute("SELECT 1 FROM users WHERE username = ?", (inv["username"],)).fetchone() is not None
        return render(request, "invite.html", inv=inv, reset=reset, token=token,
                      what=invites.describe(conn, parse_inv(conn, inv)))

    @app.post("/invite/{token}")
    def invite_accept(request: Request, token: str, password: str = Form(...), password2: str = Form(...),
                      csrf: str = Form(""), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        inv = valid_invite(conn, token)
        if inv is None:
            return render(request, "invite.html", invalid=True, status_code=410)
        existing = conn.execute("SELECT * FROM users WHERE username = ?", (inv["username"],)).fetchone()
        error = None
        if len(password) < 12:
            error = "The password needs at least 12 characters."
        elif password != password2:
            error = "The two passwords differ."
        elif password.lower() == inv["username"]:
            error = "The password cannot be your username."
        elif pwned.refusal(settings, password):
            error = pwned.MESSAGE
        if error:
            return render(request, "invite.html", inv=inv, reset=existing is not None, token=token, error=error,
                          what=invites.describe(conn, parse_inv(conn, inv)), status_code=400)
        if existing is None:
            uid = auth.create_user(conn, inv["username"], password, "viewer", server_ids=())
            # users.role is the pre-roles column, kept meaningful for a rollback; access comes from memberships
            conn.execute("UPDATE users SET email = ?, role = ?, staff = ? WHERE id = ?",
                         (inv["email"] or None, "admin" if inv["role"] == "admin" else "viewer",
                          int(is_staff_email(inv["email"])), uid))
            useraccess.apply_invite(conn, uid, parse_inv(conn, inv))     # roles + projects chosen by the admin
            action = "invite accepted"
        else:
            uid = existing["id"]
            auth.set_password(conn, inv["username"], password)
            auth.reset_totp(conn, inv["username"])
            conn.execute("UPDATE users SET session_token = NULL WHERE id = ?", (uid,))
            apitokens.revoke_user(conn, uid)        # a token made before the reset must not outlive it
            action = "access reset used"
        conn.execute("UPDATE invites SET used_at = ? WHERE id = ?", (now(), inv["id"]))
        conn.commit()
        audit(conn, inv["username"], client_ip(request), action, f"invited by {inv['created_by']}")
        request.session.clear()
        request.session["pre_uid"] = uid
        return RedirectResponse("/2fa/setup", status_code=303)
