"""Server administration (servers-admin): the servers registry, probe updates per server and the signed
probe releases. Routes are added in register(); h is the helpers namespace built by web.create_app."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import shlex
import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import access as useraccess
from .. import accessreq, auth, invites, mailer, menu, nav, parity, probeapi, probereleases, probeupdates, remotelogs, servers
from .. import dnsbl, report
from .. import status as selfstatus
# step-up 2FA (new probe key, probe Update now, yank): one lockout shared with every fresh-2FA action
from ..auth import STEP_UP_LIMIT, STEP_UP_TEXT, step_up  # noqa: F401 (STEP_UP_LIMIT: tests import it here)
from ..db import audit
from ..db import kv_get as db_kv_get

IDENTITY = ("name", "alias", "address", "ssh_user", "ssh_port", "note", "extra_domains")
# the fields each section form of the server page sends (hidden "section" input); see edit_fields
SECTIONS = {"identity": IDENTITY, "name": ("name",), "collection": ("expected_ports", "roots"),
            "actions": ("ban", "actions")}


def server_rows(conn: sqlite3.Connection, rows, settings=None) -> list[dict]:
    """What the servers pages show of each server row."""
    moment = dt.datetime.now(dt.timezone.utc)
    latest = probeupdates.latest_seq(conn)

    def ago(ts) -> str:
        t = servers.parse_time(ts)
        return selfstatus.age_text(moment - t) + " ago" if t and t <= moment else ""   # future: exact time
    return [{"s": s, "health": servers.health(s, moment, latest), "info": servers.probe_info(s),
             "roots": servers.json_list(s["project_roots"]), "actions": servers.json_list(s["actions"]),
             "blind": servers.BLIND_SPOTS.get(s["variant"], []), "local": servers.is_local(s),
             # the local server on the old collector (no probe); once it uses the probe it shows like a remote one
             "collector": not servers.uses_probe(s),
             "caps": None if not servers.uses_probe(s) or settings is None else probeapi.capabilities(settings, s["slug"]),
             "life": servers.lifecycle(s),
             "ago": {k: ago(s[k]) for k in ("last_upload_at", "last_inventory_at", "last_poll_at")}}
            for s in rows]


# which add-form fieldset a servers.ServerError message belongs to (by its first words)
ADD_SECTIONS = (("probe", ("Variant", "Update policy")),
                ("collection", ("Project root", "Expected ports")),      # "Project root '/x': ..." and "Project roots: ..."
                ("actions", ("Ban method", "Unknown action")))


def add_section(msg: str) -> str:
    return next((sec for sec, starts in ADD_SECTIONS if msg.startswith(starts)), "identity")


def install_commands(s, first: bool) -> str:
    """The shell lines of the install screen (scp flow), run from the admin's machine: a fresh private directory
    on the server (mktemp -d there, not a fixed /tmp path another local user could own first: review M-5), the
    bundle (and, for a new key, the new config.json) copied into it, then install.sh through ssh -t (sudo asks
    for a password). Every value that comes from the server row is shell-quoted (address and user are
    validated too); an IPv6 address is bracketed for scp. Empty user/address stay as quoted placeholders."""
    port = shlex.quote(str(s["ssh_port"] or 22))
    user = s["ssh_user"] or "<user>"
    address = s["address"] or "<address>"
    scp_host = f"[{address}]" if ":" in address else address
    ssh_dest = shlex.quote(f"{user}@{address}")
    scp_dest = shlex.quote(f"{user}@{scp_host}:") + '"$SP/"'
    files = "probe-bundle/*" if first else "probe-bundle/* config.json"
    run = ("sudo sh install.sh --python /usr/bin/python3 --collect-now" if first else
           "sudo sh install.sh --replace-config --python \\\"\\$(readlink -f /opt/sentinel-probe/python3)\\\"")
    # SP must be one absolute path of plain characters: a login script printing to stdout (several lines, a
    # banner) stops the chain here with a clear message instead of failing later in scp/cd (review R2-4)
    check = ('{ case "$SP" in /*[!A-Za-z0-9._/-]*) false ;; /?*) true ;; *) false ;; esac'
             ' || { echo "mktemp -d on the server did not print one path: $SP" >&2; false; }; }')
    return (f"SP=$(ssh -p {port} {ssh_dest} mktemp -d) && {check} &&\n"      # one && chain: pasted
            f"scp -P {port} -r {files} {scp_dest} &&\n"                         # together, stops at a failure
            f'ssh -t -p {port} {ssh_dest} "cd $SP && {run}"')


SET_TOKEN_COMMAND = "sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py set-token"


def ssh_line(s) -> str:
    """`ssh -p PORT user@address` of the install screen, every value shell-quoted (as install_commands)."""
    port = shlex.quote(str(s["ssh_port"] or 22))
    dest = f"{s['ssh_user'] or '<user>'}@{s['address'] or '<address>'}"
    return f"ssh -p {port} {shlex.quote(dest)}"


RE_SHA256 = re.compile(r"[0-9a-f]{64}")


def tar_ok(base_url: str) -> bool:
    """The install bundle flow only over https: root runs what it downloads (review I-1)."""
    return base_url.lower().startswith("https://")


def tar_commands(s, base_url: str, seq: int, sha256: str, config_json: str) -> str:
    """The first install from the install bundle (GET /probe/install-<seq>.tar), pasted on the server in one
    shell: a fresh private directory (mktemp -d, not a fixed /tmp path another user could own), the bundle
    downloaded over https only and checked against its sha256 (shown on the install screen; the tar is
    deterministic) before anything is extracted, config.json from a quoted here-document (JSON never has a
    line "EOF"; the key is not in it), then install.sh, which asks for the key with echo off."""
    if not RE_SHA256.fullmatch(sha256):
        raise ValueError("not a sha256")
    url = shlex.quote(f"{base_url.rstrip('/')}/probe/install-{int(seq)}.tar")
    return (f"{ssh_line(s)}\n"
            f'SP=$(mktemp -d) && curl --proto \'=https\' --tlsv1.2 -fsS -o "$SP/install.tar" {url}'
            f' && echo "{sha256}  $SP/install.tar" | sha256sum -c - && tar -x -C "$SP" -f "$SP/install.tar"\n'
            f"[ -n \"$SP\" ] && cat > \"$SP/config.json\" <<'EOF'\n{config_json}\nEOF\n"
            # never in the operator's cwd: with an empty SP (mktemp failed) `cd ""` stays put (review R2-3)
            '[ -n "$SP" ] && cd "$SP" && sudo sh install.sh --python /usr/bin/python3 --collect-now')


def target_server(conn: sqlite3.Connection, sid: int) -> sqlite3.Row:
    s = servers.get(conn, sid)
    if s is None:
        raise HTTPException(404, "Unknown server.")
    return s


def ensure_not_archived(s) -> None:
    """Every POST that changes an archived server (or its findings, keys, actions): 409 (probe-fleet B13)."""
    if servers.is_archived(s):
        raise HTTPException(409, servers.ARCHIVED_TEXT)


def writable_server(conn: sqlite3.Connection, sid: int) -> sqlite3.Row:
    """target_server of a POST: an archived server is read-only."""
    s = target_server(conn, sid)
    ensure_not_archived(s)
    return s


def edit_fields(s, form: dict) -> dict:
    """The servers.update fields of an edit form. Each section of the server page posts its own fields and a
    hidden section=<name> (SECTIONS): those fields are taken, an empty one clears the value (FastAPI turns an
    empty optional field into None, so presence cannot be read from the value). Without a section only the
    non-empty fields count. The local server takes the identity fields only (its ports, roots and actions come
    from the settings)."""
    section = SECTIONS.get(form.get("section") or "", ())
    form = {k: ([] if k == "actions" else "") if form.get(k) is None and k in section else form.get(k)
            for k in form}
    if "actions" in section:
        form["actions_present"] = "1"
    fields = {k: form[k] for k in IDENTITY if form.get(k) is not None}
    if not servers.is_local(s):
        if form.get("expected_ports") is not None:
            fields["expected_ports"] = form["expected_ports"]
        if form.get("roots") is not None:
            fields["project_roots"] = servers.split_roots(form["roots"])
        if form.get("ban") is not None:
            fields["ban"] = form["ban"]
        # an empty checkbox list is not sent at all: actions_present=1 tells "none ticked" from "not this section"
        if form.get("actions_present") is not None or form.get("actions") is not None:
            fields["actions"] = form.get("actions") or []
    return fields


# the section a form posts (or the old page's anchor) -> the server settings tab that holds it
SECTION_TAB = {"identity": "general", "name": "general", "collection": "collect", "indicators": "collect", "logs": "collect", "backups": "collect", "actions": "actions",
               "members": "members", "probe": "probe", "parity": "probe", "lifecycle": "danger",
               "notifications": "notifications"}


def settings_live(conn, user, sid: int):
    """The server, when its settings live under /s/<slug>/settings/ for this user (an enabled server he
    sees); None for a disabled, shadow or archived one, which keeps its page under /admin/servers/<id>."""
    return next((s for s in servers.visible(conn, user) if s["id"] == sid), None)

def back(conn, user, sid: int, section: str = "") -> RedirectResponse:
    """After a POST: back to the settings tab that holds the form."""
    s = settings_live(conn, user, sid)
    if s is None:
        return RedirectResponse(f"/admin/servers/{sid}" + (f"#{section}" if section else ""), status_code=303)
    return RedirectResponse(nav.server_path(s["slug"], f"/settings/{SECTION_TAB.get(section, 'general')}"),
                            status_code=303)


def register(app: FastAPI, h) -> None:
    """Add this module's routes to app."""
    settings, render, flash, check_csrf, client_ip = h.settings, h.render, h.flash, h.check_csrf, h.client_ip
    db, current_user, superuser_user = h.db, h.current_user, h.superuser_user

    from . import fleet     # imports this module

    # ---------- servers registry ----------
    def server_context(request, user, conn, sid: int) -> dict:
        """What the server page and the server settings show (never a probe key: that is install_page,
        the answer of a POST)."""
        s = target_server(conn, sid)
        live = not servers.is_archived(s)                                 # an archived server: read-only for all
        owner = live and useraccess.can(conn, user, s, "server_settings")  # else a manager reading his server
        members = sorted(useraccess.members(conn, sid), key=lambda m: (m["role"] != "manager", m["username"]))
        candidates = [u for u in conn.execute("SELECT id, username, email FROM users ORDER BY username")
                      if not auth.is_superadmin(u)] if owner else []
        row = server_rows(conn, [s], settings)[0]
        # what the probe made of the project roots (patterns): owner only, like the roots themselves
        rootview = probeapi.root_view(row["roots"], probeapi.root_report(settings, s["slug"])) \
            if owner and not row["local"] else None
        from .. import metaprobe
        pmeta = metaprobe.view(conn, settings, s) if not servers.is_local(s) else None
        try:
            merrs = json.loads(db_kv_get(conn, f"meta_errors:{s['slug']}") or "[]")
        except ValueError:
            merrs = []
        merrs = [e for e in merrs if isinstance(e, dict)] if isinstance(merrs, list) else []
        return dict(row=row, rootview=rootview, dnsbl=dnsbl.chips(conn, sid),
                      probe_meta=pmeta, meta_errors=merrs,     # probe 2.0: meta/probe.json and ingest problems
                      # logs-part5: what the probe shipped (settings are the owner's and the manager's only)
                      logs=remotelogs.summary(conn, s) if not servers.is_local(s) else None,
                      log_limits=(remotelogs.BUDGET_MIN, remotelogs.BUDGET_MAX),
                      bans=servers.BAN_METHODS, kinds=servers.ACTION_KINDS, code_kinds=servers.CODE_KINDS,
                      owner=owner, members=members, candidates=candidates,
                      # the local server: only once it uses the probe, and only the owner (review I2)
                      can_key=live and useraccess.can(conn, user, s, "probe_key")
                      and (not servers.is_local(s) or (servers.uses_probe(s) and auth.is_superadmin(user))),
                      reported=servers.reported_hostname(conn, sid),
                      # probe 1.7 backups (config.json): the owner and the server's managers
                      can_backups=live and servers.uses_probe(s) and useraccess.can(conn, user, s, "probe_key"),
                      backup_lines=servers.backups_text(s),
                      upd=probeupdates.page(conn, s, live and probeupdates.can_manage_probe(conn, user, s)
                                            and (not probeupdates.on_canary(conn, s, settings.probe_canary)
                                                 or auth.is_superadmin(user)),
                                            settings.probe_canary, settings.probe_auto_update, owner=owner),
                      life=fleet.lifecycle_context(conn, user, s),
                      # staging-on-probe A5: the shadow-week checklist, on redwood-staging's page, for the owner only;
                      # the report (Trivy files, both audits) only on demand: ?parity=report (review M1)
                      parity=parity.section(conn, settings,
                                            report=request.query_params.get("parity") == "report")
                      if owner and servers.is_local(s) else None)

    def server_page(request, user, conn, sid: int) -> HTMLResponse:
        """A server that is not live (disabled, shadow, archived): the settings tabs outside the server space."""
        tabs = [menu.Item(k, label, "#" + k, icon) for k, label, icon in menu.SETTINGS_TABS]
        return render(request, "settings.html", user, conn=conn, standalone=True, tabs=tabs,
                      tab="danger" if servers.is_archived(servers.get(conn, sid)) else "general",
                      requests=[], mails=[], **server_context(request, user, conn, sid))

    @app.get("/settings", response_class=HTMLResponse)
    def settings_home(request: Request, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                      srv=Depends(h.current_server)):
        if not menu.settings_view(conn, user, srv):
            raise HTTPException(404, "Not found.")
        return RedirectResponse(nav.server_path(srv["slug"], "/settings/members"), status_code=307)

    @app.get("/settings/{tab}", response_class=HTMLResponse)
    def settings_page(request: Request, tab: str, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                      srv=Depends(h.current_server)):
        """The gear: one page with a tab per part of the server's settings (the owner, or its manager)."""
        tabs = menu.settings_tabs(conn, user, srv)
        if tab not in {t.key for t in tabs}:
            raise HTTPException(404, "Not found.")
        ctx = server_context(request, user, conn, srv["id"])
        requests = [r for r in accessreq.pending_for(conn, user) if r["server_id"] == srv["id"]]
        emails = {(u["email"] or "").lower(): u["username"]
                  for u in conn.execute("SELECT username, email FROM users WHERE email IS NOT NULL")}
        mails = [{"address": a, "user": emails.get(a.lower()), "scopes": sorted(sc)}
                 for a, sc in mailer.recipients(conn, settings, srv)]
        return render(request, "settings.html", user, conn=conn, srv=srv, tab=tab, tabs=tabs,
                      requests=requests, mails=mails, report_mail=report.mail_on(conn, srv["id"]),
                      report_rcpts=report.recipients(conn, srv), **ctx)

    @app.post("/admin/servers/{sid}/backups")
    def server_backups(request: Request, sid: int, backups: str = Form(""), csrf: str = Form(""),
                       user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """The owner or a manager lists the backup files the probe watches (1.7: stat only, never read). The probe
        reads them from its config.json, so they apply with the next key or an edit of the file."""
        check_csrf(request, csrf)
        s = writable_server(conn, sid)
        if not servers.uses_probe(s) or not useraccess.can(conn, user, s, "probe_key"):
            raise HTTPException(403, "Not allowed on this server.")
        got, bad = servers.parse_backups(backups)
        if bad:
            flash(request, "Not saved: " + "; ".join(bad[:3]) + ". One per line: name: /absolute/glob", "bad")
        elif len(got) > servers.BACKUPS_MAX:
            flash(request, f"At most {servers.BACKUPS_MAX} backups (nothing saved).", "bad")
        else:
            text = "\n".join(f"{b['name']}: {b['glob']}" for b in got)
            if text != (s["backups"] or ""):
                conn.execute("UPDATE servers SET backups = ? WHERE id = ?", (text, sid))
                conn.commit()
                audit(conn, user["username"], client_ip(request), "backups watched", f"{len(got)} glob(s)", server_id=sid)
            flash(request, f"{s['slug']}: {len(got)} backup(s) watched. The probe reads them from its config.json: "
                           "generate a new key or edit the file on the server.")
        return back(conn, user, sid, "backups")

    def install_page(request, user, conn, sid: int, token: str, first: bool, invited: dict | None = None) -> HTMLResponse:
        """"Install the probe" (first=True, right after add) or "New probe key": the only response that ever
        carries the key. Answer of a POST only, never cached."""
        s = target_server(conn, sid)
        try:
            fingerprint = probereleases.fingerprint()
        except probereleases.ReleaseError:
            fingerprint = None
        latest = probeupdates.latest_seq(conn)
        # the key apart from config.json (shown once, in its own box): a first install from the install bundle,
        # or a probe that knows set-token; otherwise (no release yet, a 1.2 probe) the key goes in config.json
        bundle_sha = None
        if first and latest is not None and tar_ok(settings.base_url):
            try:
                bundle_sha = hashlib.sha256(probereleases.install_tar(settings, latest)).hexdigest()
            except probereleases.ReleaseError:
                bundle_sha = None
        # redwood-staging (Sentinel's own host, on the probe): the new key is set right there with set-token, no
        # ssh/scp from the admin's machine (review R2-2). Its probe only ever comes from an install bundle (1.3.0
        # or newer, all with set-token), so set-token even before the probe reports its commands; no sudoedit of
        # config.json (review R3-3: it leaves copies in /var/tmp). Fallback: `server rotate` (runbook §6).
        local = servers.is_local(s)
        if bundle_sha:
            flow = "tar"
        elif not first and (local or servers.supports(servers.probe_info(s), "set-token")):
            flow = "set-token"
        else:
            flow = None
        config = servers.probe_config(settings, s, "" if flow else token)
        config_json = json.dumps(config, indent=2)
        if flow == "tar":
            commands = tar_commands(s, settings.base_url, latest, bundle_sha, config_json)
        elif flow == "set-token":
            commands = SET_TOKEN_COMMAND if local else f"{ssh_line(s)}\n{SET_TOKEN_COMMAND}"
        else:
            commands = install_commands(s, first)
        resp = render(request, "server_install.html", user, conn=conn, server=s, first=first, invited=invited,
                      local=local,
                      config_json=config_json, flow=flow, token=token if flow else None,
                      config_path=servers.CONFIG_PATH, fingerprint=fingerprint, commands=commands,
                      latest_seq=latest, bundle_sha=bundle_sha,
                      python_hint="The probe needs Python 3.9 or newer: if /usr/bin/python3 is older, point --python"
                                  " at a newer one.")
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def readable(conn: sqlite3.Connection, user, sid: int) -> sqlite3.Row:
        """A server whose page the user may read: the owner any, a manager his own (managed_servers);
        anyone else 404, so the page does not tell which servers exist."""
        s = target_server(conn, sid)
        if not useraccess.can(conn, user, s, "server_settings") and \
                sid not in {m["id"] for m in useraccess.managed_servers(conn, user)}:
            raise HTTPException(404, "Unknown server.")
        return s

    def list_page(request, user, conn) -> HTMLResponse:
        """/admin/servers: the owner every server (disabled too) and the archive; a manager his own servers."""
        owner = auth.is_superadmin(user)
        rows = servers.listing(conn) if owner else useraccess.managed_servers(conn, user)
        archived = [{"s": s, "report": servers.decommission_report(s)}                 # owner only (DECISIONS)
                    for s in rows if servers.is_archived(s)] if owner else []
        rows = [s for s in rows if not servers.is_archived(s)]
        return render(request, "servers.html", user, conn=conn, rows=server_rows(conn, rows, settings), owner=owner,
                      archived=archived)

    def new_page(request, user, conn, form: dict | None = None, error: dict | None = None,
                 status_code: int = 200) -> HTMLResponse:
        """/admin/servers/new, the Add server wizard (UI v2); after a failed add (400) it keeps what was typed,
        opens on the step that caused the error and shows it there (error = {"section", "msg"})."""
        candidates = [u for u in conn.execute("SELECT id, username, email FROM users ORDER BY username")
                      if not auth.is_superadmin(u)]
        return render(request, "server_new.html", user, status_code=status_code, conn=conn,
                      bans=servers.BAN_METHODS, kinds=servers.ACTION_KINDS, code_kinds=servers.CODE_KINDS,
                      policies=servers.UI_UPDATE_POLICIES,
                      candidates=candidates,
                      f=form or {"variant": "full", "update_policy": "manual", "ban": "none", "actions": []},
                      error=error or {})

    @app.get("/admin/servers", response_class=HTMLResponse)
    def servers_page(request: Request, user=Depends(h.user_admin), conn: sqlite3.Connection = Depends(db)):
        """The owner: every server (disabled too). A manager: his servers, read-only."""
        return list_page(request, user, conn)

    @app.get("/admin/servers/new", response_class=HTMLResponse)
    def new_server_page(request: Request, user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        """Add server, a guided page of its own (it was a form under the list)."""
        return new_page(request, user, conn)

    @app.post("/admin/servers/add", response_class=HTMLResponse)
    def add_server(request: Request, slug: str = Form(""), name: str = Form(""), alias: str = Form(""),
                   address: str = Form(""), ssh_user: str = Form(""), ssh_port: str = Form(""),
                   note: str = Form(""), variant: str = Form("full"), update_policy: str = Form("manual"),
                   extra_domains: str = Form(""),
                   roots: str = Form(""), ban: str = Form("none"), actions: list[str] = Form([]),
                   manager_user: str = Form(""), manager_username: str = Form(""), manager_email: str = Form(""),
                   csrf: str = Form(""), user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        """Add a remote server, optionally with its manager (an existing user, or a new one invited). Any error:
        400 with the form as typed and nothing written. Success: the install screen (the key, once)."""
        from ..web import EMAIL_RE, USERNAME_RE      # web is fully loaded when create_app calls register
        check_csrf(request, csrf)
        form = {"slug": slug.strip().lower(), "name": name, "alias": alias, "address": address, "ssh_user": ssh_user,
                "ssh_port": ssh_port, "note": note, "variant": variant, "update_policy": update_policy,
                "extra_domains": extra_domains,
                "roots": roots, "ban": ban, "actions": actions, "manager_user": manager_user.strip(),
                "manager_username": manager_username.strip().lower(), "manager_email": manager_email.strip()}

        def bad(section: str, msg: str) -> HTMLResponse:
            return new_page(request, user, conn, form, {"section": section, "msg": msg}, status_code=400)
        manager = None
        if form["manager_user"]:
            pick = form["manager_user"]
            pick = int(pick) if pick.isascii() and pick.isdigit() else 0     # "²".isdigit() is True
            manager = conn.execute("SELECT id, username, email FROM users WHERE id = ?", (pick,)).fetchone()
            if manager is None or auth.is_superadmin(manager):
                return bad("manager", "Pick an existing user to make manager.")
            if form["manager_username"] or form["manager_email"]:
                return bad("manager", "Pick an existing user or invite a new one, not both.")
        elif form["manager_username"] or form["manager_email"]:
            if not USERNAME_RE.match(form["manager_username"]):
                return bad("manager", "Username: 2–32 characters, lowercase letters, digits, dot, dash, underscore.")
            if form["manager_email"] and not EMAIL_RE.match(form["manager_email"]):
                return bad("manager", "That e-mail address does not look right.")
            if form["manager_email"].lower() == auth.SUPERADMIN_EMAIL:
                return bad("manager", "That address belongs to the owner account.")
            if conn.execute("SELECT 1 FROM users WHERE username = ?", (form["manager_username"],)).fetchone():
                return bad("manager", f"User {form['manager_username']} already exists: pick them in the list.")
        if update_policy not in servers.UI_UPDATE_POLICIES:
            return bad("probe", "Update policy must be off or manual.")
        try:
            domains = servers.parse_domains(extra_domains)
        except servers.ServerError as e:
            return bad("identity", str(e))
        try:
            slug_ = form["slug"] or servers.suggest_slug(conn, alias, name)   # empty: made from the alias
            if not slug_:
                return bad("identity", "Give the server a display name or an alias.")
            sid, token = servers.add(conn, slug_, name, address, ssh_port, variant, servers.split_roots(roots),
                                     ban, actions, note, by=user["username"], ip=client_ip(request), alias=alias,
                                     ssh_user=ssh_user, update_policy=update_policy)
        except servers.ServerError as e:
            return bad(add_section(str(e)), str(e))
        if domains:
            conn.execute("UPDATE servers SET extra_domains = ? WHERE id = ?", (domains, sid))
            conn.commit()
        by, ip = user["username"], client_ip(request)
        invited: dict = {}
        if manager is not None:
            useraccess.set_member(conn, manager["id"], sid, "manager", by)
            useraccess.log(conn, by, ip, "manager set", manager["username"], manager["id"], server_id=sid)
            invited = {"msg": f"{manager['username']} manages this server."}
        elif form["manager_username"]:
            link, sent = invites.create(conn, settings, by, ip, form["manager_username"], form["manager_email"],
                                        {sid: {"role": "manager", "projects": ["*"]}})
            invited = {"msg": f"Invitation sent to {sent}."} if sent else \
                {"msg": f"Invitation for {form['manager_username']} created. Send this one-time link to the person:",
                 "link": link}
        return install_page(request, user, conn, sid, token, first=True, invited=invited)

    @app.get("/admin/servers/{sid}", response_class=HTMLResponse)
    def server_detail(request: Request, sid: int, user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """The owner: every server, with its settings. A server's manager: that server read-only, except
        "Generate new key" and the probe "Update now" (not on the local server). Anyone else 404."""
        readable(conn, user, sid)
        if (s := settings_live(conn, user, sid)) is not None and menu.settings_view(conn, user, s):
            q = request.url.query                       # ?parity=report keeps working on the old URL
            tab = "probe" if "parity=" in q else "general"
            return RedirectResponse(nav.server_path(s["slug"], f"/settings/{tab}") + (f"?{q}" if q else ""),
                                    status_code=303)
        return server_page(request, user, conn, sid)

    @app.post("/admin/servers/{sid}/edit")
    def edit_server(request: Request, sid: int, name: str | None = Form(None), alias: str | None = Form(None),
                    address: str | None = Form(None), ssh_user: str | None = Form(None),
                    ssh_port: str | None = Form(None), note: str | None = Form(None),
                    extra_domains: str | None = Form(None),
                    expected_ports: str | None = Form(None), roots: str | None = Form(None),
                    ban: str | None = Form(None), actions: list[str] | None = Form(None),
                    actions_present: str | None = Form(None), section: str | None = Form(None), csrf: str = Form(""),
                    user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        """Partial edit: each section of the server page posts its own fields, the rest stays as it is."""
        check_csrf(request, csrf)
        s = writable_server(conn, sid)
        fields = edit_fields(s, {"name": name, "alias": alias, "address": address, "ssh_user": ssh_user,
                                 "ssh_port": ssh_port, "note": note, "extra_domains": extra_domains,
                                 "expected_ports": expected_ports, "roots": roots,
                                 "ban": ban, "actions": actions, "actions_present": actions_present,
                                 "section": section})
        try:
            servers.update(conn, sid, by=user["username"], ip=client_ip(request), **fields)
            flash(request, f"Server {s['slug']} saved.")
        except servers.ServerError as e:
            flash(request, str(e), "bad")
        return back(conn, user, sid, section or "identity")

    @app.post("/admin/servers/{sid}/logs")
    def logs_budget(request: Request, sid: int, daily_mb: str = Form(""), csrf: str = Form(""),
                    user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        """The daily budget of shipped logs (MB of gzip): the owner only, 10–1000, audited."""
        check_csrf(request, csrf)
        s = writable_server(conn, sid)
        try:
            mb = int(daily_mb.strip())
        except ValueError:
            mb = -1
        if not remotelogs.BUDGET_MIN <= mb <= remotelogs.BUDGET_MAX:
            flash(request, f"The daily log budget must be {remotelogs.BUDGET_MIN} to {remotelogs.BUDGET_MAX} MB.", "bad")
            return back(conn, user, sid, "logs")
        old = int(s["log_daily_mb"] or 100)
        if mb != old:
            conn.execute("UPDATE servers SET log_daily_mb = ? WHERE id = ?", (mb, sid))
            conn.commit()
            audit(conn, user["username"], client_ip(request), "logs budget changed", f"{s['slug']}: {old} -> {mb} MB a day",
                  server_id=sid)
        flash(request, f"Daily log budget of {s['slug']}: {mb} MB. The probe learns it with its next batch.")
        return back(conn, user, sid, "logs")

    @app.post("/admin/servers/{sid}/key", response_class=HTMLResponse)
    def new_probe_key(request: Request, sid: int, code: str = Form(""), csrf: str = Form(""),
                      user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """"Generate new key": the owner or this server's manager, with a fresh 2FA code. The old key stops
        working at once; the new one is shown once (install_page)."""
        check_csrf(request, csrf)
        s = servers.get(conn, sid)
        if s is None or not useraccess.can(conn, user, s, "probe_key") or \
                (not auth.is_superadmin(user) and sid not in {m["id"] for m in useraccess.managed_servers(conn, user)}):
            raise HTTPException(404, "Unknown server.")
        if servers.is_local(s) and not servers.uses_probe(s):
            raise HTTPException(400, "The local server has no probe key.")
        if servers.is_local(s) and not auth.is_superadmin(user):       # Sentinel's own host: the owner only
            raise HTTPException(404, "Unknown server.")
        ensure_not_archived(s)
        checked = step_up(conn, user, client_ip(request), code, "probe key refused", s["slug"], s["id"],
                          session=request.session)
        if checked != "ok":
            flash(request, STEP_UP_TEXT[checked] + " No new key was made.", "bad")
            return back(conn, user, sid, "probe")
        try:
            token = servers.regenerate_key(conn, sid, user["username"], client_ip(request))
        except servers.ServerError as e:
            flash(request, str(e), "bad")
            return back(conn, user, sid, "probe")
        return install_page(request, user, conn, sid, token, first=False)

    def set_state(request: Request, sid: int, on: bool, csrf: str, user, conn: sqlite3.Connection):
        check_csrf(request, csrf)
        s = writable_server(conn, sid)
        try:
            servers.set_enabled(conn, sid, on, by=user["username"], ip=client_ip(request))
            flash(request, f"Server {servers.label(s)} {'enabled' if on else 'disabled'}.")
        except servers.ServerError as e:
            flash(request, str(e), "bad")
        return back(conn, user, sid, "lifecycle")

    @app.post("/admin/servers/{sid}/enable")
    def enable_server(request: Request, sid: int, csrf: str = Form(""), user=Depends(superuser_user),
                      conn: sqlite3.Connection = Depends(db)):
        return set_state(request, sid, True, csrf, user, conn)

    @app.post("/admin/servers/{sid}/disable")
    def disable_server(request: Request, sid: int, csrf: str = Form(""), user=Depends(superuser_user),
                       conn: sqlite3.Connection = Depends(db)):
        return set_state(request, sid, False, csrf, user, conn)

    @app.post("/admin/servers/{sid}/manager")
    def set_manager(request: Request, sid: int, user_id: int = Form(0), csrf: str = Form(""),
                    user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        """Make an existing user a manager of this server (the owner is everyone's superuser: not offered)."""
        check_csrf(request, csrf)
        s = writable_server(conn, sid)
        who = conn.execute("SELECT id, username, email FROM users WHERE id = ?", (user_id,)).fetchone()
        if who is None or auth.is_superadmin(who):
            flash(request, "Pick a user to make manager.", "bad")
        else:
            useraccess.set_member(conn, who["id"], sid, "manager", user["username"])
            useraccess.log(conn, user["username"], client_ip(request), "manager set", who["username"], who["id"],
                           server_id=sid)
            flash(request, f"{who['username']} now manages {servers.label(s)}.")
        return back(conn, user, sid, "members")

    @app.post("/admin/servers/{sid}/probe/policy")
    def set_probe_policy(request: Request, sid: int, policy: str = Form(""), csrf: str = Form(""),
                         user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        """Probe updates off / manual (the owner; no 2FA: it only changes what Sentinel offers at the next poll)."""
        check_csrf(request, csrf)
        s = writable_server(conn, sid)
        if servers.is_local(s):
            raise HTTPException(400, "The local server's probe policy is not set here.")
        if policy not in servers.UI_UPDATE_POLICIES:
            raise HTTPException(400, "Update policy must be off or manual.")
        servers.set_update_policy(conn, sid, policy, user["username"], client_ip(request))
        flash(request, f"Probe updates for {servers.label(s)}: {policy}.")
        return back(conn, user, sid, "probe")

    @app.post("/admin/servers/{sid}/parity/{item}")
    def parity_tick(request: Request, sid: int, item: str, do: str = Form("tick"), note: str = Form(""),
                    csrf: str = Form(""), user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        """Tick or untick one parity checklist item (staging-on-probe A5): the owner, CSRF, audited. No 2FA:
        a tick changes nothing on any server, it only records that a comparison was checked."""
        check_csrf(request, csrf)
        writable_server(conn, sid)                    # 404 unknown, 409 archived, like every server POST
        if sid != servers.LOCAL_SERVER or item not in parity.ITEMS:
            raise HTTPException(404, "Unknown checklist item.")
        try:
            if do == "untick":
                parity.untick(conn, item, user["username"], client_ip(request))
                flash(request, f"Unticked: {item}.")
            else:
                parity.tick(conn, item, user["username"], note.strip(), client_ip(request))
                flash(request, f"Ticked: {item}.")
        except parity.ChecklistError as e:
            flash(request, str(e), "bad")
        return back(conn, user, sid, "parity")

    # ---------- probe self-update per server (spec part 5 §4) ----------
    def probe_manager(request: Request, conn: sqlite3.Connection, user, sid: int, csrf: str) -> sqlite3.Row:
        """The server of a probe-update form: 404 unless the user is the owner or its manager
        (probeupdates.can_manage_probe; a manager never for the local server), like the server page itself."""
        check_csrf(request, csrf)
        s = writable_server(conn, sid)
        if not probeupdates.can_manage_probe(conn, user, s):     # the owner passes, a disabled server too
            raise HTTPException(404, "No access to that server's probe.")
        return s

    def probe_code_ok(request: Request, conn: sqlite3.Connection, user, s, code: str, what: str, failed: str) -> bool:
        checked = step_up(conn, user, client_ip(request), code, "probe update refused", f"{s['slug']}: {what}", s["id"],
                          session=request.session)
        if checked != "ok":
            flash(request, f"{STEP_UP_TEXT[checked]} {failed}", "bad")
        return checked == "ok"

    @app.post("/admin/servers/{sid}/probe/update")
    def probe_update_now(request: Request, sid: int, seq: int = Form(0), code: str = Form(""), csrf: str = Form(""),
                         unconfirmed_ok: str = Form(""), user=Depends(current_user),
                         conn: sqlite3.Connection = Depends(db)):
        """Owner or this server's manager, with a fresh TOTP code (auto-update and yank: owner only)."""
        s = probe_manager(request, conn, user, sid, csrf)
        if probeupdates.on_canary(conn, s, settings.probe_canary) and not auth.is_superadmin(user):
            # the canary and its shadow (rs-shadow): owner only
            raise HTTPException(404, "No access to that server's probe.")
        if probe_code_ok(request, conn, user, s, code, f"update to seq {seq}", "No update was requested."):
            try:
                probeupdates.request_manual(conn, s, seq, user["username"], client_ip(request),
                                            settings.probe_canary, owner=auth.is_superadmin(user),
                                            unconfirmed_ok=unconfirmed_ok == "1")
                flash(request, f"Update to {probeupdates.version_of(conn, seq)} requested: the probe takes it on its"
                               " next poll (≤ 1 min).")
            except probeupdates.UpdateError as e:
                flash(request, str(e), "bad")
        return back(conn, user, sid, "probe")

    @app.post("/admin/servers/{sid}/probe/auto")
    def probe_auto_update(request: Request, sid: int, on: str = Form(""), code: str = Form(""), csrf: str = Form(""),
                          user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        if not settings.probe_auto_update:          # off for now: updates go by "Update now" only
            raise HTTPException(404, "Auto-update is not enabled.")
        s = probe_manager(request, conn, user, sid, csrf)
        if on != "1" or probe_code_ok(request, conn, user, s, code, "auto-update on", "Auto-update stays off."):
            probeupdates.set_auto(conn, s, on == "1", user["username"], client_ip(request))
            flash(request, f"Auto-update {'on' if on == '1' else 'off'} for {s['slug']}.")
        return back(conn, user, sid, "probe")

    # ---------- signed probe releases (superuser; spec part 5 §3) ----------
    def totp_ok(request: Request, conn: sqlite3.Connection, user: sqlite3.Row, code: str, what: str,
                failed: str) -> bool:
        checked = step_up(conn, user, client_ip(request), code, "probe release refused", what, session=request.session)
        if checked != "ok":
            flash(request, f"{STEP_UP_TEXT[checked]} {failed}", "bad")
        return checked == "ok"

    @app.get("/admin/probe-releases", response_class=HTMLResponse)
    def probe_releases_page(request: Request, user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        key_error, fingerprint = None, None
        try:
            fingerprint = probereleases.fingerprint()
        except probereleases.ReleaseError as e:
            key_error = str(e)
        return render(request, "probe_releases.html", user, conn=conn, rows=probereleases.listing(conn),
                      fingerprint=fingerprint, key_error=key_error,
                      last_import=probereleases.last_import(conn))

    @app.post("/admin/probe-releases/{seq}/yank")
    def probe_release_yank(request: Request, seq: int, confirm: str = Form(""), code: str = Form(""),
                           csrf: str = Form(""), user=Depends(superuser_user),
                           conn: sqlite3.Connection = Depends(db)):
        """Owner only: the version typed again, then a fresh 2FA code (the version first: a typo spends no
        code and counts no wrong try)."""
        check_csrf(request, csrf)
        r = probereleases.get(conn, seq)
        if r is None:
            flash(request, f"No release with seq {seq}.", "bad")
        elif r["yanked_at"]:
            flash(request, f"{r['version']} is already yanked: nothing changed.", "bad")
        elif (confirm or "").strip() != r["version"]:
            flash(request, f"Type the version ({r['version']}) exactly to yank it. Nothing was yanked.", "bad")
        elif totp_ok(request, conn, user, code, f"yank {r['version']} (seq {seq})", "The release was not yanked."):
            if probereleases.yank(conn, seq, user["username"], client_ip(request)):
                flash(request, f"{r['version']} yanked: servers are no longer offered it; servers already on it "
                               "keep running it. Restore undoes it.")
            else:                                                           # a parallel yank won
                flash(request, f"{r['version']} is already yanked: nothing changed.", "bad")
        return RedirectResponse("/admin/probe-releases", status_code=303)

    @app.post("/admin/probe-releases/{seq}/restore")
    def probe_release_restore(request: Request, seq: int, code: str = Form(""), csrf: str = Form(""),
                              user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        """Owner only, fresh 2FA code: undo a yank; the release can be offered again."""
        check_csrf(request, csrf)
        r = probereleases.get(conn, seq)
        if r is None:
            flash(request, f"No release with seq {seq}.", "bad")
        elif not r["yanked_at"]:
            flash(request, f"{r['version']} is not yanked: nothing to restore.")
        elif totp_ok(request, conn, user, code, f"restore {r['version']} (seq {seq})",
                     "The release was not restored."):
            if probereleases.restore(conn, seq, user["username"], client_ip(request)):
                flash(request, f"{r['version']} restored: it can be offered again to every server at once.")
            else:                                                           # a parallel restore won
                flash(request, f"{r['version']} is not yanked: nothing to restore.")
        return RedirectResponse("/admin/probe-releases", status_code=303)
