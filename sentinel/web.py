"""Web UI: login with password + TOTP, the dashboards over the vulnerability data, user admin."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import secrets
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote, urlencode
from typing import Iterator

import segno
from jinja2 import pass_context
from markupsafe import Markup, escape
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from starlette.concurrency import run_in_threadpool

from . import clientip
from . import cfedge   # Cloudflare plan: the IP page lines
from . import cfblock  # Cloudflare plan: the IP page "Block at Cloudflare" card
from . import (accepted, actions, agentscan, ai, auth, badkeys, cshub, enrich, eol, escalate, exploits, feeds, fixplan, hostaudit, insights,
               ipdossier, magentoadv, mailer, mapview, probeapi, servers, software, threats)
from . import projecthub
from . import aiproj
from . import projreports  # noqa: F401  (registers the Reports tab)
from . import reads
from . import readkinds
from . import livepages
from . import projectview
from . import status as selfstatus
from . import charts
from .charts import bars, trend_chart
from . import coverage, fleet, invites, probereleases, probeupdates, timeline
from . import dnsbl, health, indicators, intel
from . import accessreq, actplan, aiuses, bans, crossfind, geo, inbox, iplabels, keyowners, loginips, menu, nav, svg, today
from starlette.background import BackgroundTask
from .routes import fleet as fleet_routes, members as member_routes, search as search_routes, \
    servers as server_routes
from .routes import exposure as exposure_routes
from .routes import site as site_routes          # next6 plan 04
from .routes import share as share_routes        # /p/<name>: a shared page (the presentation)
from .routes import attacks as attack_routes
from .routes import layers as layer_routes
from .routes import discovery as discovery_routes
from .routes import aistatus as aistatus_routes
from .routes import intel as intel_routes  # probe 2.0 plan 09
from .routes import indicators as indicator_routes
from .routes import logs as log_routes
from .routes import reads as read_routes
from .routes import logsview as logsview_routes
from .routes import dataview as dataview_routes
from .routes import beat as beat_routes
from . import filters, pkggroup, rescan
from . import links
from . import jobs  # next6-06: the "Running now" strip of render()
from . import verdict as verdict_lines  # next6 plan 05 (this name: no clash with a local "verdict")
from . import trafficdict  # probe 2.0 plan 09: the approved dictionary
from . import trafficpages  # probe 2.0 plan 09
from .routes import triage as triage_routes
from . import report
from .routes import project as project_routes
from .routes import report as report_routes
from .routes import api as api_routes
from .routes import metokens as metoken_routes       # next6 plan 02
from .routes import mcp as mcp_routes               # next6 plan 02
from .routes import linkadmin as linkadmin_routes
from .routes import teamsadmin as teamsadmin_routes
from .routes import cfadmin as cfadmin_routes   # Cloudflare plan
from .routes import cfhooks as cfhooks_routes   # Cloudflare plan
from .routes import aiproj as aiproj_routes
from . import views as saved_views
from .routes import views as views_routes
from .routes import automations as automation_routes
from .routes import jobs as job_routes
from . import access as useraccess
from . import update as pkgupdate
from .config import Settings, get_settings
from .db import LOCAL_SERVER, audit, connect, kv_get, kv_set, now

HERE = Path(__file__).parent
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
KINDS = ("kernel", "host", "image", "lockfile")
SEV_RANK_SQL = ("MIN(CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2"
                " WHEN 'LOW' THEN 3 ELSE 4 END)")
GROUPED_SQL = f"""
SELECT vuln_id, MIN(priority) AS p, MAX(kev) AS kev, MAX(exploit) AS exploit, MAX(epss) AS epss, MAX(cvss) AS cvss,
       {SEV_RANK_SQL} AS sev_rank, COUNT(DISTINCT target_id) AS ntargets,
       GROUP_CONCAT(DISTINCT pkg) AS pkgs, MAX(fixed <> '') AS has_fix,
       MIN(first_seen) AS first_seen, MAX(title) AS title, MIN(kev_due) AS kev_due, MAX(source) AS source,
       MAX(COALESCE(kev_ransomware, '') = 'Known') AS ransomware, {{exposure}} AS exposure
FROM {{view}} WHERE {{where}} GROUP BY vuln_id
ORDER BY {{order}} LIMIT {{limit}} OFFSET {{offset}}
"""
URGENT_ORDER = "p, ransomware DESC, kev DESC, COALESCE(epss, 0) DESC, COALESCE(cvss, 0) DESC"
# findings sort keys -> (ORDER BY, default direction); a tie always falls back to the urgency order
SORTS = {"prio": ("p", "asc"), "vuln": ("vuln_id", "asc"), "sev": ("sev_rank", "asc"),
         "cvss": ("COALESCE(cvss, -1)", "desc"), "epss": ("COALESCE(epss, -1)", "desc"),
         "targets": ("ntargets", "desc"), "fix": ("has_fix", "desc"), "first": ("first_seen", "desc")}
PER_PAGE = (25, 50, 100, 200)
ACCESS_AREAS = ("ssh", "keys", "users", "sudo", "audit")      # host checks shown on Access (the rest on Host)
FIXPLAN_TOP = 50           # remedies shown before "show all"
MANUAL_POLL_TIMEOUT = 5    # seconds: "Update now" waits for the LAPI in the request (the watcher keeps 15)
RESULT_BODY_MAX = 8192     # a probe's action result: {"ok": bool, "output": str}


def grouped(where: str, limit: int, order: str = URGENT_ORDER, offset: int = 0, view: str = "v_findings_due",
            exposure: str = "1") -> str:
    """Findings grouped per vuln id; by default without accepted risks (view v_findings to include them).
    exposure: insights.exposure_sql(...) (column `exposure`: 2 internet-facing, 0 internal only, 1 unknown)."""
    assert view in ("v_findings", "v_findings_due")
    return GROUPED_SQL.format(view=view, where=where, order=order, limit=int(limit), offset=int(offset),
                              exposure=exposure)


def query_with(request: Request, **changes) -> str:
    """The current URL (path + query) with some parameters changed; None or "" removes one.
    Changing anything but the page goes back to page 1. Repeated parameters (xpkg=a&xpkg=b) are kept."""
    params = list(request.query_params.multi_items())
    if "page" not in changes:
        params = [(k, v) for k, v in params if k != "page"]
    for k, v in changes.items():
        at = next((i for i, (pk, _) in enumerate(params) if pk == k), None)
        params = [(pk, pv) for pk, pv in params if pk != k]
        if v is not None and v != "":
            params.insert(len(params) if at is None else at, (k, str(v)))
    return request.url.path + ("?" + urlencode(params) if params else "")


def paging(page: int, per: int, total: int) -> dict:
    """Page numbers for the pager macro; page is clamped to what exists."""
    per = per if per in PER_PAGE else 50
    pages = max(1, -(-total // per))
    page = min(max(page, 1), pages)
    return {"page": page, "per": per, "pages": pages, "total": total, "offset": (page - 1) * per,
            "first": (page - 1) * per + 1 if total else 0, "last": min(page * per, total), "sizes": PER_PAGE}
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class LoginRequired(Exception):
    pass


class NoServer(Exception):
    """A logged-in viewer with no server assigned (part 2): rendered as the 'No servers assigned' page."""

    def __init__(self, user: sqlite3.Row):
        super().__init__("no server assigned")
        self.user = user


class ToServer(Exception):
    """A bare server page (old bookmark, old mail): 307 to its /s/<slug>/ URL."""

    def __init__(self, url: str):
        super().__init__(url)
        self.url = url


def _utc(ts: str | None) -> dt.datetime | None:
    try:
        d = dt.datetime.fromisoformat(ts) if ts else None
    except ValueError:
        return None
    return d.replace(tzinfo=dt.timezone.utc) if d and d.tzinfo is None else d


def asset_version(static: Path) -> str:
    """Cache-buster of every stylesheet, script and the icon sprite (?v= on their URLs)."""
    files = sorted((static / "v2").glob("*"))
    return hashlib.sha1(b"".join(f.read_bytes() for f in files if f.is_file())).hexdigest()[:10]


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    if len(settings.secret_key) < 32:
        raise RuntimeError("SENTINEL_SECRET_KEY must be set (at least 32 characters)")
    with closing(connect(settings.db_path)) as c:  # create / migrate the schema once at startup
        auth.ensure_superadmin(c)
        probereleases.import_safely(c, settings)   # signed releases committed in probe/releases/; never raises
        loginips.backfill(c, settings)              # once: the login IPs already in the audit log
        indicators.sweep_noise(c)                   # rows stored before a noise filter (sentinel/noise.py)

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(SessionMiddleware, secret_key=settings.secret_key, session_cookie="sentinel",
                       max_age=settings.session_hours * 3600, same_site="lax",
                       https_only=settings.cookie_secure)
    # /s/<slug>/<page> -> <page> (added before the security headers, so its 404s carry them too)
    app.add_middleware(nav.ServerPrefix)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals["sev_name"] = lambda r: SEVERITIES[r] if r is not None else "UNKNOWN"
    templates.env.globals["exploit_label"] = exploits.label
    templates.env.globals["kev_deadline"] = enrich.kev_deadline

    anon_names = iplabels.Names(settings, {}, settings.ip_labels)

    def names_of(ctx) -> "iplabels.Names":
        n = ctx.get("ip_names")
        return n if isinstance(n, iplabels.Names) else anon_names

    @pass_context
    def ip_tag(ctx, ip):
        """IP plus its name: the Redwood VPN, the person(s) who log in to Sentinel from it (login-ips; staff see
        everyone, a client only himself), our servers ("elmwood.example · meridian")."""
        return names_of(ctx).tag(ip)
    templates.env.filters["ip"] = ip_tag

    @pass_context
    def ip_text(ctx, text):
        """Free text (an sshd Match line, a log detail, an event title) with known IPs tagged."""
        return names_of(ctx).label_html(text or "")
    templates.env.filters["labels"] = ip_text
    templates.env.filters["iptext"] = ip_text
    def intel_hits(ip: str, direction: str) -> list:
        """Public-list hits for an IP (or 'ip:port' when direction is out), from a short read-only connection:
        render() closes its own connection before the template runs."""
        host = intel.host_of(ip, with_port=direction == "out")      # outbound rows are always 'ip:port'
        if not host:
            return []
        try:
            with closing(sqlite3.connect(f"file:{settings.db_path}?mode=ro", uri=True, timeout=2)) as c:
                return [h for h in intel.lookup(c, host) if h.shown(direction)]
        except sqlite3.Error:
            return []

    @pass_context
    def intel_chips(ctx, ip, direction: str = "in"):
        """Chips for the public lists an IP is on ("IPsum 5", "Tor exit", "Feodo C2"), worded for the direction:
        in = it connects to us, out = we connect to it. Cached per request."""
        req = ctx.get("request")
        cache = req.state.__dict__.setdefault("intel", {}) if req is not None else {}
        key = (str(ip or ""), direction)
        if key not in cache:
            cache[key] = Markup("".join(
                f' <span class="tag intel {h.css()}" data-test="intel" title="{escape(h.says(direction))}">'
                f'{escape(h.label)}</span>' for h in intel_hits(key[0], direction)))
        return cache[key]
    templates.env.filters["intel"] = intel_chips
    templates.env.filters["srvlabel"] = servers.label
    templates.env.filters["reqlabel"] = accessreq.server_label    # an access request's server
    templates.env.globals["is_superadmin"] = auth.is_superadmin
    templates.env.globals["qs"] = query_with
    # click-to-filter (filters.py): add a filter, add a "not" filter, drop one, the exclusions in force
    _pairs = lambda request: list(request.query_params.multi_items())      # noqa: E731
    templates.env.globals["fadd"] = lambda request, k, v, a="": filters.add(request.url.path, _pairs(request), k, v) + a
    templates.env.globals["fnot"] = lambda request, k, v, a="": filters.exclude(request.url.path, _pairs(request), k, v) + a
    templates.env.globals["xpills"] = lambda request, page, names=None: filters.pills(request.url.path, _pairs(request), page, names)
    templates.env.globals["xpairs"] = lambda request, page: filters.xpairs(_pairs(request), page)
    templates.env.globals["svg"] = svg
    templates.env.globals["live_strip"] = livepages.strip          # plan 04
    templates.env.globals["live_containers"] = livepages.containers
    templates.env.globals["live_sites"] = livepages.sites
    templates.env.globals["nav"] = nav
    templates.env.globals["url_tail"] = lambda request: nav.split(request.url.path)[1]

    @pass_context
    def u(ctx, path: str) -> str:
        """A link from a server page: server pages get the current server's /s/<slug>/ prefix
        (Software is a fleet page; "/" alone stays the Fleet home only when there is no server)."""
        srv = (ctx.get("shell") or {}).get("server")
        return nav.server_path(srv["slug"], path) if srv is not None and nav.is_legacy_page(path) else path
    templates.env.globals["u"] = u
    templates.env.globals["su"] = lambda server, path: nav.server_path(server["slug"], path)
    templates.env.globals["L"] = links
    templates.env.globals["PV"] = projectview
    templates.env.globals["ip_names"] = anon_names
    templates.env.globals["owner_email"] = auth.SUPERADMIN_EMAIL
    asset_v = asset_version(HERE / "static")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        own_csp = "content-security-policy" in resp.headers     # only a shared page (routes/share.py) sets its own
        resp.headers.update({
            "Content-Security-Policy": resp.headers["content-security-policy"] if own_csp else
                                       "default-src 'self'; img-src 'self' data:; style-src 'self';"
                                       " script-src 'self'; frame-ancestors 'none'; form-action 'self'",
            "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            # nothing here is for search engines or AI crawlers, the landing page included (Alix, 2026-12-01)
            "X-Robots-Tag": "noindex, nofollow, noarchive, nosnippet, noimageindex, notranslate",
        })
        if not request.url.path.startswith("/static/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired):
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(ToServer)
    async def _to_server(request: Request, exc: ToServer):
        return RedirectResponse(exc.url, status_code=307)

    @app.exception_handler(NoServer)
    async def _no_server(request: Request, exc: NoServer):
        """A viewer with no server left: one friendly page instead of a bare 403 on every link."""
        return render(request, "noserver.html", exc.user, status_code=403)

    # ---------- dependencies ----------
    def db() -> Iterator[sqlite3.Connection]:
        """One connection per request. FastAPI runs this generator's start and end, the sync dependencies and the
        endpoint each in a worker thread of its own choosing, so under load they land on different threads; it
        awaits each step before the next, so the connection is never used by two threads at once. Hence
        any_thread (check_same_thread=False): safe because SQLite itself is built thread-safe (sqlite3.threadsafety
        > 0, checked in the tests) and the connection is never shared between requests."""
        conn = connect(settings.db_path, any_thread=True)
        try:
            yield conn
        finally:
            conn.close()

    def client_ip(request: Request) -> str:
        """The client's IP for audit rows and per-IP limits. Never read a header here: ClientIPMiddleware
        already put the trusted proxy's X-Real-IP (or else the TCP peer) into request.client."""
        return request.client.host if request.client else "?"

    def csrf_token(request: Request) -> str:
        if "csrf" not in request.session:
            request.session["csrf"] = secrets.token_urlsafe(32)
        return request.session["csrf"]

    def check_csrf(request: Request, token: str) -> None:
        if not token or not secrets.compare_digest(token, request.session.get("csrf", "")):
            raise HTTPException(400, "Invalid form token, reload the page.")

    def current_user(request: Request, conn: sqlite3.Connection = Depends(db)) -> sqlite3.Row:
        s = request.session
        uid, tok, at = s.get("uid"), s.get("tok"), s.get("at", 0)
        if not uid or not tok or dt.datetime.now().timestamp() - at > settings.session_hours * 3600:
            raise LoginRequired()
        user = conn.execute("SELECT * FROM users WHERE id = ? AND session_token = ?", (uid, tok)).fetchone()
        if user is None:
            request.session.clear()
            raise LoginRequired()
        return user

    def superuser_user(user: sqlite3.Row = Depends(current_user)) -> sqlite3.Row:
        """Servers, status and account-wide user changes: the owner only."""
        if not auth.is_superadmin(user):
            raise HTTPException(403, "Only the owner can do this.")
        return user

    def user_admin(user: sqlite3.Row = Depends(current_user), conn: sqlite3.Connection = Depends(db)) -> sqlite3.Row:
        """The Users pages: the owner, or a manager of at least one server (for his servers only)."""
        if not useraccess.is_manager_anywhere(conn, user):          # the owner included
            raise HTTPException(403, "Managers only.")
        return user

    def session_server(request: Request, user: sqlite3.Row, conn: sqlite3.Connection,
                       visible: list[sqlite3.Row] | None = None) -> sqlite3.Row:
        """The server chosen earlier in this session if the user may still see it, else redwood-staging."""
        visible = servers.visible(conn, user) if visible is None else visible
        if not visible:     # a viewer whose last server was taken away (or disabled)
            raise NoServer(user)
        slug = request.session.get("server")
        return next((s for s in visible if s["slug"] == slug), None) or visible[0]

    def current_server(request: Request, user: sqlite3.Row = Depends(current_user),
                       conn: sqlite3.Connection = Depends(db)) -> sqlite3.Row:
        """The server every page shows: /s/<slug>/ in the path (404 when the user may not see it).
        A bare GET of a server page (old URL) is a 307 to /s/<slug>/: ?server=<slug> if visible, else the
        session's server; an invisible ?server= falls back the same way, with "No access to that server."."""
        visible = servers.visible(conn, user)
        path_slug = nav.path_slug(request)
        if path_slug is not None:
            srv = next((s for s in visible if s["slug"] == path_slug), None)
            if srv is None:
                raise HTTPException(404, "Not found.")
            request.session["server"] = srv["slug"]
            return srv
        slug = request.query_params.get("server")
        srv = None
        if slug is not None:
            srv = next((s for s in visible if s["slug"] == slug), None)
            if srv is not None:
                request.session["server"] = srv["slug"]
            else:   # shown by base.html on every page (not all pages print the session flash)
                request.state.server_denied = "No access to that server."
        srv = srv or session_server(request, user, conn, visible)
        if request.method in ("GET", "HEAD") and nav.is_legacy_page(request.url.path):
            if getattr(request.state, "server_denied", None):
                request.session["server_denied"] = request.state.server_denied     # shown after the redirect
            raise ToServer(nav.legacy_target(request.url.path, request.url.query, srv["slug"]))
        return srv

    def server_scope(request: Request, user: sqlite3.Row, conn: sqlite3.Connection, srv: sqlite3.Row):
        """What this user sees on srv (access.view_scope). Developers switch with ?scope=all|mine,
        remembered per server in the session; viewers cannot widen theirs (ignored)."""
        cache = request.state.__dict__.setdefault("scopes", {})
        if srv["id"] not in cache:
            key = f"scope:{srv['id']}"
            want = request.query_params.get("scope")
            if want in ("all", "mine") and useraccess.member_role(conn, user, srv["id"]) == "developer":
                request.session[key] = want
            cache[srv["id"]] = useraccess.view_scope(conn, user, srv, request.session.get(key) == "all")
        return cache[srv["id"]]

    def scoped_snap(request: Request, user, conn, srv):
        return insights.snapshot(conn, srv["id"]).restrict(server_scope(request, user, conn, srv))

    def open_actions(conn, srv, scope) -> int:
        """Open actions of the server the scope may see (the menu badge)."""
        if not scope.limited:
            return actions.open_count(conn, srv["id"])
        names = useraccess.scope_containers(conn, srv["id"], scope)
        return sum(1 for r in actions.listing(conn, server_id=srv["id"])
                   if r["status"] in actions.OPEN and useraccess.sees_action(scope, r["kind"], r["params"], names))

    def shell_ctx(conn: sqlite3.Connection, srv: sqlite3.Row, user: sqlite3.Row, snap=None, request=None) -> dict:
        scope = server_scope(request, user, conn, srv) if request is not None else \
            useraccess.view_scope(conn, user, srv, False)
        snap = snap or insights.snapshot(conn, srv["id"]).restrict(scope)
        role = useraccess.member_role(conn, user, srv["id"])
        perms = {p: useraccess.can(conn, user, srv, p)
                 for p in ("host_view", "host_act", "accept", "members", "audit_server")}
        ts = _utc((snap.run or {}).get("collected_at"))
        stale = ts is None or (dt.datetime.now(dt.timezone.utc) - ts).total_seconds() > 36 * 3600
        local = servers.is_local(srv)
        hv = perms["host_view"]      # attacks and host checks are the host's: hidden without it
        alerts = conn.execute("SELECT COUNT(*) FROM cs_alerts WHERE severity = 'high' AND created_at >= ?"
                              " AND server_id = ?", (threats.since_iso(1), srv["id"])).fetchone()[0] if hv else 0
        host = hostaudit.summary(hostaudit.load(settings, srv), settings, srv) if hv else {"bad": 0}
        ind_open, ind_high = indicators.open_counts(conn, srv["id"], scope.projects) if hv else (0, 0)
        visible = servers.visible(conn, user)
        managed = {m["id"] for m in useraccess.managed_servers(conn, user)}
        return {"level": "server", "p1": snap.total.counts[1], "scan": ts.strftime("%d %b %H:%M UTC") if ts else "",
                "stale": stale, "alerts": alerts, "host_bad": host["bad"], "ind_open": ind_open, "ind_high": ind_high,
                "actions": open_actions(conn, srv, scope),
                "servers": visible, "server": srv, "local": local, "kind": "local" if local else "probe",
                # the server list in the menu opens the same section on another server (vuln/X → findings)
                "section": nav.section_of(nav.split(request.url.path)[1]) if request is not None else "/",
                # MANAGE: Members (the Users pages: managers and the owner), Server (/admin/servers/<id>: the
                # owner, and this server's manager read-only — the same rule as routes/servers.readable)
                "server_page": useraccess.can(conn, user, srv, "server_settings") or srv["id"] in managed,
                "role": role, "scope": scope, "show_all": not scope.limited, "perms": perms,
                "toggle": role == "developer" and bool(useraccess.projects(conn, user["id"], srv["id"])),
                "superuser": role == useraccess.SUPERUSER,
                "manager_anywhere": useraccess.is_manager_anywhere(conn, user),
                # per-object checks for buttons; the routes check again on POST
                "may_accept": lambda tid: useraccess.can(conn, user, srv, "accept", target_id=tid),
                "may_container": lambda name: useraccess.can(conn, user, srv, "container_act", container=name),
                "may_act": lambda kind, params=None: useraccess.may_act(conn, user, srv, kind, params or {})}

    def fleet_shell(conn: sqlite3.Connection, user: sqlite3.Row) -> dict:
        """The light shell of a fleet page (/, /mine, /software, /requests, /me, admin): no snapshot."""
        return {"level": "fleet", "servers": servers.visible(conn, user), "server": None,
                "superuser": auth.is_superadmin(user), "manager_anywhere": useraccess.is_manager_anywhere(conn, user)}

    def requests_menu(conn: sqlite3.Connection, user: sqlite3.Row) -> dict:
        """The Requests entry: shown exactly when /requests opens for the user (members.requests_page),
        with the number of pending requests he may decide."""
        pending = accessreq.pending_for(conn, user)
        show = (accessreq.can_request(conn, user) or bool(pending) or auth.is_superadmin(user)
                or any(r["status"] == "pending" for r in accessreq.mine(conn, user)))
        return {"show": show, "badge": len(pending)}

    def bell_items(conn: sqlite3.Connection, user: sqlite3.Row, visible: list) -> list[dict]:
        """The bell (and Today's queue until the inbox module): requests to decide and actions to approve."""
        out = [{"key": f"request:{r['id']}", "title": f"{r['username']} asks for {r['role']} access", "url": "/requests",
                "icon": "user-plus",
                "tone": "blu", "sub": f"{r['server_name'] or r['slug']}" + (f" · “{r['note']}”" if r["note"] else ""),
                "when": (r["created_at"] or "")[5:16].replace("T", " ")}
               for r in accessreq.pending_for(conn, user)]
        acting = [s for s in visible if useraccess.can(conn, user, s, "host_act")]
        mine_ids, groups = {s["id"] for s in acting}, set()
        for s in acting:
            for a in conn.execute("SELECT * FROM actions WHERE server_id = ? AND status = 'proposed'"
                                  " ORDER BY proposed_at DESC LIMIT 5", (s["id"],)):
                where = s["name"] or s["slug"]
                if a["group_id"]:       # one item per group (one approval); counts only servers he acts on
                    if a["group_id"] in groups:
                        continue
                    groups.add(a["group_id"])
                    n = sum(1 for r in conn.execute("SELECT server_id FROM actions WHERE group_id = ?"
                                                    " AND status = 'proposed'", (a["group_id"],))
                            if r[0] in mine_ids)
                    where = f"{n} servers" if n > 1 else where
                out.append({"key": f"action:{a['id']}", "title": f"{a['proposed_by']}: {a['summary']}", "icon": "bolt",
                            "tone": "org",
                            "url": nav.server_path(s["slug"], f"/actions/{a['id']}"),
                            "sub": f"{where} · needs your approval"
                                   + (f" · AI check: {w}" if (w := aiuses.verdict_word(conn, a["id"])) else ""),
                            "when": (a["proposed_at"] or "")[5:16].replace("T", " ")})
        mine = f"/admin/users/{user['id']}#signins" if auth.is_superadmin(user) else "/me#login-ips"
        for r in loginips.recent_new(conn, user["id"]):     # Alix batch 14: a login on my account from a new IP
            out.append({"key": f"loginip:{r['id']}", "why": "new sign-in", "title": f"You logged in from a new IP {r['ip']}",
                        "icon": "globe", "tone": "org",
                        "url": mine, "sub": f"{geo.country_name(r['country'])} · was it you?",
                        "when": (r["first_seen"] or "")[5:16].replace("T", " ")})
        return out

    def inbox_items(request: Request, user, conn: sqlite3.Connection, visible: list) -> list[dict]:
        """Everything waiting for this user (sentinel/inbox.py), built at most once a minute per user and scope."""
        sig = (str(settings.db_path),) + tuple(sorted((k, v) for k, v in request.session.items()
                                                      if k.startswith("scope:")))

        def build():          # the slow part (findings, host audits): once a minute
            scopes = {s["id"]: server_scope(request, user, conn, s) for s in visible}
            return (today.queue(conn, settings, visible, scopes, [], staff=auth.is_staff(user)) + inbox.certs(settings, visible, scopes)
                    + inbox.unowned_keys(conn, user, visible) + exposure_routes.inbox_items(conn, visible, scopes))
        items = inbox.cached(user["id"], sig, build) + today.decisions(bell_items(conn, user, visible))
        return inbox.roll_up(sorted(items, key=lambda i: i["rank"]))    # decisions are always fresh

    @app.post("/inbox/state")
    def inbox_state(request: Request, csrf: str = Form(""), key: str = Form(""), state: str = Form(""),
                    days: int = Form(1), next: str = Form("/"), user=Depends(current_user),
                    conn: sqlite3.Connection = Depends(db)):
        """Snooze (1 or 7 days), done, or undo one item, for this user only."""
        check_csrf(request, csrf)
        if state == "snoozed7":
            state, days = "snoozed", 7
        if state == "undo":
            inbox.undo(conn, user["id"], key)
        else:
            try:
                inbox.set_state(conn, user["id"], key, state, days)
            except ValueError:
                raise HTTPException(400, "Unknown state.")
        back = next if next.startswith("/") and not next.startswith("//") else "/"
        return RedirectResponse(back, status_code=303)

    def v2_shell(conn: sqlite3.Connection, user: sqlite3.Row, request: Request, shell: dict, srv) -> None:
        """The v2 shell keys (menu.py): space, menu, active item, gear, bell, palette, admin link."""
        path = request.url.path
        space = menu.space_of(path, srv)
        visible = shell.get("servers") or []
        if space == "server":
            groups = menu.server_menu(conn, user, srv, shell.get("perms") or {}, {
                "p1": shell.get("p1"), "alerts": shell.get("alerts"), "host_bad": shell.get("host_bad"),
                "ind_open": shell.get("ind_open"), "ind_high": shell.get("ind_high"), "actions": shell.get("actions")})
            shell["settings_url"] = menu.settings_url(conn, user, srv)
            shell["crumbs"] = [(srv["name"] or srv["slug"], nav.server_path(srv["slug"], "/"))]
            lp = nav.list_parent(nav.split(path)[1])          # a list page: its section comes first
            if lp and (lp != "/host" or (shell.get("perms") or {}).get("host_view")):   # /host needs host_view
                shell["crumbs"].append((nav.LABELS[lp], nav.server_path(srv["slug"], lp)))
        elif space == "admin" and (groups := menu.admin_menu(
                conn, user, {"requests": (shell.get("requests") or {}).get("badge")})):
            shell["crumbs"] = [("Administration", "/admin/users")]
        else:                          # home; also /requests and /audit for people without Administration
            space = "home"
            dots = {}
            for v in visible:          # snapshots are cached per run; the user's scope picks what counts
                c = insights.snapshot(conn, v["id"]).restrict(server_scope(request, user, conn, v)).total.counts
                dots[v["id"]] = "bad" if c.get(1) else "warn" if c.get(2) else ""
            groups = menu.home_menu(conn, user, visible, {"dot": dots})
        admin = menu.admin_menu(conn, user)
        if space != "admin":           # saved views of this space: the server's own, or Urgent in the home menu
            here = path + ("?" + request.url.query if request.url.query else "")
            shell["views"] = [dict(v, on=v["url"] == here) for v in saved_views.for_space(
                saved_views.listing(conn, user, visible or None), srv if space == "server" else None)]
        shell.update(space=space, menu=groups, active=menu.active_key(space, path),
                     admin_url=admin[0].items[0].url if admin else None,
                     bell=inbox.split(conn, user["id"], inbox_items(request, user, conn, visible))[0])
        jump = [{"title": i.label, "sub": g.label or (srv["name"] if space == "server" else "Home"), "url": i.url,
                 "icon": i.icon if not i.key.startswith("srv:") else "server"} for g in groups for i in g.items]
        other = [{"title": s["name"] or s["slug"], "sub": f"server · {s['slug']}", "icon": "server",
                  "url": nav.server_path(s["slug"], "/")} for s in visible]
        shell["palette"] = [{"label": "This menu", "items": jump}, {"label": "Servers", "items": other}]
        if admin and space != "admin":
            shell["palette"].append({"label": "Administration", "items": [
                {"title": i.label, "sub": "Administration", "url": i.url, "icon": i.icon} for g in admin for i in g.items]})

    def render(request: Request, name: str, user=None, status_code: int = 200, conn=None, srv=None,
               **ctx) -> HTMLResponse:
        shell = {}
        ctx.setdefault("stepup_fresh", auth.step_up_fresh(request.session, user))
        if user is not None and user["session_token"]:
            c = conn or connect(settings.db_path)
            try:
                # IP labels: our servers' addresses win over SENTINEL_IP_LABELS (filters |ip, |iptext), named
                # only for the servers this user may see
                ctx.setdefault("ip_names", iplabels.names(c, settings, user, base=servers.address_labels(
                    c, None if auth.is_superadmin(user) else {v["id"] for v in servers.visible(c, user)})))
                # a server page (/s/<slug>/ or a route that names its server): the server menu; else the fleet's
                slug = nav.path_slug(request)
                if srv is None and slug:
                    srv = next((s for s in servers.visible(c, user) if s["slug"] == slug), None)
                shell = shell_ctx(c, srv, user, ctx.get("snap"), request) if srv is not None \
                    else fleet_shell(c, user)                               # reuse the page's snapshot
                shell["requests"] = requests_menu(c, user)
                if srv is not None:         # breadcrumbs start at Fleet (2+ servers) and the server
                    shell["crumbs"] = nav.crumbs(len(shell["servers"]) > 1, servers.label(srv), srv["slug"])
                    parent = ctx.get("parent") or nav.parent_of(nav.split(request.url.path)[1])
                    if parent:              # a detail page: back to its list, with the filters it came from
                        shell["back"] = {"label": nav.LABELS.get(parent, parent.strip("/").title()),
                                         "url": nav.back_url(request.headers.get("referer"),
                                                             request.headers.get("host", ""), srv["slug"], parent)}
                shell["denied"] = getattr(request.state, "server_denied", None) or \
                    request.session.pop("server_denied", None)
                v2_shell(c, user, request, shell, srv)
                ctx.setdefault("viewer", links.viewer(c, user))
                ctx.setdefault("running_now", jobs.safe(jobs.strip, c, user))  # next6-06: None for most users
            except NoServer:        # no server at all: pages without one (/me) still render
                shell = {"space": "home", "menu": [], "servers": [], "superuser": auth.is_superadmin(user)}
            finally:
                if conn is None:
                    c.close()
        ctx.setdefault("here", shell["server"]["slug"] if shell.get("server") is not None else "")
        ctx.setdefault("viewer", links.ANON)
        return templates.TemplateResponse(
            request, name, {"user": user, "csrf": csrf_token(request), "asset_v": asset_v, "shell": shell,
                            "flash": request.session.pop("flash", None), **ctx}, status_code=status_code)

    def flash(request: Request, msg: str, kind: str = "ok", **extra) -> None:
        request.session["flash"] = {"msg": msg, "kind": kind, **extra}

    def finish_login(request: Request, conn: sqlite3.Connection, user: sqlite3.Row) -> RedirectResponse:
        tok = secrets.token_urlsafe(32)
        first = conn.execute("SELECT last_login FROM users WHERE id = ?", (user["id"],)).fetchone()[0] is None
        conn.execute("UPDATE users SET session_token = ?, last_login = ? WHERE id = ?", (tok, now(), user["id"]))
        conn.commit()
        request.session.clear()
        request.session.update({"uid": user["id"], "tok": tok, "at": dt.datetime.now().timestamp()})
        ip = client_ip(request)
        audit(conn, user["username"], ip, "login")
        try:
            seen = loginips.record(conn, settings, user, ip, first)
        except sqlite3.Error:            # the login never fails because of the IP history
            conn.rollback()
            seen = loginips.Seen("skip")
        try:
            intel.signin(conn, user["username"], ip)
        except sqlite3.Error:
            conn.rollback()
        task = BackgroundTask(loginips.mail_new, settings, user["id"], seen.row_id, seen.token,
                              request.headers.get("user-agent", "")) if seen.kind == "new" else None
        return RedirectResponse("/", status_code=303, background=task)

    # ---------- "This wasn't me" (link in the new-IP mail; no login) ----------
    @app.get("/login-ip/deny/{token}", response_class=HTMLResponse)
    def login_ip_deny_page(request: Request, token: str, conn: sqlite3.Connection = Depends(db)):
        row = loginips.by_token(conn, token)
        if row is None:
            return render(request, "login_ip_deny.html", row=None, status_code=410)
        return render(request, "login_ip_deny.html", row=row, token=token, country=geo.country_name(row["country"]))

    @app.post("/login-ip/deny/{token}", response_class=HTMLResponse)
    def login_ip_deny(request: Request, token: str, csrf: str = Form(""), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        row = loginips.by_token(conn, token)
        if row is None:
            return render(request, "login_ip_deny.html", row=None, status_code=410)
        loginips.disown(conn, row, client_ip(request))
        try:
            mailer.send_owner_alert(
                settings, f"[sentinel] {row['username']} says a login was not them",
                f"{row['username']} pressed \"This wasn't me\" for a login from {row['ip']} "
                f"({geo.country_name(row['country'])}). Their sessions are closed and the account is blocked "
                "until you reset its access. You can ban the IP from its page.",
                f"{settings.base_url}/ip/{row['ip']}")
        except Exception:
            pass
        return render(request, "login_ip_deny.html", row=row, done=True)

    # ---------- login ----------
    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/robots.txt", response_class=PlainTextResponse)
    def robots():
        """No crawler, search engine or AI bot gets anything (the header X-Robots-Tag says the same per page)."""
        return "User-agent: *\nDisallow: /\n"

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request):
        return render(request, "login.html")

    @app.post("/login")
    def login(request: Request, username: str = Form(...), password: str = Form(...), csrf: str = Form(""),
              conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        user, reason = auth.check_password(conn, username, password)
        if user is None:
            audit(conn, username[:64], client_ip(request), "login failed", reason)
            return render(request, "login.html", error="Wrong username or password.", status_code=401)
        request.session.clear()
        request.session["pre_uid"] = user["id"]
        return RedirectResponse("/2fa" if user["totp_secret"] else "/2fa/setup", status_code=303)

    def pre_user(request: Request, conn: sqlite3.Connection) -> sqlite3.Row:
        uid = request.session.get("pre_uid")
        user = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone() if uid else None
        if user is None:
            raise LoginRequired()
        return user

    @app.get("/2fa", response_class=HTMLResponse)
    def totp_form(request: Request, conn: sqlite3.Connection = Depends(db)):
        pre_user(request, conn)
        return render(request, "totp.html")

    @app.post("/2fa")
    def totp_check(request: Request, code: str = Form(...), csrf: str = Form(""),
                   conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        user = pre_user(request, conn)
        checked = auth.login_code(conn, user, client_ip(request), code)
        if checked == "locked":
            return render(request, "totp.html", error="Too many wrong codes. Try again later.", status_code=429)
        if checked != "ok":
            return render(request, "totp.html", error="Wrong code.", status_code=401)
        return finish_login(request, conn, user)

    @app.get("/2fa/setup", response_class=HTMLResponse)
    def totp_setup_form(request: Request, error: int = 0, conn: sqlite3.Connection = Depends(db)):
        user = pre_user(request, conn)
        if user["totp_secret"]:
            return RedirectResponse("/2fa", status_code=303)
        secret = request.session.setdefault("new_totp", auth.new_totp_secret())
        uri = auth.totp_uri(secret, user["username"])
        qr = segno.make(uri, error="m").svg_data_uri(scale=5, border=3, dark="#0a1020", light="#ffffff")
        return render(request, "totp_setup.html", secret=secret, qr=qr, username=user["username"],
                      error="Wrong code, try again." if error else None)

    @app.post("/2fa/setup")
    def totp_setup(request: Request, code: str = Form(...), csrf: str = Form(""),
                   conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        user = pre_user(request, conn)
        secret = request.session.get("new_totp")
        if user["totp_secret"] or not secret:
            return RedirectResponse("/2fa", status_code=303)
        if not auth.verify_totp(conn, user["id"], secret, code):
            return RedirectResponse("/2fa/setup?error=1", status_code=303)
        conn.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (secret, user["id"]))
        conn.commit()
        audit(conn, user["username"], client_ip(request), "2fa enrolled")
        return finish_login(request, conn, user)

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form(""), user=Depends(current_user),
               conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        conn.execute("UPDATE users SET session_token = NULL WHERE id = ?", (user["id"],))
        conn.commit()
        audit(conn, user["username"], client_ip(request), "logout")
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    # ---------- overview ----------
    @app.get("/", response_class=HTMLResponse)
    def home(request: Request, conn: sqlite3.Connection = Depends(db)):
        """/s/<slug>/ is the server's Overview; plain / is Fleet for 2+ visible servers, a 307 to the
        Overview of the only one (query dropped), "No servers yet" for none. /?server=<slug> (old mails)
        goes to that server's Overview. Not logged in: plain / (no query) is the landing page, every
        other form still goes to /login. The landing page sets no cookie and reads nothing from the DB."""
        try:
            user = current_user(request, conn)
        except LoginRequired:
            if nav.path_slug(request) is None and not request.query_params:
                return templates.TemplateResponse(request, "landing.html", {"asset_v": asset_v})
            raise
        if nav.path_slug(request) is not None or "server" in request.query_params:
            return dashboard(request, user, conn, current_server(request, user, conn))
        visible = servers.visible(conn, user)
        if not visible:
            raise NoServer(user)
        return today_page(request, user, conn, visible)

    def today_page(request: Request, user, conn: sqlite3.Connection, visible: list) -> HTMLResponse:
        """Today, the landing page for everyone (sentinel/today.py): what waits for the user, his projects,
        the week, the latest events, the servers that need work."""
        scopes = {s["id"]: server_scope(request, user, conn, s) for s in visible}
        owner = auth.is_superadmin(user)
        items, hidden = inbox.split(conn, user["id"], inbox_items(request, user, conn, visible))
        projs, assigned = today.projects(conn, user, visible, scopes, owner)
        return render(request, "today.html", user, conn=conn, items=items, hidden=hidden, projs=projs, assigned=assigned,
                      saved=saved_views.listing(conn, user, visible),
                      week=today.week(conn, visible, scopes), events=today.activity(conn, visible, scopes),
                      srows=today.server_rows(conn, settings, visible, scopes), visible=visible,
                      hello=today.greeting(), now=dt.datetime.now().astimezone(),
                      brief=aiuses.today_box(conn, settings, user),          # H4, staff only
                      top=max([p["a"]["score"] for p in projs] or [1]) or 1)

    def dashboard(request: Request, user, conn: sqlite3.Connection, srv) -> HTMLResponse:
        sid = srv["id"]
        scope = server_scope(request, user, conn, srv)
        snap = insights.snapshot(conn, sid).restrict(scope)
        mine = useraccess.tid_sql(scope)
        week_ago = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=7)).isoformat(timespec="seconds")
        new_week = conn.execute("SELECT COUNT(DISTINCT vuln_id) FROM v_findings_due WHERE server_id = ? AND priority <= 2"
                                f" AND first_seen > ? AND {mine}", (sid, week_ago)).fetchone()[0]
        kev = conn.execute("SELECT COUNT(DISTINCT vuln_id) FROM v_findings_due WHERE server_id = ? AND kev = 1"
                           f" AND COALESCE(status, '') NOT LIKE '%probable:%' AND {mine}", (sid,)).fetchone()[0]
        fixable = conn.execute("SELECT COUNT(DISTINCT vuln_id) FROM v_findings_due WHERE server_id = ? AND priority <= 2"
                               f" AND fixed <> '' AND {mine}", (sid,)).fetchone()[0]
        urgent = conn.execute(grouped(f"server_id = ? AND priority <= 2 AND {mine}", 8), (sid,)).fetchall()
        eosl = [t for t in snap.targets.values() if t["eosl"]]
        failed = [t for t in snap.targets.values() if t["error"]]
        trend = insights.trend(conn, sid, tids=scope.tids)
        top_areas = [a for a in snap.areas if a["workloads"]][:8]
        local = servers.is_local(srv)
        hv = useraccess.can(conn, user, srv, "host_view")
        cov = coverage.of_server(conn, settings, srv, snap) if coverage.sees_all(scope) and hv else None
        host_data = hostaudit.load(settings, srv) if hv else None
        return render(request, "dashboard.html", user, conn=conn, srv=srv, snap=snap, new_week=new_week, kev=kev, cov=cov,
                      hstrip=health.strip(conn, srv, host_data) if host_data else None,
                      fixable=fixable, urgent=urgent, esc=escalate.by_vuln(escalate.recent(conn, [sid]), sid), eosl=eosl, failed=failed, trend=trend_chart(trend),
                      trend_pts=trend, top_areas=top_areas, kernel_info=snap.meta.get("kernel_info") or {},
                      host_sm=hostaudit.summary(host_data, settings, srv) if hv else None,
                      threat_st=threats.stats(conn, 7, server_id=srv["id"]) if hv else None,
                      events=events_list(conn, sid, None, 6, scope), dnsbl=dnsbl.chips(conn, sid) if hv else [])

    @app.get("/map", response_class=HTMLResponse)
    def infra_map(request: Request, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                  srv=Depends(current_server)):
        snap = scoped_snap(request, user, conn, srv)
        stopped = {r[0]: r[1] for r in conn.execute(
            "SELECT project_key, COUNT(*) FROM containers WHERE server_id = ? AND gone_at IS NULL AND state != 'running'"
            " AND project_key != '' GROUP BY project_key", (srv["id"],))}
        m = mapview.build(snap, srv["slug"], stopped) if snap.run else None
        return render(request, "map.html", user, conn=conn, srv=srv, snap=snap, m=m)

    @app.get("/areas")
    def areas_old(request: Request, user=Depends(current_user), srv=Depends(current_server)):
        """Areas are called Projects now."""
        return RedirectResponse(nav.server_path(srv["slug"], "/projects"), status_code=307)

    @app.get("/projects", response_class=HTMLResponse)
    def areas(request: Request, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
              srv=Depends(current_server)):
        snap = scoped_snap(request, user, conn, srv)
        active = [a for a in snap.areas if a["workloads"]]
        idle = [a for a in snap.areas if not a["workloads"]]
        return render(request, "areas.html", user, conn=conn, srv=srv, snap=snap, active=active, idle=idle,
                      top=max([a["score"] for a in active] or [1]))

    @app.get("/mine", response_class=HTMLResponse)
    def my_projects(request: Request, user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """A fleet page: the projects assigned to the user (by a manager of each server) on every server he
        sees, the server with the worst project first."""
        visible = servers.visible(conn, user)
        if not visible:
            raise NoServer(user)
        owner = auth.is_superadmin(user)
        groups, others = [], []
        for srv in visible:
            mine = useraccess.projects(conn, user["id"], srv["id"])
            full = owner or useraccess.member_role(conn, user, srv["id"]) == "manager"
            if not mine and not full:
                continue
            snap = insights.snapshot(conn, srv["id"]).restrict(useraccess.perm_scope(conn, user, srv))
            keep = (lambda a: True) if "*" in mine else (lambda a, m=mine: a["key"] in m)
            by_risk = sorted(snap.areas, key=lambda a: -a["score"])
            if mine:
                active = [a for a in by_risk if a["workloads"] and keep(a)]
                groups.append({"s": srv, "active": active, "idle": [a for a in snap.areas if not a["workloads"] and keep(a)],
                               "missing": sorted(mine - {"*", "server"} - set(snap.areas_by_key)),
                               "mine_all": "*" in mine, "mine_host": "server" in mine,
                               "worst": max([a["score"] for a in active] or [0])})
            # the owner and a server's manager answer for every project there: the rest comes after a break
            rest = [] if "*" in mine else [a for a in by_risk if not keep(a)]
            if full and rest:
                active = [a for a in rest if a["workloads"]]
                others.append({"s": srv, "active": active, "idle": [a for a in rest if not a["workloads"]],
                               "missing": [], "mine_all": False, "mine_host": False,
                               "role": "owner" if owner else "manager",
                               "worst": max([a["score"] for a in active] or [0])})
        groups.sort(key=lambda g: -g["worst"])
        others.sort(key=lambda g: -g["worst"])
        every = groups + others
        return render(request, "mine.html", user, conn=conn, groups=groups, others=others, visible=visible,
                      n=sum(len(g["active"]) + len(g["idle"]) for g in groups),
                      n_others=sum(len(g["active"]) + len(g["idle"]) for g in others), owner=owner,
                      top=max([g["worst"] for g in every] or [1]) or 1)

    @app.get("/areas/{key}")
    def area_old(request: Request, key: str, user=Depends(current_user), srv=Depends(current_server)):
        """The area page became the project page; old links (mails, bookmarks) keep working."""
        q = request.url.query
        return RedirectResponse(nav.server_path(srv["slug"], f"/project/{quote(key, safe='')}")
                                + (f"?{q}" if q else ""), status_code=307)

    def project_mails(conn: sqlite3.Connection, srv, key: str, user) -> list[str]:
        """Who gets the mails of this project. Who manages the server's members (owner, managers):
        usernames plus the fixed SENTINEL_MAIL_TO addresses; others: "you" and a count of the others
        (no other usernames)."""
        admin = useraccess.can(conn, user, srv, "members")
        names = {r["email"].lower(): r["username"] for r in
                 conn.execute("SELECT username, email FROM users WHERE email IS NOT NULL AND email <> ''")}
        out = set()
        for addr, scopes in mailer.recipients(conn, settings, srv):
            if not mailer.in_scope(scopes, key):
                continue
            if addr.lower() in names:
                out.add(names[addr.lower()])
            elif admin:
                out.add(f"{addr} (SENTINEL_MAIL_TO)")
            else:
                out.add("the default address")
        if admin:
            return sorted(out)
        others = len(out - {user["username"]})
        return (["you"] if user["username"] in out else []) + ([f"{others} other recipient(s)"] if others else [])

    def project_handlers(conn: sqlite3.Connection, srv, key: str, user) -> dict | None:
        """Who handles a project: the developers it is assigned to (or every project) and the server's
        managers. Shown to who manages the members and to those developers; None for everybody else."""
        rows = conn.execute(
            "SELECT DISTINCT u.username, m.role FROM server_members m JOIN users u ON u.id = m.user_id"
            " LEFT JOIN user_projects p ON p.user_id = m.user_id AND p.server_id = m.server_id"
            " WHERE m.server_id = ? AND (m.role = 'manager' OR (m.role = 'developer' AND p.item IN (?, ?)))"
            " ORDER BY u.username", (srv["id"], key, useraccess.ALL)).fetchall()
        devs = [r["username"] for r in rows if r["role"] == "developer"]
        if not (useraccess.can(conn, user, srv, "members") or user["username"] in devs):
            return None
        return {"developers": devs, "managers": [r["username"] for r in rows if r["role"] == "manager"]}

    # ---------- vulnerabilities ----------
    @app.get("/findings", response_class=HTMLResponse)
    def findings(request: Request, p: int = 4, kind: str = "", project: str = "", target: int = 0, area: str = "",
                 q: str = "", fix: int = 0, kev: int = 0, sort: str = "prio", dir: str = "", page: int = 1,
                 per: int = 50, pkg: str = "", acc: str = "", new: int = 0, user=Depends(current_user),
                 conn: sqlite3.Connection = Depends(db), srv=Depends(current_server)):
        p = max(1, min(p, 4))
        new = max(0, min(new, 365))      # first seen in the last N days ("New this week" on the overview)
        acc = 1 if acc == "1" else 0     # 1: accepted risks too (with a badge); default hidden like the dashboard
        sort = sort if sort in SORTS else "prio"
        dir = dir if dir in ("asc", "desc") else SORTS[sort][1]
        scope = server_scope(request, user, conn, srv)
        where, params = ["server_id = ?", "priority <= ?", useraccess.tid_sql(scope)], [srv["id"], p]
        if kind in KINDS:
            where.append("kind = ?"), params.append(kind)
        if project:
            where.append("project = ?"), params.append(project)
        if target:
            where.append("target_id = ?"), params.append(target)
        snap = insights.snapshot(conn, srv["id"]).restrict(scope)
        ar = snap.areas_by_key.get(area) if area else None
        if ar is not None:
            where.append(f"target_id IN ({','.join(str(int(t)) for t in ar['tids']) or 'NULL'})")
        if q:
            where.append("(vuln_id LIKE ? OR pkg LIKE ? OR title LIKE ?)"), params.extend([f"%{q}%"] * 3)
        if pkg:
            where.append("pkg = ?"), params.append(pkg)
        if fix:
            where.append("fixed <> ''")
        if kev:
            where.append("kev = 1")
        if new:
            where.append("first_seen > ?")
            params.append((dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=new)).isoformat(timespec="seconds"))
        pairs = list(request.query_params.multi_items())
        xw, xa = filters.findings_where(pairs)              # click-to-filter: sev= and the x<key> exclusions
        where, params = where + xw, params + xa
        w = " AND ".join(where)
        due = conn.execute(f"SELECT COUNT(DISTINCT vuln_id) FROM v_findings_due WHERE {w}", params).fetchone()[0]
        n_acc = accepted.count_active(conn, srv["id"])     # 0 (the usual case): no second count, no badges
        every = conn.execute(f"SELECT COUNT(DISTINCT vuln_id) FROM v_findings WHERE {w}",
                             params).fetchone()[0] if n_acc else due
        view, total = ("v_findings", every) if acc else ("v_findings_due", due)
        pg = paging(page, per, total)
        # within a priority, internet-facing first (research #8; a sort key, never a demotion: Batch 16 Q5)
        order = f"{SORTS[sort][0]} {dir.upper()}, " + ("exposure DESC, " if sort == "prio" else "") + URGENT_ORDER
        rows = conn.execute(grouped(w, pg["per"], order, pg["offset"], view, insights.exposure_sql(snap.exposure)),
                            params).fetchall()
        acc_map = accepted.active_for(conn, srv["id"], [r["vuln_id"] for r in rows], scope.tids) if n_acc else {}
        tgt = conn.execute("SELECT * FROM targets WHERE id = ? AND server_id = ?",
                           (target, srv["id"])).fetchone() if target in snap.targets else None
        area_opts = [(a["key"], a["name"]) for a in sorted(snap.areas, key=lambda a: a["name"].lower()) if a["tids"]]
        esc = escalate.by_vuln(escalate.recent(conn, [srv["id"]]), srv["id"])     # "Escalated" chips (7 days)
        group = "pkg" if request.query_params.get("group") == "pkg" else ""
        by_pkg = pkggroup.rows(conn, srv["id"], w, params, view) if group else []
        pkg_pg = paging(page, per, len(by_pkg))
        by_pkg = by_pkg[pkg_pg["offset"]:pkg_pg["offset"] + pkg_pg["per"]]
        sev = (request.query_params.get("sev") or "").upper()
        tnames = {str(r["id"]): r["name"] for r in conn.execute(
            "SELECT id, name FROM targets WHERE server_id = ?", (srv["id"],))
            if str(r["id"]) in filters.excluded(pairs, "target") and r["id"] in snap.targets}   # names in scope only
        return render(request, "findings.html", user, conn=conn, srv=srv, rows=rows, tgt=tgt, ar=ar, areas=area_opts,
                      pc=snap.total.counts, n_acc=n_acc, esc=esc, group=group, by_pkg=by_pkg, pkg_pg=pkg_pg,
                      xp=filters.pills(request.url.path, pairs, "findings", {"target": tnames}),
                      kinds=KINDS, f={"p": p, "kind": kind, "project": project, "target": target, "area": area,
                                      "q": q, "fix": fix, "kev": kev, "sort": sort, "dir": dir, "pkg": pkg,
                                      "acc": acc, "new": new, "sev": sev if sev in SEVERITIES else ""},
                      pg=pg, acc_map=acc_map, hidden=every - due,
                      tgt_home=projecthub.homes(snap).get(target) if tgt else None)   # back to the container page

    @app.get("/fixplan", response_class=HTMLResponse)
    def fix_plan(request: Request, all: str = "", user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                 srv=Depends(current_server)):
        scope = server_scope(request, user, conn, srv)
        snap = insights.snapshot(conn, srv["id"]).restrict(scope)
        plan = fixplan.build(conn, srv["id"], scope.tids, snap.exposure)
        area_of: dict = {}
        for a in snap.areas:
            for tid in a["tids"]:
                area_of.setdefault(tid, a)     # a target in several areas: the first one
        show_all = all == "1"
        return render(request, "fixplan.html", user, conn=conn, srv=srv, snap=snap, plan=plan, area_of=area_of,
                      burn=fixplan.burn(plan), kev_cves=len(set().union(*(r["kevs"] for r in plan["remedies"]))),
                      show_all=show_all, top=None if show_all else FIXPLAN_TOP, fixplan_top=FIXPLAN_TOP,
                      homes=projecthub.homes(snap))

    @app.get("/fixplan/{rid}", response_class=HTMLResponse)
    def fix_plan_item(request: Request, rid: str, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                      srv=Depends(current_server)):
        """One remedy: what to update, the CVEs it clears, what it touches. Opened with what the user may see
        (like a project page; the developer toggle only filters lists)."""
        scope = useraccess.perm_scope(conn, user, srv)
        rem = fixplan.get(conn, srv["id"], rid, scope.tids) if re.fullmatch(r"[0-9a-f]{12}", rid) else None
        if rem is None:
            raise HTTPException(404, "No such remedy on this server.")
        snap = insights.snapshot(conn, srv["id"]).restrict(scope)
        areas = [a for a in snap.areas if rem["tid"] in a["tids"]]
        containers = [(a, c) for a in areas for c in a["containers"] if c.get("tid") == rem["tid"]]
        mails = ({a["key"]: project_mails(conn, srv, a["key"], user) for a in areas}
                 if useraccess.can(conn, user, srv, "members") else None)
        return render(request, "fixplan_item.html", user, conn=conn, srv=srv, r=rem, areas=areas,
                      containers=containers, mails=mails, homes=projecthub.homes(snap))

    @app.get("/update", response_class=HTMLResponse)
    def pending_update(request: Request, pkg: str = "", target: str = "", user=Depends(current_user),
                       conn: sqlite3.Connection = Depends(db), srv=Depends(current_server)):
        """One package on the current server: installs, version to reach, CVEs, projects; then the AI note."""
        if not pkg or len(pkg) > pkgupdate.PKG_MAX:
            raise HTTPException(404, "Unknown package on this server.")
        scope = useraccess.perm_scope(conn, user, srv)     # a detail page: what the user may open
        snap = insights.snapshot(conn, srv["id"]).restrict(scope)
        d = pkgupdate.gather(conn, srv, snap, pkg, scope.tids)
        if d is None:       # outside the user's projects looks the same as a package that is not there
            raise HTTPException(404, "Unknown package on this server.")
        akey = ai.update_key(pkg)       # one note per package for every server (server-neutral prompt)
        ai_v = ai.view(conn, settings, akey, ai_limited(conn, user)) if akey and d["installs"] else None
        homes = projecthub.homes(snap)
        hk = homes.get(int(target))[0] if target.isdigit() and int(target) in homes else None
        return render(request, "update.html", user, conn=conn, srv=srv, snap=snap, d=d, ai_v=ai_v,
                      hl=int(target) if target.isdigit() else 0, kind_label=pkgupdate.KIND_LABEL, homes=homes,
                      home=(hk, snap.areas_by_key[hk]["name"]) if hk in snap.areas_by_key else None)

    @app.get("/accepted", response_class=HTMLResponse)
    def accepted_list(request: Request, old: str = "", user=Depends(current_user),
                      conn: sqlite3.Connection = Depends(db), srv=Depends(current_server)):
        show_old = old == "1"
        return render(request, "accepted.html", user, conn=conn, srv=srv, show_old=show_old,
                      items=accepted.listing(conn, srv["id"], show_old, server_scope(request, user, conn, srv).tids))

    @app.post("/accepted/add")
    def accepted_add(request: Request, vuln_id: str = Form(""), target_id: str = Form(""), reason: str = Form(""),
                     expires: str = Form(""), csrf: str = Form(""), server_id: int | None = Form(None),
                     user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        srv = form_server(request, conn, user, server_id)
        tid = None
        if target_id.strip():
            if not target_id.strip().isdigit():
                raise HTTPException(400, "Bad target.")
            tid = int(target_id)
        require(conn, user, srv, "accept", target_id=tid)     # all targets (None): owner and managers only
        try:
            aid = accepted.accept(conn, srv["id"], vuln_id, tid, reason, expires, user["username"])
        except accepted.AcceptError as e:
            raise HTTPException(400, str(e)) from None
        a = accepted.get(conn, aid)
        scope = a["target"] or (f"target {tid}" if tid else "all targets")
        audit(conn, user["username"], client_ip(request), "risk accepted",
              f"{a['vuln_id']} on {srv['slug']} ({scope}) until {a['expires']}: {a['reason'][:300]}", server_id=srv["id"])
        flash(request, f"Risk of {a['vuln_id']} accepted until {a['expires']} ({scope}).")
        return RedirectResponse(nav.server_path(srv["slug"], f"/vuln/{quote(a['vuln_id'], safe='')}"), status_code=303)

    @app.post("/accepted/{aid}/revoke")
    def accepted_revoke(request: Request, aid: int, back: str = Form(""), csrf: str = Form(""),
                        user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        a = accepted.get(conn, aid)
        if a is None:
            raise HTTPException(404, "Unknown acceptance.")
        srv = form_server(request, conn, user, a["server_id"], missing="Unknown acceptance.")
        require(conn, user, srv, "accept", target_id=a["target_id"])
        if a["revoked_at"] is None:
            accepted.revoke(conn, a["server_id"], aid, user["username"])
            audit(conn, user["username"], client_ip(request), "accepted risk revoked",
                  f"{a['vuln_id']} on {srv['slug']} ({a['target'] or 'all targets'})", server_id=srv["id"])
            flash(request, f"{a['vuln_id']} counts again.")
        dest = f"/vuln/{quote(a['vuln_id'], safe='')}" if back == "vuln" else "/accepted"
        return RedirectResponse(nav.server_path(srv["slug"], dest), status_code=303)

    @app.get("/vuln/{vuln_id}", response_class=HTMLResponse)
    def vuln(request: Request, vuln_id: str, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
             srv=Depends(current_server)):
        scope = useraccess.perm_scope(conn, user, srv)     # a detail page: what the user may open
        mine = useraccess.tid_sql(scope)
        rows = conn.execute(f"SELECT * FROM v_findings WHERE vuln_id = ? AND server_id = ? AND {mine}"
                            " ORDER BY kind, target, pkg", (vuln_id, srv["id"])).fetchall()
        meta = conn.execute("SELECT * FROM vuln_meta WHERE vuln_id = ?", (vuln_id,)).fetchone()
        vis = [x["id"] for x in servers.visible(conn, user)]     # the title only from servers the user sees
        info = conn.execute("SELECT title, url, published, MAX(cvss) AS cvss, " + SEV_RANK_SQL + " AS sev_rank"
                            " FROM findings WHERE vuln_id = ? AND target_id IN (SELECT id FROM targets"
                            f" WHERE server_id IN ({','.join('?' * len(vis))}))", (vuln_id, *vis)).fetchone()
        resolved = conn.execute(
            "SELECT f.*, t.name AS target FROM findings f JOIN targets t ON t.id = f.target_id"
            f" WHERE f.vuln_id = ? AND t.server_id = ? AND f.resolved_at IS NOT NULL AND {useraccess.tid_sql(scope, 'f.target_id')}"
            " ORDER BY f.resolved_at DESC LIMIT 50", (vuln_id, srv["id"])).fetchall()
        if not rows and not resolved and (info["title"] is None or scope.limited):
            # unknown on every server he sees; for a limited user also: not on his targets (looks the same)
            raise HTTPException(404, "Unknown vulnerability id.")
        snap = insights.snapshot(conn, srv["id"]).restrict(scope)
        tids = {r["target_id"] for r in rows}
        hit_areas = [a for a in snap.areas if tids & set(a["tids"])]
        # internet-facing targets first (research #8), then the old order (kind, target, pkg)
        rows = sorted(rows, key=lambda r: -insights.EXPOSURE_RANK.get(snap.exposure.get(r["target_id"]), 1))
        p = min((r["priority"] for r in rows), default=None)
        accs = accepted.active_for(conn, srv["id"], [vuln_id], scope.tids).get(vuln_id, [])
        row_acc = {r["target_id"]: next((a for a in accs if accepted.covers(a, r["target_id"])), None) for r in rows}
        targets_hit = sorted({(r["target_id"], r["target"]) for r in rows
                              if useraccess.can(conn, user, srv, "accept", target_id=r["target_id"])},
                             key=lambda t: t[1])
        accs = [dict(a, may=useraccess.can(conn, user, srv, "accept", target_id=a["target_id"])) for a in accs]
        esc = escalate.recent(conn, [srv["id"]]).get((srv["id"], vuln_id)) if rows else None
        # next6 plan 05: the verdict line, from the rows of the user's scope loaded above
        seen = [r["first_seen"] for r in rows if r["first_seen"]]
        vline = verdict_lines.vuln(
            targets=len(tids), days_open=verdict_lines.days_since(min(seen)) if seen else None,
            fixes=[fixplan.needed_fix(r["installed"] or "", r["fixed"] or "") for r in rows],
            priority=p, resolved=bool(resolved))
        return render(request, "vuln.html", user, conn=conn, srv=srv, vuln_id=vuln_id, rows=rows, meta=meta, info=info,
                      verdict=vline,
                      homes=projecthub.homes(snap),       # a container target opens its page
                      esc=esc, attacked=any(r["attacked"] for r in rows),
                      attack_by=(conn.execute("SELECT sources FROM cve_attacks WHERE server_id = ? AND vuln_id = ?",
                                              (srv["id"], vuln_id)).fetchone() or [""])[0].split(","),   # who saw it
                      vpatches=cshub.vpatches(conn, vuln_id) if rows and vuln_id.startswith("CVE-") else [],
                      resolved=resolved, hit_areas=hit_areas, p=p, xrefs=exploits.refs(conn, vuln_id),
                      accs=accs, row_acc=row_acc, targets_hit=targets_hit,
                      expo_of=snap.exposure, cve_expo=insights.exposure_of(snap.exposure, tids),
                      mag=magentoadv.vuln_info(conn, vuln_id, [*rows, *resolved]),
                      accept_all=useraccess.can(conn, user, srv, "accept"),
                      acc_default=(accepted.today() + dt.timedelta(days=accepted.DEFAULT_DAYS)).isoformat(),
                      acc_max=(accepted.today() + dt.timedelta(days=accepted.MAX_DAYS)).isoformat(),
                      aiv=ai.on_visit(conn, settings, f"vuln:{vuln_id}", ai_limited(conn, user)) if rows and ai.RE_KEY.match(f"vuln:{vuln_id}") else None,
                      # A2: click-only nginx rule proposal for who sees the host (text only, never applied)
                      mitig=aiuses.mitig_box(conn, settings, vuln_id, srv)
                      if rows and useraccess.can(conn, user, srv, "host_view") else None)

    @app.get("/software", response_class=HTMLResponse)
    def software_page(request: Request, q: str = "", on: str = "", product: str = "", v: str = "",
                      user=Depends(current_user), conn: sqlite3.Connection = Depends(db), srv=Depends(current_server)):
        """Where do we run X: a catalogue of what runs on every server the user may see (or ?on=<slug>), the
        places of one product version (?product=&v=), or a name search (?q=). The old ?all=1 is the default now."""
        if nav.path_slug(request):      # Software is a fleet page; /s/<slug>/software limits it to that server
            params = [("on", srv["slug"])] + [(k, v) for k, v in request.query_params.multi_items() if k != "on"]
            return RedirectResponse("/software?" + urlencode(params), status_code=307)
        visible = servers.visible(conn, user)
        one = next((s for s in visible if s["slug"] == on), None)      # ?on=<slug>: that server (invisible: all)
        if one is None and not on and request.query_params.get("server") == srv["slug"]:
            one = srv                                                  # an old ?server=<slug> link
        srvs = [one] if one else visible
        scopes = {s["id"]: server_scope(request, user, conn, s) for s in srvs}
        res = software.search(conn, srvs, q, scopes)
        cat = drill = None
        if not res["q"] and product:
            drill = {"product": product[:100], "v": v[:100],
                     "rows": software.places(conn, srvs, scopes, product[:100], v[:100])}
        elif not res["q"]:
            cat = software.catalogue(conn, srvs, scopes)
        shown = {r["srv"]["id"] for r in [*res["rows"], *((drill or {}).get("rows") or [])]}
        homes = {s["slug"]: projecthub.homes(insights.snapshot(conn, s["id"]).restrict(scopes[s["id"]]))
                 for s in srvs if s["id"] in shown}        # a container row opens its page
        return render(request, "software.html", user, 404 if drill and not drill["rows"] else 200, conn=conn,
                      on=one, res=res, every=len(srvs) > 1, visible=visible, cat=cat, drill=drill,
                      min_len=software.MIN_LEN, homes=homes)

    @app.get("/targets", response_class=HTMLResponse)
    def targets(request: Request, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                srv=Depends(current_server)):
        snap = scoped_snap(request, user, conn, srv)
        area_of = {tid: a for a in snap.areas for tid in a["tids"]}
        rows = []
        for t in sorted(snap.targets.values(), key=lambda t: (KINDS.index(t["kind"]) if t["kind"] in KINDS else 9,
                                                              -snap.by_target[t["id"]].score, t["name"])):
            b = snap.by_target[t["id"]]
            rows.append({**t, "counts": b.counts, "score": b.score, "total": b.total,
                         "level": insights.level_of(b.counts, t["error"] is None), "area": area_of.get(t["id"])})
        area_of_container = {c.get("name"): a for a in snap.areas for c in a["containers"] if c.get("name")}
        area_by_name = {a["name"]: a for a in snap.areas}
        paths = {x["name"]: x.get("path") for x in snap.meta.get("scans") or [] if x["kind"] == "lockfile"}
        lock_tid = {paths[t["name"]]: t["id"] for t in snap.targets_of("lockfile") if paths.get(t["name"])}
        return render(request, "targets.html", user, conn=conn, srv=srv, rows=rows, snap=snap, meta=snap.meta,
                      area_of_container=area_of_container, area_by_name=area_by_name,
                      homes=projecthub.homes(snap),       # a container target opens its page
                      sites=(exposure_routes.section(conn, user, srv) or {}).get("sites") or [],
                      lock_tid=lock_tid)

    @app.get("/eol", response_class=HTMLResponse)
    def end_of_life(request: Request, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                    srv=Depends(current_server)):
        snap = scoped_snap(request, user, conn, srv)
        rows = eol.items(conn, snap)
        counts = {k: sum(1 for r in rows if r["status"] == k) for k in eol.STATUS_ORDER}
        state = next((f for f in feeds.state(conn) if f["name"] == "endoflife"), None)
        return render(request, "eol.html", user, conn=conn, srv=srv, rows=rows, counts=counts, feed=state,
                      homes=projecthub.homes(snap))       # an image row opens its container page


    # ---------- fleet + timeline (read only; logic in sentinel/fleet.py and sentinel/timeline.py) ----------
    @app.get("/urgent", response_class=HTMLResponse)
    def urgent_page(request: Request, user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """Urgent vulnerabilities on every server the user sees (crossfind.py): the lists behind Fleet's
        P1 / P2 / KEV numbers. ?p=1|2, ?kev=1, ?fix=1, ?q=, ?group=server."""
        visible = servers.visible(conn, user)
        if not visible:
            raise NoServer(user)
        qp = request.query_params
        scopes = {s["id"]: server_scope(request, user, conn, s) for s in visible}
        kind = crossfind.kind_of(qp.get("p"), qp.get("kev"))
        q = (qp.get("q") or "").strip()[:80]
        # click-to-filter: pkg / xpkg, srv / xsrv (a server slug, only among the visible ones)
        pairs = list(qp.multi_items())
        pkg = (qp.get("pkg") or "").strip()[:160]
        slugs = {s["slug"]: s for s in visible}
        only = slugs.get(qp.get("srv") or "")
        xsrv = [x for x in filters.excluded(pairs, "srv") if x in slugs]
        shown = [s for s in visible if (only is None or s is only) and s["slug"] not in xsrv]
        items = crossfind.rows(conn, shown, scopes, kind, fix=qp.get("fix") == "1", q=q, pkg=pkg,
                               xpkg=filters.excluded(pairs, "pkg"))
        group = "server" if qp.get("group") == "server" else "cve"
        names = {"srv": {s["slug"]: servers.label(s) for s in visible}}
        esc = escalate.recent(conn, [s["id"] for s in visible])
        try:
            pg = paging(int(qp.get("page") or 1), int(qp.get("per") or 50), len(items))
        except ValueError:
            pg = paging(1, 50, len(items))
        page_items = items[pg["offset"]:pg["offset"] + pg["per"]]
        for o in page_items:        # the latest escalation of the CVE on a server where the user sees it
            o["esc"] = max((esc[k] for x in o["servers"] if (k := (x["s"]["id"], o["vuln_id"])) in esc),
                           key=lambda e: e["at"], default=None)
        return render(request, "urgent.html", user, conn=conn, items=page_items, n=len(items), pg=pg, kind=kind,
                      kinds=crossfind.KINDS, q=q, fix=qp.get("fix") == "1", group=group, pkg=pkg, only=only,
                      xp=filters.pills(request.url.path, pairs, "urgent", names),
                      per_server=crossfind.by_server(items, visible) if group == "server" else [],
                      uniq=fleet.distinct_totals(conn, visible, scopes), n_servers=len(visible))

    @app.get("/fleet", response_class=HTMLResponse)
    def fleet_page(request: Request, user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """Fleet: every server the user sees, worst first (Today is the home page now)."""
        visible = servers.visible(conn, user)
        if not visible:
            raise NoServer(user)
        return fleet_home(request, user, conn, visible)

    def fleet_home(request: Request, user, conn: sqlite3.Connection, visible: list) -> HTMLResponse:
        """Every server the user may see, worst first, with their projects there (the home page for
        users with more than one server)."""
        scopes = {s["id"]: server_scope(request, user, conn, s) for s in visible}
        rows = fleet.rows(conn, settings, visible, scopes)
        live = {r["s"]["id"]: r["counts"] for r in rows}         # today's trend point: the cards' numbers
        owner = auth.is_superadmin(user)
        for r in rows:
            sid = r["s"]["id"]
            sc = useraccess.projects(conn, user["id"], sid)
            areas = insights.snapshot(conn, sid).restrict(scopes[sid]).areas
            r["role"] = "owner" if owner else useraccess.member_role(conn, user, sid)
            r["full"] = r["role"] in ("owner", "manager")              # they see (and answer for) every project
            mine = [a for a in areas if r["full"] or "*" in sc or a["key"] in sc]
            r["mine_all"], r["mine_host"], r["mine_n"] = "*" in sc, "server" in sc, len(mine)
            r["need_work"] = sum(1 for a in mine if a["counts"].get(1) or a["counts"].get(2))
            r["host_view"] = useraccess.can(conn, user, r["s"], "host_view")
            r["donut"] = charts.donut(r["counts"])
            r["sparkline"] = charts.sparkline(r["spark"]) if len(r["spark"]) > 1 else None
        total = fleet.summary(rows)
        why = request.query_params.get("attention", "")
        attention = why == "1"
        # staging-on-probe coverage: probes that need attention (silent, stale, no root audit, old version);
        # ?attention=<reason> narrows the cards to that reason's servers (?attention=1 stays ui-redesign's filter)
        needs = coverage.attention(conn, settings, visible, scopes)
        picked = next((a for a in needs if a["key"] == why), None)
        if picked:
            ids = {s["id"] for s in picked["servers"]}
            rows = [r for r in rows if r["s"]["id"] in ids]
        days = fleet.trend(conn, visible, scopes, live=live)
        trend = {"labels": [d["ts"][5:] for d in days], "series": [
            {"values": [d["counts"][1] for d in days], "cls": "p1", "name": "P1"},
            {"values": [d["counts"][2] for d in days], "cls": "p2", "name": "P2"}]}
        return render(request, "fleet.html", user, conn=conn, total=total, attention=attention,
                      may_request=accessreq.can_request(conn, user),
                      needs=needs, picked=picked, fixes=coverage.fixes(conn, needs, lambda x: menu.settings_view(conn, user, x)),
                      uniq=fleet.distinct_totals(conn, visible, scopes), trend=trend,
                      n_all=len(visible), owner=owner,
                      rows=[r for r in rows if r["attention"]] if attention else rows,
                      area=charts.stacked_area(days, w=960), days=days,
                      at=dt.datetime.now().astimezone().strftime("%H:%M"))

    @app.get("/timeline", response_class=HTMLResponse)
    def timeline_page(request: Request, days: int = timeline.DEFAULT_DAYS, type: str = "", page: int = 1,
                      per: int = 50, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                      srv=Depends(current_server)):
        days = timeline.clamp_days(days)
        tl = timeline.build(conn, srv, server_scope(request, user, conn, srv),
                            useraccess.can(conn, user, srv, "host_act"), days,
                            probe_link=probeupdates.can_manage_probe(conn, user, srv))   # who opens the server page
        typ = type if type in tl["types"] else ""
        rows = [r for r in tl["rows"] if r["type"] == typ] if typ else tl["rows"]
        tri = triage_routes.status_filter(request)            # the triage status bar (?triage=new, ...)
        rows = [r for r in rows if r.get("triage") == tri] if tri else rows
        pg = paging(page, per, len(rows))
        return render(request, "timeline.html", user, conn=conn, srv=srv, tl=tl, typ=typ, days=days, pg=pg, tri=tri,
                      rows=rows[pg["offset"]:pg["offset"] + pg["per"]], type_labels=timeline.TYPES)

    # ---------- server (phase 2) and threats (phase 3) ----------
    def events_list(conn, server_id: int, source: str | None = None, limit: int = 12,
                    scope=None) -> list[dict]:
        """Latest events of a server; with a limited access.Scope only those of its projects (and the
        host's when the scope has the host). An event's scope: area keys (comma) or NULL/'server'."""
        sql, args = "SELECT * FROM events WHERE server_id = ?", [server_id]
        if source:
            sql += " AND source = ?"
            args.append(source)
        sql += " ORDER BY ts DESC, id DESC"
        if scope is None or not scope.limited:
            return [dict(r) for r in conn.execute(sql + " LIMIT ?", (*args, limit))]
        out = []
        for r in conn.execute(sql, args):
            if useraccess.sees_event(scope, r["scope"]):
                out.append(dict(r))
                if len(out) >= limit:
                    break
        return out

    def need_host(conn, user, srv) -> None:
        """Host pages (Access, Host, checks, Threats, IP dossiers): 404 without host_view, like a page
        that does not exist (viewers without the Host item, non-members)."""
        if not useraccess.can(conn, user, srv, "host_view"):
            raise HTTPException(404, "Not found.")

    @app.get("/access", response_class=HTMLResponse)
    def access(request: Request, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
               srv=Depends(current_server)):
        need_host(conn, user, srv)
        hostaudit.sync_requests(conn, settings)
        data = hostaudit.load(settings, srv)
        keys = hostaudit.keys(data, conn, srv["id"]) if data else []
        removed = conn.execute("SELECT * FROM ssh_keys WHERE server_id = ? AND removed_at IS NOT NULL"
                               " ORDER BY removed_at DESC LIMIT 20", (srv["id"],)).fetchall()
        lg = (data or {}).get("logins") or {}
        comment = {k["fingerprint"]: (k["note"] or {}).get("note") or k.get("comment") or ""
                   for k in keys if k.get("fingerprint")}
        accepted = [{**a, "key": comment.get(a.get("fingerprint") or "", "")}
                    for a in reversed(lg.get("accepted") or [])]
        hourly = dict(lg.get("failed", {}).get("hourly_24h") or [])
        now_h = dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0, microsecond=0)
        hours = [(now_h - dt.timedelta(hours=i)) for i in range(23, -1, -1)]
        fail_bars = bars([hourly.get(h.strftime("%Y-%m-%dT%H:00"), 0) for h in hours], w=640, h=90)
        checks = [c for c in hostaudit.checks(data, settings, srv) if c["area"] in ACCESS_AREAS]
        return render(request, "access.html", user, conn=conn, srv=srv, data=data, keys=keys, removed=removed, lg=lg,
                      accepted=accepted, fail_bars=fail_bars, hours=[h.strftime("%H") for h in hours], checks=checks,
                      fail_vals=[hourly.get(h.strftime("%Y-%m-%dT%H:00"), 0) for h in hours],
                      events=events_list(conn, srv["id"], "host", 10, server_scope(request, user, conn, srv)), age=hostaudit.age_days,
                      requests=hostaudit.key_requests(conn, server_id=srv["id"]),
                      can_remove="remove_key" in actions.allowed(srv),
                      bans=bans.rows(conn, settings, srv, data, [o for o in servers.visible(conn, user)
                                                                 if useraccess.can(conn, user, o, "host_view")]),
                      kowners=keyowners.owners(conn), recent_fails=list(reversed(lg.get("failed", {}).get("recent") or []))[:50])

    @app.get("/access/key", response_class=HTMLResponse)
    def access_key(request: Request, fp: str, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                   srv=Depends(current_server)):
        """One SSH key: whose it is, the accounts it opens, every login made with it, the other servers it
        opens a door on (those the reader sees)."""
        need_host(conn, user, srv)
        data = hostaudit.load(settings, srv)
        ks = [k for k in (hostaudit.keys(data, conn, srv["id"]) if data else []) if k.get("fingerprint") == fp]
        if not ks:
            raise HTTPException(404, "This key is not on this server (it may have been removed).")
        lg = (data or {}).get("logins") or {}
        used = (lg.get("by_key") or {}).get(fp) or {}
        logins = [a for a in reversed(lg.get("accepted") or []) if a.get("fingerprint") == fp]
        vis = {o["id"]: o for o in servers.visible(conn, user) if useraccess.can(conn, user, o, "host_view")}
        elsewhere = [{"s": vis[r["server_id"]], **dict(r)} for r in conn.execute(
            "SELECT * FROM ssh_keys WHERE fingerprint = ? AND server_id != ? AND removed_at IS NULL"
            " ORDER BY server_id, user", (fp, srv["id"])) if r["server_id"] in vis]
        reqs = [r for r in hostaudit.key_requests(conn, 50, server_id=srv["id"]) if r["fingerprint"] == fp]
        may_set = useraccess.can(conn, user, srv, "host_act")
        people = []
        if may_set:
            from .routes.members import admin_users
            people = [p for p in admin_users(conn, user)
                      if auth.is_superadmin(p) or useraccess.memberships(conn, p["id"]).get(srv["id"])]
        return render(request, "access_key.html", user, conn=conn, srv=srv, k=ks[0], accounts=ks, used=used,
                      logins=logins, elsewhere=elsewhere, reqs=reqs, data=data, days=lg.get("days") or 90,
                      can_remove="remove_key" in actions.allowed(srv), kowner=keyowners.owner(conn, fp),
                      may_set=may_set, people=people, badkey=badkeys.flagged(conn).get(fp))

    @app.post("/access/key/owner")
    def access_key_owner(request: Request, csrf: str = Form(""), fp: str = Form(...), user_id: int = Form(0),
                         user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                         srv=Depends(current_server)):
        """Say whose key it is (any Sentinel account the actor may open that is on this server)."""
        check_csrf(request, csrf)
        if not useraccess.can(conn, user, srv, "host_act"):
            raise HTTPException(404, "Not found.")
        data = hostaudit.load(settings, srv)
        if not any(k.get("fingerprint") == fp for k in (data or {}).get("ssh_keys") or []):
            raise HTTPException(404, "This key is not on this server.")
        if user_id:
            from .routes.members import admin_users
            p = next((p for p in admin_users(conn, user) if p["id"] == user_id), None)
            if p is None:
                raise HTTPException(404, "Unknown user.")
            keyowners.assign(conn, fp, p["id"], user["username"])
            audit(conn, user["username"], client_ip(request), "key owner set", f"{fp} → {p['username']}",
                      server_id=srv["id"])
        else:
            keyowners.assign(conn, fp, None, user["username"])
            audit(conn, user["username"], client_ip(request), "key owner cleared", fp, server_id=srv["id"])
        return RedirectResponse(nav.server_path(srv["slug"], "/access/key?fp=" + quote(fp, safe="")),
                                status_code=303)

    def form_server(request: Request, conn: sqlite3.Connection, user: sqlite3.Row,
                    server_id: int | None, missing: str = "No access to that server.") -> sqlite3.Row:
        """The server a state-changing form was rendered for, not the session's (another tab may have
        switched it): the /s/<slug>/ of the URL it posts to; else the hidden server_id of a page rendered
        before /s/ existed; else the session's server. A server_id the user does not see: 404 `missing`
        (the caller's "no such object", so an id on a hidden server looks like no id at all); a path
        slug and a different server_id he does see: 400."""
        visible = servers.visible(conn, user)
        if server_id is not None and all(s["id"] != server_id for s in visible):
            s = servers.get(conn, server_id)
            if s is not None and servers.is_archived(s) and useraccess.member_role(conn, user, s["id"]) == useraccess.SUPERUSER:
                raise HTTPException(409, servers.ARCHIVED_TEXT)        # read-only (probe-fleet B13); others: 404
            raise HTTPException(404, missing)
        if slug := nav.path_slug(request):
            srv = next((s for s in visible if s["slug"] == slug), None)
            if srv is None:
                raise HTTPException(404, "No access to that server.")
            if server_id is not None and server_id != srv["id"]:
                raise HTTPException(400, "Server mismatch.")
            return srv
        if server_id is None:
            return session_server(request, user, conn, visible)
        return next(s for s in visible if s["id"] == server_id)

    def path_server(request: Request, conn: sqlite3.Connection, user: sqlite3.Row,
                    server_id: int | None = None) -> None:
        """Routes without current_server under /s/<slug>/ (AI notes, CrowdSec poll): the slug must be a
        server the user sees and, when the route is about one server, that server; else 404."""
        if not (slug := nav.path_slug(request)):
            return
        srv = next((s for s in servers.visible(conn, user) if s["slug"] == slug), None)
        if srv is None or (server_id is not None and srv["id"] != server_id):
            raise HTTPException(404)

    def require(conn: sqlite3.Connection, user: sqlite3.Row, srv: sqlite3.Row, perm: str, **kw) -> None:
        """Every state change: access.can() on the form's server, checked before anything is written."""
        if not useraccess.can(conn, user, srv, perm, **kw):
            raise HTTPException(403, "Not allowed on this server.")

    def audited_key(user: str, fingerprint: str, srv) -> dict:
        for k in hostaudit.keys(hostaudit.load(settings, srv) or {}, server_id=srv["id"]):
            if k.get("fingerprint") == fingerprint and (not user or k.get("user") == user):
                return k
        raise HTTPException(404, "Key not in the latest audit.")

    @app.post("/access/keys/note")
    def key_note(request: Request, fingerprint: str = Form(...), note: str = Form(""), csrf: str = Form(""),
                 server_id: int | None = Form(None), user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        srv = form_server(request, conn, user, server_id)
        require(conn, user, srv, "host_act")
        k = audited_key("", fingerprint, srv)
        hostaudit.set_note(conn, fingerprint, note, user["username"], srv["id"])
        audit(conn, user["username"], client_ip(request), "key note", f"{fingerprint}: {note.strip()[:200]}",
              server_id=srv["id"])
        flash(request, f"Note saved for {k.get('comment') or fingerprint[:20]}.")
        return RedirectResponse(nav.server_path(srv["slug"], "/access#keys"), status_code=303)

    @app.post("/access/keys/remove")
    def key_remove(request: Request, fingerprint: str = Form(...), key_user: str = Form(...), csrf: str = Form(""),
                   server_id: int | None = Form(None), user=Depends(current_user),
                   conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        srv = form_server(request, conn, user, server_id)
        require(conn, user, srv, "host_act")
        k = audited_key(key_user, fingerprint, srv)
        if "remove_key" not in actions.allowed(srv):
            flash(request, f"Key removal is not enabled on {srv['name']} (probe config and server settings).", "bad")
        elif conn.execute("SELECT 1 FROM key_requests WHERE fingerprint = ? AND user = ? AND server_id = ?"
                        " AND status = 'pending'", (fingerprint, key_user, srv["id"])).fetchone():
            flash(request, "A removal of this key is already pending.", "bad")
        else:
            hostaudit.request_removal(conn, settings, k, user["username"], srv)
            audit(conn, user["username"], client_ip(request), "key removal requested",
                  f"{key_user}: {k.get('comment') or ''} {fingerprint}" +
                  ("" if servers.is_local(srv) else f" on {srv['slug']}"), server_id=srv["id"])
            flash(request, f"Removal of {k.get('comment') or fingerprint[:20]} ({key_user}) sent to the server; "
                           "it is applied within a minute and the list updates after the next audit.")
        return RedirectResponse(nav.server_path(srv["slug"], "/access#keys"), status_code=303)

    @app.get("/host", response_class=HTMLResponse)
    def host(request: Request, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
             srv=Depends(current_server)):
        need_host(conn, user, srv)
        data = hostaudit.load(settings, srv)
        snap = insights.snapshot(conn, srv["id"])
        checks = hostaudit.checks(data, settings, srv)
        expected = servers.expected_ports(settings, srv)
        merged: dict = {}
        for l in (data or {}).get("listeners") or []:
            m = merged.setdefault((l["proto"], l["port"], l["public"]), {**l, "addrs": [], "procs": []})
            if l["addr"] not in m["addrs"]:
                m["addrs"].append(l["addr"])
            for p in filter(None, (l.get("process") or "").split(",")):
                if p not in m["procs"]:
                    m["procs"].append(p)
        listeners = sorted(merged.values(), key=lambda l: (not l["public"], l["port"]))
        for l in listeners:
            l["expected"] = (not l["public"]) or l["port"] in expected
        certs = sorted((data or {}).get("certs") or [], key=lambda c: c["days_left"])
        scoped = snap.restrict(server_scope(request, user, conn, srv))
        port_home = {l["port"]: h for l in listeners if (h := projecthub.port_owner(scoped, l["port"]))}
        return render(request, "host.html", user, conn=conn, srv=srv, data=data, checks=checks, listeners=listeners,
                      host_tid=next((t["id"] for t in scoped.targets_of("host")), None),   # pending package → update page
                      port_home=port_home,                                                  # port → its container page
                      rs=triage_routes.rescan_ctx(conn, user, srv),         # "Rescan now" (routes/triage.py)
                      cn=readkinds.collect_ctx(conn, user, srv),           # "Collect now" (plan 05)
                      certs=certs, cert_area=hostaudit.vhost_scope(conn, srv["id"]),
                      kernel=snap.meta.get("kernel_info") or {}, sm=hostaudit.summary(data, settings, srv),
                      expected=expected, age=hostaudit.age_days,
                      aiv=ai.on_visit(conn, settings, ai.host_key(srv)) if data else None,
                      blocklist=(data or {}).get("blocklist"), exp=exposure_routes.section(conn, user, srv),
                      lights=health.card(conn, srv, data) if data else None,
                      hstrip=health.strip(conn, srv, data) if data else None)

    @app.get("/check/{key}", response_class=HTMLResponse)
    def check_page(request: Request, key: str, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                   srv=Depends(current_server)):
        """One host check (Access and Host link here): what is checked, the evidence, when it changed."""
        need_host(conn, user, srv)
        data = hostaudit.load(settings, srv)
        c = next((c for c in hostaudit.checks(data, settings, srv) if c["key"] == key), None)
        if c is None:
            raise HTTPException(404, "This check is not in the latest audit of this server (it may be resolved).")
        area_name, what = hostaudit.CHECK_AREAS.get(c["area"], (c["area"], ""))
        kinds = hostaudit.CHECK_EVENTS.get(c["area"], ())
        changes = [dict(r) for r in conn.execute(
            f"SELECT * FROM events WHERE server_id = ? AND kind IN ({','.join('?' * len(kinds)) or 'NULL'})"
            " ORDER BY ts DESC, id DESC LIMIT 10", (srv["id"], *kinds))] if kinds else []
        parent = "/access" if c["area"] in ACCESS_AREAS else "/host"      # the list it came from (crumbs, back)
        vline = verdict_lines.check(level=c["level"], hint=parent == "/host",      # next6 plan 05
                                    muted_until=str((c.get("muted") or {}).get("expires") or ""))
        return render(request, "check.html", user, conn=conn, srv=srv, c=c, area_name=area_name, what=what,
                      verdict=vline,
                      evidence=hostaudit.check_evidence(data, c["area"], settings, srv), changes=changes,
                      collected=(data or {}).get("collected_at"), parent=parent,
                      mute=triage_routes.check_mute(conn, srv, key),
                      aiv=aiuses.ports_box(conn, settings, srv, data) if c["area"] == "ports" else None)

    @app.get("/threats", response_class=HTMLResponse)
    def threats_page(request: Request, ip: str = "", sev: str = "", q: str = "", days: int = 7, page: int = 1,
                     per: int = 50, label: str = "", country: str = "", day: str = "", period: int = 0,
                     user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                     srv=Depends(current_server)):
        need_host(conn, user, srv)
        days = min(max(days, 1), 90)
        st = threats.stats(conn, days, server_id=srv["id"])
        ip, label, country = ip.strip()[:64], label.strip()[:120], country.strip()[:8]
        sev = sev if sev in threats.SEVERITIES else ""
        day = threats.valid_day(day.strip())
        # drill-downs from the period panel set period=1: only the alerts of the chosen period
        f = {"ip": ip, "sev": sev, "q": q.strip(), "label": label, "country": country, "day": day,
             "since": threats.since_iso(days) if period else "", "server_id": srv["id"],
             "exclude": {k: filters.excluded(list(request.query_params.multi_items()), k) for k in threats.EXCLUDE_COLS}}
        pg = paging(page, per, threats.count_recent(conn, **f))
        rows = threats.recent(conn, limit=pg["per"], offset=pg["offset"], **f)
        # CrowdSec Hub labels: the CVE an alert aims at (open here: P1, else "probed, not vulnerable") + ATT&CK
        cshub.annotate(conn, srv["id"], server_scope(request, user, conn, srv), rows)
        data = hostaudit.load(settings, srv)
        key = f"threat:{ip}"
        aiv = ai.on_visit(conn, settings, key) if ip and rows and ai.RE_KEY.match(key) else None
        blocked = next((b for b in ((data or {}).get("blocklist") or {}).get("entries") or [] if b["net"] == ip), None)
        open_ban = conn.execute("SELECT id, status FROM actions WHERE kind = 'ban_ip' AND json_extract(params, '$.ip') = ?"
                                " AND server_id = ? AND status IN ('proposed', 'queued') ORDER BY proposed_at DESC",
                                (ip, srv["id"])).fetchone() if ip else None
        lg = (data or {}).get("logins") or {}
        def link(**kw) -> str:          # a drill-down link: the filter, the period, the list anchor
            return query_with(request, period=1, **kw) + "#alerts"
        return render(request, "threats.html", user, conn=conn, srv=srv, local=servers.is_local(srv), st=st, rows=rows, ip=ip, sev=sev, q=q, days=days, pg=pg,
                      tri=triage_routes.alert_bar(conn, srv, rows, days),     # triage status bar (routes/triage.py)
                      label=label, country=country, day=day, period=bool(period), link=link,
                      xp=filters.pills(request.url.path, list(request.query_params.multi_items()), "threats"),
                      day_bars=bars([d["n"] for d in st["daily"]], w=640, h=110, gap=6),
                      day_labels=[d["d"][5:] for d in st["daily"]],
                      day_links=[link(day=d["d"]) for d in st["daily"]],
                      polls=threats.poll_history(conn), poll_wait=threats.poll_wait(conn),
                      configured=bool(settings.crowdsec_url and settings.crowdsec_password),
                      error=kv_get(conn, "crowdsec_error") or "", failed=lg.get("failed") or {},
                      events=events_list(conn, srv["id"], None, 15, server_scope(request, user, conn, srv)), aiv=aiv, blocked=blocked, open_ban=open_ban,
                      ban_hours=actions.BAN_HOURS, scans=agentscan.recent(conn, srv["id"], days),
                      cf_cves=cfedge.threat_cves(conn, user, srv, server_scope(request, user, conn, srv), days),
                      ban_servers=actions.ban_candidates(conn, user, ip, days) if ip and rows else [])

    @app.get("/ip/{addr}", response_class=HTMLResponse)
    def ip_page(request: Request, addr: str, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                srv=Depends(current_server)):
        """Read-only dossier of one IP on the current server (alerts only on the local one, as /threats)."""
        need_host(conn, user, srv)
        ip = ipdossier.parse(addr)
        if not ip:
            raise HTTPException(404, "Not an IP address.")
        hosts = [s["id"] for s in servers.visible(conn, user) if useraccess.can(conn, user, s, "host_view")]
        d = ipdossier.build(conn, settings, srv, ip, server_scope(request, user, conn, srv))
        # B1 "Block on my other servers too", as on the action page: copies this server's approved block of the
        # IP; offered only to who may block here and on at least one other server, and only those servers
        src = ipdossier.spread_source(conn, d)
        spread = (actions.propagate_candidates(conn, settings, user, src)
                  if src and useraccess.may_act(conn, user, srv, "ban_ip", src["params"]) else [])
        # next6 plan 05: the verdict line, from what the page shows (the cards and the public-list chips)
        cf, cfb = cfedge.ip_lines(conn, user, d["ip"]), cfblock.for_ip(conn, user, d["ip"])   # Cloudflare plan
        edge = {b["status"] for b in (cfb or {}).get("active", [])}
        vline = verdict_lines.ip(
            kinds=[h.info.kind for h in intel.lookup(conn, ip) if h.shown("in")],
            alerts=d["n_alerts"] if d["local"] else 0, failed=d["failed_7d"], scans=len(d["scans"]),
            blocked=bool(d["blocked"]) if d["audit"] else None, protected=bool(d["protected"]),
            cf_hits=sum(x["n"] for x in cf), cf_sites=len({(x["slug"], x["site"]) for x in cf}),
            cf_block="done" if "done" in edge else "proposed" if edge else None)
        return render(request, "ip.html", user, conn=conn, srv=srv, d=d, fleet=intel.sightings(conn, ip, hosts),
                      verdict=vline, cf=cf, cfb=cfb,
                      spread=spread, spread_src=src if spread else None,
                      spread_hours=actions.propagate_hours(src) if spread else 0, ban_hours=actions.BAN_HOURS,
                      sites=(exposure_routes.section(conn, user, srv) or {}).get("sites") or [])   # attacked sites → site page

    @app.get("/ip", response_class=HTMLResponse)
    def ip_lookup(request: Request, q: str = "", user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                  srv=Depends(current_server)):
        """The lookup box: any IP -> its dossier on this server, which lists where the fleet saw it (only the
        servers the viewer may see the host of)."""
        need_host(conn, user, srv)
        ip = ipdossier.parse(q)
        if ip:
            return RedirectResponse(nav.server_path(srv["slug"], "/ip/" + quote(ip, safe="")), status_code=303)
        return render(request, "ip_lookup.html", user, conn=conn, srv=srv, q=q[:60])

    poll_lock = threading.Lock()     # per process: fine with the single uvicorn worker sentinel runs

    @app.post("/threats/poll")
    def threats_poll(request: Request, csrf: str = Form(""), user=Depends(current_user),
                     conn: sqlite3.Connection = Depends(db)):
        """Update now: the same in-process LAPI poll the watcher does, at most once a minute."""
        check_csrf(request, csrf)
        path_server(request, conn, user, LOCAL_SERVER)
        local = servers.get(conn, LOCAL_SERVER)
        require(conn, user, local, "host_act")     # CrowdSec is the local host's
        back = nav.server_path(local["slug"], "/threats#polls")
        if not (settings.crowdsec_url and settings.crowdsec_password):
            raise HTTPException(404, "CrowdSec is not connected.")
        with poll_lock:
            if wait := threats.poll_wait(conn):
                flash(request, f"Polled less than a minute ago; try again in {wait} s.", "bad")
                return RedirectResponse(back, status_code=303)
            # runs in the request thread: a short timeout so a dead LAPI does not hold the page for 15 s
            p = threats.poll_logged(conn, threats.Lapi(settings, timeout=MANUAL_POLL_TIMEOUT), user["username"],
                                    manual=True)
        audit(conn, user["username"], client_ip(request), "crowdsec poll",
              f"{p['n']} new event(s)" if p["ok"] else p["error"], server_id=LOCAL_SERVER)
        flash(request, f"CrowdSec polled: {p['n']} new event(s)." if p["ok"] else f"Poll failed: {p['error']}",
              "ok" if p["ok"] else "bad")
        return RedirectResponse(back, status_code=303)

    # ---------- AI texts (phase 4) ----------
    def ai_key_ok(conn: sqlite3.Connection, user: sqlite3.Row, key: str) -> bool:
        """A known AI key the user may see; anything not listed here is refused. Host keys (and
        threat:<ip>, CrowdSec is the host's): host_view on that server (threat: on every server with
        alerts for the IP; the owner always); project: the project is in the user's permission scope;
        vuln:/update: found on a target of the user's permission scope on a server he sees."""
        if not ai.RE_KEY.match(key):
            return False
        vis = {s["id"]: s for s in servers.visible(conn, user)}
        def host_ok(sid) -> bool:
            return sid in vis and useraccess.can(conn, user, vis[sid], "host_view")
        if key == "host:checks":
            return host_ok(LOCAL_SERVER)
        if key.startswith("threat:"):
            if useraccess.member_role(conn, user, LOCAL_SERVER) == useraccess.SUPERUSER:
                return True
            sids = {r[0] for r in conn.execute("SELECT DISTINCT server_id FROM cs_alerts WHERE ip = ?", (key[7:],))}
            return bool(sids) and all(host_ok(sid) for sid in sids)
        if key.startswith("host:"):
            srv = ai.host_server(conn, key)
            return srv is not None and host_ok(srv["id"])
        if key.startswith("project:"):   # a visible server, and the project exists there and is the user's
            srv, area = ai.project_server(conn, key)
            if srv is None or srv["id"] not in vis:
                return False
            scope = useraccess.perm_scope(conn, user, vis[srv["id"]])
            return area in insights.snapshot(conn, srv["id"]).restrict(scope).areas_by_key
        if key.startswith("update:"):    # one note for every server: open findings on the user's targets
            pkg = ai.update_pkg(key)
            return pkg is not None and any(conn.execute(
                f"SELECT 1 FROM v_findings WHERE pkg = ? AND server_id = ? AND "
                f"{useraccess.tid_sql(useraccess.perm_scope(conn, user, v))} LIMIT 1", (pkg, sid)).fetchone()
                for sid, v in vis.items())
        if key.startswith("action:"):    # an action the user may see on a server he sees
            a = actions.get(conn, key[7:])
            if a is None or a["server_id"] not in vis:
                return False
            sc = useraccess.perm_scope(conn, user, vis[a["server_id"]])
            return useraccess.sees_action(sc, a["kind"], a["params"],
                                          useraccess.scope_containers(conn, a["server_id"], sc))
        if key.startswith("vuln:"):
            return any(conn.execute(
                "SELECT 1 FROM findings f JOIN targets t ON t.id = f.target_id WHERE f.vuln_id = ? AND t.server_id = ?"
                f" AND {useraccess.tid_sql(useraccess.perm_scope(conn, user, v), 'f.target_id')} LIMIT 1",
                (key[5:], sid)).fetchone() for sid, v in vis.items())
        if key.startswith("report:"):    # monthly report: staff who see all of the server (sentinel/report.py)
            return report.ai_key_ok(conn, user, key)
        if key.startswith("safety:"):    # G1: whoever may approve it, or staff (like the action page)
            a = actions.get(conn, key[7:])
            return (a is not None and a["server_id"] in vis
                    and (useraccess.may_act(conn, user, vis[a["server_id"]], a["kind"], a["params"])
                         or auth.is_staff(user)))
        if key.startswith(("ports:", "mitig:")):   # C1 / A2: about one server's host: host_view there
            return host_ok(ai.gen_of(key).server(conn, key))
        if key.startswith("today:"):     # H4: one user's own morning brief, nobody else's
            return key.split(":")[1] == str(user["id"])
        if key.split(":", 1)[0] in aiproj.KINDS:   # probe 2.0 plan 08 project kinds (sentinel/aiproj.py)
            return aiproj.key_ok(conn, user, key)
        if key.startswith(("article:", "pathlabel:")):   # plan 09: Admin → Intel, the owner only
            return auth.is_superadmin(user)
        return False

    def ai_limited(conn: sqlite3.Connection, user) -> bool:
        """True unless the user sees every project of redwood-staging: old vuln/update texts named them (ai.hidden)."""
        local = servers.get(conn, LOCAL_SERVER)
        return local is None or useraccess.perm_scope(conn, user, local).limited

    def ai_key_server(conn: sqlite3.Connection, key: str) -> int | None:
        """The one server an AI key is about (host:, project:); None for shared notes (vuln:, update:, threat:)."""
        if key == "host:checks":
            return LOCAL_SERVER
        if key.startswith("host:"):
            srv = ai.host_server(conn, key)
        elif key.startswith("project:"):
            srv = ai.project_server(conn, key)[0]
        elif key.startswith("action:"):
            a = actions.get(conn, key[7:])
            return a["server_id"] if a else None
        elif key.startswith("report:"):
            return report.ai_server_id(conn, key)
        elif key.startswith(("safety:", "ports:", "mitig:")):
            return ai.gen_of(key).server(conn, key)
        elif key.split(":", 1)[0] in aiproj.KINDS:
            return aiproj.key_server(conn, key)
        else:
            return None
        return srv["id"] if srv is not None else None

    @app.get("/ai/note")
    def ai_note(request: Request, key: str, user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        path_server(request, conn, user, ai_key_server(conn, key))
        if not ai_key_ok(conn, user, key):
            raise HTTPException(404)
        return JSONResponse(ai.view(conn, settings, key, ai_limited(conn, user)))

    @app.post("/ai/request")
    def ai_request(request: Request, key: str = Form(...), force: int = Form(0), csrf: str = Form(""),
                   user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        path_server(request, conn, user, ai_key_server(conn, key))
        if not ai_key_ok(conn, user, key):
            raise HTTPException(404)
        if not settings.ai_url:
            raise HTTPException(409, "The local AI is not configured.")
        wants_json = request.headers.get("accept", "").startswith("application/json")
        # quota check, queueing and charge in one transaction (a written or waiting text is free)
        n, charged, wait = ai.request_charged(conn, settings, key, user, force=bool(force))
        if n is None and wait:                               # one CPU model for everybody: a per-user hourly cap
            msg = (f"Limit reached: {ai.quota(conn, user)} AI requests per hour. Try again in {wait} min.")
            if wants_json:
                return JSONResponse({"error": msg}, status_code=429)
            flash(request, msg, "bad", ai=key)              # shown in that AI box (_ai.html)
            return RedirectResponse(nav.local_referer(request.headers.get("referer"), request.headers.get("host", ""))
                                    or "/", status_code=303)
        if charged:
            audit(conn, user["username"], client_ip(request), "AI text requested", key, server_id=ai_key_server(conn, key))
        if wants_json:
            return JSONResponse(ai.view(conn, settings, key, ai_limited(conn, user)))
        return RedirectResponse(nav.local_referer(request.headers.get("referer"), request.headers.get("host", ""))
                                or "/", status_code=303)

    # ---------- actions (phase 5) ----------
    @app.get("/actions", response_class=HTMLResponse)
    def actions_page(request: Request, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                     srv=Depends(current_server)):
        hostaudit.sync_requests(conn, settings)
        actions.expire(conn, settings)
        data = hostaudit.load(settings, srv)
        # the old root agent (sentinel-audit) runs this server's actions, or its probe does (review M2: redwood-staging
        # after the switch is probe-run like any remote server)
        local = not servers.uses_probe(srv)
        if not local:
            actions.expire_delivered(conn, settings=settings)
        scope = server_scope(request, user, conn, srv)
        names = useraccess.scope_containers(conn, srv["id"], scope)
        rows = [r for r in actions.listing(conn, server_id=srv["id"])
                if useraccess.sees_action(scope, r["kind"], r["params"], names)]
        host = useraccess.can(conn, user, srv, "host_view")
        mine = sorted(c for c in actions.containers(conn, srv["id"])
                      if useraccess.can(conn, user, srv, "container_act", container=c))
        may_kinds = actions.may_kinds(conn, settings, user, srv)
        return render(request, "actions.html", user, conn=conn, srv=srv, rows=rows,
                      blocklist=(data or {}).get("blocklist") if host else None, kinds=actions.KINDS,
                      ban_hours=actions.BAN_HOURS, containers=mine,
                      hours=settings.action_hours, remote=not local, allowed=actions.allowed(srv), may_kinds=may_kinds,
                      rules=automation_routes.rules_card(conn, user, srv),
                      mw=automation_routes.maintenance_card(conn, user, srv),
                      projects=actions.act_projects(conn, user, srv),
                      recipes=actions.may_recipes(conn, settings, user, srv), new_kinds=actions.NEW,
                      actions2=servers.supports(servers.probe_info(srv), "actions2"),
                      remotes=[{"srv": s, "allowed": actions.allowed(s), "info": servers.probe_info(s)}
                               for s in servers.visible(conn, user)
                               if not servers.is_local(s) and s["id"] != srv["id"]
                               and useraccess.can(conn, user, s, "host_view")])

    @app.get("/actions/{aid}", response_class=HTMLResponse)
    def action_page(request: Request, aid: str, user=Depends(current_user), conn: sqlite3.Connection = Depends(db),
                    srv=Depends(current_server)):
        hostaudit.sync_requests(conn, settings)
        actions.expire(conn, settings)
        a = actions.get(conn, aid)
        here = srv
        srv = next((s for s in servers.visible(conn, user) if a and s["id"] == a["server_id"]), None)
        if srv is not None and srv["id"] != here["id"]:        # an action of another server he sees: its URL
            return RedirectResponse(nav.server_path(srv["slug"], f"/actions/{quote(aid, safe='')}"), status_code=307)
        if srv is None or not useraccess.sees_action(
                sc := useraccess.perm_scope(conn, user, srv), a["kind"], a["params"],
                useraccess.scope_containers(conn, srv["id"], sc)):
            raise HTTPException(404, "No such action.")
        ip = a["params"].get("ip")
        key = f"threat:{ip}"
        review = ai.view(conn, settings, key) if ip and ai_key_ok(conn, user, key) else None
        plan = actplan.build(conn, a, sc)
        explain = None
        if plan is not None:              # a container action: the AI explains it; written on its own while it waits
            akey = actplan.ai_key(a["id"])
            explain = (ai.on_visit(conn, settings, akey) if a["status"] == "proposed" else ai.view(conn, settings, akey))
        may_decide = useraccess.may_act(conn, user, srv, a["kind"], a["params"])
        return render(request, "action.html", user, conn=conn, srv=srv, a=a, kinds=actions.KINDS, plan=plan,
                      explain=explain,
                      # G1: who may approve it sees the code facts and the AI verdict (never blocks; 'stop' = tick)
                      safety=aiuses.safety(conn, settings, a) if may_decide or auth.is_staff(user) else None,
                      alerts=threats.recent(conn, ip=ip, limit=10, server_id=a["server_id"]) if ip else [],
                      sites=(exposure_routes.section(conn, user, srv) or {}).get("sites") or [],   # attacked site → page
                      group=(group := [g for g in actions.group_rows(conn, a.get("group_id"))   # servers he sees
                                       if g["server_id"] in {v["id"] for v in servers.visible(conn, user)}]),
                      # an external client is not even told how many other servers share the ban
                      group_size=(len(actions.group_rows(conn, a.get("group_id"))) if auth.is_staff(user)
                                  else len(group)),
                      hours=settings.action_hours,
                      may_decide=may_decide,
                      rev=(r if (r := actions.reverse(a)) and r[0] in actions.allowed(srv)
                           and useraccess.may_act(conn, user, srv, *r) else None),
                      # B1 "Block on my other servers too": only servers this person may block on (no names leak)
                      spread=(actions.propagate_candidates(conn, settings, user, a)
                              if a["kind"] == "ban_ip" and a["status"] in ("queued", "done") and may_decide else []),
                      spread_hours=actions.propagate_hours(a) if a["kind"] == "ban_ip" else 0,
                      ban_hours=actions.BAN_HOURS,
                      evidence=actions.evidence(a),
                      aiv=review if review and review["status"] == "done" else None)

    @app.post("/actions/propose")
    def action_propose(request: Request, kind: str = Form(...), ip: str = Form(""), hours: int = Form(24),
                       container: str = Form(""), project: str = Form(""), commit: str = Form(""),
                       recipe: str = Form(""), reason: str = Form(""), csrf: str = Form(""),
                       server_id: int | None = Form(None), servers_: list[int] = Form([], alias="servers"),
                       user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        srv = form_server(request, conn, user, server_id)
        params = actions.form_params(conn, settings, srv, kind, ip=ip, hours=hours, container=container,
                                     project=project, commit=commit, recipe=recipe)
        perm, kw = useraccess.action_perm(kind, params)
        require(conn, user, srv, perm, **kw)
        try:     # the kind must be allowed on THAT server (actions.allowed); it is never moved to another one
            if kind == "ban_ip" and servers_:       # logs-part5: one ban for several servers, all or nothing
                seen = {v["id"]: v for v in servers.visible(conn, user)}
                if any(i not in seen for i in servers_):
                    raise HTTPException(404, "No access to that server.")
                chosen = [seen[i] for i in dict.fromkeys(servers_)][:50]
                gid = actions.propose_group(conn, settings, {"ip": ip, "hours": hours}, user, reason.strip(), chosen)
                rows = actions.group_rows(conn, gid)
                if rows:
                    for r in rows:
                        audit(conn, user["username"], client_ip(request), "action proposed",
                              f"{r['id']} {r['summary']} (group {gid})", server_id=r["server_id"])
                    first = next((r for r in rows if r["server_id"] == srv["id"]), rows[0])
                    return RedirectResponse(nav.server_path(first["slug"], f"/actions/{first['id']}"), status_code=303)
                aid = gid                           # a single server: a plain proposal
            else:
                aid = actions.propose(conn, settings, kind, params, user["username"], reason.strip(), srv)
        except actions.ActionError as e:
            flash(request, str(e), "bad")
            return RedirectResponse(nav.local_referer(request.headers.get("referer"), request.headers.get("host", ""))
                                    or nav.server_path(srv["slug"], "/actions"),
                                    status_code=303)
        a = actions.get(conn, aid)
        audit(conn, user["username"], client_ip(request), "action proposed", f"{aid} {a['summary']}",
              server_id=a["server_id"])
        slug = servers.get(conn, a["server_id"])["slug"]
        return RedirectResponse(nav.server_path(slug, f"/actions/{aid}"), status_code=303)

    def action_gate(request: Request, conn, user, aid: str) -> str:
        """Approve/reject: 404 for an action of a server the user does not see (or does not exist), 403
        without the permission proposing it needs."""
        a = actions.get(conn, aid)
        if a is None:
            raise HTTPException(404, "No such action.")
        srv = form_server(request, conn, user, a["server_id"], missing="No such action.")
        if not useraccess.may_act(conn, user, srv, a["kind"], a["params"]):
            raise HTTPException(403, "Not allowed on this server.")
        return nav.server_path(srv["slug"], f"/actions/{aid}")       # where approve/reject go back to

    @app.post("/actions/{aid}/approve")
    def action_approve(request: Request, aid: str, code: str = Form(""), csrf: str = Form(""),
                       warned: str = Form(""), user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        back = action_gate(request, conn, user, aid)
        if not warned and aiuses.needs_tick(conn, settings, aid):      # G1: advisory, but read on purpose
            flash(request, "The safety check warns about this action: tick \"I read the warning\" to approve it.", "bad")
            return RedirectResponse(back + "#safety", status_code=303)
        try:
            summary = actions.approve(conn, settings, aid, user, code.strip(), client_ip(request),
                                          session=request.session)
            flash(request, f"Approved: {summary}. The server runs it within a minute; this page shows the result.")
        except PermissionError as e:        # a group: not allowed on every server of it, nothing approved
            raise HTTPException(403, str(e)) from None
        except actions.ActionError as e:
            flash(request, str(e), "bad")
        return RedirectResponse(back, status_code=303)

    @app.post("/actions/{aid}/propagate")
    def action_propagate(request: Request, aid: str, code: str = Form(""), csrf: str = Form(""), hours: int = Form(24),
                         servers_: list[int] = Form([], alias="servers"), back_to: str = Form(""),
                         user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """B1: the same block on the person's other servers, approved with one 2FA code (automations-ideas.md).
        Also posted from the IP dossier (back_to=ip): it then returns to that page, never to a given URL."""
        check_csrf(request, csrf)
        back = action_gate(request, conn, user, aid)
        if back_to == "ip" and (src := actions.get(conn, aid)) and src["params"].get("ip"):
            back = nav.server_path(servers.get(conn, src["server_id"])["slug"],
                                   "/ip/" + quote(str(src["params"]["ip"]), safe=""))
        try:
            gid = actions.propagate(conn, settings, aid, user, servers_[:50], hours, code.strip(), client_ip(request),
                                    session=request.session)
        except actions.ActionError as e:
            flash(request, str(e), "bad")
            return RedirectResponse(back + "#spread", status_code=303)
        rows = actions.group_rows(conn, gid) or [actions.get(conn, gid)]
        for r in rows:
            audit(conn, user["username"], client_ip(request), "action proposed",
                  f"{r['id']} {r['summary']} (copy of {aid})", server_id=r["server_id"])
        flash(request, f"Approved: the same block on {len(rows)} more server(s). Each runs it within a minute.")
        return RedirectResponse(back, status_code=303)

    @app.post("/actions/{aid}/reject")
    def action_reject(request: Request, aid: str, csrf: str = Form(""),
                      user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        check_csrf(request, csrf)
        back = action_gate(request, conn, user, aid)
        try:
            actions.reject(conn, aid, user, client_ip(request))
            flash(request, "Rejected; nothing was run.")
        except actions.ActionError as e:
            flash(request, str(e), "bad")
        return RedirectResponse(back, status_code=303)

    # ---------- admin ----------
    @app.get("/audit", response_class=HTMLResponse)
    def audit_log(request: Request, q: str = "", action: str = "", ip: str = "", on: str = "", page: int = 1,
                  per: int = 50, user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """The owner sees every row; a manager the rows of his servers and his own; everyone else his own."""
        # ?user= is read by hand: `user` is the logged-in user here
        who = request.query_params.get("user", "").strip()[:64]
        where, args = ["1=1"], []
        owner = auth.is_superadmin(user)
        if not owner:
            ids = ",".join(str(s["id"]) for s in useraccess.managed_servers(conn, user)) or "NULL"
            where.append(f"(server_id IN ({ids}) OR username = ?)"), args.append(user["username"])
        q, ip = q.strip(), ip.strip()[:64]
        if q:
            where.append("(username LIKE ? OR ip LIKE ? OR detail LIKE ?)"), args.extend([f"%{q}%"] * 3)
        if action:
            where.append("action = ?"), args.append(action)
        if who:
            where.append("username = ?"), args.append(who)
        if ip:
            where.append("ip = ?"), args.append(ip)
        srvs = conn.execute("SELECT id, slug, name, alias FROM servers").fetchall() if owner else servers.visible(conn, user)
        srv_names = {r["id"]: servers.label(r) for r in srvs}
        on = on if on == "none" or (on.isdigit() and int(on) in srv_names) else ""   # ?on=<server id> | none
        if on == "none":
            where.append("server_id IS NULL")
        elif on:
            where.append("server_id = ?"), args.append(int(on))
        w = " AND ".join(where)
        pg = paging(page, per, conn.execute(f"SELECT COUNT(*) FROM audit WHERE {w}", args).fetchone()[0])
        rows = conn.execute(f"SELECT * FROM audit WHERE {w} ORDER BY id DESC LIMIT ? OFFSET ?",
                            (*args, pg["per"], pg["offset"])).fetchall()
        acts = [r[0] for r in conn.execute(f"SELECT DISTINCT action FROM audit WHERE {where[1] if not owner else '1=1'}"
                                           " ORDER BY action", args[:1] if not owner else [])]
        return render(request, "audit.html", user, conn=conn, rows=rows, pg=pg, q=q, action=action, acts=acts,
                      who=who, ip=ip, on=on, srv_names=srv_names,
                      srv_slugs={r["id"]: r["slug"] for r in srvs})   # each row opens its user, IP and server

    @app.get("/admin/status", response_class=HTMLResponse)
    def status_page(request: Request, user=Depends(superuser_user), conn: sqlite3.Connection = Depends(db)):
        moment = dt.datetime.now(dt.timezone.utc)
        rows = selfstatus.server_rows(conn, servers.visible(conn, user), moment)
        return render(request, "status.html", user, conn=conn, rows=rows,
                      feeds=selfstatus.feeds(conn, probeapi.data_dir(settings), moment, settings),
                      aih=ai.health(conn, settings),                       # AI queue health + per-use switches
                      mail={**mailer.used(conn), "day_max": settings.mail_day_max, "month_max": settings.mail_month_max,
                            "held": mailer.capped(conn, settings),
                            "digests_held": mailer.capped(conn, settings, month_only=True),
                            "last": [dict(r) for r in conn.execute(
                                "SELECT ts, kind, addr, subject, ok FROM mail_log WHERE msg = 1"
                                " ORDER BY id DESC LIMIT 15")]},
                      checked=moment.isoformat(timespec="seconds"))

    # servers registry, probe updates and probe releases: sentinel/routes/servers.py

    # ---------- route modules (sentinel/routes/*): they get the helpers above through h ----------
    h = SimpleNamespace(settings=settings, templates=templates, db=db, current_user=current_user,
                        superuser_user=superuser_user, user_admin=user_admin, render=render, flash=flash,
                        check_csrf=check_csrf, client_ip=client_ip, csrf_token=csrf_token,
                        current_server=current_server, form_server=form_server, require=require)
    member_routes.register(app, h)
    server_routes.register(app, h)
    h.current_server, h.form_server, h.require = current_server, form_server, require
    h.project_mails, h.project_handlers = project_mails, project_handlers
    project_routes.register(app, h)       # project hub: /project/{key} and its path tabs
    linkadmin_routes.register(app, h)   # /admin/links, /admin/tokens, /admin/fix-orders (plan 10)
    teamsadmin_routes.register(app, h)   # /admin/teams (next6 plan 01)
    cfadmin_routes.register(app, h)       # /admin/cloudflare (Cloudflare plan)
    cfhooks_routes.register(app, h)       # POST /hooks/cloudflare/<id> (Cloudflare plan)
    indicator_routes.register(app, h)      # probe 1.4 indicators (ack, samples)
    exposure_routes.register(app, h)       # outside-in exposure check (evidence, run now, switch)
    site_routes.register(app, h)           # next6 plan 04: one page per site
    discovery_routes.register(app, h)      # how the probe found each project (plan 03)
    aistatus_routes.register(app, h)       # owner: AI use switches, regenerate a use (status page)
    intel_routes.register(app, h)          # plan 09: Admin → Intel (feeds, articles, dictionary review)
    trafficpages.register(app, h)
    attack_routes.register(app, h)         # an attack type / a country on a page of its own
    layer_routes.register(app, h)          # one layer (kernel, host, images, lockfiles) on a page of its own
    triage_routes.register(app, h)         # triage, mutes, rescan now, fixed in 90 days
    fleet_routes.register(app, h)
    search_routes.register(app, h)
    report_routes.register(app, h)         # monthly report page and its mail switch
    aiproj_routes.register(app, h)         # plan 08: project AI (why: explain a log error)
    views_routes.register(app, h)          # saved views
    automation_routes.register(app, h)     # automation rules (they only propose), maintenance windows
    job_routes.register(app, h)            # next6-06: /live (server-sent events), /jobs, /jobs.json
    share_routes.register(app, h)          # /p/<name>: a file of <data>/share, no login (the name is the secret)

    # ---------- the probe API (no session, no CSRF: the bearer token names the server) ----------
    # a pause does not refuse uploads (review M-7): a paused probe sends none (its collect is a no-op), and one
    # that has not polled since the pause was asked would only log a 409 every hour until it does
    UPLOAD_REFUSED = {"decommission": "decommissioning"}
    DECOMMISSION_BODY_MAX = 2048

    def command_by(name) -> str:
        """Who asked for the decommission, as an HTTP header value: printable ASCII, at most 80."""
        text = "".join(ch for ch in str(name or "") if 32 <= ord(ch) < 127).strip()[:80]
        return text or "Sentinel"
    def bearer_server(request: Request, conn: sqlite3.Connection) -> sqlite3.Row:
        """The enabled remote server whose token is in the Authorization header, else 401. A refused token
        leaves one audit row per IP per hour (a scanner hammering the API must not flood the audit)."""
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        server = servers.by_token(conn, token.strip()) if scheme.lower() == "bearer" and token.strip() else None
        if server is None:
            ip = client_ip(request)
            key = f"probe_401:{ip}"
            last = servers.parse_time(kv_get(conn, key, ""))
            current = dt.datetime.now(dt.timezone.utc)
            if last is None or current - last >= dt.timedelta(hours=1):
                day_ago = (current - dt.timedelta(days=1)).isoformat(timespec="seconds")
                conn.execute("DELETE FROM kv WHERE k LIKE 'probe\\_401:%' ESCAPE '\\' AND v < ?", (day_ago,))
                kv_set(conn, key, now())
                audit(conn, None, ip, "probe token refused", request.url.path)
            raise HTTPException(401, "Unknown or disabled probe token.")
        return server

    def probe_reject(server, ip: str, reason: str) -> None:
        with closing(connect(settings.db_path)) as c:
            servers.set_error(c, server, reason)
            audit(c, None, ip, "probe upload rejected", f"{server['slug']}: {reason}")

    h.bearer_server = bearer_server
    log_routes.register(app, h)      # logs-part5: POST /api/probe/v1/logs
    api_routes.register(app, h)   # /api/v1: user API tokens (plan 10)
    metoken_routes.register(app, h)   # /me/tokens: a user's own read tokens (next6 plan 02)
    mcp_routes.register(app, h)       # POST /mcp: read-only MCP server for a user's AI agent (next6 plan 02)
    read_routes.register(app, h)      # probe 2.0: POST /api/probe/v1/reads/{rid}
    logsview_routes.register(app, h)   # Logs tab: POST /project/{key}/logs, GET …/logs/data
    dataview_routes.register(app, h)   # Data tab: POST /project/{key}/data/plan and /data/run
    beat_routes.register(app, h)  # probe 2.0: POST /api/probe/v1/beat

    @app.post("/api/probe/v1/upload")
    async def probe_upload(request: Request):
        ip = client_ip(request)

        def authorize():
            with closing(connect(settings.db_path)) as c:
                return bearer_server(request, c)
        server = await run_in_threadpool(authorize)
        if server["probe_command"] in UPLOAD_REFUSED:     # decommissioning: no new data
            return JSONResponse({"error": UPLOAD_REFUSED[server["probe_command"]]}, status_code=409)
        if probeapi.too_soon(server):
            raise HTTPException(429, "Too soon after the last upload.")
        length = request.headers.get("content-length", "")
        if length.isdigit() and int(length) > probeapi.MAX_UPLOAD:
            await run_in_threadpool(probe_reject, server, ip, "upload larger than 50 MB")
            raise HTTPException(413, "Upload too large.")
        folder = probeapi.data_dir(settings) / "uploads" / server["slug"]
        folder.mkdir(parents=True, exist_ok=True)
        incoming = folder / f".incoming-{secrets.token_hex(8)}"
        try:
            size = 0
            with incoming.open("wb") as f:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > probeapi.MAX_UPLOAD:
                        break
                    f.write(chunk)
            if size > probeapi.MAX_UPLOAD:
                await run_in_threadpool(probe_reject, server, ip, "upload larger than 50 MB")
                raise HTTPException(413, "Upload too large.")

            def process():
                with closing(connect(settings.db_path)) as c:
                    fresh = servers.get(c, server["id"])     # the rate limit sees a concurrent upload
                    got = probeapi.receive(c, settings, fresh, incoming)
                    rescan.on_upload(c, fresh["id"])
                    return got
            try:
                result = await run_in_threadpool(process)
            except probeapi.BundleError as e:
                if str(e) == "too soon":
                    raise HTTPException(429, "Too soon after the last upload.") from None
                await run_in_threadpool(probe_reject, server, ip, str(e))
                code = 413 if isinstance(e, probeapi.BundleTooLarge) else 400
                raise HTTPException(code, f"Bundle refused: {e}") from None
            except Exception as e:     # receive() already removed what it stored; keep a trace for the admin
                await run_in_threadpool(probe_reject, server, ip, f"internal error while ingesting ({type(e).__name__})")
                raise
        finally:
            incoming.unlink(missing_ok=True)
        if result.get("stale"): return {"ok": True, "stale": True, "indicators": "none"}  # S3 (plan 04)
        return {"ok": True, "indicators": result.get("indicators", "none")}

    @app.post("/api/probe/v1/upload/plan")
    async def probe_upload_plan(request: Request):
        """S4 (plan 04): which big files of the next inventory Sentinel already holds, byte for byte."""
        def authorize():
            with closing(connect(settings.db_path)) as c:
                return bearer_server(request, c)
        server = await run_in_threadpool(authorize)
        if server["probe_command"] in UPLOAD_REFUSED:
            return JSONResponse({"error": UPLOAD_REFUSED[server["probe_command"]]}, status_code=409)
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > probeapi.PLAN_MAX_BODY:
                return JSONResponse({"error": "too-large"}, status_code=413)
        try:
            doc = json.loads(bytes(body).decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            doc = None
        if not isinstance(doc, dict) or not isinstance(doc.get("files"), list):
            return JSONResponse({"error": "bad-plan"}, status_code=400)
        return {"have": await run_in_threadpool(probeapi.reuse_plan, settings, server["slug"], doc["files"])}

    @app.get("/api/probe/v1/actions")
    def probe_actions(request: Request, conn: sqlite3.Connection = Depends(db)):
        """The poll: the probe reports its config (X-Probe-Status) and fetches its server's approved, undelivered
        actions. Each item is handed out once (delivered_at); only TOTP-approved rows of THIS server are listed."""
        server = bearer_server(request, conn)
        status = servers.parse_status(request.headers.get("x-probe-status", ""))
        if status is not None:
            servers.record_status(conn, server, None, status, settings)
        conn.execute("UPDATE servers SET last_poll_at = ? WHERE id = ?", (now(), server["id"]))
        fresh = servers.get(conn, server["id"])
        command = fresh["probe_command"]
        if command:     # paused / decommissioning: nothing to run, no release; queued items wait (not failed)
            headers = {}
            known = status if status is not None else servers.probe_info(fresh)   # header missing/unusable:
            if servers.supports(known, command):        # the last status it sent (review M-1); 1.2 never sees it
                headers["X-Probe-Command"] = command
                if command == "decommission":
                    headers["X-Probe-Command-By"] = command_by(fresh["command_by"])
            return JSONResponse({"items": []}, headers=headers or None)
        body = {"items": actions.pending_for(conn, settings, fresh)}
        known = status if status is not None else servers.probe_info(fresh)
        if servers.supports(known, "reads"):          # probe 2.0 reads (plan 05); a 1.9 body stays {"items": [...]}
            body["reads"] = reads.pending(conn, fresh)
        offer = probeupdates.offer_for(conn, fresh, mark=True, canary=settings.probe_canary,
                                           auto=settings.probe_auto_update)   # a signed release, if any
        headers = {"X-Probe-Release": f"{offer[0]}; kind={offer[1]}"} if offer else {}
        if (rid := rescan.pick(conn, fresh, status if status is not None else servers.probe_info(fresh))):
            headers["X-Probe-Rescan"] = str(rid)        # "Rescan now" (sentinel/rescan.py)
        if servers.supports(status if status is not None else servers.probe_info(fresh), "dict"):
            headers["X-Probe-Dict"] = str(trafficdict.version(conn))     # probe 2.0 plan 09 (dictsync)
        if (again := reads.again_for(conn, fresh)) is not None:     # someone is watching: poll again soon
            headers["X-Probe-Again"] = str(again)
        return JSONResponse(body, headers=headers or None)

    @app.get("/api/probe/v1/dict")
    def probe_dict(request: Request, conn: sqlite3.Connection = Depends(db)):
        """Probe 2.0 (plan 09): the approved dictionary (sentinel/trafficdict.py); ETag = its version."""
        server = bearer_server(request, conn)
        code, body, tag = trafficdict.probe_dict(conn, server, request.headers.get("if-none-match", ""))
        return Response(body if code == 200 else b"", status_code=code, media_type="application/json",
                        headers={"ETag": tag, "Cache-Control": "no-store"})

    @app.post("/api/probe/v1/decommissioned")
    async def probe_decommissioned(request: Request):
        """The probe's last word after a decommission command: {"ban_removed": bool, "detail": str <= 500,
        "timers": str <= 40}, at most 2 KB. Archives the server (token revoked) and mails the owner. Refused
        (409) unless decommission was asked."""
        ip = client_ip(request)

        def authorize():
            with closing(connect(settings.db_path)) as c:
                return bearer_server(request, c)
        server = await run_in_threadpool(authorize)
        length = request.headers.get("content-length", "")
        if length.isdigit() and int(length) > DECOMMISSION_BODY_MAX:
            raise HTTPException(413, "Report too large.")
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > DECOMMISSION_BODY_MAX:
                raise HTTPException(413, "Report too large.")
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            raise HTTPException(400, "The body is not JSON.") from None
        if not (isinstance(data, dict) and isinstance(data.get("ban_removed"), bool)
                and isinstance(data.get("detail"), str) and len(data["detail"]) <= 500
                and isinstance(data.get("timers"), str) and len(data["timers"]) <= 40):
            raise HTTPException(400, 'Expected {"ban_removed": bool, "detail": str, "timers": str}.')
        report = {"ban_removed": data["ban_removed"], "detail": data["detail"], "timers": data["timers"]}

        def record():
            with closing(connect(settings.db_path)) as c:
                fresh = servers.get(c, server["id"])
                if fresh is None or fresh["probe_command"] != "decommission":
                    return False
                try:        # one winner against the owner's "Archive without the probe" (review M-6)
                    servers.archive(c, fresh["id"], "probe", report, ip, command="decommission")
                except servers.ServerError:
                    return False
                mailer.lifecycle_mail(c, settings, servers.get(c, fresh["id"]), "archived", "probe", report)
                return True
        if not await run_in_threadpool(record):
            raise HTTPException(409, "Decommission was not requested.")
        return {"ok": True}

    @app.get("/api/probe/v1/hello")
    def probe_hello(request: Request, conn: sqlite3.Connection = Depends(db)):
        """The token still works: the last step of a new probe release's selftest. Changes nothing."""
        return {"ok": True, "server": bearer_server(request, conn)["slug"]}

    @app.get("/api/probe/v1/releases/{seq}/{name}")
    def probe_release_file(seq: int, name: str, request: Request, conn: sqlite3.Connection = Depends(db)):
        """A file of the signed release offered to THIS server right now (404 otherwise: another server's
        offer, a yanked release, any other name). The probe checks the signature itself."""
        server = bearer_server(request, conn)
        offer = probeupdates.offer_for(conn, server, canary=settings.probe_canary, auto=settings.probe_auto_update)
        if name not in probereleases.NAMES or not offer or offer[0] != seq:
            raise HTTPException(404, "Not offered.")
        try:
            data = probereleases.file_path(settings, seq, name).read_bytes()
        except OSError:
            raise HTTPException(404, "Not offered.") from None
        return Response(data, media_type="application/octet-stream", headers={"Cache-Control": "no-store"})

    @app.post("/api/probe/v1/actions/{item_id}/result")
    async def probe_action_result(item_id: str, request: Request):
        """The probe's answer for one delivered item: {"ok": bool, "output": str}, at most 8 KB. An id that is
        not delivered to this server and still open (unknown, another server's, answered already) is a 404."""
        ip = client_ip(request)

        def authorize():
            with closing(connect(settings.db_path)) as c:
                return bearer_server(request, c)
        server = await run_in_threadpool(authorize)
        length = request.headers.get("content-length", "")
        if length.isdigit() and int(length) > RESULT_BODY_MAX:
            raise HTTPException(413, "Result too large.")
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > RESULT_BODY_MAX:
                raise HTTPException(413, "Result too large.")
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            raise HTTPException(400, "The body is not JSON.") from None
        if not (isinstance(data, dict) and isinstance(data.get("ok"), bool) and isinstance(data.get("output"), str)):
            raise HTTPException(400, 'Expected {"ok": bool, "output": str}.')
        if len(item_id) > 64:
            raise HTTPException(404, "No such delivered action.")

        def record():
            with closing(connect(settings.db_path)) as c:
                return actions.record_result(c, servers.get(c, server["id"]), item_id, data["ok"], data["output"], ip)
        if not await run_in_threadpool(record):
            raise HTTPException(404, "No such delivered action.")
        return {"ok": True}

    @app.get("/favicon.ico")
    def favicon():
        return RedirectResponse("/static/img/sentinel-mark.svg", status_code=301)

    # added last = outermost: every other middleware and route sees the real client in request.client
    app.add_middleware(clientip.ClientIPMiddleware,
                       proxies=clientip.TrustedProxies(clientip.parse_proxies(",".join(settings.trusted_proxies))))
    return app
