"""The v2 menus as data: three spaces (home, server, admin), each a list of groups of items.

base.html draws whatever these functions return, so a page's menu is tested here, not by parsing HTML.
A menu item appears only when its page opens for the user (the routes check again)."""
from dataclasses import dataclass, field
from typing import Literal

from sentinel import access, auth, nav

Space = Literal["home", "server", "admin"]


@dataclass(frozen=True)
class Item:
    key: str
    label: str
    url: str
    icon: str
    badge: int | None = None
    tone: str = ""             # badge colour: "" (red), "warn", "quiet"
    dot: str = ""              # server items: status dot "bad" / "warn" / ""


@dataclass(frozen=True)
class Group:
    label: str | None
    items: list[Item] = field(default_factory=list)


# pages that exist in this build; an item whose key is missing here is not shown yet
READY: set[str] = {"today", "mine", "fleet", "urgent", "software", "overview", "projects", "fixplan", "findings", "eol",
                   "threats", "access", "host", "indicators", "activity", "targets", "map", "users", "requests", "servers",
                   "probes", "audit", "status", "settings", "roles", "muted",
                   "fixed", "accepted", "exposure", "actions", "triage", "report"}
READY.add("discovery")      # plan 03
READY |= {"intel"}  # probe 2.0 plan 09
READY |= {"links", "tokens"}          # plan 10 (fix_orders joins in Task 17)
READY.add("fix_orders")              # plan 10, Task 17
READY.add("traffic")                 # review 2026-11: the server's Traffic page gets its own menu item
READY.add("jobs")                    # next6-06: the Jobs page
READY.add("teams")                   # next6 plan 01: /admin/teams
READY.add("cloudflare")                # Cloudflare plan: /admin/cloudflare

# first path segment of a server page -> the menu key it lights up
_SERVER_ACTIVE = {"": "overview", "projects": "projects", "project": "projects", "areas": "projects",
                  "fixplan": "fixplan", "update": "fixplan", "findings": "findings", "vuln": "findings",
                  "accepted": "accepted", "eol": "eol", "threats": "threats", "ip": "threats", "access": "access",
                  "host": "host", "check": "host", "timeline": "activity", "actions": "actions",
                  "activity": "activity", "targets": "targets", "map": "map", "settings": "settings",
                  "triage": "triage", "fixed": "fixed", "report": "report"}
_SERVER_ACTIVE["discovery"] = "discovery"
_SERVER_ACTIVE["traffic"] = "traffic"
_SERVER_ACTIVE["layer"] = "targets"
_SERVER_ACTIVE["site"] = "exposure"  # next6 plan 04: /site/<site>
_ADMIN_ACTIVE = {"/admin/users": "users", "/admin/requests": "requests", "/requests": "requests",
                 "/admin/roles": "roles", "/admin/servers": "servers", "/admin/probe-releases": "probes",
                 "/admin/audit": "audit", "/audit": "audit", "/admin/status": "status"}
_ADMIN_ACTIVE.update({"/admin/intel": "intel", "/admin/intel/quality": "intel"})  # plan 09
_ADMIN_ACTIVE.update({"/admin/links": "links", "/admin/tokens": "tokens", "/admin/fix-orders": "fix_orders"})  # plan 10
_ADMIN_ACTIVE["/admin/teams"] = "teams"                                          # next6 plan 01
_ADMIN_ACTIVE["/admin/cloudflare"] = "cloudflare"                               # Cloudflare plan
_ADMIN_ACTIVE["/admin/cloudflare-blocks"] = "cloudflare"                        # Cloudflare plan
_HOME_ACTIVE = {"/": "today", "/today": "today", "/mine": "mine", "/fleet": "fleet", "/urgent": "urgent",
                "/software": "software", "/muted": "muted"}
_HOME_ACTIVE["/jobs"] = "jobs"


def space_of(path: str, srv) -> Space:
    if path.startswith("/admin/") or path in ("/audit", "/requests"):
        return "admin"
    return "server" if srv is not None else "home"


def active_key(space: Space, path: str) -> str:
    if space == "server":
        rest = nav.split(path)[1].lstrip("/")
        if rest == "host/indicators" or rest.startswith("host/indicators/"):
            return "indicators"
        if rest == "host/exposure" or rest.startswith("host/exposure/"):
            return "exposure"
        return _SERVER_ACTIVE.get(rest.split("/", 1)[0], "")
    table = _ADMIN_ACTIVE if space == "admin" else _HOME_ACTIVE
    return next((v for k, v in table.items() if path == k or (k != "/" and path.startswith(k + "/"))), "")


def _ready(groups: list[Group]) -> list[Group]:
    out = [Group(g.label, [i for i in g.items if i.key in READY or i.key.startswith("srv:")]) for g in groups]
    return [g for g in out if g.items]


def _count(conn, sql: str) -> int:
    """One COUNT(*) for an admin badge (plan 10)."""
    return conn.execute(sql).fetchone()[0]


def has_projects(conn, user, servers: list) -> bool:
    """My projects shows something: the owner, a manager of a server, or someone with projects assigned. A
    developer or viewer with none does not get the menu item (the page stays, with its empty state)."""
    if auth.is_superadmin(user):
        return True
    return any(access.member_role(conn, user, s["id"]) == "manager" or access.projects(conn, user["id"], s["id"])
               for s in servers)


def home_menu(conn, user, servers: list, badges: dict | None = None) -> list[Group]:
    b = badges or {}
    mine = [Item("mine", "My projects", "/mine", "projects")] if has_projects(conn, user, servers) else []
    return _ready([
        Group(None, [Item("today", "Today", "/", "home", b.get("today") or None), *mine]),
        Group("Across servers", [Item("fleet", "Fleet", "/fleet", "fleet"),
                                 Item("urgent", "Urgent everywhere", "/urgent", "vulns", b.get("urgent") or None),
                                 Item("software", "Where do we run…", "/software", "search"),
                                 Item("jobs", "Jobs", "/jobs", "activity"),
                                 Item("muted", "Accepted & muted", "/muted", "accepted")]),
        Group("Servers", [Item(f"srv:{s['slug']}", s["name"] or s["slug"], nav.server_path(s["slug"], "/"), "server",
                               (b.get("srv") or {}).get(s["id"]) or None, dot=(b.get("dot") or {}).get(s["id"], ""))
                          for s in servers]),
    ])


def server_menu(conn, user, srv, perms: dict, badges: dict | None = None) -> list[Group]:
    b = badges or {}
    p = lambda path: nav.server_path(srv["slug"], path)  # noqa: E731
    """Four questions, one group each: what do I patch (Fix), who is at the door (Attacks), what is this machine
    (Server), what did we do about it (Follow up). The three pictures of the server sit above them."""
    host = bool(perms.get("host_view"))
    seen = lambda *items: list(items) if host else []  # noqa: E731
    activity = Item("activity", "Activity", p("/activity" if "activity_page" in READY else "/timeline"), "activity",
                    b.get("actions") or None)
    return _ready([
        Group(None, [Item("overview", "Overview", p("/"), "overview"),
                     Item("projects", "Projects", p("/projects"), "projects"),
                     Item("map", "Map", p("/map"), "map")]),
        Group("Fix", [Item("fixplan", "Fix plan", p("/fixplan"), "fix"),
                      Item("findings", "Vulnerabilities", p("/findings"), "vulns", b.get("p1") or None),
                      Item("eol", "End of life", p("/eol"), "eol"),
                      Item("accepted", "Accepted risks", p("/accepted"), "accepted"),
                      Item("fixed", "Fixed", p("/fixed"), "check")]),
        Group("Attacks", [*seen(Item("threats", "Threats", p("/threats"), "threats", b.get("alerts") or None)),
                          Item("traffic", "Traffic", p("/traffic"), "gauge"),
                          *seen(Item("access", "Access", p("/access"), "key"),
                                Item("exposure", "Exposure", p("/host/exposure"), "globe"),
                                Item("indicators", "Compromise", p("/host/indicators"), "scan",
                                     b.get("ind_open") or None, "" if b.get("ind_high") else "warn"))]),
        Group("Server", [*seen(Item("host", "Hardening", p("/host"), "host", b.get("host_bad") or None, "warn")),
                         Item("targets", "Inventory", p("/targets"), "inventory"),
                         Item("discovery", "Discovery", p("/discovery"), "search")]),
        Group("Follow up", [Item("triage", "Triage", p("/triage"), "flag"),
                            Item("actions", "Actions", p("/actions"), "bolt"),
                            activity,
                            Item("report", "Security report", p("/report"), "file-text")]),
    ])


def settings_view(conn, user, srv) -> bool:
    """Server settings (the gear): the owner, or a manager of this server."""
    return access.can(conn, user, srv, "members")


def settings_url(conn, user, srv) -> str | None:
    if not settings_view(conn, user, srv):
        return None
    if "settings" in READY:
        return nav.server_path(srv["slug"], "/settings/members")
    if auth.is_superadmin(user) or access.member_role(conn, user, srv["id"]) == "manager":
        return f"/admin/servers/{srv['id']}"
    return None


SETTINGS_TABS = [("members", "Members", "users"), ("general", "General", "sliders"), ("probe", "Probe", "download"),
                 ("collect", "What we collect", "inventory"), ("actions", "Allowed actions", "bolt"),
                 ("notifications", "Notifications", "bell"), ("danger", "Danger zone", "alert")]


def settings_tabs(conn, user, srv) -> list[Item]:
    if not settings_view(conn, user, srv):
        return []
    return [Item(k, label, nav.server_path(srv["slug"], f"/settings/{k}"), icon) for k, label, icon in SETTINGS_TABS]


def admin_menu(conn, user, badges: dict | None = None) -> list[Group]:
    b = badges or {}
    owner = auth.is_superadmin(user)
    if not owner and not access.is_manager_anywhere(conn, user):
        return []
    requests_url = "/admin/requests" if "admin_requests" in READY else "/requests"
    people = [Item("users", "Users", "/admin/users", "users"),
              Item("requests", "Access requests", requests_url, "inbox", b.get("requests") or None)]
    if not owner:          # a manager: his people and his servers (the Servers page lists only those)
        return _ready([Group("People", people), Group("Servers", [Item("servers", "Servers", "/admin/servers", "server"), Item("cloudflare", "Cloudflare", "/admin/cloudflare", "globe")])])
    agents = [Item("links", "Links", "/admin/links", "link",
                   _count(conn, "SELECT COUNT(*) FROM link_suggestions WHERE state = 'pending'") or None),
              Item("tokens", "API tokens", "/admin/tokens", "key"),
              Item("fix_orders", "Fix orders", "/admin/fix-orders", "fix",
                   _count(conn, "SELECT COUNT(*) FROM fix_orders WHERE state IN ('open', 'claimed')") or None,
                   "quiet")]                                                         # plan 10
    return _ready([
        Group("People", [*people, Item("roles", "Roles & permissions", "/admin/roles", "help")]),
        Group("Servers", [Item("servers", "Servers", "/admin/servers", "server"),
                          Item("probes", "Probe releases", "/admin/probe-releases", "download")]),
        Group("System", [Item("audit", "Audit log", "/admin/audit" if "admin_audit" in READY else "/audit", "audit"),
                         Item("intel", "Intel & traffic", "/admin/intel", "shield"),
                         Item("teams", "Teams alerts", "/admin/teams", "bell"),     # next6 plan 01
                         Item("cloudflare", "Cloudflare", "/admin/cloudflare", "globe"),  # Cloudflare plan
                         Item("status", "Sentinel status", "/admin/status", "activity")]),
        Group("Agents", agents),                                                    # plan 10
    ])
