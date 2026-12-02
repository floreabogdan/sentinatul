"""Server-scoped URLs: every server page lives under /s/<slug>/<page>.

Pure string helpers (no imports from web) plus the ASGI middleware that maps the prefix onto the
existing routes through root_path, so no route function is duplicated."""
import re
from urllib.parse import parse_qsl, urlencode, urlsplit

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
PREFIX = "/s/"
# first path segments that are server pages; "" is the server Overview
SERVER_PAGES = frozenset({
    "", "projects", "areas", "project", "findings", "vuln", "fixplan", "update", "accepted", "targets", "eol",
    "map", "timeline", "host", "access", "threats", "check", "ip", "actions", "ai", "software", "settings",
    "triage", "fixed", "mute", "rescan", "report"})
SERVER_PAGES = SERVER_PAGES | {"discovery"}
SERVER_PAGES = SERVER_PAGES | {"traffic"}  # probe 2.0 plan 09
SERVER_PAGES = SERVER_PAGES | {"layer"}    # /layer/<kind>: one layer of the server on a page of its own
SERVER_PAGES = SERVER_PAGES | {"site"}     # next6 plan 04: /site/<site>, one page per site
# detail page -> the list it belongs to (menu highlight, breadcrumbs, "Back to")
LIST_OF = {"vuln": "findings", "project": "projects", "fixplan": "fixplan", "actions": "actions",
           "check": "host", "ip": "threats", "update": "fixplan", "areas": "projects", "triage": "triage",
           "threats": "threats",          # /threats/attack/<label>, /threats/country/<code>
           "layer": "targets"}


def _first(path: str) -> str:
    bare = path.split("#", 1)[0].split("?", 1)[0]
    return bare.lstrip("/").split("/", 1)[0]


def server_path(slug: str, path: str) -> str:
    """"/findings?p=1" -> "/s/meridian/findings?p=1" (query and fragment kept)."""
    if not path.startswith("/"):
        path = "/" + path
    return f"{PREFIX}{slug}{path}"


def split(path: str) -> tuple[str | None, str]:
    """"/s/meridian/vuln/X" -> ("meridian", "/vuln/X"); anything else (or a bad slug) -> (None, path)."""
    if not path.startswith(PREFIX):
        return None, path
    slug, _, rest = path[len(PREFIX):].partition("/")
    if not SLUG_RE.match(slug):
        return None, path
    return slug, "/" + rest


def is_server_page(path: str) -> bool:
    return _first(path) in SERVER_PAGES


def is_legacy_page(path: str) -> bool:
    """A bare server page that a GET redirects to /s/<slug>/ (Software is a fleet page that takes ?on=)."""
    return is_server_page(path) and _first(path) != "software"


def legacy_target(path: str, query: str, slug: str) -> str:
    """Where an old server URL lives now: "/findings", "server=x&p=1" -> "/s/<slug>/findings?p=1";
    /areas -> projects, /areas/<key> -> project/<key>."""
    if path == "/areas":
        path = "/projects"
    elif path.startswith("/areas/"):
        path = "/project/" + path[len("/areas/"):]
    params = [(k, v) for k, v in parse_qsl(query, keep_blank_values=True) if k != "server"]
    return server_path(slug, path) + ("?" + urlencode(params) if params else "")


# the label of each list page (breadcrumbs, back link)
LABELS = {"/": "Overview", "/projects": "Projects", "/findings": "Vulnerabilities", "/fixplan": "Fix plan",
          "/accepted": "Accepted risks", "/targets": "Inventory", "/eol": "End of life", "/map": "Map",
          "/timeline": "Activity", "/host": "Hardening", "/access": "Access", "/threats": "Threats", "/actions": "Actions",
          "/settings": "Server settings", "/triage": "Triage", "/fixed": "Fixed", "/report": "Security report",
          "/host/exposure": "Exposure", "/host/indicators": "Compromise"}

# the section a list page sits under (its parent crumb)
LIST_PARENT = {"/accepted": "/findings", "/fixed": "/findings", "/triage": "/timeline", "/actions": "/timeline",
               "/report": "/", "/host/exposure": "/host", "/host/indicators": "/host"}


def list_parent(tail: str) -> str | None:
    """The section a list page sits under ("/fixed" -> "/findings"); None for every other page.
    Only the exact list path counts (query ignored): "/host/exposure/site/x" is a detail page."""
    path = (tail or "").split("?", 1)[0].split("#", 1)[0].rstrip("/") or "/"
    return LIST_PARENT.get(path)
# pages that are details even without a second segment (/update?pkg=...)
_DETAIL_ALONE = {"update"}


def parent_of(tail: str) -> str | None:
    """The list page a detail page goes back to ("/vuln/X" -> "/findings"); None for list pages."""
    first = _first(tail)
    rest = tail.split("?", 1)[0].lstrip("/").partition("/")[2]
    if first in _DETAIL_ALONE or (rest and first in LIST_OF and first != "areas"):
        return "/" + LIST_OF[first]
    return None


def back_url(referer: str | None, host: str, slug: str, parent_tail: str) -> str:
    """The parent list with the filters the user came from: the Referer's path+query when it is this origin and
    exactly /s/<slug><parent_tail>; otherwise the plain parent. Never an absolute URL, never another server."""
    plain = server_path(slug, parent_tail)
    if not referer:
        return plain
    try:
        ref = urlsplit(referer)
    except ValueError:
        return plain
    if ref.scheme not in ("http", "https") or ref.netloc != host or ref.path != plain:
        return plain
    return plain + ("?" + ref.query if ref.query else "")


def local_referer(referer: str | None, host: str) -> str | None:
    """Where a POST that fails may send the user back: the Referer's path+query when it is this origin
    (http/https, same Host), else None. Never an absolute URL, never a protocol-relative one."""
    if not referer:
        return None
    try:
        ref = urlsplit(referer)
    except ValueError:
        return None
    if ref.scheme not in ("http", "https") or ref.netloc != host or not ref.path.startswith("/") \
            or ref.path.startswith("//"):
        return None
    return ref.path + ("?" + ref.query if ref.query else "")


def crumbs(multi: bool, label: str, slug: str) -> list[tuple[str, str]]:
    """The crumbs every server page starts with: Fleet (only with 2+ servers) and the server."""
    return ([("Fleet", "/")] if multi else []) + [(label, server_path(slug, "/"))]


HOST_LISTS = ("exposure", "indicators")      # lists under /host that are not the host page


def section_of(tail: str) -> str:
    """The list page a server page belongs to: "/vuln/CVE-1" -> "/findings", "/" -> "/"."""
    first = _first(tail)
    second = tail.split("#", 1)[0].split("?", 1)[0].lstrip("/").split("/")[1:2]
    if first == "host" and second and second[0] in HOST_LISTS:
        return f"/host/{second[0]}"     # a project member opens these without the host page (host_view)
    if first == "site":
        return "/host/exposure"         # next6 plan 04: a site page sits under the exposure list
    return "/" + LIST_OF.get(first, first) if first else "/"


class ServerPrefix:
    """Pure ASGI: "/s/<slug>/<tail>" with a server-page tail is routed as "<tail>" by moving "/s/<slug>" into
    root_path (Starlette routes on path minus root_path; request.url keeps the prefix, so qs() links keep it).
    The slug lands in request.state.server_slug; web.current_server checks the user may see it.
    Anything else under /s/ is a 404 here and never reaches a route."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            root = scope.get("root_path", "")
            path = scope["path"]
            rel = path[len(root):] if root and path.startswith(root) else path
            if rel == "/s" or rel.startswith(PREFIX):
                slug, tail = split(rel)
                if slug is not None and rel == f"{PREFIX}{slug}":
                    return await _send(send, 307, b"", [(b"location", f"{root}{PREFIX}{slug}/".encode())])
                if slug is None or not is_server_page(tail):
                    return await _send(send, 404, b"Not Found", [(b"content-type", b"text/plain; charset=utf-8")])
                scope = dict(scope, root_path=f"{root}{PREFIX}{slug}")
                scope["state"] = {**scope.get("state", {}), "server_slug": slug}
        await self.app(scope, receive, send)


async def _send(send, status: int, body: bytes, headers: list) -> None:
    await send({"type": "http.response.start", "status": status,
                "headers": headers + [(b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


def path_slug(request) -> str | None:
    """The server slug of a /s/<slug>/ request (set by ServerPrefix), else None."""
    return getattr(request.state, "server_slug", None)
