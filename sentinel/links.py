"""One URL per entity (design §9.1). Templates call these through the Jinja global `L`."""
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import quote, urlencode

from . import access, auth, nav


def _q(v) -> str:
    return quote(str(v), safe="")


def _sp(slug: str, path: str) -> str:
    return nav.server_path(slug, path)


def server(slug: str) -> str:
    return _sp(slug, "/")


def project(slug: str, key: str, tab: str = "") -> str:
    return _sp(slug, f"/project/{_q(key)}" + (f"/{_q(tab)}" if tab else ""))


def container(slug: str, key: str, name: str) -> str:
    if not key:
        return _sp(slug, "/discovery#c-" + _q(name))
    return _sp(slug, f"/project/{_q(key)}/container/{_q(name)}")


def image(slug: str, image: str) -> str:
    return "/software?" + urlencode({"q": image, "on": slug})


def cve(slug: str | None, vid: str) -> str:
    if slug is None:
        return "/urgent?" + urlencode({"q": vid})
    return _sp(slug, f"/vuln/{_q(vid)}")


def pkg(slug: str, pkg: str, tid: int | None = None) -> str:
    params = {"pkg": pkg}
    if tid is not None:
        params["target"] = tid
    return _sp(slug, "/update?" + urlencode(params))


def ip(slug: str, addr: str) -> str:
    return _sp(slug, "/ip/" + quote(addr, safe=":"))


def layer(slug: str, kind: str) -> str:
    """The page of one layer of the server: kernel, host, image, lockfile."""
    return _sp(slug, f"/layer/{_q(kind)}")


def attack(slug: str, label: str) -> str:
    """The page of one attack type (sentinel/attackview.py)."""
    return _sp(slug, f"/threats/attack/{_q(label)}")


def country(slug: str, code: str) -> str:
    """The page of the attacks from one country."""
    return _sp(slug, f"/threats/country/{_q(code)}")


def alerts(slug: str, **filters) -> str:
    """The alert list of Threats, filtered (label=, country=, day=, ip=, sev=) to the chosen period."""
    params = {k: v for k, v in filters.items() if v not in ("", None)}
    return _sp(slug, "/threats?" + urlencode({**params, "period": 1}) + "#alerts")


def site(slug: str, site: str) -> str:
    """The page of one site (sentinel/sitepage.py): /s/<slug>/site/<site>."""
    return _sp(slug, f"/site/{_q(site)}")


def target(slug: str, tid: int, q: str = "") -> str:
    return findings(slug, target=tid, q=q)


def findings(slug: str, **params) -> str:
    kept = {k: v for k, v in params.items() if v is not None and v != ""}
    return _sp(slug, "/findings" + ("?" + urlencode(kept) if kept else ""))


def event(slug: str, e) -> str:
    eid = e["id"] if isinstance(e, Mapping) or hasattr(e, "keys") else int(e)
    return _sp(slug, f"/triage/event/{int(eid)}")


def action(slug: str, aid) -> str:
    return _sp(slug, f"/actions/{_q(aid)}")


def report(slug: str, key: str, period: str) -> str:
    return _sp(slug, f"/project/{_q(key)}/reports?" + urlencode({"period": period}))


def server_report(slug: str, month: str = "") -> str:
    return _sp(slug, "/report" + ("?" + urlencode({"month": month}) if month else ""))


def check(slug: str, key: str) -> str:
    return _sp(slug, f"/check/{_q(key)}")


def sshkey(slug: str, fp: str) -> str:
    return _sp(slug, "/access/key?" + urlencode({"fp": fp}))


def remedy(slug: str, rid) -> str:
    return _sp(slug, f"/fixplan/{_q(rid)}")


def cert(slug: str) -> str:
    return _sp(slug, "/host#certs")


def fix_ref(slug: str, ref: str | None) -> str:
    if not ref or ref == "#":
        return ""
    if ref.startswith(("/s/", "http://", "https://")):
        return ref
    return _sp(slug, ref)


@dataclass(frozen=True)
class Viewer:
    uid: int | None
    username: str
    staff: bool
    may: frozenset = field(default_factory=frozenset)   # user ids whose /admin/users/<id> page this viewer may open
    ids: dict = field(default_factory=dict)             # username -> id, for the names the pages print


ANON = Viewer(None, "", False, frozenset(), {})


def viewer(conn, user) -> Viewer:
    if user is None:
        return ANON
    from .routes import members
    may = (frozenset(r["id"] for r in members.admin_users(conn, user))
           if access.is_manager_anywhere(conn, user) else frozenset())
    ids = {r["username"]: r["id"] for r in conn.execute("SELECT id, username FROM users")}
    return Viewer(user["id"], user["username"], auth.is_staff(user), may, ids)


def user(viewer: Viewer, who: int | str | None) -> str:
    if who is None:
        return ""
    if isinstance(who, str):
        who = viewer.ids.get(who)
        if who is None:
            return ""
    if viewer.uid is not None and who == viewer.uid:
        return "/me"
    if who in viewer.may:
        return f"/admin/users/{who}"
    return ""

