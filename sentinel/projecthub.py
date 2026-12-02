"""Project hub tabs (design §9.2): later plans register one Tab each in sentinel/routes/project.py."""
from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field

from . import access, links


@dataclass(frozen=True)
class Tab:
    id: str                    # url segment; "" = Overview
    label: str
    icon: str                  # name in icons.svg
    order: int
    perm: str = ""             # extra permission; "" = whoever sees the project
    build: Callable = None     # build(request, hub: Hub) -> dict (template context)
    template: str = ""         # "project/<id>.html", extends "project/_base.html"
    badge: Callable = None     # badge(hub) -> str | None, shown next to the label
    parent: str = ""           # "" = an entry of the bar; "more" = under More; else the id of a main tab (one level)


@dataclass
class Hub:
    conn: sqlite3.Connection
    settings: object
    user: object               # sqlite3.Row of users
    srv: object                # sqlite3.Row of servers
    snap: object               # insights.Snapshot already .restrict()-ed to access.perm_scope
    area: dict                 # snap.areas_by_key[key]
    project: object = None     # row of `projects` (plan 03) or None (pseudo-area, or before plan 03)
    links: object = None       # row of `project_links` (plan 10) or None
    cache: dict = field(default_factory=dict)   # per-request memo shared by build() and badge()
    fix_order: object = None      # plan 10: {"order", "may", "repo"}, set by hub_for


TAB_ID = re.compile(r"^[a-z][a-z0-9-]{0,23}$")     # "" is allowed too (Overview)
MORE = "more"                                      # the last entry of the bar: a menu, not a tab with a page
RESERVED = ("container", MORE)                     # /project/{key}/container/{name} is the container page
_TABS: dict[str, Tab] = {}


def register_tab(tab: Tab) -> None:
    if tab.id != "" and not TAB_ID.match(tab.id):
        raise ValueError(f"bad tab id: {tab.id!r}")
    if tab.id in RESERVED:
        raise ValueError(f"reserved tab id: {tab.id}")
    if tab.id in _TABS:
        raise ValueError(f"tab already registered: {tab.id}")
    if tab.build is None:
        raise ValueError(f"tab without build: {tab.id}")
    if not tab.template:
        raise ValueError(f"tab without template: {tab.id}")
    if tab.parent:
        if tab.parent != MORE and not TAB_ID.match(tab.parent):
            raise ValueError(f"bad tab parent: {tab.parent!r}")
        if tab.parent == tab.id:
            raise ValueError(f"tab is its own parent: {tab.id}")
        if (tab.parent in _TABS and _TABS[tab.parent].parent) or any(t.parent == tab.id for t in _TABS.values()):
            raise ValueError(f"tabs nest one level only: {tab.id} under {tab.parent}")
    _TABS[tab.id] = tab


def get(tab_id: str) -> Tab | None:
    return _TABS.get(tab_id)


def ordered() -> list[Tab]:
    return sorted(_TABS.values(), key=lambda t: (t.order, t.id))


def may(hub: Hub, perm: str) -> bool:
    if not perm:
        return True
    return access.can(hub.conn, hub.user, hub.srv, perm, project=(hub.area or {}).get("key"))


def visible(hub: Hub) -> list[Tab]:
    return [t for t in ordered() if may(hub, t.perm)]


def memo(hub: Hub, name: str, fn: Callable[[], object]) -> object:
    if name not in hub.cache:
        hub.cache[name] = fn()
    return hub.cache[name]


# ---- container page parts (plans 04, 05 add sections to /project/{key}/container/{name}) ----

@dataclass(frozen=True)
class Part:
    id: str                       # TAB_ID pattern; also the section's HTML id on the page
    label: str
    order: int
    template: str                 # included with the context of the container page
    build: Callable               # build(request, hub: Hub, container: dict) -> extra context (as `x`)
    perm: str | None = None


_PARTS: dict[str, Part] = {}


def register_part(part: Part) -> None:
    if not TAB_ID.match(part.id):
        raise ValueError(f"bad part id: {part.id!r}")
    if part.id in _PARTS:
        raise ValueError(f"part already registered: {part.id}")
    _PARTS[part.id] = part


def parts(hub: Hub) -> list[Part]:
    return [p for p in sorted(_PARTS.values(), key=lambda p: (p.order, p.id)) if may(hub, p.perm or "")]


def homes(snap) -> dict[int, tuple[str, str]]:
    """container target id -> (area key, container name), for every scanned container of the snapshot's areas
    (first area wins, as the fix plan's area_of)."""
    out: dict[int, tuple[str, str]] = {}
    for a in snap.areas:
        for c in a.get("containers") or []:
            if c.get("tid"):
                out.setdefault(c["tid"], (a["key"], c["name"]))
    return out


def port_owner(snap, port: int) -> tuple[str, str] | None:
    """(area key, container name) of the container that publishes `port` on the host
    (`":<port>->"` in its `ports` string), first area wins; None when no container does."""
    needle = f":{int(port)}->"
    for a in snap.areas:
        for c in a["containers"]:
            if c.get("name") and needle in (c.get("ports") or ""):
                return a["key"], c["name"]
    return None


# ---------------------------------------------------------------- the tab bar (next6 design §6.1)

def badge_of(hub: Hub, tab: Tab):
    """The badge of one tab, computed once per request (the bar and the old `tabs` list both read it)."""
    return memo(hub, f"badge:{tab.id}", lambda: tab.badge(hub) if tab.badge else None)


def _num(badge) -> int | None:
    """A badge as a number: 7, "7" and "1,234" count; None, "", True and other text do not."""
    if badge is None or isinstance(badge, bool):
        return None
    if isinstance(badge, int):
        return badge
    text = str(badge).replace(",", "")
    return int(text) if text.isdigit() else None


def _sum(own, children: list):
    """The badge of a bar entry: its own plus the numeric badges of its children."""
    add = [n for n in map(_num, children) if n]
    if not add:
        return own
    if own not in (None, "") and _num(own) is None:
        return own                                   # a text badge stays as it is
    return "{:,}".format((_num(own) or 0) + sum(add))


def bar(hub: Hub, active: str = "") -> list[dict]:
    """The entries of the tab bar for this user, in order; `active` is the id of the open tab ("" = Overview).
    Entry: {"id", "label", "icon", "url", "active", "badge", "children"}; a child is the same dict without
    children. The children of MORE form the last entry (a menu: url ""). A group of children whose parent the
    user may not see: its first child takes the parent's place."""
    tabs = visible(hub)                              # rule 1, already sorted by (order, id)
    shown = {t.id for t in tabs}

    def entry(t: Tab) -> dict:
        return {"id": t.id, "label": t.label, "icon": t.icon,
                "url": links.project(hub.srv["slug"], hub.area["key"], t.id),
                "active": t.id == active, "badge": badge_of(hub, t), "children": []}

    slots: list[tuple[tuple[int, str], dict]] = []
    groups: dict[str, list[Tab]] = {}
    for t in tabs:
        if not t.parent:                             # rule 2: a main entry with its visible children
            e = entry(t)
            e["children"] = [entry(c) for c in tabs if c.parent and c.parent == t.id]   # "" = no parent
            slots.append(((t.order, t.id), e))
        elif t.parent != MORE and t.parent not in shown:
            groups.setdefault(t.parent, []).append(t)
    for pid, group in groups.items():                # rule 3: the first child takes the hidden parent's place
        first, rest = group[0], group[1:]
        parent = get(pid)
        e = entry(first)
        e["children"] = [entry(c) for c in rest]
        slots.append(((parent.order, parent.id) if parent else (first.order, first.id), e))
    entries = [e for _, e in sorted(slots, key=lambda s: s[0])]
    more = [entry(t) for t in tabs if t.parent == MORE]
    if more:                                         # rule 4: More is the last entry, only with a visible child
        entries.append({"id": MORE, "label": "More", "icon": "more", "url": "", "active": False, "badge": None,
                        "children": more})
    for e in entries:                                # rules 5-7
        open_kid = next((k for k in e["children"] if k["active"]), None)
        e["active"] = e["active"] or open_kid is not None
        if e["id"] == MORE and open_kid:
            e["label"] = f"More: {open_kid['label']}"
        e["badge"] = _sum(e["badge"], [k["badge"] for k in e["children"]])
    return entries


def sub_of(entries: list[dict]) -> dict | None:
    """The entry of bar() whose sub-row is shown: an active one with children, never More (a menu)."""
    return next((e for e in entries if e["active"] and e["children"] and e["id"] != MORE), None)
