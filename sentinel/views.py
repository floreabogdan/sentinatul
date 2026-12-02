"""Saved views: a named filter URL of Vulnerabilities, Threats, Timeline (one server) or Urgent (all servers).

A view belongs to the user who saved it; only he renames or deletes it. Any Redwood staff author may share one of
his views with all Redwood staff. A view is stored as (server, page, cleaned query string) and shown only while its
reader still sees that server, so it never opens a door: the page applies the reader's own scope anyway."""
from __future__ import annotations

import re
import sqlite3
from urllib.parse import parse_qsl, urlencode, urlsplit

from . import auth, nav
from .access import visible_servers
from .db import now

PAGES = {"findings": "Vulnerabilities", "threats": "Threats", "timeline": "Timeline", "urgent": "Urgent"}
SERVER_PAGES = ("findings", "threats", "timeline")      # under /s/<slug>/; "urgent" is the fleet page /urgent
DROP = frozenset({"page", "csrf", "scope", "server", "server_id"})   # paging, tokens, the show-all toggle
KEY_RE = re.compile(r"^[a-z_]{1,20}$")
MAX_PAIRS, MAX_VALUE, NAME_MAX, PER_USER = 30, 160, 60, 50


def clean(url: str) -> tuple[str | None, str, str] | None:
    """A page URL -> (server slug or None, page, query) when it is a page that can be saved, else None. Only a
    path inside Sentinel (no scheme, no host); the query keeps plain filter keys, never the page number."""
    parts = urlsplit((url or "").strip())
    if parts.scheme or parts.netloc or not parts.path.startswith("/"):
        return None
    slug, rest = nav.split(parts.path)
    page = rest.strip("/")
    if slug is None:
        if parts.path.rstrip("/") != "/urgent":
            return None
        page = "urgent"
    elif page not in SERVER_PAGES:
        return None
    pairs = [(k, v) for k, v in parse_qsl(parts.query) if k not in DROP and KEY_RE.match(k) and len(v) <= MAX_VALUE]
    return slug, page, urlencode(pairs[:MAX_PAIRS])


def href(row, slug: str | None) -> str:
    path = "/urgent" if row["page"] == "urgent" else nav.server_path(slug or "", "/" + row["page"])
    return path + ("?" + row["query"] if row["query"] else "")


def save(conn: sqlite3.Connection, user, url: str, name: str) -> int:
    """Save (or, same name on the same page, overwrite) a view of the user; returns its id. ValueError with the
    reason shown to the user when the page cannot be saved."""
    c = clean(url)
    if c is None:
        raise ValueError("Only Vulnerabilities, Urgent, Threats and Timeline can be saved as a view.")
    slug, page, query = c
    sid = None
    if slug is not None:
        srv = next((s for s in visible_servers(conn, user) if s["slug"] == slug), None)
        if srv is None:
            raise ValueError("Unknown server.")
        sid = srv["id"]
    name = " ".join((name or "").split())[:NAME_MAX] or PAGES[page]
    old = conn.execute("SELECT id FROM saved_views WHERE user_id = ? AND page = ? AND server_id IS ? AND name = ?",
                       (user["id"], page, sid, name)).fetchone()
    if old:
        conn.execute("UPDATE saved_views SET query = ?, updated_at = ? WHERE id = ?", (query, now(), old["id"]))
        return old["id"]
    if conn.execute("SELECT COUNT(*) FROM saved_views WHERE user_id = ?", (user["id"],)).fetchone()[0] >= PER_USER:
        raise ValueError(f"You have {PER_USER} saved views; delete one first.")
    return conn.execute("INSERT INTO saved_views(user_id, server_id, page, name, query, created_at, updated_at)"
                        " VALUES(?, ?, ?, ?, ?, ?, ?)", (user["id"], sid, page, name, query, now(), now())).lastrowid


def listing(conn: sqlite3.Connection, user, visible: list | None = None) -> list[dict]:
    """The views the user sees: his own and, for Redwood staff, the shared ones; only on servers he still sees."""
    servers = {s["id"]: s for s in (visible if visible is not None else visible_servers(conn, user))}
    staff = auth.is_staff(user)
    rows = conn.execute(
        "SELECT v.*, u.username AS by FROM saved_views v LEFT JOIN users u ON u.id = v.user_id"
        " WHERE v.user_id = ? OR (v.shared = 1 AND ?) ORDER BY v.page = 'urgent' DESC, v.server_id, lower(v.name)",
        (user["id"], 1 if staff else 0)).fetchall()
    out = []
    for r in rows:
        if r["server_id"] is not None and r["server_id"] not in servers:
            continue
        s = servers.get(r["server_id"])
        mine = r["user_id"] == user["id"]
        out.append({"id": r["id"], "name": r["name"], "page": r["page"], "page_label": PAGES.get(r["page"], r["page"]),
                    "server_id": r["server_id"], "server": (s["name"] or s["slug"]) if s else None,
                    "url": href(r, s["slug"] if s else None), "mine": mine, "shared": bool(r["shared"]),
                    "by": None if mine else r["by"]})
    return out


def for_space(items: list[dict], srv) -> list[dict]:
    """The sidebar part: a server's views in its menu, the Urgent views in the home menu."""
    sid = srv["id"] if srv is not None else None
    return [v for v in items if v["server_id"] == sid]


def _own(conn: sqlite3.Connection, user, vid: int):
    return conn.execute("SELECT * FROM saved_views WHERE id = ? AND user_id = ?", (vid, user["id"])).fetchone()


def rename(conn: sqlite3.Connection, user, vid: int, name: str) -> bool:
    name = " ".join((name or "").split())[:NAME_MAX]
    if not name or not _own(conn, user, vid):
        return False
    conn.execute("UPDATE saved_views SET name = ?, updated_at = ? WHERE id = ?", (name, now(), vid))
    return True


def delete(conn: sqlite3.Connection, user, vid: int) -> bool:
    if not _own(conn, user, vid):
        return False
    conn.execute("DELETE FROM saved_views WHERE id = ?", (vid,))
    return True


def can_share(user) -> bool:
    """Any Redwood staff author (Batch 17 #3); a client never shares."""
    return auth.is_staff(user)


def share(conn: sqlite3.Connection, user, vid: int, on: bool) -> bool:
    """Only a staff author shares, and only his own views; shared views reach staff, never clients."""
    if not can_share(user) or not _own(conn, user, vid):
        return False
    conn.execute("UPDATE saved_views SET shared = ?, updated_at = ? WHERE id = ?", (1 if on else 0, now(), vid))
    return True
