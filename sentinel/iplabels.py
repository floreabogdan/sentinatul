"""Who an IP is: a trusted net (Redwood VPN), the person(s) who log in to Sentinel from it, or one of our servers.

Visibility (Alix, login-ips batch 3 + batch 14): Redwood staff see every person's name; an external client sees
only his own name; nobody (an anonymous page, a mail to a stranger) sees only trusted names and fixed labels.
Built once per request from one query; nothing is cached across requests.
"""
from __future__ import annotations

import re
import sqlite3
from typing import Mapping

from markupsafe import Markup, escape

from . import auth
from .config import trusted_name
from .loginips import net_key

IP_RE = re.compile(r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})(?![\w.:])")


class Names:
    def __init__(self, settings, people: dict[str, set[str]], base: Mapping[str, str]):
        self.settings = settings
        self.people = people            # net -> usernames
        self.base = dict(base)          # exact IP -> fixed label (SENTINEL_IP_LABELS, our servers)

    def get(self, ip, default=None):
        ip = (ip or "").strip()
        if not ip:
            return default
        t = trusted_name(self.settings, ip)
        if t:
            return t
        who = self.people.get(net_key(ip) or "")
        fixed = self.base.get(ip)
        if who and fixed:
            return f"{', '.join(sorted(who))} [{fixed}]"
        if who:
            return ", ".join(sorted(who))
        return fixed or default

    def people_of(self, ip) -> list[str]:
        """The Sentinel accounts that log in from this IP's network (only those this viewer may see)."""
        return sorted(self.people.get(net_key(ip) or "", ()))

    def __contains__(self, ip) -> bool:
        return self.get(ip) is not None

    def __getitem__(self, ip) -> str:
        v = self.get(ip)
        if v is None:
            raise KeyError(ip)
        return v

    def __iter__(self):            # the exact addresses with a fixed label (old dict-style callers)
        return iter(self.base)

    def text(self, ip) -> str:
        """'1.2.3.4 (dd)' or the IP itself (plain-text titles, mails)."""
        name = self.get(ip)
        return f"{ip} ({name})" if name else (ip or "")

    def tag(self, ip) -> Markup:
        name = self.get(ip)
        if not name:
            return Markup(escape(ip or ""))
        return Markup('{} <span class="tag blue iplabel">{}</span>').format(ip, name)

    def label_text(self, s: str) -> str:
        """Every IP inside a free text gets its name after it, unless it already has one ('1.2.3.4 (')."""
        s = s or ""
        def one(m):
            if s[m.end():m.end() + 2] == " (":
                return m.group(0)
            name = self.get(m.group(0))
            return f"{m.group(0)} ({name})" if name else m.group(0)
        return IP_RE.sub(one, s)

    def label_html(self, s: str) -> Markup:
        """Like label_text, for HTML: each named IP becomes 'IP <tag>'."""
        out, last = [], 0
        s = s or ""
        for m in IP_RE.finditer(s):
            name = None if s[m.end():m.end() + 2] == " (" else self.get(m.group(0))
            if name:
                out.append(escape(s[last:m.start()]))
                out.append(self.tag(m.group(0)))
                last = m.end()
        out.append(escape(s[last:]))
        return Markup("").join(out)


def names(conn: sqlite3.Connection | None, settings, viewer, base: Mapping[str, str] | None = None) -> Names:
    """The names this viewer may see. viewer=None: no person names at all."""
    base = {**settings.ip_labels, **(base or {})}
    people: dict[str, set[str]] = {}
    if conn is not None and viewer is not None:
        sql = ("SELECT l.net, u.username FROM login_ips l JOIN users u ON u.id = l.user_id"
               " WHERE l.disowned_at IS NULL")
        args: tuple = ()
        if not auth.is_staff(viewer):
            sql += " AND l.user_id = ?"
            args = (viewer["id"],)
        for r in conn.execute(sql, args):
            people.setdefault(r[0], set()).add(r[1])
    return Names(settings, people, base)


def for_address(conn: sqlite3.Connection, settings, email: str | None) -> Names:
    """Names for a mail recipient: looked up by address; a stranger gets trusted names only."""
    u = conn.execute("SELECT * FROM users WHERE lower(email) = lower(?)", ((email or "").strip(),)).fetchone() \
        if email else None
    return names(conn, settings, u)
