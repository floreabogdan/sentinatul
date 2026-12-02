"""Invitations: the one-time link that creates an account (or resets one), its mail and audit row.

No web code: the caller checks permissions and shows the result (flash)."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import secrets
import sqlite3

from . import servers
from .config import Settings
from .db import audit, now


def describe(conn: sqlite3.Connection, grants: dict[int, dict]) -> str:
    """'developer on redwood-staging, viewer on meridian' (invite mail and page)."""
    slugs = {r["id"]: r["slug"] for r in conn.execute("SELECT id, slug FROM servers")}
    return ", ".join(f"{x['role']} on {slugs.get(sid, f'#{sid}')}" for sid, x in sorted(grants.items())) \
        or "no servers"


def create(conn: sqlite3.Connection, settings: Settings, by: str, ip: str, username: str, email: str,
           grants: dict[int, dict] | None, reset: bool = False, role: str = "viewer") -> tuple[str, str]:
    """A new invitation for `username` (replacing an unused one), mailed when SMTP is set.
    grants: {server_id: {"role", "projects"}}; None for an access reset (memberships stay).
    Returns (link, mailed_to); mailed_to is "" when no mail went out."""
    token = secrets.token_urlsafe(32)
    expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=settings.invite_hours)).isoformat(
        timespec="seconds")
    if grants is not None:
        # invites.role (then users.role) is the pre-roles column, read only after a rollback, where
        # 'admin' means every server with every right: only a manager of every enabled server gets it
        every = {s["id"] for s in servers.enabled(conn)}
        role = "admin" if every <= {sid for sid, x in grants.items() if x["role"] == "manager"} else "viewer"
    conn.execute("DELETE FROM invites WHERE username = ? AND used_at IS NULL", (username,))
    conn.execute("INSERT INTO invites(token_hash, username, email, role, created, created_by, expires, access)"
                 " VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                 (hashlib.sha256(token.encode()).hexdigest(), username, email or None, role, now(),
                  by, expires, json.dumps({str(k): v for k, v in grants.items()})
                  if grants is not None else None))
    conn.commit()
    link = f"{settings.base_url}/invite/{token}"
    what = describe(conn, grants) if grants is not None else "your current servers"
    sent = ""
    if email and settings.smtp_host and settings.smtp_from:
        from .mailer import send_invite
        try:
            send_invite(settings, email, username, what, link, by,
                        expires[:16].replace("T", " "), reset=reset)
            sent = email
        except Exception as e:  # the link is still shown to the admin
            audit(conn, by, ip, "invite mail failed", f"{username}: {e}"[:300])
    where = "" if grants is None else " servers: " + ", ".join(
        f"{(servers.get(conn, k) or {'slug': k})['slug']}: {v['role']} [{','.join(v['projects']) or '-'}]"
        for k, v in sorted(grants.items()))
    audit(conn, by, ip, "access reset" if reset else "user invited",
          f"{username}{' mailed to ' + sent if sent else ''}{where}",
          server_id=int(next(iter(grants))) if grants is not None and len(grants) == 1 else None)
    return link, sent
