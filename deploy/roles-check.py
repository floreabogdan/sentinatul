#!/usr/bin/env python3
"""One-shot check of the roles migration on a COPY of the production database.

    cp data/sentinel.db /tmp/roles-check.db
    python deploy/roles-check.py /tmp/roles-check.db [--mail-to ops@example.com,...]

It reads who saw what and who got which mail with the pre-roles rules (SQL embedded below), then
opens the copy with sentinel (which runs the migration) and prints a JSON report:
  migrated   - true when this run created server_members/user_projects (false on a second run)
  users      - per user: owner?, memberships {slug: role}, projects {slug: [items]}, visible before/after,
               gained {slug: role} (servers seen now, not before) and lost [slug]
  gains      - every gained server as {user, server, role}
  recipients - per server: mail list before and after, and what changed
It exits 1 (after printing the report, the gains also on stderr) when anyone gains a server they did not
see before, unless --accept-gains is given. Never point it at the live file: opening it migrates it.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinel import access, mailer, servers  # noqa: E402
from sentinel.config import SUPERADMIN_EMAIL, Settings  # noqa: E402
from sentinel.db import connect  # noqa: E402


def old_visible(c: sqlite3.Connection, user) -> list[str]:
    """Pre-roles rule (multi-server part 2): admins see every enabled server, viewers their user_servers."""
    if user["role"] == "admin":
        q, args = "SELECT slug FROM servers WHERE enabled = 1 ORDER BY id", ()
    else:
        q = ("SELECT s.slug FROM servers s JOIN user_servers a ON a.server_id = s.id"
             " WHERE a.user_id = ? AND (s.enabled = 1 OR s.id = 1) ORDER BY s.id")
        args = (user["id"],)
    return [r[0] for r in c.execute(q, args)]


def old_recipients(c: sqlite3.Connection, mail_to: tuple[str, ...], sid: int) -> dict[str, list[str]]:
    """Pre-roles mailer.recipients, verbatim SQL."""
    out: dict[str, set[str]] = {a.lower(): {"*"} for a in mail_to}
    for r in c.execute("SELECT u.email, n.scope FROM users u JOIN user_scopes n ON n.user_id = u.id"
                       " WHERE n.server_id = ? AND u.email IS NOT NULL AND u.email <> ''"
                       " AND (u.role = 'admin' OR EXISTS (SELECT 1 FROM user_servers a"
                       "      WHERE a.user_id = u.id AND a.server_id = n.server_id))", (sid,)):
        out.setdefault(r["email"].lower(), set()).add(r["scope"])
    return {k: sorted(v) for k, v in sorted(out.items())}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("db", type=Path, help="a COPY of data/sentinel.db")
    ap.add_argument("--mail-to", default=os.environ.get("SENTINEL_MAIL_TO", ""),
                    help="SENTINEL_MAIL_TO of the server (comma separated)")
    ap.add_argument("--accept-gains", action="store_true",
                    help="exit 0 even when a user sees a server they did not see before")
    a = ap.parse_args()
    if not a.db.is_file():
        ap.error(f"{a.db}: no such file")
    mail_to = tuple(x.strip() for x in a.mail_to.split(",") if x.strip())

    c = sqlite3.connect(a.db)
    c.row_factory = sqlite3.Row
    had = c.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'server_members'").fetchone()
    users = c.execute("SELECT * FROM users ORDER BY username").fetchall()
    before_vis = {u["username"]: old_visible(c, u) for u in users}
    sids = [r[0] for r in c.execute("SELECT id FROM servers WHERE enabled = 1 ORDER BY id")]
    before_mail = {sid: old_recipients(c, mail_to, sid) for sid in sids} if not had else {}
    c.close()

    conn = connect(a.db)                       # runs migrate_access + migrate_roles
    settings = Settings(db_path=a.db, mail_to=mail_to)
    slug = {s["id"]: s["slug"] for s in conn.execute("SELECT id, slug FROM servers")}
    report: dict = {"migrated": not had, "users": {}, "gains": [], "recipients": {}, "invites": []}
    for u in conn.execute("SELECT * FROM users ORDER BY username").fetchall():
        mem = access.memberships(conn, u["id"])
        before = before_vis.get(u["username"]) or []
        after = [s["slug"] for s in servers.visible(conn, u)]
        role = {slug[s]: r for s, r in mem.items()}
        gained = {x: role.get(x, "owner") for x in after if x not in before}
        report["gains"] += [{"user": u["username"], "server": x, "role": r} for x, r in gained.items()]
        report["users"][u["username"]] = {
            "owner": (u["email"] or "").strip().lower() == SUPERADMIN_EMAIL,
            "memberships": {slug[s]: r for s, r in sorted(mem.items())},
            "projects": {slug[s]: sorted(access.projects(conn, u["id"], s)) for s in sorted(mem)
                         if access.projects(conn, u["id"], s)},
            "visible_before": before,
            "visible_after": after,
            "gained": gained,
            "lost": [x for x in before if x not in after],
        }
    for srv in servers.enabled(conn):
        after = {addr.lower(): sorted(sc) for addr, sc in mailer.recipients(conn, settings, srv)}
        row = {"after": after}
        if before_mail:
            before = before_mail.get(srv["id"], {})
            row["before"] = before
            row["lost"] = {k: v for k, v in before.items() if after.get(k) != v}
        report["recipients"][srv["slug"]] = row
    enabled = [s["id"] for s in servers.enabled(conn)]
    for inv in conn.execute("SELECT username, role, access FROM invites WHERE used_at IS NULL ORDER BY username"):
        parsed = access.parse_invite(inv["access"], inv["role"], enabled)
        report["invites"].append({"username": inv["username"], "on_accept": {
            slug.get(s, s): {"role": x["role"], "projects": x["projects"]} for s, x in parsed.items()}})
    conn.close()
    print(json.dumps(report, indent=2, sort_keys=True))
    for g in report["gains"]:
        print(f"{g['user']} gains {g['server']} ({g['role']}): not visible to them before", file=sys.stderr)
    if report["gains"] and not a.accept_gains:
        print("Someone sees a server they did not see before. Check it, or re-run with --accept-gains.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
