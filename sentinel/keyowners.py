"""Whose SSH key it is: one Sentinel account per key fingerprint (the same key is the same person on every
server). Set by whoever may act on the key's server; read on the key page, the Access list and the
user page ("SSH keys and where they open a door")."""
from __future__ import annotations

import datetime as dt
import sqlite3


def owner(conn: sqlite3.Connection, fp: str) -> sqlite3.Row | None:
    return conn.execute("SELECT u.id, u.username, o.set_by, o.set_at FROM key_owners o JOIN users u ON u.id = o.user_id"
                        " WHERE o.fingerprint = ?", (fp,)).fetchone()


def owners(conn: sqlite3.Connection) -> dict[str, str]:
    """fingerprint -> username, for lists."""
    return {r[0]: r[1] for r in conn.execute("SELECT o.fingerprint, u.username FROM key_owners o"
                                             " JOIN users u ON u.id = o.user_id")}


def assign(conn: sqlite3.Connection, fp: str, user_id: int | None, by: str) -> None:
    if user_id is None:
        conn.execute("DELETE FROM key_owners WHERE fingerprint = ?", (fp,))
    else:
        conn.execute("INSERT INTO key_owners(fingerprint, user_id, set_by, set_at) VALUES (?, ?, ?, ?)"
                     " ON CONFLICT(fingerprint) DO UPDATE SET user_id = excluded.user_id, set_by = excluded.set_by,"
                     " set_at = excluded.set_at",
                     (fp, user_id, by, dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")))
    conn.commit()


def _doors(conn: sqlite3.Connection, fps: list[str], server_ids) -> dict[str, list[dict]]:
    ids = [int(i) for i in server_ids]
    if not fps or not ids:
        return {}
    out: dict[str, list[dict]] = {}
    for r in conn.execute(
            f"SELECT k.*, s.slug, s.name FROM ssh_keys k JOIN servers s ON s.id = k.server_id"
            f" WHERE k.removed_at IS NULL AND k.fingerprint IN ({','.join('?' * len(fps))})"
            f" AND k.server_id IN ({','.join('?' * len(ids))}) ORDER BY s.name, k.user", (*fps, *ids)):
        out.setdefault(r["fingerprint"], []).append(dict(r))
    return out


def for_user(conn: sqlite3.Connection, user_id: int, server_ids) -> list[dict]:
    """The keys of this account and where each opens a door (only the servers in `server_ids`)."""
    rows = conn.execute("SELECT fingerprint, set_by, set_at FROM key_owners WHERE user_id = ? ORDER BY set_at",
                        (user_id,)).fetchall()
    doors = _doors(conn, [r[0] for r in rows], server_ids)
    return [{"fingerprint": r[0], "set_by": r[1], "set_at": r[2], "doors": doors.get(r[0], []),
             "comment": next((d["comment"] for d in doors.get(r[0], []) if d["comment"]), "")} for r in rows]


def maybe_theirs(conn: sqlite3.Connection, user, server_ids) -> list[dict]:
    """Keys nobody claimed whose comment names this account (username or the mail's local part)."""
    names = {user["username"].lower()}
    if user["email"]:
        names.add(user["email"].split("@")[0].lower())
    names = {n for n in names if len(n) >= 3}
    ids = [int(i) for i in server_ids]
    if not names or not ids:
        return []
    fps = sorted({r[0] for r in conn.execute(
        f"SELECT fingerprint, comment FROM ssh_keys WHERE removed_at IS NULL AND server_id IN ({','.join('?' * len(ids))})"
        f" AND fingerprint NOT IN (SELECT fingerprint FROM key_owners)", ids)
        if r[1] and any(n in r[1].lower() for n in names)})
    doors = _doors(conn, fps, ids)
    return [{"fingerprint": f, "doors": doors.get(f, []),
             "comment": next((d["comment"] for d in doors.get(f, []) if d["comment"]), "")} for f in fps]
