"""Where each person logs in to Sentinel from (login-ips).

One row per user and network (an IPv4 address, or an IPv6 /64). A login from a network the user never
used before mails that user (with a "This wasn't me" link) and Alix. Trusted nets (the Redwood VPN) and
values that are not IPs are never stored. Rows are never removed automatically, so an IP keeps naming
its person; Alix can remove one from the user's page.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import secrets
import sqlite3
from typing import NamedTuple

from . import geo
from .config import SUPERADMIN_EMAIL, trusted_name
from .db import audit, connect, now

DENY_DAYS = 7
LOCKED_FOREVER = "9999-12-31T00:00:00+00:00"


class Seen(NamedTuple):
    kind: str                  # skip | first | known | new | disowned
    row_id: int | None = None
    token: str | None = None   # the "This wasn't me" token (kind new only); only its sha256 is stored


def net_key(ip: str | None) -> str | None:
    """'1.2.3.4', '2001:db8:1:2::/64', or None when the value is not an IP ('testclient', a socket)."""
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    if a.version == 4:
        return str(a)
    return str(ipaddress.ip_network(f"{a}/64", strict=False))


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def record(conn: sqlite3.Connection, settings, user, ip: str | None, first_login: bool,
           ts: str | None = None) -> Seen:
    """Called on every successful login, before users.last_login is overwritten."""
    net = net_key(ip)
    if net is None or trusted_name(settings, ip):
        return Seen("skip")
    ts = ts or now()
    row = conn.execute("SELECT * FROM login_ips WHERE user_id = ? AND net = ?", (user["id"], net)).fetchone()
    if row is not None:
        conn.execute("UPDATE login_ips SET count = count + 1, last_seen = ?, ip = ? WHERE id = ?",
                     (ts, ip, row["id"]))
        conn.commit()
        if row["disowned_at"]:
            audit(conn, user["username"], ip or "", "login from disowned ip", ip or "")
            return Seen("disowned", row["id"])
        return Seen("known", row["id"])
    cc = geo.country(settings, ip)
    if first_login:
        cur = conn.execute("INSERT INTO login_ips(user_id, net, ip, country, first_seen, last_seen, how)"
                           " VALUES(?, ?, ?, ?, ?, ?, 'first')", (user["id"], net, ip, cc, ts, ts))
        conn.commit()
        return Seen("first", cur.lastrowid)
    token = secrets.token_urlsafe(32)
    expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=DENY_DAYS)).isoformat(timespec="seconds")
    cur = conn.execute("INSERT INTO login_ips(user_id, net, ip, country, first_seen, last_seen, how, deny_hash,"
                       " deny_expires) VALUES(?, ?, ?, ?, ?, ?, 'new', ?, ?)",
                       (user["id"], net, ip, cc, ts, ts, _hash(token), expires))
    conn.commit()
    detail = f"{ip} ({cc or 'unknown'})" + ("" if user["email"] else ", no e-mail")
    audit(conn, user["username"], ip or "", "login from new ip", detail)
    return Seen("new", cur.lastrowid, token)


def for_user(conn: sqlite3.Connection, user_id: int) -> list[dict]:
    """The user's login networks, newest first, with a status: first | new | backfill | disowned."""
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM login_ips WHERE user_id = ? ORDER BY last_seen DESC", (user_id,))]
    for r in rows:
        r["status"] = "disowned" if r["disowned_at"] else r["how"]
    return rows


def recent_new(conn: sqlite3.Connection, user_id: int, days: int = 7) -> list[dict]:
    """New networks of this user in the last days (the bell shows them to the user himself)."""
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")
    return [dict(r) for r in conn.execute(
        "SELECT * FROM login_ips WHERE user_id = ? AND how = 'new' AND first_seen >= ? AND disowned_at IS NULL"
        " ORDER BY first_seen DESC", (user_id, since))]


# ---------- the new-IP mail (sent after the response; its own connection) ----------
def mail_new(settings, user_id: int, row_id: int, token: str, user_agent: str = "") -> None:
    """Mail the user (with the "This wasn't me" button) and Alix. Never raises: the login already happened."""
    from . import mailer
    conn = connect(settings.db_path)
    try:
        u = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        r = conn.execute("SELECT * FROM login_ips WHERE id = ?", (row_id,)).fetchone()
        if u is None or r is None:
            return
        errors = []
        if u["email"]:
            try:
                mailer.send_login_ip(settings, u["email"], u["username"], r["ip"], r["country"], r["first_seen"],
                                     user_agent, f"{settings.base_url}/login-ip/deny/{token}")
            except Exception as e:
                errors.append(f"{u['email']}: {type(e).__name__}: {e}")
        if (u["email"] or "").strip().lower() != SUPERADMIN_EMAIL:
            try:
                mailer.send_login_ip_owner(settings, SUPERADMIN_EMAIL, u["username"], r["ip"], r["country"],
                                           r["first_seen"], user_agent, f"{settings.base_url}/admin/users/{u['id']}#signins")
            except Exception as e:
                errors.append(f"owner: {type(e).__name__}: {e}")
        if errors:
            conn.execute("UPDATE login_ips SET mail_error = ? WHERE id = ?", ("; ".join(errors)[:500], row_id))
            conn.commit()
            audit(conn, u["username"], r["ip"], "login ip mail failed", "; ".join(errors)[:300])
        else:
            conn.execute("UPDATE login_ips SET mailed_at = ?, mail_error = NULL WHERE id = ?", (now(), row_id))
            conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


# ---------- "This wasn't me" ----------
def by_token(conn: sqlite3.Connection, token: str):
    """The login_ips row (joined with its user) for a valid deny token, or None (unknown, used, expired)."""
    if not token or len(token) > 100:
        return None
    r = conn.execute("SELECT l.*, u.username, u.email FROM login_ips l JOIN users u ON u.id = l.user_id"
                     " WHERE l.deny_hash = ? AND l.disowned_at IS NULL", (_hash(token),)).fetchone()
    if r is None or not r["deny_expires"] or r["deny_expires"] < now():
        return None
    return r


def disown(conn: sqlite3.Connection, row, by_ip: str) -> None:
    """Close every session of that user, block the login until Alix resets the access, mark the network."""
    conn.execute("UPDATE users SET session_token = NULL, locked_until = ? WHERE id = ?", (LOCKED_FOREVER, row["user_id"]))
    conn.execute("UPDATE login_ips SET disowned_at = ?, disowned_via = 'mail link', deny_hash = NULL,"
                 " deny_expires = NULL WHERE id = ?", (now(), row["id"]))
    from . import apitokens      # local: apitokens imports this module
    apitokens.revoke_user(conn, row["user_id"])      # the intruder may have made a read token; reset must not revive it
    conn.commit()
    audit(conn, row["username"], by_ip, "login ip disowned",
          f"{row['ip']} ({row['country'] or 'unknown'}) by {row['username']}")


def remove(conn: sqlite3.Connection, user_id: int, row_id: int):
    r = conn.execute("SELECT * FROM login_ips WHERE id = ? AND user_id = ?", (row_id, user_id)).fetchone()
    if r is not None:
        conn.execute("DELETE FROM login_ips WHERE id = ?", (row_id,))
        conn.commit()
    return r


# ---------- existing users at deploy ----------
def backfill(conn: sqlite3.Connection, settings) -> int:
    """Once: the networks each user already logged in from, from the audit log (how='backfill', no mail)."""
    from .db import kv_get, kv_set
    if kv_get(conn, "login_ips_backfill"):
        return 0
    users = {r["username"]: r["id"] for r in conn.execute("SELECT id, username FROM users")}
    seen: dict[tuple[int, str], dict] = {}
    for a in conn.execute("SELECT username, ip, ts FROM audit WHERE action = 'login' AND ip <> '' ORDER BY id"):
        uid = users.get(a["username"])
        net = net_key(a["ip"])
        if uid is None or net is None or trusted_name(settings, a["ip"]):
            continue
        s = seen.setdefault((uid, net), {"ip": a["ip"], "first": a["ts"], "last": a["ts"], "n": 0})
        s["ip"], s["last"], s["n"] = a["ip"], a["ts"], s["n"] + 1
    n = 0
    for (uid, net), s in seen.items():
        cur = conn.execute("INSERT OR IGNORE INTO login_ips(user_id, net, ip, first_seen, last_seen, count, how)"
                           " VALUES(?, ?, ?, ?, ?, ?, 'backfill')", (uid, net, s["ip"], s["first"], s["last"], s["n"]))
        n += cur.rowcount
    conn.commit()
    kv_set(conn, "login_ips_backfill", now())
    conn.commit()
    return n
