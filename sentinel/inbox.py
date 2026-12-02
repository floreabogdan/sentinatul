""""Waiting for you": one list for the bell and Today's queue, with personal snooze / done (Alix, batch 14).

Every item has a stable key; a key that names the content (the KEV CVEs, the P1 count, the cert expiry) comes
back by itself when the content changes. Snooze and done are per person: they never hide anything for others.
The list is built at most once a minute per user and scope (it reads the host audits), and rebuilt at once
after the user changes a state.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import sqlite3
import time

from . import access, hostaudit, nav
from .db import now as db_now

SNOOZE_DAYS = (1, 7)
CERT_DAYS = 14
TTL = 60.0
_cache: dict[tuple, tuple[float, list[dict]]] = {}


def short_hash(*parts) -> str:
    return hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:10]


def _srv(s) -> str:
    return s["name"] or s["slug"]


def certs(settings, visible: list, scopes: dict) -> list[dict]:
    """TLS certificates with less than CERT_DAYS left, on servers whose host part the user sees."""
    out = []
    for s in visible:
        if not scopes[s["id"]].host:
            continue
        data = hostaudit.load(settings, s) or {}
        for c in data.get("certs") or []:
            if c.get("days_left") is None or c["days_left"] >= CERT_DAYS:
                continue
            out.append({"key": f"cert:{s['id']}:{c['cn']}:{(c.get('expires') or '')[:10]}", "rank": 1,
                        "tone": "red" if c["days_left"] < 7 else "org", "icon": "cert", "why": "certificate",
                        "why_c": "c-p1" if c["days_left"] < 7 else "c-p2",
                        "title": f"Certificate {c['cn']} expires in {c['days_left']} day{'' if c['days_left'] == 1 else 's'}",
                        "bits": [_srv(s), (c.get("expires") or "")[:10]], "act": "Look",
                        "url": nav.server_path(s["slug"], "/host#certs")})
    return out


def unowned_keys(conn: sqlite3.Connection, user, visible: list) -> list[dict]:
    """SSH keys nobody owns yet, on servers where the user may act on the host (owner, manager)."""
    out = []
    for s in visible:
        if not access.can(conn, user, s, "host_act"):
            continue
        n = conn.execute("SELECT COUNT(DISTINCT k.fingerprint) FROM ssh_keys k LEFT JOIN key_owners o"
                         " ON o.fingerprint = k.fingerprint WHERE k.server_id = ? AND k.removed_at IS NULL"
                         " AND o.fingerprint IS NULL",
                         (s["id"],)).fetchone()[0]
        if n:
            out.append({"key": f"keys:{s['id']}:{n}", "rank": 2, "tone": "org", "icon": "key", "why": "ssh keys",
                        "why_c": "c-p2", "title": f"{n} SSH key{'' if n == 1 else 's'} on {_srv(s)} without an owner",
                        "bits": ["say whose key it is, or remove it"], "act": "Review",
                        "url": nav.server_path(s["slug"], "/access#keys")})
    return out


def states(conn: sqlite3.Connection, user_id: int, now: str | None = None) -> dict[str, dict]:
    """The user's active states: done ones, and snoozes not yet over."""
    now = now or db_now()
    return {r["item_key"]: dict(r) for r in conn.execute(
        "SELECT * FROM inbox_state WHERE user_id = ? AND (state = 'done' OR until > ?)", (user_id, now))}


def split(conn: sqlite3.Connection, user_id: int, items: list[dict]) -> tuple[list[dict], list[dict]]:
    """(shown, hidden) — hidden = snoozed or done by this user, each with its state attached."""
    st = states(conn, user_id)
    shown, hidden = [], []
    for i in items:
        s = st.get(i.get("key") or "")
        if s:
            hidden.append({**i, "state": s["state"], "until": s["until"]})
        else:
            shown.append(i)
    return shown, hidden


def set_state(conn: sqlite3.Connection, user_id: int, key: str, state: str, days: int | None = None) -> None:
    if state not in ("snoozed", "done") or not key or len(key) > 300:
        raise ValueError("bad inbox state")
    until = None
    if state == "snoozed":
        days = days if days in SNOOZE_DAYS else SNOOZE_DAYS[0]
        until = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).isoformat(timespec="seconds")
    conn.execute("INSERT INTO inbox_state(user_id, item_key, state, until, at) VALUES(?, ?, ?, ?, ?)"
                 " ON CONFLICT(user_id, item_key) DO UPDATE SET state = excluded.state, until = excluded.until,"
                 " at = excluded.at", (user_id, key, state, until, db_now()))
    conn.commit()
    forget(user_id)


def undo(conn: sqlite3.Connection, user_id: int, key: str) -> None:
    conn.execute("DELETE FROM inbox_state WHERE user_id = ? AND item_key = ?", (user_id, key))
    conn.commit()
    forget(user_id)


def forget(user_id: int | None = None) -> None:
    for k in [k for k in _cache if user_id is None or k[0] == user_id]:
        _cache.pop(k, None)


def cached(user_id: int, sig, build) -> list[dict]:
    key = (user_id, sig)
    hit = _cache.get(key)
    if hit and time.monotonic() - hit[0] < TTL:
        return hit[1]
    items = build()
    _cache[key] = (time.monotonic(), items)
    if len(_cache) > 500:
        _cache.pop(next(iter(_cache)))
    return items


# ---------- parent/child roll-up (research #14) ----------
ROLL_UP = ("exposure", "cover", "log", "anomaly")     # what a silent server's own items may hide behind it


def _sid(key: str) -> int | None:
    parts = (key or "").split(":")
    return int(parts[1]) if len(parts) > 2 and parts[1].isdigit() else None


def roll_up(items: list[dict]) -> list[dict]:
    """A silent server (its `cover:<sid>:Silent` item) holds its exposure / coverage / log / anomaly items: they
    are about data it stopped sending, so one item says it. Attacks, intel, KEV, decisions never fold. The key
    names the children, so a new child brings the item back after "done"."""
    silent = {_sid(i["key"]): i for i in items if (i.get("key") or "").startswith("cover:")
              and i["key"].endswith(":Silent")}
    if not silent:
        return items
    held: dict[int, list[dict]] = {}
    out = []
    for i in items:
        k = i.get("key") or ""
        sid = _sid(k)
        if sid in silent and i is not silent[sid] and k.split(":", 1)[0] in ROLL_UP:
            held.setdefault(sid, []).append(i)
        else:
            out.append(i)
    for sid, kids in held.items():
        parent = silent[sid]
        n = len(kids)
        merged = {**parent, "key": f"silent:{sid}:" + short_hash(*sorted(x["key"] for x in kids)),
                  "rank": min([parent["rank"]] + [x["rank"] for x in kids]),
                  "bits": list(parent.get("bits") or []) + [f"holds {n} more item{'' if n == 1 else 's'}"],
                  "held": [{"title": x["title"], "url": x.get("url")} for x in kids]}
        out[out.index(parent)] = merged
    return sorted(out, key=lambda i: i["rank"])

