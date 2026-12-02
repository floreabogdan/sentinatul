"""Probe 2.0 reads (design §6.1, §8.1, plan 05): read-only asks to a root probe — a container's log tail, a
fresh bundle, data-store check verdicts. Sentinel queues a row (one pending per server, kind and params),
hands it out in the poll body key `reads`, and stores the probe's answer (POST /api/probe/v1/reads/<id>).
While someone watches (servers.watch_until) the poll answer carries X-Probe-Again so the probe asks again
within seconds. Kind modules (readkinds.py, datastore.py) register themselves on import."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sqlite3
import zlib
from dataclasses import dataclass
from typing import Callable

from . import access, hostaudit, remotelogs, servers

WATCH_SECONDS = 90          # watch_until = now + 90 s (design §6.1)
REQUEST_WAIT = 600          # a read never handed out within 10 min -> expired "the probe did not poll"
KEEP = 3600                 # expire() drops every row older than 1 hour (S13)
MAX_READS_PER_POLL = 10
ERROR_MAX = 300
STATES = ("requested", "sent", "done", "failed", "expired")
MAX_GZ = 1 << 20            # compressed answer cap (design §6.2)
MAX_RAW = 8 << 20           # decompressed cap
RE_RID = re.compile(r"^[a-z0-9-]{8,40}$")


def gunzip(body: bytes, cap: int = MAX_RAW) -> bytes:
    """The answer body, decompressed when it is gzip (starts with 1f 8b), else as it is.
    ValueError("too-large") past cap, ValueError("bad-gzip") for a broken stream."""
    if body[:2] != b"\x1f\x8b":
        if len(body) > cap:
            raise ValueError("too-large")
        return body
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = d.decompress(body, cap + 1)
        if len(out) > cap or d.unconsumed_tail:
            raise ValueError("too-large")
        out += d.flush()
    except zlib.error:
        raise ValueError("bad-gzip") from None
    if len(out) > cap:
        raise ValueError("too-large")
    if not d.eof:
        raise ValueError("bad-gzip")
    return out


@dataclass(frozen=True)
class ReadKind:
    kind: str
    perm: str                                   # access perm, asked with container= / project=
    validate: Callable                          # (conn, server, params: dict) -> dict, raises ValueError
    on_result: Callable                         # (conn, settings, server, row, data: dict) -> str (JSON)
    ttl: int = 120


KINDS: dict[str, ReadKind] = {}
_LOADED = False


def register(kind: ReadKind) -> None:
    """Add a read kind; replaces a kind of the same name."""
    KINDS[kind.kind] = kind


def _load() -> None:
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    for name in ("readkinds", "datastore"):
        try:
            __import__(f"{__package__}.{name}")
        except ModuleNotFoundError as e:      # until the plan task that creates the module
            if e.name != f"{__package__}.{name}":
                raise


def _now(now: dt.datetime | None) -> dt.datetime:
    return now if now is not None else dt.datetime.now(dt.timezone.utc)


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def _parse(s: str | None) -> dt.datetime | None:
    try:
        t = dt.datetime.fromisoformat(s or "")
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def _canon(params: dict) -> str:
    return json.dumps(params, sort_keys=True, separators=(",", ":"))


def params_hash(params: dict) -> str:
    """sha256 hex of the canonical JSON of params."""
    return hashlib.sha256(_canon(params).encode()).hexdigest()


def _set_watch(conn: sqlite3.Connection, server_id: int, now: dt.datetime) -> None:
    conn.execute("UPDATE servers SET watch_until = ? WHERE id = ?", (int(now.timestamp()) + WATCH_SECONDS, server_id))


def request(conn: sqlite3.Connection, settings, server, kind: str, params: dict, user, project_key: str = "",
            *, now: dt.datetime | None = None) -> str:
    """Queue a read; the id of the row (an open row of the same triple is reused). user None = the scheduler.
    KeyError: unknown kind; PermissionError: the user may not; ValueError: params refused by the kind."""
    _load()
    k = KINDS[kind]
    t = _now(now)
    if user is not None and not access.can(conn, user, server, k.perm, container=(params or {}).get("container"),
                                           project=project_key or None):
        raise PermissionError(f"{kind}: not allowed")
    clean = k.validate(conn, server, params or {})
    text = _canon(clean)
    h = hashlib.sha256(text.encode()).hexdigest()
    row = conn.execute("SELECT id FROM reads WHERE server_id = ? AND kind = ? AND params_hash = ?"
                       " AND state IN ('requested', 'sent') ORDER BY requested_at LIMIT 1",
                       (server["id"], kind, h)).fetchone()
    if row:
        rid = row["id"]
    else:
        rid = hostaudit.new_request_id()
        conn.execute("INSERT INTO reads (id, server_id, kind, params, params_hash, project_key, by_user, state,"
                     " requested_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'requested', ?)",
                     (rid, server["id"], kind, text, h, project_key or "",
                      user["username"] if user is not None else "schedule", _iso(t)))
    _set_watch(conn, server["id"], t)
    conn.commit()
    return rid


def pending(conn: sqlite3.Connection, server, *, now: dt.datetime | None = None) -> list[dict]:
    """The reads to hand out in this poll (oldest first, at most 10); they become `sent`."""
    _load()
    t = _now(now)
    rows = conn.execute("SELECT id, kind, params, by_user FROM reads WHERE server_id = ? AND state = 'requested'"
                        " ORDER BY requested_at, id LIMIT ?", (server["id"], MAX_READS_PER_POLL)).fetchall()
    out = []
    for r in rows:
        k = KINDS.get(r["kind"])
        ttl = k.ttl if k else 120
        exp = (t + dt.timedelta(seconds=ttl)).astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        out.append({"id": r["id"], "kind": r["kind"], "params": json.loads(r["params"]), "by": r["by_user"],
                    "expires_at": exp})
        conn.execute("UPDATE reads SET state = 'sent', sent_at = ? WHERE id = ?", (_iso(t), r["id"]))
    if rows:
        conn.commit()
    return out


def _close(conn: sqlite3.Connection, row, state: str, error: str = "", result: str | None = None,
           t: dt.datetime | None = None) -> None:
    conn.execute("UPDATE reads SET state = ?, error = ?, result = ?, done_at = ? WHERE id = ?",
                 (state, error[:ERROR_MAX], result, _iso(_now(t)), row["id"]))
    conn.execute("DELETE FROM reads WHERE server_id = ? AND kind = ? AND params_hash = ? AND id != ?"
                 " AND state IN ('done', 'failed')", (row["server_id"], row["kind"], row["params_hash"], row["id"]))


def finish(conn: sqlite3.Connection, settings, server, rid: str, body, *, now: dt.datetime | None = None) -> int:
    """Store the probe's answer to a read: 200, 400 (body shape), 404 (not this server's), 409 (not sent)."""
    _load()
    if (not isinstance(body, dict) or not isinstance(body.get("ok"), bool)
            or not isinstance(body.get("error", ""), str) or not isinstance(body.get("data", {}), dict)):
        return 400
    row = conn.execute("SELECT * FROM reads WHERE id = ? AND server_id = ?", (str(rid), server["id"])).fetchone()
    if row is None:
        return 404
    if row["state"] != "sent":
        return 409
    if not body["ok"]:
        err = remotelogs.clean_line(body.get("error") or "") or "refused by the probe"
        _close(conn, row, "failed", err, t=now)
    else:
        k = KINDS.get(row["kind"])
        try:
            if k is None:
                raise ValueError(f"unknown kind {row['kind']}")
            result = k.on_result(conn, settings, server, row, body.get("data") or {})
        except (ValueError, KeyError, TypeError, IndexError) as e:
            _close(conn, row, "failed", f"bad answer: {e}", t=now)
        else:
            _close(conn, row, "done", "", result, t=now)
    conn.commit()
    return 200


def expire(conn: sqlite3.Connection, now: dt.datetime | None = None) -> None:
    """Sent rows past their ttl fail, requested rows never handed out expire, rows older than KEEP go."""
    _load()
    t = _now(now)
    for r in conn.execute("SELECT id, kind, sent_at FROM reads WHERE state = 'sent'").fetchall():
        k = KINDS.get(r["kind"])
        sent = _parse(r["sent_at"])
        if sent is None or t - sent > dt.timedelta(seconds=k.ttl if k else 120):
            conn.execute("UPDATE reads SET state = 'failed', error = 'no answer from the probe', done_at = ?"
                         " WHERE id = ?", (_iso(t), r["id"]))
    conn.execute("UPDATE reads SET state = 'expired', error = 'the probe did not poll', done_at = ?"
                 " WHERE state = 'requested' AND requested_at < ?",
                 (_iso(t), _iso(t - dt.timedelta(seconds=REQUEST_WAIT))))
    conn.execute("DELETE FROM reads WHERE requested_at < ?", (_iso(t - dt.timedelta(seconds=KEEP)),))
    conn.commit()


def _row(r) -> dict | None:
    if r is None:
        return None
    d = dict(r)
    d["params"] = json.loads(d["params"]) if d["params"] else {}
    d["result"] = json.loads(d["result"]) if d["result"] is not None else None
    return d


def get(conn: sqlite3.Connection, server_id: int, rid: str) -> dict | None:
    return _row(conn.execute("SELECT * FROM reads WHERE id = ? AND server_id = ?", (str(rid), server_id)).fetchone())


def last(conn: sqlite3.Connection, server_id: int, kind: str, params: dict) -> dict | None:
    """The newest finished (done or failed) row of the triple."""
    return _row(conn.execute("SELECT * FROM reads WHERE server_id = ? AND kind = ? AND params_hash = ?"
                             " AND state IN ('done', 'failed') ORDER BY done_at DESC, requested_at DESC LIMIT 1",
                             (server_id, kind, params_hash(params))).fetchone())


def keepalive(conn: sqlite3.Connection, server_id: int, now: dt.datetime | None = None) -> None:
    """Someone still watches the server's reads: keep X-Probe-Again on for WATCH_SECONDS more."""
    _set_watch(conn, server_id, _now(now))
    conn.commit()


def again_for(conn: sqlite3.Connection, server, now: dt.datetime | None = None) -> int | None:
    """Seconds for X-Probe-Again: 2 with a read waiting, 5 while watched, None otherwise or for a probe that
    does not list `again` or runs in plain-user mode."""
    info = servers.probe_info(server)
    if not servers.supports(info, "again") or info.get("mode", "root") != "root":
        return None
    if conn.execute("SELECT 1 FROM reads WHERE server_id = ? AND state = 'requested' LIMIT 1",
                    (server["id"],)).fetchone():
        return 2
    w = conn.execute("SELECT watch_until FROM servers WHERE id = ?", (server["id"],)).fetchone()
    if w and w[0] and w[0] > int(_now(now).timestamp()):
        return 5
    return None
