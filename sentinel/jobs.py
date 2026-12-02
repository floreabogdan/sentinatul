"""Long work with real progress (next6-06): one row per job in the `jobs` table.

The code that does the work writes the row: start() when it begins, advance() as it moves, finish() at the end.
Every call site wraps the call in safe(), so an error here never breaks the work it describes. The texts of a
job (step, message) are fixed sentences: never a site name, an action summary or anything a server sent.
Who sees a job: visible(). The watcher calls sweep() once a round."""
from __future__ import annotations

import datetime as dt
import logging
import sqlite3

from .db import now as db_now

log = logging.getLogger(__name__)

ACTIVE = ("queued", "running")          # the unfinished states; the other two are 'done' and 'failed'
LABELS = {"exposure": "Exposure check", "rescan": "Rescan", "action": "Action"}
MAX_NUM = 10 ** 9
STALE_MINUTES = 30                      # a running job with no update for this long: failed by sweep()
QUEUED_MINUTES = {"rescan": 60}         # a queued job nobody picked up, per kind (a rescan expires after 1 h)
QUEUED_DEFAULT = 24 * 60                # ... every other kind (an approved action waits up to a day)
KEEP_DAYS = 14
STOPPED = "Stopped without an answer."


def safe(fn, *args, **kw):
    """Run one jobs call; whatever goes wrong, log it and return None."""
    try:
        return fn(*args, **kw)
    except Exception as e:  # noqa: BLE001 - a jobs failure never breaks the work it describes
        log.warning("jobs.%s failed: %s", getattr(fn, "__name__", "?"), e)
        return None


def _clip(value, n: int) -> str:
    return str(value if value is not None else "")[:n]


def _num(value) -> int:
    try:
        return min(max(0, int(value)), MAX_NUM)
    except (TypeError, ValueError, OverflowError):
        return 0


def _write(conn: sqlite3.Connection, sql: str, args: tuple):
    """One statement. Commits only when the caller had no transaction open (else the caller's commit takes it)."""
    own = not conn.in_transaction
    cur = conn.execute(sql, args)
    if own:
        conn.commit()
    return cur


def start(conn: sqlite3.Connection, kind: str, server_id: int | None = None, total: int = 0, by_user: str = "",
          ref: str = "", step: str = "", state: str = "running") -> int:
    """A new job; returns its id. state 'queued' = it waits for someone else (the probe) to pick it up."""
    ts = db_now()
    cur = _write(conn, "INSERT INTO jobs(kind, server_id, ref, state, step, total, by_user, started_at, updated_at)"
                       " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (_clip(kind, 40), server_id, _clip(ref, 120), "queued" if state == "queued" else "running",
                  _clip(step, 80), _num(total), _clip(by_user, 120), ts, ts))
    return cur.lastrowid


def advance(conn: sqlite3.Connection, job_id: int | None, done: int | None = None, total: int | None = None,
            step: str | None = None, message: str | None = None) -> None:
    """Move an unfinished job (a queued one becomes running). Only the given fields change."""
    if job_id is None:
        return
    sets, args = ["state = 'running'", "updated_at = ?"], [db_now()]
    for col, value in (("done", done), ("total", total)):
        if value is not None:
            sets.append(f"{col} = ?")
            args.append(_num(value))
    for col, value, n in (("step", step, 80), ("message", message, 300)):
        if value is not None:
            sets.append(f"{col} = ?")
            args.append(_clip(value, n))
    _write(conn, f"UPDATE jobs SET {', '.join(sets)} WHERE id = ? AND state IN ('queued', 'running')",
           (*args, job_id))


def finish(conn: sqlite3.Connection, job_id: int | None, ok: bool = True, message: str = "") -> None:
    """End an unfinished job: 'done' (the bar goes to its end) or 'failed'."""
    if job_id is None:
        return
    ts = db_now()
    _write(conn, "UPDATE jobs SET state = ?, message = ?, finished_at = ?, updated_at = ?,"
                 " done = CASE WHEN ? = 1 AND total > 0 THEN total ELSE done END"
                 " WHERE id = ? AND state IN ('queued', 'running')",
           ("done" if ok else "failed", _clip(message, 300), ts, ts, 1 if ok else 0, job_id))


def find(conn: sqlite3.Connection, kind: str, ref) -> int | None:
    """The newest unfinished job of this kind about this ref (a rescans id, an actions id)."""
    row = conn.execute("SELECT id FROM jobs WHERE kind = ? AND ref = ? AND state IN ('queued', 'running')"
                       " ORDER BY id DESC LIMIT 1", (kind, str(ref))).fetchone()
    return row[0] if row else None


def advance_ref(conn: sqlite3.Connection, kind: str, ref, **kw) -> None:
    advance(conn, find(conn, kind, ref), **kw)


def finish_ref(conn: sqlite3.Connection, kind: str, ref, ok: bool = True, message: str = "",
               step: str | None = None) -> None:
    job_id = find(conn, kind, ref)
    if job_id is not None and step is not None:
        advance(conn, job_id, step=step)
    finish(conn, job_id, ok, message)


def _public(r: sqlite3.Row, srv, staff: bool) -> dict:
    total = r["total"]
    return {"id": r["id"], "kind": r["kind"], "label": LABELS.get(r["kind"], r["kind"]),
            "server": (srv["name"] or srv["slug"]) if srv is not None else "",
            "slug": srv["slug"] if srv is not None else "",
            "state": r["state"], "active": r["state"] in ACTIVE, "step": r["step"],
            "done": min(r["done"], total) if total else r["done"], "total": total, "message": r["message"],
            "by_user": r["by_user"] if staff else "",          # a client never gets a person's name
            "started_at": r["started_at"], "updated_at": r["updated_at"], "finished_at": r["finished_at"]}


def visible(conn: sqlite3.Connection, user, since_id: int = 0, limit: int = 50) -> list[dict]:
    """The jobs `user` may see, newest first: staff of a server see its jobs, anyone else only the jobs he
    started (on a server he still sees). A job without a server: the owner, and the user who started it."""
    if user is None:
        return []
    from . import access, auth            # local import: every module that does long work imports this one
    owner, staff, name = auth.is_superadmin(user), auth.is_staff(user), user["username"]
    servers = {s["id"]: s for s in access.visible_servers(conn, user)}
    cap = min(_num(limit) or 50, 200)
    out: list[dict] = []
    for r in conn.execute("SELECT * FROM jobs WHERE id > ? ORDER BY id DESC LIMIT 500", (_num(since_id),)):
        mine = bool(name) and r["by_user"] == name
        srv = servers.get(r["server_id"]) if r["server_id"] is not None else None
        if (owner or mine) if r["server_id"] is None else (srv is not None and (staff or mine)):
            out.append(_public(r, srv, staff))
            if len(out) >= cap:
                break
    return out


def strip(conn: sqlite3.Connection, user) -> dict | None:
    """The "Running now" strip of every page: None when the user sees no unfinished job (the usual case costs
    one indexed query)."""
    if user is None or not conn.execute("SELECT 1 FROM jobs WHERE state IN ('queued', 'running') LIMIT 1").fetchone():
        return None
    rows = [j for j in visible(conn, user, limit=200) if j["active"]]
    if not rows:
        return None
    return {"n": len(rows), "job": next((j for j in rows if j["state"] == "running"), rows[0])}


def sweep(conn: sqlite3.Connection, now: dt.datetime | None = None) -> int:
    """Once a watcher round: a running job with no update for STALE_MINUTES and a queued job nobody picked up
    become 'failed'; rows started more than KEEP_DAYS ago are deleted. Returns how many rows it touched."""
    now_ = now or dt.datetime.now(dt.timezone.utc)
    ts = now_.isoformat(timespec="seconds")

    def before(minutes: int) -> str:
        return (now_ - dt.timedelta(minutes=minutes)).isoformat(timespec="seconds")
    n = 0
    for r in conn.execute("SELECT id, kind, state, updated_at FROM jobs WHERE state IN ('queued', 'running')").fetchall():
        limit = STALE_MINUTES if r["state"] == "running" else QUEUED_MINUTES.get(r["kind"], QUEUED_DEFAULT)
        if r["updated_at"] < before(limit):
            n += conn.execute("UPDATE jobs SET state = 'failed', message = ?, finished_at = ?, updated_at = ?"
                              " WHERE id = ? AND state = ?", (STOPPED, ts, ts, r["id"], r["state"])).rowcount
    n += conn.execute("DELETE FROM jobs WHERE started_at < ?", (before(KEEP_DAYS * 24 * 60),)).rowcount
    conn.commit()
    return n
