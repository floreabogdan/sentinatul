"""The project's Logs tab (plan 05): the last lines of one container's log, read live by a root probe 2.0
(read kind `tail`, sentinel/readkinds.py). The page only shows the newest finished read; a read is asked by
the POST of the tab (never by a GET, S13). Each log read is audited, at most once per 5 minutes per
user, server and container."""
from __future__ import annotations

import datetime as dt

from . import access, readkinds, reads, servers
from .db import audit

NO_READS = 'This probe cannot read logs yet. It needs probe 2.0 with the line "reads": ["tail"] in config.json.'
NO_TAIL = 'The probe does not allow log reads. Add "tail" to the line "reads" in config.json: "reads": ["tail"].'
USER_MODE = "The probe runs as a plain user: it cannot read container logs."
AUDIT_GAP = 300
DEFAULT_LINES = 200


def missing(server) -> str:
    """"" when the probe answers tail reads, else the text that says what is missing."""
    info = servers.probe_info(server)
    if not servers.supports(info, "reads"):
        return NO_READS
    if info.get("mode", "root") != "root":
        return USER_MODE
    if "tail" not in servers.probe_reads(server):
        return NO_TAIL
    return ""


def containers(hub) -> list[str]:
    """The project's containers this user may read (perm logs, container=), name order."""
    from . import projectview

    names = {c.get("name") for c in hub.area.get("containers") or [] if c.get("name")}
    try:
        names |= {c["name"] for c in projectview.containers_of(hub) if c.get("name")}
    except Exception:  # noqa: BLE001 - topology rows are optional (plan 03)
        pass
    key = hub.area.get("key")
    return sorted(n for n in names if readkinds.RE_CONTAINER.match(n)
                  and access.can(hub.conn, hub.user, hub.srv, "logs", container=n, project=key))


def pick(hub, c: str, n) -> tuple[str, int]:
    """The chosen container ("" if none) and the line count (one of LINES, default 200)."""
    names = containers(hub)
    container = c if c in names else (names[0] if names else "")
    try:
        lines = int(n)
    except (TypeError, ValueError):
        lines = DEFAULT_LINES
    return container, lines if lines in readkinds.LINES else DEFAULT_LINES


def build(request, hub) -> dict:
    names = containers(hub)
    container, n = pick(hub, request.query_params.get("c", ""), request.query_params.get("n"))
    row = reads.last(hub.conn, hub.srv["id"], "tail", readkinds.tail_params(container, n)) if container else None
    st = state_json(row)
    return {"containers": names, "container": container, "n": n, "choices": readkinds.LINES,
            "missing": missing(hub.srv), "row": row, "lines": st["lines"], "error": st["error"],
            "state": st["state"], "rid": row["id"] if row else "", "at": st["at"],
            "can_why": bool(hub.settings and hub.settings.ai_url)
            and access.can(hub.conn, hub.user, hub.srv, "logs", project=hub.area.get("key"))}


def audit_read(conn, user, server, ip: str, container: str, lines: int, now: dt.datetime | None = None) -> bool:
    """Write one `log read` audit row unless the same user read the same container of this server in the
    last AUDIT_GAP seconds; True when a row was written."""
    t = now if now is not None else dt.datetime.now(dt.timezone.utc)
    since = (t - dt.timedelta(seconds=AUDIT_GAP)).astimezone(dt.timezone.utc).isoformat(timespec="seconds")
    hit = conn.execute("SELECT 1 FROM audit WHERE action = 'log read' AND username = ? AND server_id = ?"
                       " AND substr(detail, 1, ?) = ? AND ts > ? LIMIT 1",
                       (user["username"], server["id"], len(container) + 1, f"{container} ", since)).fetchone()
    if hit:
        return False
    audit(conn, user["username"], ip, "log read", f"{container} {lines} lines", server_id=server["id"])
    return True


def state_json(row: dict | None) -> dict:
    """What the page script needs of one read: state, error, cleaned lines, truncated, hidden, time."""
    if row is None:
        return {"state": "", "error": "", "lines": [], "truncated": False, "hidden": 0, "at": ""}
    res = row.get("result") if isinstance(row.get("result"), dict) else {}
    return {"state": row["state"], "error": row.get("error") or "", "lines": res.get("lines") or [],
            "truncated": bool(res.get("truncated")), "hidden": int(res.get("hidden") or 0),
            "at": row.get("done_at") or row.get("sent_at") or row.get("requested_at") or ""}
