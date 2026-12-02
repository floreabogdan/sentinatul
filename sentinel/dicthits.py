"""Member meta/dicthits.json (probe part dict-match, plan 09): a project file names a skimmer domain or GTM id of
the dictionary → one critical event `dict_hit` per (server, project, kind, value) per KEEP. A value is used only
when it is in the dictionary now, so a hostile probe cannot raise an event for anything else."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from . import hostaudit, meta, trafficdict
from .db import kv_get, kv_set, now

MEMBER = "meta/dicthits.json"
MAX = 256 << 10
KEEP = 7 * 86400                                    # one event per (server, project, kind, value) per 7 days
HITS_MAX = 200


def _recent(ts: str | None, at: datetime) -> bool:
    if not ts:
        return False
    try:
        t = datetime.fromisoformat(ts)
    except ValueError:
        return False
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return at - t < timedelta(seconds=KEEP)


def handle(conn, settings, server, path, name, collected_at) -> None:
    try:
        doc = meta.load_json(path, MAX)
    except (OSError, ValueError):
        return
    if not isinstance(doc, dict) or doc.get("schema") != 1:
        return
    at = datetime.now(timezone.utc)
    for h in meta.lst(doc.get("hits"), HITS_MAX):
        if not isinstance(h, dict) or h.get("kind") not in ("domain", "gtm"):
            continue
        kind = h["kind"]
        value = meta.s(h.get("value"), 253)
        rx = trafficdict.RE_HOST if kind == "domain" else trafficdict.RE_GTM
        if not value or not rx.fullmatch(value) or not trafficdict.in_dict(conn, kind, value):
            continue
        file = meta.s(h.get("file"), 512)
        line = meta.i(h.get("line"), 1, 10 ** 7) or 0
        project = meta.s(h.get("project"), 128)
        row = conn.execute("SELECT key FROM projects WHERE server_id = ? AND name = ? AND gone_at IS NULL",
                           (server["id"], project)).fetchone() if project else None
        key = row["key"] if row else ""
        k = f"dict_hit:{server['id']}:{key or 'server'}:{kind}:{value}"
        if _recent(kv_get(conn, k), at):
            continue
        label = key or server["slug"]
        hostaudit.add_event(conn, "dict", "dict_hit", "critical", f"{label}: known skimmer {kind} {value}",
                            detail=f"{file}:{line}", ref=f"/project/{key}" if key else "", scope=key or "server",
                            server_id=server["id"])
        kv_set(conn, k, now())


meta.register(meta.Member(MEMBER, MAX, handle))
