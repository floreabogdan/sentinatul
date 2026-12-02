"""meta/errors.json (probe 2.0, plan 04): the probe's grouped application errors -> error_sigs; a signature first
seen after the baseline bundle that reaches NEW_AFTER occurrences raises error_new once."""
from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path

from . import db, meta

MEMBER = "meta/errors.json"
MAX = 1 << 20
RE_SIG = re.compile(r"[0-9a-f]{16}")
MAX_SIGS = 300
NEW_AFTER = 3
SOURCE = "live"


def _cut(v, n: int) -> str:
    """A str cut to n characters (control characters removed); "" for anything else."""
    return meta.s(v[:n], n) if isinstance(v, str) else ""


def project_key(conn, server_id: int, name: str) -> str:
    if not name:
        return ""
    row = conn.execute("SELECT key FROM projects WHERE server_id = ? AND (name = ? OR key = ?) AND gone_at IS NULL"
                       " LIMIT 1", (server_id, name, name)).fetchone()
    return row["key"] if row else ""


def _rows(doc) -> list[dict]:
    out = []
    for e in meta.lst(doc.get("errors"), 2000):
        if not isinstance(e, dict) or not isinstance(e.get("sig"), str) or not RE_SIG.fullmatch(e["sig"]):
            continue
        count = meta.i(e.get("count"), 1, 10**9)
        if count is None:
            continue
        out.append({**e, "count": count})
    out.sort(key=lambda e: -e["count"])
    return out[:MAX_SIGS]


def on_errors(conn, settings, server, path: Path, name: str, collected_at: str) -> None:
    """Never commits (ruling S8)."""
    doc = meta.load_json(path, MAX)
    if not isinstance(doc, dict) or not isinstance(doc.get("errors"), list):
        return
    sid, base_key = server["id"], f"errors_base:{server['id']}"
    baseline = not db.kv_get(conn, base_key)
    if baseline:
        db.kv_set(conn, base_key, collected_at)
    for e in _rows(doc):
        key = project_key(conn, sid, meta.s(e.get("project"), 128))
        source, sample = _cut(e.get("source"), 512), _cut(e.get("sample"), 300)
        first, last = _cut(e.get("first"), 40) or collected_at, _cut(e.get("last"), 40) or collected_at
        old = conn.execute("SELECT count, state, first_seen FROM error_sigs WHERE server_id = ? AND project_key = ?"
                           " AND sig = ?", (sid, key, e["sig"])).fetchone()
        conn.execute("INSERT INTO error_sigs(server_id, project_key, sig, source, sample, count, first_seen, last_seen,"
                     " state) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(server_id, project_key, sig) DO UPDATE SET"
                     " count = count + excluded.count, last_seen = excluded.last_seen, sample = excluded.sample,"
                     " source = excluded.source",
                     (sid, key, e["sig"], source, sample, e["count"], first, last, "known" if baseline else "new"))
        before = old["count"] if old else 0
        state = old["state"] if old else ("known" if baseline else "new")
        if state == "new" and before < NEW_AFTER <= before + e["count"]:
            _raise(conn, server, key, sample, before + e["count"], old["first_seen"] if old else first, source)


def _raise(conn, server, key: str, sample: str, count: int, first_seen: str, source: str) -> None:
    from . import hostaudit, links
    slug = server["slug"]
    hostaudit.add_event(conn, SOURCE, "error_new", "medium", f"New error in {key or 'the host'}: {sample[:120]}",
                        detail=f"{count} times since {first_seen}, source {source}",
                        ref=links.project(slug, key) if key else f"/s/{slug}/host", scope=key or "server",
                        server_id=server["id"])


def signatures(conn, server_id: int, project_key: str, limit: int = 20) -> list[dict]:
    rows = conn.execute("SELECT sig, source, sample, count, first_seen, last_seen, state FROM error_sigs"
                        " WHERE server_id = ? AND project_key = ? AND state != 'muted' ORDER BY last_seen DESC"
                        " LIMIT ?", (server_id, project_key, limit)).fetchall()
    return [dict(r) for r in rows]




# ---- meta/disk.json -> disk_usage, disk_growth ----

DISK_MEMBER = "meta/disk.json"
GROWTH_PCT = 20
GROWTH_BYTES = 2 << 30
GROWTH_DAYS = 7
RE_DAY = re.compile(r"\d{4}-\d\d-\d\d")
RE_DNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
RE_IMAGE = re.compile(r"(sha256:)?[0-9a-f]{12,64}")
MAX_BYTES = 1 << 60


def _disk_rows(doc: dict) -> list[tuple]:
    """(kind, name, bytes, extra) of the valid entries."""
    out = []
    for e in meta.lst(doc.get("projects"), 300):
        e = e if isinstance(e, dict) else {}
        n, b = meta.s(e.get("name"), 128), meta.i(e.get("bytes"), 0, MAX_BYTES)
        if RE_DNAME.fullmatch(n) and b is not None:
            out.append(("project", n, b, ""))
    for e in meta.lst(doc.get("volumes"), 500):
        e = e if isinstance(e, dict) else {}
        n, b = meta.s(e.get("name"), 128), meta.i(e.get("bytes"), 0, MAX_BYTES)
        if RE_DNAME.fullmatch(n) and b is not None:
            out.append(("volume", n, b, json.dumps({"links": meta.i(e.get("links"), 0, 10**4)})))
    for e in meta.lst(doc.get("images"), 500):
        e = e if isinstance(e, dict) else {}
        n, b = meta.s(e.get("id"), 71), meta.i(e.get("bytes"), 0, MAX_BYTES)
        if RE_IMAGE.fullmatch(n) and b is not None:
            tags = [t for t in (meta.s(t, 200) for t in meta.lst(e.get("tags"), 8)) if t]
            out.append(("image", n, b, json.dumps({"tags": tags, "shared": meta.i(e.get("shared"), 0, MAX_BYTES),
                                                   "containers": meta.i(e.get("containers"), 0, 10**6)})))
    b = meta.i(doc.get("build_cache"), 0, MAX_BYTES)
    if b is not None:
        out.append(("cache", "build", b, ""))
    return out


def on_disk(conn, settings, server, path: Path, name: str, collected_at: str) -> None:
    """Never commits (ruling S8)."""
    day = collected_at[:10] if isinstance(collected_at, str) else ""
    if not RE_DAY.fullmatch(day):
        return
    try:
        d = dt.date.fromisoformat(day)
    except ValueError:
        return
    doc = meta.load_json(path, MAX)
    if not isinstance(doc, dict):
        return
    sid = server["id"]
    rows = _disk_rows(doc)
    for kind, n, b, extra in rows:
        conn.execute("INSERT OR REPLACE INTO disk_usage(server_id, day, kind, name, bytes, extra)"
                     " VALUES(?, ?, ?, ?, ?, ?)", (sid, day, kind, n, b, extra))
    before = (d - dt.timedelta(days=GROWTH_DAYS)).isoformat()
    for kind, n, b, _ in rows:
        if kind not in ("project", "volume"):
            continue
        old = conn.execute("SELECT bytes FROM disk_usage WHERE server_id = ? AND kind = ? AND name = ? AND day <= ?"
                           " ORDER BY day DESC LIMIT 1", (sid, kind, n, before)).fetchone()
        if old is None or not (b - old["bytes"] > GROWTH_BYTES and b > old["bytes"] * (1 + GROWTH_PCT / 100)):
            continue
        key = f"disk_growth:{sid}:{kind}:{n}"
        last = db.kv_get(conn, key)
        if last and last > before:
            continue
        from . import hostaudit
        scope = (project_key(conn, sid, n) or "server") if kind == "project" else "server"
        ref = links_project(server, scope) if scope != "server" else f"/s/{server['slug']}/host"
        hostaudit.add_event(conn, SOURCE, "disk_growth", "medium",
                            f"Disk use of {kind} {n} grew by {(b - old['bytes']) / (1 << 30):.1f} GiB in 7 days",
                            ref=ref, scope=scope, server_id=sid)
        db.kv_set(conn, key, day)


def links_project(server, key: str) -> str:
    from . import links
    return links.project(server["slug"], key)


# ---- capabilities.json of every bundle -> coverage_drop ----

BAD_STATUSES = ("denied", "missing-tool", "error")


def _collectors(unpacked: Path) -> dict:
    from . import probeapi
    path = Path(unpacked) / "capabilities.json"
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > probeapi.MAX_CAPABILITIES:
            return {}
        doc = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return {}
    col = doc.get("collectors") if isinstance(doc, dict) else None
    if not isinstance(col, dict):
        return {}
    names = [n for n in col if isinstance(n, str) and probeapi.RE_CAP_NAME.fullmatch(n)]
    return {n: col[n] for n in names[:probeapi.MAX_CAP_ENTRIES]}


def coverage(conn, settings, server, unpacked: Path) -> int:
    """coverage_drop (medium, once) when a collector that was ok reports denied/missing-tool/error in two bundles
    in a row. -> events raised; commits."""
    from . import hostaudit
    sid, key = server["id"], f"coverage_state:{server['id']}"
    try:
        state = json.loads(db.kv_get(conn, key) or "{}")
    except ValueError:
        state = {}
    state = state if isinstance(state, dict) else {}
    raised = 0
    for n, c in _collectors(unpacked).items():
        c = c if isinstance(c, dict) else {}
        status = c.get("status")
        st = state.get(n) if isinstance(state.get(n), dict) else {}
        if status == "ok":
            state[n] = {"ok": True, "bad": 0, "raised": False}
        elif status in BAD_STATUSES and st.get("ok") is True:
            st = {"ok": True, "bad": int(st.get("bad") or 0) + 1, "raised": bool(st.get("raised"))}
            if st["bad"] >= 2 and not st["raised"]:
                hostaudit.add_event(conn, SOURCE, "coverage_drop", "medium", f"Probe lost {n}: {status}",
                                    detail=_cut(c.get("reason"), 200), ref=f"/s/{server['slug']}/host",
                                    scope="server", server_id=sid)
                st["raised"], raised = True, raised + 1
            state[n] = st
    db.kv_set(conn, key, json.dumps(state, separators=(",", ":")))
    conn.commit()
    return raised


meta.register(meta.Member(MEMBER, MAX, on_errors))
meta.register(meta.Member(DISK_MEMBER, 1 << 20, on_disk))
