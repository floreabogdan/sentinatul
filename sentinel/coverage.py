"""Coverage: what Sentinel actually looked at on a server ("never looked" is not "clean"), and the probes that
need attention (silent, stale, no root audit, old version). Read only; built from what the importer, the
host audit and servers.health already store (ideas-sentinelone.md U7/U8, ROADMAP "coverage").

Kept apart from the pages on purpose: fleet.html and dashboard.html only include _coverage.html /
_attention.html, so the ui-redesign branch can move both includes to its new pages unchanged."""
from __future__ import annotations

import datetime as dt
import sqlite3
from typing import NamedTuple

from . import access, hostaudit, insights, probeupdates, servers
from .config import Settings

OK, PARTIAL, NONE = "ok", "partial", "none"


class Item(NamedTuple):
    key: str
    label: str
    state: str          # ok | partial | none
    value: str = ""     # "7/7", "4/6 projects", "" for yes/no items
    hint: str = ""      # what is missing and how to get it (shown as the title)


def _ratio(key: str, label: str, done: int, total: int, unit: str, hint: str) -> Item:
    if total == 0:
        return Item(key, label, NONE, "none found", hint)
    state = OK if done == total else (PARTIAL if done else NONE)
    return Item(key, label, state, f"{done}/{total}{unit}", "" if state == OK else hint)


def of_server(conn: sqlite3.Connection, settings: Settings, server, snap: insights.Snapshot | None = None,
              now: dt.datetime | None = None) -> list[Item]:
    """The coverage line of one server, for a user who sees all of it (callers check access.Scope first)."""
    snap = snap or insights.snapshot(conn, server["id"])
    probe = servers.uses_probe(server)
    if snap.run is None:
        return [Item("scan", "scans", NONE, "not scanned yet",
                     "No scan arrived yet: " + ("the probe's first inventory is scanned within the hour."
                                                if probe else "the nightly collect has not run."))]
    by_kind: dict[str, list[dict]] = {}
    for t in snap.targets.values():
        by_kind.setdefault(t["kind"], []).append(t)
    ok = lambda t: not t.get("error")                                                  # noqa: E731
    items = []
    host = [t for t in by_kind.get("host", []) if ok(t)]
    items.append(Item("packages", "OS packages", OK if host else NONE, "",
                      "" if host else "The host's OS packages were not scanned (or the scan failed): see Targets."))
    running = sorted({c.get("image") for c in snap.meta.get("containers") or [] if c.get("image")})
    scanned = {t["name"] for t in by_kind.get("image", []) if ok(t)}
    if running:
        items.append(_ratio("images", "images", sum(1 for i in running if i in scanned), len(running), "",
                            "Running images without a scan: " + ", ".join(i for i in running if i not in scanned)))
    projects = snap.meta.get("projects") or []
    if projects:
        locks: dict[str, list[dict]] = {}
        for t in by_kind.get("lockfile", []):
            locks.setdefault(t.get("project") or t["name"].split("/", 1)[0], []).append(t)
        done = [p["name"] for p in projects if locks.get(p["name"]) and all(ok(t) for t in locks[p["name"]])]
        missing = [p["name"] for p in projects if p["name"] not in done]
        items.append(_ratio("lockfiles", "lockfiles", len(done), len(projects), " projects",
                            "Not scanned (no lockfile found, or its scan failed): " + ", ".join(missing)))
    data = hostaudit.load(settings, server)
    if data is None:
        items.append(Item("audit", "root audit", NONE, "",
                          "No host audit yet: " + ("check sentinel-probe.timer on the host." if probe else
                                                   "install sentinel-audit.timer (README).")))
    else:
        t = servers.parse_time(data.get("collected_at"))
        old = t is None or (now or dt.datetime.now(dt.timezone.utc)) - t > servers.AUDIT_STALE
        if not data.get("as_root"):
            items.append(Item("audit", "root audit", PARTIAL, "not root",
                              "The audit did not run as root: keys, sudoers and fail2ban are missing."))
        else:
            items.append(Item("audit", "root audit", PARTIAL if old else OK, "old" if old else "",
                              "The last host audit is older than 3 h." if old else ""))
        lynis = (data.get("lynis") or {}).get("hardening_index") is not None
        items.append(Item("lynis", "Lynis", OK if lynis else NONE, "",
                          "" if lynis else "No Lynis report: install Lynis in /opt/lynis on the host"
                          + (" (the probe runs it with the daily audit)." if probe else ".")))
    return items


def sees_all(scope: access.Scope) -> bool:
    """The coverage line tells what was and was not scanned on the whole server: only for a user who sees all of
    it (every target, every project and the host), never for a project-only member."""
    return scope.host and not scope.limited and scope.projects is None


def summary(items: list[Item]) -> str:
    """worst state of the line: ok, partial or none (for a tag)."""
    states = {i.state for i in items}
    return NONE if NONE in states else (PARTIAL if PARTIAL in states else OK)


# ---------- needs attention (probes) ----------
REASONS = (("silent", "Silent", "never uploaded, or its poll is late"),
           ("stale", "Stale", "no upload for 3 h, or no inventory for 30 h"),
           ("no-root-audit", "No root audit", "no host audit, or not run as root"),
           ("old-version", "Old probe", "older than the newest probe release"))
REASON_KEYS = tuple(k for k, _, _ in REASONS)


def reasons_of(conn: sqlite3.Connection, settings: Settings, server, now: dt.datetime | None = None,
               latest_seq: int | None = None) -> list[str]:
    """Why this server's probe needs attention ([] when fine, for the old collector, archived or paused)."""
    if not servers.uses_probe(server) or servers.is_archived(server):
        return []
    h = servers.health(server, now, latest_seq)
    if h["paused"]:
        return []
    out = []
    silent = not server["last_upload_at"] or h["poll_stale"]
    if silent:
        out.append("silent")
    if server["last_upload_at"] and (h["audit_stale"] or h["inventory_stale"]):
        out.append("stale")
    data = hostaudit.load(settings, server) if server["last_upload_at"] else None
    if server["last_upload_at"] and (data is None or not data.get("as_root")):
        out.append("no-root-audit")
    if h["outdated"]:
        out.append("old-version")
    return out


def attention(conn: sqlite3.Connection, settings: Settings, visible: list, scopes: dict,
              now: dt.datetime | None = None) -> list[dict]:
    """The "Needs attention" panel: reasons with at least one server, each with its servers. Only servers whose
    host the user sees (scope.host): a project-only member learns nothing about the host's probe."""
    latest = probeupdates.latest_seq(conn)
    found: dict[str, list] = {k: [] for k in REASON_KEYS}
    for s in visible:
        if not scopes.get(s["id"], access.NOTHING).host:
            continue
        for k in reasons_of(conn, settings, s, now, latest):
            found[k].append(s)
    return [{"key": k, "label": label, "why": why, "servers": found[k]}
            for k, label, why in REASONS if found[k]]


# ---------- what each reason means and what to do (the Fleet panel) ----------
ADVICE = {
    "silent": ("Sentinel hears nothing from this probe",
               "Check that the probe timers run on the server (systemctl list-timers 'sentinel-probe*') "
               "and that it can reach Sentinel.", "probe"),
    "stale": ("The probe's data is out of date",
              "Its last upload is older than the limit: the numbers on this server may be old. "
              "Look at the probe's last error and its timers.", "probe"),
    "no-root-audit": ("The host audit is missing or did not run as root",
                      "Without root Sentinel cannot see SSH keys, sudo rules or fail2ban. Run the probe's "
                      "audit as root (the sentinel-audit service).", "probe"),
    "old-version": ("The probe is older than the newest release",
                    "Press Update now under the server's probe settings (or let auto-update do it).", "probe"),
}


def fixes(conn: sqlite3.Connection, needs: list[dict], can_settings, now: dt.datetime | None = None) -> list[dict]:
    """The Fleet panel, one block per reason: what is wrong, what to do and, per server, the detail and the
    page where it is fixed (server settings → Probe for whoever may open them, else the server's Hardening)."""
    from . import status as selfstatus
    moment = now or dt.datetime.now(dt.timezone.utc)
    latest = probeupdates.latest_seq(conn)

    def ago(ts) -> str:
        t = servers.parse_time(ts)
        return selfstatus.age_text(moment - t) + " ago" if t and t <= moment else "never"

    out = []
    for a in needs:
        title, todo, tab = ADVICE[a["key"]]
        rows = []
        for s in a["servers"]:
            info = servers.probe_info(s)
            if a["key"] == "silent":
                detail = ("never sent anything since it was added" if not s["last_upload_at"]
                          else f"last poll {ago(s['last_poll_at'])}")
            elif a["key"] == "stale":
                detail = f"last upload {ago(s['last_upload_at'])} · inventory {ago(s['last_inventory_at'])}"
            elif a["key"] == "old-version":
                seq = info.get("release_seq")
                detail = (f"runs {info.get('version') or 'an old probe'}"
                          + (f", the newest is {probeupdates.version_of(conn, latest)}" if latest else "")
                          + ("" if seq else " (no signed release)"))
            else:
                detail = "no host audit yet" if not s["last_upload_at"] else "the audit ran without root"
            url = (f"/s/{s['slug']}/settings/{tab}" if can_settings(s) else f"/s/{s['slug']}/host")
            rows.append({"s": s, "detail": detail, "url": url})
        out.append({**a, "title": title, "todo": todo, "rows": rows})
    return out
