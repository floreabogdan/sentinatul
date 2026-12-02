"""Probe self-update, the Sentinel side: which signed release a probe is offered, the "Update now"
requests, the auto-update toggle with the canary rule (both off unless SENTINEL_PROBE_AUTO_UPDATE=1; canary
SENTINEL_PROBE_CANARY, redwood-staging by default), and what the probes report back.

Sentinel only offers (the X-Probe-Release header of a poll) and serves the files Alix signed; the probe
checks the signature against the key installed with it, its local `updates` policy and its own release
history, and a root updater on the server swaps and rolls back. See docs/superpowers/specs/
2026-11-24-probe-management-part5-design.md §4.
"""
from __future__ import annotations

import datetime as dt
import logging
import sqlite3

from . import access, auth, mailer, servers
from .config import Settings
from .db import audit, now as _now

log = logging.getLogger(__name__)
IGNORED_PER_DAY = 20                 # audit rows for ignored update reports, per server and 24 h
CANARY = dt.timedelta(hours=24)      # auto-update: confirmed on the canary server this long ago
CANARY_SLUG = "redwood-staging"        # default of Settings.probe_canary
KINDS = ("manual", "auto")
CLOSING = ("confirmed", "refused", "rolled_back")
PROBE_1X = "reinstall with probe ≥ 1.2 to enable updates"
POLICY_OFF = "this server's config forbids updates"
SENTINEL_OFF = "probe updates are off for this server (server page, Probe updates)"


class UpdateError(ValueError):
    """A refused update request; the message is shown to the admin as is."""


def reported(server) -> dict:
    """What the probe says about itself: its release seq (None = probe 1.x) and local `updates` policy."""
    info = servers.probe_info(server)
    seq = info.get("release_seq")
    seq = seq if isinstance(seq, int) and not isinstance(seq, bool) and seq > 0 else None
    updates = info.get("updates") if info.get("updates") in servers.UPDATE_POLICIES else None
    return {"release_seq": seq, "updates": updates}


def release(conn: sqlite3.Connection, seq: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM probe_releases WHERE seq = ?", (seq,)).fetchone()


def latest_seq(conn: sqlite3.Connection) -> int | None:
    """The newest signed release that is not yanked."""
    return conn.execute("SELECT MAX(seq) FROM probe_releases WHERE yanked_at IS NULL").fetchone()[0]


def version_of(conn: sqlite3.Connection, seq: int) -> str:
    r = release(conn, seq)
    return r["version"] if r else f"seq {seq}"


def _failed_here(conn: sqlite3.Connection, server_id: int, seq: int) -> bool:
    """The release was rolled back on this server (its probe keeps it in state/bad-seq for good)."""
    return conn.execute("SELECT 1 FROM probe_updates WHERE server_id = ? AND seq = ? AND state = 'rolled_back'",
                        (server_id, seq)).fetchone() is not None


def offerable(conn: sqlite3.Connection, server, seq: int) -> str | None:
    """Why release `seq` cannot go to this server, or None when it can."""
    r = release(conn, seq)
    if r is None:
        return f"no release with seq {seq}"
    if r["yanked_at"]:
        return f"{r['version']} was yanked"
    if servers.is_local(server) and not servers.uses_probe(server):     # staging-on-probe A9
        return OLD_COLLECTOR
    if not servers.is_local(server) and not server["enabled"]:          # review M3: its probe cannot poll anyway
        return DISABLED
    rep = reported(server)
    if rep["release_seq"] is None:
        return PROBE_1X
    if rep["updates"] == "off":
        return POLICY_OFF
    if sentinel_off(server):
        return SENTINEL_OFF
    if r["needs_reinstall"]:
        return f"{r['version']} needs a manual reinstall"
    if seq <= rep["release_seq"]:
        return f"{r['version']} is not newer than the installed seq {rep['release_seq']}"
    if r["min_from_seq"] > rep["release_seq"]:
        return (f"{r['version']} updates only from seq {r['min_from_seq']} on (installed: {rep['release_seq']});"
                " reinstall by hand")
    if _failed_here(conn, server["id"], seq):
        return f"{r['version']} was rolled back on this server"
    return None


def sentinel_off(server) -> bool:
    """The owner set this server's probe updates to "off" in Sentinel: nothing is offered, not even by Update now."""
    return "update_policy" in server.keys() and server["update_policy"] == "off"


def candidates(conn: sqlite3.Connection, server) -> list[sqlite3.Row]:
    """Releases this server can be updated to, newest first."""
    rows = conn.execute("SELECT * FROM probe_releases WHERE yanked_at IS NULL ORDER BY seq DESC").fetchall()
    return [r for r in rows if offerable(conn, server, r["seq"]) is None]


def open_request(conn: sqlite3.Connection, server_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM probe_update_requests WHERE server_id = ? AND closed_at IS NULL"
                        " ORDER BY id DESC LIMIT 1", (server_id,)).fetchone()


def _close(conn: sqlite3.Connection, req_id: int, result: str) -> None:
    conn.execute("UPDATE probe_update_requests SET closed_at = ?, result = ? WHERE id = ? AND closed_at IS NULL",
                 (_now(), result[:300], req_id))


def request_update(conn: sqlite3.Connection, server, seq: int, by: str, ip: str) -> int:
    """"Update now": the probe gets the offer on its next poll. Raises UpdateError when it cannot work."""
    reason = offerable(conn, server, seq)
    if reason:
        raise UpdateError(reason)
    for r in conn.execute("SELECT id FROM probe_update_requests WHERE server_id = ? AND closed_at IS NULL",
                          (server["id"],)).fetchall():
        _close(conn, r["id"], "replaced")
    cur = conn.execute("INSERT INTO probe_update_requests(server_id, seq, requested_by, requested_at)"
                       " VALUES(?, ?, ?, ?)", (server["id"], seq, by, _now()))
    conn.commit()
    audit(conn, by, ip, "probe update requested", f"{server['slug']}: {version_of(conn, seq)} (seq {seq})",
          server_id=server["id"])
    return cur.lastrowid


def set_auto(conn: sqlite3.Connection, server, on: bool, by: str, ip: str) -> None:
    conn.execute("UPDATE servers SET auto_update = ? WHERE id = ?", (int(bool(on)), server["id"]))
    conn.commit()
    audit(conn, by, ip, f"probe auto-update {'on' if on else 'off'}", server["slug"], server_id=server["id"])


def rolled_back_anywhere(conn: sqlite3.Connection, seq: int) -> bool:
    """Some probe rolled this release back: auto-update never offers it again (Update now still can)."""
    return conn.execute("SELECT 1 FROM probe_updates WHERE seq = ? AND state = 'rolled_back' LIMIT 1",
                        (seq,)).fetchone() is not None


def canary_ok(conn: sqlite3.Connection, seq: int, now: dt.datetime | None = None, canary: str = CANARY_SLUG) -> bool:
    """Confirmed on the canary server at least 24 h ago (and, checked by the caller, never rolled back)."""
    ids = [s["id"] for s in canary_servers(conn, canary)]      # the canary or its shadow (staging-on-probe A9)
    rows = conn.execute(f"SELECT recorded_at FROM probe_updates WHERE server_id IN ({','.join('?' * len(ids))})"
                        " AND seq = ? AND state = 'confirmed'", (*ids, seq)).fetchall() if ids else []
    now_ = now or dt.datetime.now(dt.timezone.utc)
    times = [servers.parse_time(r["recorded_at"]) for r in rows]
    return any(t is not None and now_ - t >= CANARY for t in times)


# --- probe-fleet B16: the canary gate of manual "Update now" (spec §3.7) --------------------------------------
UNCONFIRMED = "Not confirmed on redwood-staging"
OLD_COLLECTOR = "this server still uses the old collector"
DISABLED = "the server is disabled"


def canary_servers(conn: sqlite3.Connection, canary: str = CANARY_SLUG) -> list[sqlite3.Row]:
    """The canary and, once the column exists (staging-on-probe A3), the servers shadowing it."""
    if "shadow_of" in {r[1] for r in conn.execute("PRAGMA table_info(servers)")}:
        return conn.execute("SELECT * FROM servers WHERE slug = ? OR shadow_of = (SELECT id FROM servers"
                            " WHERE slug = ?) ORDER BY id", (canary, canary)).fetchall()
    return conn.execute("SELECT * FROM servers WHERE slug = ?", (canary,)).fetchall()


def on_canary(conn: sqlite3.Connection, server, canary: str = CANARY_SLUG) -> bool:
    """This server is the canary or shadows it (rs-shadow, staging-on-probe A9): it takes any release first,
    Update now there is the owner's, and a release confirmed there counts for the whole fleet."""
    return server["slug"] == canary or any(s["id"] == server["id"] for s in canary_servers(conn, canary))


def _runs_probe(server) -> bool:
    """A probe uploads for this row now: it has reported, Sentinel talks to it through the probe API (not the old
    collector) and the row is live (a disabled shadow or an archived server takes no release)."""
    return bool(server["probe_sha256"]) and servers.uses_probe(server) and not servers.is_archived(server) \
        and (servers.is_local(server) or bool(server["enabled"]))


def canary_has_probe(conn: sqlite3.Connection, canary: str = CANARY_SLUG) -> bool:
    """The canary (or its live shadow) runs a probe now: from then on a release can be confirmed there. After
    `use-probe --back` with rs-shadow disabled nothing runs a probe on the canary, so the gate lets the owner push
    with the tick again instead of blocking the whole fleet (review M3)."""
    return any(_runs_probe(s) for s in canary_servers(conn, canary))


def canary_confirmed(conn: sqlite3.Connection, seq: int, canary: str = CANARY_SLUG,
                     now: dt.datetime | None = None) -> bool:
    """Release seq ran on the canary: never rolled back on any server, and either a confirmed update row on the
    canary (or its shadow), or the canary/shadow reports release_seq == seq since >= 24 h and uploaded on time
    all that while: never more than AUDIT_STALE (3 h) between two uploads, nor since the last one (review M-2;
    a fresh install counts like an update)."""
    if rolled_back_anywhere(conn, seq):
        return False
    now_ = now or dt.datetime.now(dt.timezone.utc)
    for s in canary_servers(conn, canary):
        if conn.execute("SELECT 1 FROM probe_updates WHERE server_id = ? AND seq = ? AND state = 'confirmed'",
                        (s["id"], seq)).fetchone():
            return True
        since = servers.parse_time(s["release_since"]) if "release_since" in s.keys() else None
        try:
            gap = int(s["release_gap"] or 0) if "release_gap" in s.keys() else None
        except ValueError:
            gap = None
        if (reported(s)["release_seq"] == seq and since is not None and now_ - since >= CANARY
                and gap is not None and gap <= servers.AUDIT_STALE.total_seconds()
                and not servers._stale(s["last_upload_at"], servers.AUDIT_STALE, now_)):
            return True
    return False


def manual_candidates(conn: sqlite3.Connection, server, canary: str = CANARY_SLUG,
                      now: dt.datetime | None = None) -> list[sqlite3.Row]:
    """What "Update now" offers: on the canary every candidate; elsewhere only releases confirmed there."""
    rows = candidates(conn, server)
    if on_canary(conn, server, canary):
        return rows
    return [r for r in rows if canary_confirmed(conn, r["seq"], canary, now)]


def unconfirmed_candidates(conn: sqlite3.Connection, server, canary: str = CANARY_SLUG,
                           now: dt.datetime | None = None) -> list[sqlite3.Row]:
    """Candidates not confirmed on the canary (none on the canary itself)."""
    if on_canary(conn, server, canary):
        return []
    return [r for r in candidates(conn, server) if not canary_confirmed(conn, r["seq"], canary, now)]


def request_manual(conn: sqlite3.Connection, server, seq: int, by: str, ip: str, canary: str = CANARY_SLUG,
                   owner: bool = False, unconfirmed_ok: bool = False) -> int:
    """Update now through the canary gate. A release not confirmed on the canary goes only to the owner, only
    while the canary has never run a probe, and only with the tick (audit "probe update unconfirmed")."""
    reason = offerable(conn, server, seq)              # the real reason first (yanked, not newer, policy off...)
    if reason:
        raise UpdateError(reason)
    if on_canary(conn, server, canary) or canary_confirmed(conn, seq, canary):
        return request_update(conn, server, seq, by, ip)
    if canary_has_probe(conn, canary):
        raise UpdateError(f"{version_of(conn, seq)} is not confirmed on {canary}: press Update now there first.")
    if not owner:
        raise UpdateError(f"{version_of(conn, seq)} is not confirmed on {canary}: only Alix can push it now.")
    if not unconfirmed_ok:
        raise UpdateError(f"Tick \"I know it has not run on {canary}\" to push {version_of(conn, seq)}.")
    rid = request_update(conn, server, seq, by, ip)
    audit(conn, by, ip, "probe update unconfirmed",
          f"{server['slug']}: {version_of(conn, seq)} (seq {seq}) not confirmed on {canary}", server_id=server["id"])
    return rid


def offer_for(conn: sqlite3.Connection, server, now: dt.datetime | None = None,
              mark: bool = False, canary: str = CANARY_SLUG, auto: bool = False) -> tuple[int, str] | None:
    """The release offered to this server's probe on this poll: (seq, kind) or None.

    An open "Update now" request comes first (kind manual); requests that can no longer work are closed
    with the reason. Then auto-update (kind auto): only with the toggle on, the probe's own policy "auto",
    never a release rolled back on any server and, except on the canary server itself, only 24 h after it
    was confirmed there. auto: auto-update is switched on in Sentinel (SENTINEL_PROBE_AUTO_UPDATE; off for now).
    mark: the poll handed the offer over (taken_at, probe_offers)."""
    rep = reported(server)
    req = open_request(conn, server["id"])
    if req is not None:
        seq = req["seq"]
        if rep["release_seq"] is not None and rep["release_seq"] >= seq:
            reason = f"already on seq {rep['release_seq']}"
        else:
            reason = offerable(conn, server, seq)
        if reason:
            _close(conn, req["id"], reason)
            conn.commit()
        else:
            if mark and not req["taken_at"]:
                conn.execute("UPDATE probe_update_requests SET taken_at = ? WHERE id = ?", (_now(), req["id"]))
                conn.commit()
            if mark:
                _offered(conn, server, seq, "manual")
            return seq, "manual"
    if not auto or not server["auto_update"] or rep["updates"] != "auto":
        return None
    for r in candidates(conn, server):
        if rolled_back_anywhere(conn, r["seq"]):
            continue
        if on_canary(conn, server, canary) or canary_ok(conn, r["seq"], now, canary):
            if mark:
                _offered(conn, server, r["seq"], "auto")
            return r["seq"], "auto"
    return None


def _offered(conn: sqlite3.Connection, server, seq: int, kind: str) -> None:
    """Remember that this seq went to this server's probe: only such seqs' update reports are recorded."""
    conn.execute("INSERT OR IGNORE INTO probe_offers(server_id, seq, kind, offered_at) VALUES(?, ?, ?, ?)",
                 (server["id"], seq, kind, _now()))
    conn.commit()


def was_offered(conn: sqlite3.Connection, server_id: int, seq: int) -> bool:
    """A signed release Sentinel knows and handed to this server's probe in a poll."""
    return conn.execute("SELECT 1 FROM probe_offers o JOIN probe_releases r ON r.seq = o.seq"
                        " WHERE o.server_id = ? AND o.seq = ?", (server_id, seq)).fetchone() is not None


def can_manage_probe(conn: sqlite3.Connection, user, server) -> bool:
    """Who may press "Update now" (with TOTP) on this server: the owner, or a manager of this server while
    he can see it (Alix 2026-11-25), not on the local server (Sentinel's own host stays the owner's).
    Auto-update and yanking releases stay the owner's."""
    role = access.member_role(conn, user, server["id"])
    if role == access.SUPERUSER:
        return True
    return (role == "manager" and not servers.is_local(server)
            and any(s["id"] == server["id"] for s in access.visible_servers(conn, user)))


def page(conn: sqlite3.Connection, server, manage: bool, canary: str = CANARY_SLUG, auto: bool = False,
         owner: bool = False) -> dict:
    """The Probe section of the server page. manage: may press "Update now" (can_manage_probe); owner: may
    switch auto-update (the owner only). candidates: what Update now offers (canary gate, B16); unconfirmed:
    the releases not confirmed on the canary, shown disabled, or with the owner's tick while unconfirmed_ok."""
    rep = reported(server)
    blocked = None
    if servers.is_local(server) and not servers.uses_probe(server):     # A9: a probe there only once switched
        blocked = (OLD_COLLECTOR if server["probe_sha256"]
                   else "no probe on this server yet")
    elif rep["release_seq"] is None:
        blocked = PROBE_1X
    elif rep["updates"] == "off":
        blocked = POLICY_OFF
    elif sentinel_off(server):
        blocked = SENTINEL_OFF
    req = open_request(conn, server["id"])
    gate_open = not canary_has_probe(conn, canary)       # before the canary runs a probe: the owner may push
    return {"release_seq": rep["release_seq"], "updates": rep["updates"] or "not reported",
            "version": servers.probe_info(server).get("version") or server["probe_version"] or "",
            "installed": release(conn, rep["release_seq"]) if rep["release_seq"] else None,
            "blocked": blocked, "owner": owner, "manage": manage and not blocked,
            "candidates": [] if blocked else manual_candidates(conn, server, canary),
            "unconfirmed": [] if blocked else unconfirmed_candidates(conn, server, canary),
            "unconfirmed_ok": owner and gate_open, "unconfirmed_text": UNCONFIRMED,
            "request": req, "request_version": version_of(conn, req["seq"]) if req else "",
            "auto": bool(server["auto_update"]), "policy": server["update_policy"],
            "canary": canary, "is_canary": on_canary(conn, server, canary), "auto_enabled": auto,
            "history": history(conn, server["id"])}


def history(conn: sqlite3.Connection, server_id: int, limit: int = 20) -> list[sqlite3.Row]:
    return conn.execute("SELECT u.*, r.version FROM probe_updates u LEFT JOIN probe_releases r ON r.seq = u.seq"
                        " WHERE u.server_id = ? ORDER BY u.id DESC LIMIT ?", (server_id, limit)).fetchall()


def record(conn: sqlite3.Connection, settings: Settings | None, server, update: dict,
           now: dt.datetime | None = None) -> bool:
    """Store the probe's last update step (servers.clean_update shape) when it is new; True if stored.

    confirmed/refused/rolled_back close the open request for that seq. A rollback also turns auto-update
    off for the server, writes an audit row and mails the owner. A report about a seq that is not a known
    release offered to this server (a confused or compromised probe) is ignored: one audit row (at most IGNORED_PER_DAY per server a day), no mail."""
    update = servers.clean_update(update)
    if update is None:
        return False
    seq, state, reason = update["seq"], update["state"], update["reason"]
    if not was_offered(conn, server["id"], seq):
        # one row per (server, seq), and at most IGNORED_PER_DAY per server in 24 h (a probe inventing a new seq
        # on every poll cannot fill the audit log)
        head = f"{server['slug']}: seq {seq} was never offered to it"
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).isoformat(timespec="seconds")
        q = "SELECT COUNT(*) FROM audit WHERE action = 'probe update report ignored' AND server_id = ? AND "
        known = conn.execute(q + "detail LIKE ?", (server["id"], head + " %")).fetchone()[0]
        today = conn.execute(q + "ts >= ?", (server["id"], since)).fetchone()[0]
        if not known and today < IGNORED_PER_DAY:
            audit(conn, None, "", "probe update report ignored", f"{head} (reported {state})", server_id=server["id"])
        return False
    last = conn.execute("SELECT seq, state FROM probe_updates WHERE server_id = ? ORDER BY id DESC LIMIT 1",
                        (server["id"],)).fetchone()
    if last is not None and (last["seq"], last["state"]) == (seq, state):
        return False
    stamp = (now or dt.datetime.now(dt.timezone.utc)).isoformat(timespec="seconds")
    conn.execute("INSERT INTO probe_updates(server_id, seq, state, reason, at, recorded_at) VALUES(?, ?, ?, ?, ?, ?)",
                 (server["id"], seq, state, reason, update["at"], stamp))
    if state in CLOSING:
        for r in conn.execute("SELECT id FROM probe_update_requests WHERE server_id = ? AND seq = ?"
                              " AND closed_at IS NULL", (server["id"], seq)).fetchall():
            _close(conn, r["id"], f"{state}: {reason}" if reason else state)
    conn.commit()
    if state == "rolled_back":
        _rolled_back(conn, settings, server, seq, reason)
    return True


def _rolled_back(conn: sqlite3.Connection, settings: Settings | None, server, seq: int, reason: str) -> None:
    version = version_of(conn, seq)
    conn.execute("UPDATE servers SET auto_update = 0 WHERE id = ?", (server["id"],))
    conn.commit()
    seen = conn.execute("SELECT COUNT(*) FROM probe_updates WHERE server_id = ? AND seq = ? AND state = 'rolled_back'",
                        (server["id"], seq)).fetchone()[0]
    if seen > 1:        # a probe that keeps reporting other states in between mails (and audits) once per seq
        return
    audit(conn, None, "", "probe update rolled back", f"{server['slug']}: {version} (seq {seq}): {reason}",
          server_id=server["id"])
    subject = f"{mailer.subject_prefix(server)} probe update to {version} rolled back"
    text = (f"The probe on {servers.label(server)} rolled back from {version} (seq {seq}) to the previous release.\n"
            f"Reason: {reason or 'not given'}\n\nAuto-update is now off for this server. The probe will not take"
            f" seq {seq} again.\n")
    if settings is None:
        log.warning("%s (no settings, mail not sent)", subject)
        return
    try:
        mailer.send(settings, subject, text, to=[auth.SUPERADMIN_EMAIL])
    except Exception as e:      # the rollback is recorded either way; the audit row and the page show it
        log.warning("rollback mail failed: %s", e)
