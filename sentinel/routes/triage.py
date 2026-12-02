"""Triage (F1 + U1), mutes (F5), Rescan now (F9) and Fixed in 90 days (U16): the pages and forms. The logic lives in
sentinel/triage.py, mutes.py, rescan.py and fixed.py; routes are added in register().

Server pages: /s/<slug>/triage (the triaged items of the server), /s/<slug>/triage/<event|alert>/<id> (one item:
status, owner, notes), /s/<slug>/fixed. Fleet page: /muted (Accepted & muted of every server the user sees).
"""
from __future__ import annotations

import datetime as dt
import re
import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import access as useraccess
from .. import auth, fixed, mutes, nav, rescan, servers, threats, triage
from ..db import audit

RESCAN_LABELS = {"none": "", "requested": "Rescan requested: waiting for the probe",
                 "running": "Rescan running on the server", "done": "Rescan done",
                 "expired": "The last rescan was not picked up by the probe",
                 "no-answer": "The last rescan sent no data back"}


QUEUE_DAYS = 14         # how far back the queue looks for events nobody gave a status
QUEUE_MAX = 200

RE_BACK = re.compile(r"/(check/[A-Za-z0-9._:-]{1,120}|triage/(event|alert)/[0-9]{1,12}|timeline|host)")


def status_filter(request: Request) -> str:
    """?triage=<status> of a list page, '' when absent or unknown."""
    v = request.query_params.get("triage", "")
    return v if v in triage.STATUSES else ""


def alert_bar(conn: sqlite3.Connection, srv, rows: list, days: int) -> dict:
    """Threats page: the status of each listed alert and the counts of the period's alerts."""
    since = threats.since_iso(days)
    ids = [r[0] for r in conn.execute("SELECT id FROM cs_alerts WHERE server_id = ? AND created_at >= ?",
                                      (srv["id"], since))]
    got = triage.states(conn, "alert", [r["id"] for r in rows if r.get("id") is not None])
    return {"states": {k: v["status"] for k, v in got.items()}, "counts": triage.counts(conn, "alert", ids)}


def rescan_ctx(conn: sqlite3.Connection, user, srv) -> dict | None:
    """Host page: the Rescan now button (None for who may not ask)."""
    if not rescan.can(conn, user, srv) or not servers.uses_probe(srv):
        return None
    st = rescan.state(conn, srv["id"])
    label = RESCAN_LABELS.get(st["state"], "")
    if st["state"] == "done":
        label += f" {st['row']['done_at'][:16].replace('T', ' ')} UTC"
    return dict(st, supported=rescan.supported(srv), label=label)


def check_mute(conn: sqlite3.Connection, srv, key: str) -> dict:
    """Check page: the mute card of one host check."""
    target = f"check:{key}"
    return {"target": target, "row": mutes.active(conn, srv["id"]).get(target), "valid": mutes.valid_target(target)}


def _object(conn: sqlite3.Connection, user, srv, kind: str, ref: str):
    row = triage.load(conn, kind, ref, srv["id"])
    if not triage.can_see(conn, user, srv, kind, row):
        raise HTTPException(404, "Not found.")
    return row


def _choices(conn: sqlite3.Connection, srv, user, st: dict) -> list[dict]:
    """The owners the form offers. The current owner comes first even when the user could not pick him (staff
    shown to a client as "Redwood", a member who left), so re-saving the form keeps him instead of clearing him."""
    out = triage.owner_choices(conn, srv, user)
    oid = st["owner_id"]
    if oid is not None and oid not in {p["id"] for p in out}:
        out = [{"id": oid, "username": triage.owner_name(conn, oid, user) or f"#{oid}"}, *out]
    return out


def _item_path(kind: str, ref) -> str:
    return f"/triage/{kind}/{ref}"


def _untouched(conn: sqlite3.Connection, user, srv) -> list[dict]:
    """Events worth a mail (medium and up) of the last QUEUE_DAYS without a triage row and of a kind not muted:
    they are New. Over-fetches and filters by what the user may see before keeping the first QUEUE_MAX."""
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=QUEUE_DAYS)).isoformat(timespec="seconds")
    muted = mutes.muted_kinds(conn, srv["id"])
    out = []
    for row in conn.execute(
            "SELECT e.* FROM events e LEFT JOIN triage t"
            " ON t.object_kind = 'event' AND t.object_ref = CAST(e.id AS TEXT)"
            " WHERE e.server_id = ? AND e.ts >= ? AND e.severity IN ('critical', 'high', 'medium')"
            " AND t.object_ref IS NULL ORDER BY CASE e.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,"
            " e.ts DESC LIMIT ?", (srv["id"], since, QUEUE_MAX * 5)):
        if len(out) >= QUEUE_MAX:
            break
        if row["kind"] not in muted and triage.can_see(conn, user, srv, "event", row):
            out.append({"object_kind": "event", "object_ref": str(row["id"]), "status": "new", "owner_id": None,
                        "owner": "", "updated_at": "", "label": triage.LABELS["new"], "title": row["title"],
                        "when": row["ts"] or "", "severity": row["severity"],
                        "href": _item_path("event", row["id"])})
    return out


def _visible_items(conn: sqlite3.Connection, user, srv, status: str = "", mine: bool = False) -> list[dict]:
    """The server's triaged objects, and the recent events nobody touched, that the user may see; open ones first."""
    sql, args = "SELECT * FROM triage WHERE server_id = ?", [srv["id"]]
    if status:
        sql, args = sql + " AND status = ?", [*args, status]
    if mine:
        sql, args = sql + " AND owner_id = ?", [*args, user["id"]]
    out = []
    for t in conn.execute(sql + " ORDER BY CASE status WHEN 'investigating' THEN 0 WHEN 'new' THEN 1 ELSE 2 END,"
                                " updated_at DESC LIMIT 500", args):
        row = triage.load(conn, t["object_kind"], t["object_ref"], srv["id"])
        if not triage.can_see(conn, user, srv, t["object_kind"], row):
            continue
        d = dict(t, owner=triage.owner_name(conn, t["owner_id"], user), label=triage.LABELS[t["status"]],
                 title=_title(t["object_kind"], row), when=_when(t["object_kind"], row),
                 severity=row["severity"], href=_item_path(t["object_kind"], t["object_ref"]))
        out.append(d)
    if status in ("", "new") and not mine:
        out += _untouched(conn, user, srv)
        out.sort(key=lambda d: {"investigating": 0, "new": 1}.get(d["status"], 2))    # stable: keeps each group's order
    return out


def _title(kind: str, row) -> str:
    return row["title"] if kind == "event" else (row["label"] or row["scenario"] or "CrowdSec alert")


def _when(kind: str, row) -> str:
    return (row["ts"] if kind == "event" else row["created_at"]) or ""


def register(app: FastAPI, h) -> None:
    # ---------------------------------------------------------------- triage
    @app.get("/triage", response_class=HTMLResponse)
    def triage_list(request: Request, mine: int = 0, user=Depends(h.current_user),
                    conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        status = status_filter(request)
        items = _visible_items(conn, user, srv, status, bool(mine))
        every = _visible_items(conn, user, srv)
        counts = {s: sum(1 for i in every if i["status"] == s) for s in triage.STATUSES}
        return h.render(request, "triage_list.html", user, conn=conn, srv=srv, items=items, counts=counts,
                        status=status, mine=bool(mine), labels=triage.LABELS, statuses=triage.STATUSES,
                        can_set=triage.can_set(conn, user, srv))

    @app.post("/triage/bulk")
    def triage_bulk(request: Request, status: str = Form(""), ids: list[str] = Form([]),
                    listed: list[str] = Form([]), every: str = Form("", alias="all"), csrf: str = Form(""),
                    server_id: int | None = Form(None), user=Depends(h.current_user),
                    conn: sqlite3.Connection = Depends(h.db)):
        """One status for many objects; the owner of each stays who it was."""
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        if not triage.can_set(conn, user, srv):
            raise HTTPException(403, "Only the owner and the server's managers set the status.")
        back = RedirectResponse(nav.server_path(srv["slug"], "/triage"), status_code=303)
        if status not in triage.STATUSES:
            h.flash(request, "Unknown status.", "bad")
            return back
        items = listed if every == "1" else ids
        done = skipped = 0
        for item in items[:QUEUE_MAX]:
            kind, _, ref = item.partition(":")
            try:
                row = triage.load(conn, kind, ref, srv["id"])
                owner_id = triage.get(conn, kind, row["id"])["owner_id"] if row else None
                triage.set_state(conn, user, srv, kind, ref, status, owner_id, h.client_ip(request))
                done += 1
            except (PermissionError, triage.TriageError):
                skipped += 1                # not his to see, not on this server, or malformed: the others are set
        msg = f"{done} set to {triage.LABELS[status]}"
        if skipped:
            msg += f"; {skipped} skipped"
        if len(items) > QUEUE_MAX:
            msg += f"; only the first {QUEUE_MAX} were handled"
        h.flash(request, msg + ".", "ok" if done else "bad")
        return back

    @app.get("/triage/{kind}/{ref}", response_class=HTMLResponse)
    def triage_item(request: Request, kind: str, ref: str, user=Depends(h.current_user),
                    conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        row = _object(conn, user, srv, kind, ref)
        ref = str(row["id"])
        st = triage.get(conn, kind, ref)
        can_set = triage.can_set(conn, user, srv)
        mute = None
        if kind == "event":
            target = f"event:{row['kind']}"
            mute = {"target": target, "row": mutes.active(conn, srv["id"]).get(target),
                    "valid": mutes.valid_target(target), "kind": row["kind"]}
        return h.render(request, "triage.html", user, conn=conn, srv=srv, kind=kind, ref=ref, obj=dict(row),
                        title=_title(kind, row), when=_when(kind, row), st=st, labels=triage.LABELS,
                        owner=triage.owner_name(conn, st["owner_id"], user), notes=triage.notes(conn, kind, ref, user),
                        can_set=can_set, can_note=triage.can_note(conn, user, srv, kind, row),
                        choices=_choices(conn, srv, user, st) if can_set else [], mute=mute,
                        statuses=triage.STATUSES, note_max=triage.NOTE_MAX)

    @app.post("/triage/{kind}/{ref}/state")
    def triage_state(request: Request, kind: str, ref: str, status: str = Form(""), owner: str = Form(""),
                     csrf: str = Form(""), server_id: int | None = Form(None), user=Depends(h.current_user),
                     conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        ref = str(_object(conn, user, srv, kind, ref)["id"])
        try:
            owner_id = int(owner) if owner.strip() else None
        except ValueError:
            raise HTTPException(400, "Unknown owner.") from None
        try:
            triage.set_state(conn, user, srv, kind, ref, status, owner_id, h.client_ip(request))
            h.flash(request, "Triage saved.")
        except PermissionError:
            raise HTTPException(403, "Only the owner and the server's managers set the status.") from None
        except triage.TriageError as e:
            h.flash(request, str(e), "bad")
        return RedirectResponse(nav.server_path(srv["slug"], _item_path(kind, ref)), status_code=303)

    @app.post("/triage/{kind}/{ref}/note")
    def triage_note(request: Request, kind: str, ref: str, body: str = Form(""), csrf: str = Form(""),
                    server_id: int | None = Form(None), user=Depends(h.current_user),
                    conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        ref = str(_object(conn, user, srv, kind, ref)["id"])
        try:
            triage.add_note(conn, user, srv, kind, ref, body)
        except PermissionError:
            raise HTTPException(403, "Viewers read the notes; members who work on it write them.") from None
        except triage.TriageError as e:
            h.flash(request, str(e), "bad")
        return RedirectResponse(nav.server_path(srv["slug"], _item_path(kind, ref)) + "#notes", status_code=303)

    # ---------------------------------------------------------------- mutes
    def _mute_back(srv, target: str) -> str:
        kind, _, what = target.partition(":")
        return nav.server_path(srv["slug"], f"/check/{what}" if kind == "check" else "/timeline")

    @app.post("/mute")
    def mute_add(request: Request, target: str = Form(""), reason: str = Form(""), expires: str = Form(""),
                 back: str = Form(""), csrf: str = Form(""), server_id: int | None = Form(None),
                 user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        h.require(conn, user, srv, "host_act")
        to = nav.server_path(srv["slug"], back) if RE_BACK.fullmatch(back) else None
        try:
            mutes.mute(conn, srv["id"], target, reason, expires, user["username"])
            audit(conn, user["username"], h.client_ip(request), "muted", f"{target} until {expires or '+90 days'}: "
                  f"{reason[:200]}", server_id=srv["id"])
            conn.commit()
            h.flash(request, f"{mutes.label(target)} muted: it stays listed, but leaves the counts, Today and the mails.")
        except mutes.AcceptError as e:
            h.flash(request, str(e), "bad")
        return RedirectResponse(to or _mute_back(srv, target), status_code=303)

    @app.post("/mute/{mid}/revoke")
    def mute_revoke(request: Request, mid: int, back: str = Form(""), csrf: str = Form(""),
                    server_id: int | None = Form(None), user=Depends(h.current_user),
                    conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        h.require(conn, user, srv, "host_act")
        row = mutes.get(conn, mid)
        if row is None or row["server_id"] != srv["id"]:
            raise HTTPException(404, "Unknown mute on this server.")
        if mutes.revoke(conn, srv["id"], mid, user["username"]):
            audit(conn, user["username"], h.client_ip(request), "unmuted", row["target"], server_id=srv["id"])
            conn.commit()
            h.flash(request, f"{mutes.label(row['target'])} is counted and mailed again.")
        return RedirectResponse("/muted" if back == "/muted" else _mute_back(srv, row["target"]), status_code=303)

    @app.get("/muted", response_class=HTMLResponse)
    def muted_page(request: Request, user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        """Accepted & muted across the servers the user sees the host of (mutes are host-level)."""
        visible = [s for s in servers.visible(conn, user) if useraccess.can(conn, user, s, "host_view")]
        rows = mutes.listing(conn, [s["id"] for s in visible])
        acts = {s["id"]: useraccess.can(conn, user, s, "host_act") for s in visible}
        for r in rows:
            r["can_revoke"] = acts.get(r["server_id"], False)
            r["revoke_url"] = nav.server_path(r["slug"], f"/mute/{r['id']}/revoke")
            kind, _, what = r["target"].partition(":")
            r["href"] = nav.server_path(r["slug"], f"/check/{what}" if kind == "check" else "/timeline?type=event")
            if not auth.is_staff(user):          # a client sees a staff creator as Redwood (like triage owners)
                u = conn.execute("SELECT * FROM users WHERE username = ?", (r["created_by"],)).fetchone()
                if u is None or (auth.is_staff(u) and u["id"] != user["id"]):
                    r["created_by"] = triage.STAFF_NAME
        return h.render(request, "muted.html", user, conn=conn, rows=rows, soon_days=mutes.SOON_DAYS)

    # ---------------------------------------------------------------- rescan now
    @app.post("/rescan")
    def rescan_now(request: Request, csrf: str = Form(""), server_id: int | None = Form(None),
                   user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        try:
            rescan.request(conn, user, srv, h.client_ip(request))
            h.flash(request, "Rescan asked: the probe picks it up at its next poll (usually within a minute) and "
                             "uploads a fresh inventory.")
        except PermissionError:
            raise HTTPException(403, "Only the owner and the server's managers may ask for a rescan.") from None
        except rescan.RescanError as e:
            h.flash(request, str(e), "bad")
        return RedirectResponse(nav.server_path(srv["slug"], "/host"), status_code=303)

    # ---------------------------------------------------------------- fixed in 90 days
    @app.get("/fixed", response_class=HTMLResponse)
    def fixed_page(request: Request, user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db),
                   srv=Depends(h.current_server)):
        v = fixed.view(conn, srv, useraccess.view_scope(conn, user, srv))
        week = request.query_params.get("week") or ""
        if week not in {w for w, _ in v["weeks"]}:
            week = ""
        rows = v["rows"]
        if week:                                    # one bar of the chart: the vulnerabilities closed that week
            end = (dt.date.fromisoformat(week) + dt.timedelta(days=7)).isoformat()
            rows = [r for r in rows if week <= (r["resolved_at"] or "")[:10] < end]
        try:
            page = int(request.query_params.get("page") or 1)
        except ValueError:
            page = 1
        from ..web import paging                    # the pager macro's numbers
        pg = paging(page, 50, len(rows))
        return h.render(request, "fixed.html", user, conn=conn, srv=srv, fx=v, pg=pg, week=week,
                        rows=rows[pg["offset"]:pg["offset"] + pg["per"]])
