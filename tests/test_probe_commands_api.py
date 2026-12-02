"""probe-install-keys B3: the probe API carries pause/decommission (X-Probe-Command) and takes the probe's
decommission report. A 1.2 probe (no `commands` in its status) sees exactly what it saw before."""
from __future__ import annotations

import json

import pytest

from sentinel import mailer, servers
from sentinel.db import connect, now
from tests.test_probe_updates import add_release, offered

NEW_STATUS = {"version": "1.3.0", "actions": ["ban_ip"], "release_seq": 7, "updates": "manual",
              "state": "running", "commands": ["pause", "decommission", "set-token"]}
OLD_STATUS = {"version": "1.2.0", "actions": ["ban_ip"], "release_seq": 7, "updates": "manual"}


@pytest.fixture
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from sentinel.config import Settings
    from sentinel.web import create_app
    s = Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)
    c = connect(s.db_path)
    sid, token = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501, actions=["ban_ip"])
    add_release(c, 7)
    add_release(c, 8)
    c.close()
    mails = []
    monkeypatch.setattr(mailer, "lifecycle_mail", lambda conn, st, server, event, by, report=None:
                        mails.append((server["slug"], event, by, report)) or "subject")
    return TestClient(create_app(s)), s, sid, token, mails


def db(s):
    return connect(s.db_path)


def poll(tc, token, status):
    return tc.get("/api/probe/v1/actions", headers={"Authorization": f"Bearer {token}",
                                                    "X-Probe-Status": json.dumps(status, separators=(",", ":"))})


def queue_action(s, sid):
    c = db(s)
    c.execute("INSERT INTO actions(id, kind, params, summary, proposed_by, proposed_at, status, decided_by,"
              " decided_at, server_id) VALUES('a1', 'ban_ip', '{\"ip\": \"45.148.10.7\", \"hours\": 24}', 'ban',"
              " 'alix', ?, 'queued', 'alix', ?, ?)", (now(), now(), sid))
    c.commit()
    c.close()


def command(s, sid, cmd, by="alix"):
    c = db(s)
    servers.request_command(c, sid, cmd, by, None)
    c.close()


def test_poll_sends_pause_header_only_if_supported(api):
    tc, s, sid, token, _ = api
    command(s, sid, "pause")
    r = poll(tc, token, NEW_STATUS)
    assert r.status_code == 200 and r.headers["x-probe-command"] == "pause"
    assert "x-probe-command-by" not in r.headers
    r = poll(tc, token, {**NEW_STATUS, "commands": ["set-token"]})       # knows no pause
    assert "x-probe-command" not in r.headers


def test_poll_decommission_names_who(api):
    tc, s, sid, token, _ = api
    command(s, sid, "decommission", by="alix")
    r = poll(tc, token, NEW_STATUS)
    assert r.headers["x-probe-command"] == "decommission" and r.headers["x-probe-command-by"] == "alix"


def test_poll_old_probe_gets_no_header(api):
    tc, s, sid, token, _ = api
    command(s, sid, "pause")
    r = poll(tc, token, OLD_STATUS)
    assert "x-probe-command" not in r.headers and r.json() == {"items": []}
    r = tc.get("/api/probe/v1/actions", headers={"Authorization": f"Bearer {token}"})     # no status at all
    assert "x-probe-command" not in r.headers


@pytest.mark.parametrize("raw", [None, "{not json", "x" * 5000])
def test_poll_command_from_stored_status_without_header(api, raw):
    """review M-1: a 1.3 probe whose poll lacks a usable X-Probe-Status still gets the command (from the status
    it sent before); one that never said it knows commands still gets none."""
    tc, s, sid, token, _ = api
    command(s, sid, "decommission")
    headers = {"Authorization": f"Bearer {token}"}
    if raw is not None:
        headers["X-Probe-Status"] = raw
    assert "x-probe-command" not in tc.get("/api/probe/v1/actions", headers=headers).headers
    poll(tc, token, NEW_STATUS)
    r = tc.get("/api/probe/v1/actions", headers=headers)
    assert r.headers["x-probe-command"] == "decommission" and r.json() == {"items": []}
    poll(tc, token, OLD_STATUS)                                       # downgraded to 1.2: none again
    assert "x-probe-command" not in tc.get("/api/probe/v1/actions", headers=headers).headers


def test_poll_no_items_while_command(api):
    tc, s, sid, token, _ = api
    queue_action(s, sid)
    command(s, sid, "pause")
    assert poll(tc, token, NEW_STATUS).json() == {"items": []}
    c = db(s)
    row = c.execute("SELECT status, delivered_at FROM actions WHERE id = 'a1'").fetchone()
    assert (row["status"], row["delivered_at"]) == ("queued", None)     # not failed, not handed out
    servers.clear_command(c, sid, "alix", None)
    c.close()
    items = poll(tc, token, {**NEW_STATUS, "state": "paused"}).json()["items"]
    assert [i["id"] for i in items] == ["a1"]


def test_poll_no_release_offer_while_command(api):
    tc, s, sid, token, _ = api
    c = db(s)
    c.execute("INSERT INTO probe_update_requests(server_id, seq, requested_by, requested_at) VALUES(?, 8, 'alix', ?)",
              (sid, now()))
    c.commit()
    c.close()
    assert "x-probe-release" in poll(tc, token, NEW_STATUS).headers
    command(s, sid, "pause")
    assert "x-probe-release" not in poll(tc, token, NEW_STATUS).headers


def test_poll_body_is_exactly_items(api):
    tc, s, sid, token, _ = api
    for status in (NEW_STATUS, OLD_STATUS):
        assert set(poll(tc, token, status).json()) == {"items"}
    command(s, sid, "decommission")
    assert poll(tc, token, NEW_STATUS).json() == {"items": []}


def test_upload_refused_while_decommissioning_409(api):
    tc, s, sid, token, _ = api
    command(s, sid, "decommission")
    r = tc.post("/api/probe/v1/upload", content=b"x" * 10, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 409 and r.json() == {"error": "decommissioning"}


def test_upload_accepted_while_pause_pending(api):
    """review M-7: a pause does not 409 uploads (the probe that has not polled yet would log errors for up to
    an hour); the bundle goes through the normal checks (here: not a bundle -> 400, not 409)."""
    tc, s, sid, token, _ = api
    command(s, sid, "pause")
    r = tc.post("/api/probe/v1/upload", content=b"x" * 10, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code not in (409, 401) and "paused" not in r.text


def report(tc, token, body):
    data = body if isinstance(body, (bytes, str)) else json.dumps(body)
    return tc.post("/api/probe/v1/decommissioned", content=data,
                   headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})


def test_decommissioned_report_archives(api):
    tc, s, sid, token, mails = api
    command(s, sid, "decommission")
    r = report(tc, token, {"ban_removed": False, "detail": "nginx reload failed", "timers": "pending"})
    assert r.status_code == 200 and r.json() == {"ok": True}
    c = db(s)
    srv = servers.get(c, sid)
    c.close()
    assert srv["archived_at"] and srv["archived_by"] == "probe" and srv["token_hash"] is None
    assert json.loads(srv["decommission_report"]) == {"ban_removed": False, "detail": "nginx reload failed",
                                                      "timers": "pending"}
    assert mails == [("meridian", "archived", "probe", {"ban_removed": False, "detail": "nginx reload failed",
                                                    "timers": "pending"})]


def test_decommissioned_report_after_owner_archived_mails_once(api, monkeypatch):
    """review M-6: the owner archived (by hand) while the probe's report was on its way: the report finds
    nothing to archive, so no second audit and no second mail."""
    tc, s, sid, token, mails = api
    command(s, sid, "decommission")
    real = servers.get

    def stale(conn, server_id):           # the report read the row before the owner's archive landed
        row = real(conn, server_id)
        if row is not None and row["archived_at"] and not getattr(stale, "done", False):
            stale.done = True
            return {**dict(row), "archived_at": None, "probe_command": "decommission"}
        return row
    c = db(s)
    servers.archive(c, sid, "alix", None)
    c.close()
    monkeypatch.setattr(servers, "get", stale)
    monkeypatch.setattr(servers, "by_token", lambda conn, tok: real(conn, sid))
    r = report(tc, token, {"ban_removed": True, "detail": "", "timers": "pending"})
    assert r.status_code == 409 and mails == []
    c = db(s)
    assert [x[0] for x in c.execute("SELECT username FROM audit WHERE action = 'server archived'")] == ["alix"]
    c.close()


def test_decommissioned_without_request_409(api):
    tc, s, sid, token, mails = api
    r = report(tc, token, {"ban_removed": True, "detail": "", "timers": "pending"})
    assert r.status_code == 409
    command(s, sid, "pause")
    assert report(tc, token, {"ban_removed": True, "detail": "", "timers": "pending"}).status_code == 409
    c = db(s)
    assert servers.get(c, sid)["archived_at"] is None
    c.close()
    assert mails == []


@pytest.mark.parametrize("body", [
    b"not json", {"ban_removed": "yes", "detail": "", "timers": ""}, {"ban_removed": True, "detail": 5, "timers": ""},
    {"ban_removed": True, "detail": "x" * 501, "timers": ""}, {"ban_removed": True, "detail": "", "timers": "t" * 41},
    [1, 2],
])
def test_decommissioned_bad_body_400(api, body):
    tc, s, sid, token, _ = api
    command(s, sid, "decommission")
    assert report(tc, token, body).status_code == 400


def test_decommissioned_body_too_big_413(api):
    tc, s, sid, token, _ = api
    command(s, sid, "decommission")
    r = report(tc, token, json.dumps({"ban_removed": True, "detail": "", "timers": "", "pad": "x" * 3000}))
    assert r.status_code == 413
    c = db(s)
    assert servers.get(c, sid)["archived_at"] is None
    c.close()


def test_token_refused_after_archive_401(api):
    tc, s, sid, token, _ = api
    command(s, sid, "decommission")
    assert report(tc, token, {"ban_removed": True, "detail": "", "timers": "pending"}).status_code == 200
    assert poll(tc, token, NEW_STATUS).status_code == 401
    assert report(tc, token, {"ban_removed": True, "detail": "", "timers": "pending"}).status_code == 401
    assert tc.get("/api/probe/v1/hello", headers={"Authorization": f"Bearer {token}"}).status_code == 401
