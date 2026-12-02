"""logs-part5 Task 11: the server's "Logs" section, the daily budget, the status item and the digest notes."""
from __future__ import annotations

import datetime as dt
import json

from sentinel import access, mailer, remotelogs, servers, status
from sentinel.db import kv_set
from tests.roles_fixture import as_user, roles_app
from tests.test_sentinel import csrf

DAY = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")


def role_on_meridian(c, who, role):
    uid = c.execute("SELECT id FROM users WHERE username = ?", (who,)).fetchone()[0]
    access.set_member(c, uid, 2, role, "test")
    c.commit()


def intake(c, mb, day=DAY, sid=2):
    c.execute("INSERT INTO log_intake(server_id, source_id, type, day, lines, bytes_gz, last_at, last_file)"
              " VALUES(?, 'web', 'nginx', ?, 10, ?, ?, '/var/log/nginx/access.log')",
              (sid, day, int(mb * (1 << 20)), f"{day}T10:00:00+00:00"))
    c.commit()


def test_logs_section_owner_and_manager_only(tmp_path):
    app, s, c = roles_app(tmp_path)
    intake(c, 1)
    role_on_meridian(c, "mm", "manager")
    role_on_meridian(c, "dd", "developer")
    role_on_meridian(c, "vv", "viewer")
    for who in ("own", "mm"):
        page = as_user(app, who).get("/s/meridian/settings/collect").text
        assert 'id="logs"' in page and "/var/log/nginx/access.log" in page, who
    for who in ("dd", "vv"):
        r = as_user(app, who).get("/s/meridian/settings/collect")
        assert r.status_code == 404 or "/var/log/nginx/access.log" not in r.text, who


def test_logs_section_shows_gaps_escaped(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("INSERT INTO log_gaps(server_id, source_id, at, reason, bytes) VALUES(2, 'web', ?, 'truncated', 5)",
              (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),))
    c.execute("UPDATE servers SET probe_info = ? WHERE id = 2",
              (json.dumps({"logs": {"sources": 1, "error": "<b>boom</b>"}}),))
    c.commit()
    page = as_user(app, "own").get("/s/meridian/settings/collect").text
    assert "Gaps in the last 7 days (1)" in page and "truncated" in page
    assert "<b>boom</b>" not in page


def test_log_daily_mb_owner_only_and_bounded(tmp_path):
    app, s, c = roles_app(tmp_path)
    role_on_meridian(c, "mm", "manager")
    tc = as_user(app, "mm")
    r = tc.post("/admin/servers/2/logs", data={"csrf": csrf(tc.get("/me", follow_redirects=True).text),
                                               "daily_mb": "300"}, follow_redirects=False)
    assert r.status_code == 403
    tc = as_user(app, "own")
    tok = csrf(tc.get("/me", follow_redirects=True).text)
    assert tc.post("/admin/servers/2/logs", data={"daily_mb": "300"}, follow_redirects=False).status_code == 400
    for bad in ("5", "1001", "x"):
        r = tc.post("/admin/servers/2/logs", data={"csrf": tok, "daily_mb": bad}, follow_redirects=False)
        assert r.status_code == 303
    assert servers.get(c, 2)["log_daily_mb"] == 100
    r = tc.post("/admin/servers/2/logs", data={"csrf": tok, "daily_mb": "300"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/s/meridian/settings/collect"
    assert servers.get(c, 2)["log_daily_mb"] == 300
    got = c.execute("SELECT username, detail FROM audit WHERE action = 'logs budget changed'").fetchall()
    assert [tuple(g) for g in got] == [("own", "meridian: 100 -> 300 MB a day")]


def test_logs_section_over_budget_warning(tmp_path):
    app, s, c = roles_app(tmp_path)
    intake(c, 150)
    page = as_user(app, "own").get("/s/meridian/settings/collect").text
    assert "over the budget of 100 MB" in page
    assert c.execute("SELECT COUNT(*) FROM log_gaps").fetchone()[0] == 0


def test_status_page_remote_logs_item(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("UPDATE servers SET logs_received_at = ? WHERE id = 2",
              (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),))
    kv_set(c, "remote_logs_trimmed", json.dumps({"meridian": 12}))
    kv_set(c, "remote_logs_error", "2026-11-26T00:00:00+00:00 disk full")
    c.commit()
    d = tmp_path / "data"
    (d / "remote-logs" / "meridian").mkdir(parents=True)
    it = status.remote_logs(c, d, dt.datetime.now(dt.timezone.utc))
    assert it["label"] == "Remote logs received" and "meridian 12 d" in it["note"] and "disk full" in it["note"]


def test_digest_mentions_trimmed_logs(tmp_path):
    app, s, c = roles_app(tmp_path)
    kv_set(c, "remote_logs_trimmed", json.dumps({"meridian": 12}))
    c.commit()
    notes = remotelogs.digest_notes(c, servers.get(c, 2), "2026-01-01")
    assert notes == ["Logs of MERIDIAN are kept only 12 days: the disk cap of all servers' logs was reached."] or \
        "kept only 12 days" in notes[0]


def test_digest_mentions_over_budget(tmp_path):
    app, s, c = roles_app(tmp_path)
    intake(c, 140, day="2026-12-01")
    intake(c, 20, day="2026-12-02")
    notes = remotelogs.digest_notes(c, servers.get(c, 2), "2026-11-30T00:00:00+00:00")
    assert len(notes) == 1 and "140 MB on 2026-12-01, budget 100 MB" in notes[0]
    assert remotelogs.digest_notes(c, servers.get(c, 2), "2026-12-02T00:00:00+00:00") == []
    assert hasattr(mailer, "build_digest")
