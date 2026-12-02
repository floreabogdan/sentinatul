import datetime as dt

from sentinel import links, nav, servers, teams
from tests.teams_fixture import NOW, URL, URL2, Post, event, hook, run, teams_db


def log_rows(c):
    return [tuple(r) for r in c.execute(
        "SELECT hook_id, kind, ref_id, status FROM teams_log ORDER BY hook_id, kind, ref_id")]


def test_no_link_no_work(tmp_path):
    s, c = teams_db(tmp_path)
    event(c)
    out, post, clock = run(c, s)
    assert out == {"sent": 0, "failed": 0, "skipped": 0} and post.calls == [] and log_rows(c) == []


def test_event_card_goes_to_a_whole_server_link(tmp_path):
    s, c = teams_db(tmp_path)
    hid = hook(c, routes=[(1, "")])
    eid = event(c, title="Disk almost full", severity="critical", scope="alpha", detail="d" * 400)
    out, post, clock = run(c, s)
    assert out == {"sent": 1, "failed": 0, "skipped": 0}
    (url, card), = post.calls
    assert url == URL and card["body"][0]["text"] == "Disk almost full" and card["body"][0]["color"] == "Attention"
    assert card["body"][1]["facts"] == [
        {"title": "Severity", "value": "Critical"}, {"title": "Server", "value": servers.label(servers.get(c, 1))},
        {"title": "Project", "value": "alpha"}, {"title": "Time", "value": "2026-11-30 11:55 UTC"}]
    assert card["body"][2]["text"] == "d" * 300
    assert card["actions"][0] == {"type": "Action.OpenUrl", "title": "Open in Sentinel",
                                  "url": s.base_url + links.event("redwood-staging", eid)}
    assert log_rows(c) == [(hid, "event", eid, 202)]
    assert c.execute("SELECT notified_at FROM events WHERE id = ?", (eid,)).fetchone()[0] is None


def test_second_round_sends_nothing(tmp_path):
    s, c = teams_db(tmp_path)
    hook(c, all_servers=1)
    event(c)
    assert len(run(c, s)[1].calls) == 1
    out, post, clock = run(c, s)
    assert post.calls == [] and out == {"sent": 0, "failed": 0, "skipped": 0}


def test_project_link_never_gets_a_server_event(tmp_path):
    s, c = teams_db(tmp_path)
    hook(c, name="whole", url=URL, routes=[(1, "")])
    hook(c, name="proj", url=URL2, routes=[(1, "alpha")])
    event(c, title="host thing", scope="server")
    event(c, title="host null", scope=None)
    event(c, title="beta thing", scope="beta")
    event(c, title="alpha thing", scope="alpha")
    event(c, title="mixed", scope="alpha,server")
    event(c, title="staff only", scope="alpha", kind="agent_scan")
    event(c, title="other server", scope="alpha", server_id=2)
    out, post, clock = run(c, s)
    assert post.titles(URL2) == ["alpha thing"]
    assert post.titles(URL) == ["host thing", "host null", "beta thing", "alpha thing", "mixed", "staff only"]
    staff = [card for u, card in post.calls if card["body"][0]["text"] == "staff only"][0]
    assert "Project" not in [f["title"] for f in staff["body"][1]["facts"]]


def test_severity_and_age(tmp_path):
    s, c = teams_db(tmp_path)
    hook(c, name="high", url=URL, all_servers=1)
    hook(c, name="medium", url=URL2, min_severity="medium", all_servers=1)
    for title, sev in (("crit", "critical"), ("high", "high"), ("med", "medium"), ("low", "low"), ("info", "info")):
        event(c, title=title, severity=sev)
    event(c, title="old", severity="critical", minutes_ago=24 * 60 + 1)
    event(c, title="edge", severity="critical", minutes_ago=24 * 60 - 1)
    out, post, clock = run(c, s)
    assert post.titles(URL) == ["crit", "edge", "high"]              # most severe first, then oldest first
    assert post.titles(URL2) == ["crit", "edge", "high", "med"]


def test_what_the_mail_holds_is_never_sent(tmp_path):
    s, c = teams_db(tmp_path)
    hid = hook(c, all_servers=1)
    c.execute("INSERT INTO mutes(server_id, target, reason, expires, created_by, created_at)"
              " VALUES(1, 'event:noisy', 'known noise', '2099-01-01', 'own', 't')")
    start, end = NOW - dt.timedelta(minutes=30), NOW + dt.timedelta(hours=2)
    c.execute("INSERT INTO maintenance(server_id, reason, starts_at, ends_at, created_by)"
              " VALUES(2, 'kernel update', ?, ?, 'own')",
              (start.isoformat(timespec="seconds"), end.isoformat(timespec="seconds")))
    c.commit()
    muted = event(c, title="muted", kind="noisy")
    held = event(c, title="held", severity="high", server_id=2, scope="gamma")
    passes = event(c, title="critical in maintenance", severity="critical", server_id=2, scope="gamma")
    gone = event(c, title="server deleted", server_id=99)
    out, post, clock = run(c, s)
    assert post.titles() == ["critical in maintenance"]
    assert log_rows(c) == [(hid, "event", muted, 0), (hid, "event", held, 0), (hid, "event", passes, 202),
                           (hid, "event", gone, 0)]
    c.execute("DELETE FROM mutes")
    c.execute("DELETE FROM maintenance")
    c.commit()
    assert run(c, s)[1].calls == []                    # the mute and the window ended: still never sent


def test_archived_server_sends_nothing(tmp_path):
    s, c = teams_db(tmp_path)
    hid = hook(c, all_servers=1)
    c.execute("UPDATE servers SET archived_at = '2026-11-01T00:00:00+00:00' WHERE id = 2")
    c.commit()
    eid = event(c, title="from the archive", server_id=2, scope="gamma")
    out, post, clock = run(c, s)
    assert post.calls == [] and log_rows(c) == [(hid, "event", eid, 0)]


def test_pause_between_posts(tmp_path):
    s, c = teams_db(tmp_path)
    hook(c, name="a", url=URL, all_servers=1)
    hook(c, name="b", url=URL2, all_servers=1)
    for i in range(3):
        event(c, title=f"e{i}")
    out, post, clock = run(c, s)
    assert len(post.calls) == 6 and clock.sleeps == [0.3] * 5       # no pause before the first post


def test_more_card_after_ten(tmp_path):
    s, c = teams_db(tmp_path)
    hid = hook(c, all_servers=1)
    ids = [event(c, title=f"e{i:02d}") for i in range(13)]
    event(c, title="crit", severity="critical")
    out, post, clock = run(c, s)
    assert out == {"sent": 11, "failed": 0, "skipped": 4}
    label = servers.label(servers.get(c, 1))
    assert post.titles() == ["crit"] + [f"e{i:02d}" for i in range(9)] + [f"4 more alerts on {label}"]
    more = post.calls[-1][1]
    assert more["actions"][0]["url"] == s.base_url + nav.server_path("redwood-staging", "/triage")
    assert more["body"][1]["text"] == teams.MORE_NOTE
    assert clock.sleeps == [0.3] * 10
    rows = log_rows(c)
    assert (hid, "more", ids[12], 202) in rows
    assert [r for r in rows if r[3] == 0] == [(hid, "event", i, 0) for i in ids[9:]]
    assert len([r for r in rows if r[1] == "event" and r[3] == 202]) == 10
    assert run(c, s)[1].calls == []


def test_more_card_wording(tmp_path):
    s, c = teams_db(tmp_path)
    hook(c, all_servers=1)
    for i in range(11):
        event(c, title=f"a{i:02d}")
    out, post, clock = run(c, s)
    assert post.titles()[-1] == f"1 more alert on {servers.label(servers.get(c, 1))}"
    for i in range(10):
        event(c, title=f"b{i:02d}", severity="critical")
    event(c, title="c", server_id=1)
    event(c, title="d", server_id=2, scope="gamma")
    out, post, clock = run(c, s)
    assert post.titles()[-1] == "2 more alerts on 2 servers"
    assert post.calls[-1][1]["actions"][0]["url"] == s.base_url + "/urgent"


def test_429_stops_the_round_for_that_link(tmp_path):
    s, c = teams_db(tmp_path)
    slow = hook(c, name="slow", url=URL, all_servers=1)
    fine = hook(c, name="fine", url=URL2, all_servers=1)
    ids = [event(c, title=f"e{i}") for i in range(3)]
    out, post, clock = run(c, s, post=Post(answers=[(202, ""), (429, "Too many requests")]))
    assert post.titles(URL) == ["e0", "e1"]            # the third card of that link is not tried
    assert post.titles(URL2) == ["e0", "e1", "e2"]     # the other link goes on
    assert out == {"sent": 4, "failed": 1, "skipped": 0}
    assert log_rows(c) == [(slow, "event", ids[0], 202)] + [(fine, "event", i, 202) for i in ids]
    out, post, clock = run(c, s)
    assert post.titles(URL) == ["e1", "e2"] and post.titles(URL2) == []      # retried at the next round


def test_no_answer_stops_the_round_too(tmp_path):
    s, c = teams_db(tmp_path)
    hook(c, all_servers=1)
    for i in range(3):
        event(c, title=f"e{i}")
    out, post, clock = run(c, s, post=Post(answers=[(0, "ReadTimeout")]))
    assert post.titles() == ["e0"] and out == {"sent": 0, "failed": 1, "skipped": 0} and log_rows(c) == []


def test_another_error_does_not_stop_the_round(tmp_path):
    s, c = teams_db(tmp_path)
    hid = hook(c, all_servers=1)
    ids = [event(c, title=f"e{i}") for i in range(3)]
    out, post, clock = run(c, s, post=Post(answers=[(500, "boom")]))
    assert post.titles() == ["e0", "e1", "e2"] and out == {"sent": 2, "failed": 1, "skipped": 0}
    assert log_rows(c) == [(hid, "event", ids[1], 202), (hid, "event", ids[2], 202)]


def test_429_on_the_more_card_skips_nothing(tmp_path):
    s, c = teams_db(tmp_path)
    hook(c, all_servers=1)
    for i in range(12):
        event(c, title=f"e{i:02d}")
    out, post, clock = run(c, s, post=Post(answers=[(202, "")] * 10 + [(429, "")]))
    assert out == {"sent": 10, "failed": 1, "skipped": 0}
    assert [r for r in log_rows(c) if r[1] == "more" or r[3] == 0] == []
    assert run(c, s)[1].titles() == ["e10", "e11"]


def test_success_and_failure_are_stored_on_the_link(tmp_path):
    s, c = teams_db(tmp_path)
    hid = hook(c, all_servers=1)
    event(c, title="e0")
    run(c, s, post=Post(default=(500, "Internal error")))
    row = teams.get(c, hid)
    assert (row["fails"], row["last_error"], row["last_ok_at"]) == (1, "HTTP 500: Internal error", None)
    run(c, s, post=Post(default=(0, "ConnectError")))
    row = teams.get(c, hid)
    assert (row["fails"], row["last_error"]) == (2, "No answer: ConnectError")
    run(c, s, post=Post(default=(429, "")))
    assert teams.get(c, hid)["last_error"] == "HTTP 429"


def test_failed_card_is_retried(tmp_path):
    s, c = teams_db(tmp_path)
    hid = hook(c, all_servers=1)
    event(c, title="e0")
    run(c, s, post=Post(default=(500, "boom")))
    out, post, clock = run(c, s)
    assert post.titles() == ["e0"]
    row = teams.get(c, hid)
    assert (row["fails"], row["last_error"], row["last_ok_at"]) == (0, "", "2026-11-30T12:00:00+00:00")


def test_last_error_never_holds_the_link(tmp_path):
    s, c = teams_db(tmp_path)
    hid = hook(c, all_servers=1)
    event(c)
    run(c, s, post=Post(default=(400, f"bad request to {URL} " + "y" * 300)))
    err = teams.get(c, hid)["last_error"]
    assert err.startswith("HTTP 400: bad request to [link] yyy") and len(err) == 130
    assert URL not in err and "S3cr3tSigValue9" not in err and "abc123" not in err


def test_owner_mail_once_at_five_fails(tmp_path, monkeypatch):
    s, c = teams_db(tmp_path)
    hid = hook(c, name="ops", all_servers=1)
    event(c)
    sent = []
    monkeypatch.setattr(teams.mailer, "send_owner_alert",
                        lambda settings, subject, body, link: sent.append((subject, body, link)))
    for n in range(1, 8):
        run(c, s, post=Post(default=(500, "boom")))
        assert teams.get(c, hid)["fails"] == n
        assert len(sent) == (0 if n < 5 else 1)
    subject, body, link = sent[0]
    assert subject == "[Sentinel] A Teams link stopped working"
    assert 'The Teams link "ops" failed 5 times in a row.' in body and URL not in body and "logic.azure" not in body
    assert link == s.base_url + "/admin/teams"
    assert c.execute("SELECT COUNT(*) FROM mail_log WHERE kind = 'owner' AND subject = ?",
                     (subject,)).fetchone()[0] == 1


def test_owner_mail_failure_does_not_stop_the_round(tmp_path, monkeypatch):
    s, c = teams_db(tmp_path)
    hid = hook(c, all_servers=1)
    event(c)
    c.execute("UPDATE teams_hooks SET fails = 4")
    c.commit()

    def boom(*a, **kw):
        raise RuntimeError("SMTP_HOST, SMTP_FROM and a recipient (SENTINEL_MAIL_TO) must be set")
    monkeypatch.setattr(teams.mailer, "send_owner_alert", boom)
    out, post, clock = run(c, s, post=Post(default=(500, "boom")))
    assert out["failed"] == 1 and teams.get(c, hid)["fails"] == 5


def test_record_without_counting(tmp_path):
    s, c = teams_db(tmp_path)
    hid = hook(c)
    assert teams.record(c, hid, 500, "x", count=False) == 0
    assert teams.get(c, hid)["last_error"] == "HTTP 500: x"
    assert teams.record(c, hid, 500, "x") == 1
    assert teams.record(c, hid, 202, "") == 0
    row = teams.get(c, hid)
    assert row["last_error"] == "" and row["last_ok_at"]
    assert teams.record(c, 999, 500, "x") == 0


def action(c, aid="a1", server_id=1, status="proposed", summary="Restart container alpha-php", reason="it hangs"):
    c.execute("INSERT INTO actions(id, kind, params, summary, reason, proposed_by, proposed_at, server_id, status)"
              " VALUES(?, 'restart_container', '{}', ?, ?, 'mm', ?, ?, ?)",
              (aid, summary, reason, (NOW - dt.timedelta(minutes=10)).isoformat(timespec="seconds"), server_id,
               status))
    c.commit()


def test_approval_card(tmp_path):
    s, c = teams_db(tmp_path)
    yes = hook(c, name="yes", url=URL, approvals=1, routes=[(1, "")])
    hook(c, name="no", url=URL2, approvals=0, all_servers=1)
    aid = "20261130115000-ab12cd34"
    action(c, aid)
    action(c, "done1", status="done")
    action(c, "other", server_id=2)
    out, post, clock = run(c, s)
    (url, card), = post.calls
    assert url == URL and card["body"][0]["text"] == "Approval needed: Restart container alpha-php"
    assert card["body"][0]["color"] == "Warning"
    assert card["body"][1]["facts"] == [
        {"title": "Server", "value": servers.label(servers.get(c, 1))}, {"title": "Proposed by", "value": "mm"},
        {"title": "Time", "value": "2026-11-30 11:50 UTC"}]
    assert card["body"][2]["text"] == "it hangs"
    assert card["actions"][0]["url"] == s.base_url + links.action("redwood-staging", aid)
    assert log_rows(c) == [(yes, "action", teams.action_ref(aid), 202)]
    assert run(c, s)[1].calls == []


def test_action_ref_is_stable_and_fits_sqlite():
    assert teams.action_ref("a1") == teams.action_ref("a1") == 1105069757678175030
    assert teams.action_ref("a1") != teams.action_ref("a2")
    assert 0 <= teams.action_ref("20261130115000-ab12cd34") < 2 ** 60


def test_project_link_gets_no_approval_card(tmp_path):
    s, c = teams_db(tmp_path)
    hook(c, name="proj", approvals=1, routes=[(1, "alpha")])
    action(c)
    assert run(c, s)[1].calls == []


def test_events_first_then_actions_within_ten(tmp_path):
    s, c = teams_db(tmp_path)
    hook(c, approvals=1, all_servers=1)
    for i in range(8):
        event(c, title=f"e{i}")
    for i in range(4):
        action(c, f"a{i}", summary=f"act {i}")
    out, post, clock = run(c, s)
    assert post.titles() == [f"e{i}" for i in range(8)] + ["Approval needed: act 0", "Approval needed: act 1"]
    assert run(c, s)[1].titles() == ["Approval needed: act 2", "Approval needed: act 3"]


def test_no_approval_card_after_a_429(tmp_path):
    s, c = teams_db(tmp_path)
    hook(c, approvals=1, all_servers=1)
    event(c, title="e0")
    action(c)
    out, post, clock = run(c, s, post=Post(answers=[(429, "")]))
    assert post.titles() == ["e0"]


def test_archived_server_gets_no_approval_card(tmp_path):
    s, c = teams_db(tmp_path)
    hook(c, approvals=1, all_servers=1)
    c.execute("UPDATE servers SET archived_at = '2026-11-01T00:00:00+00:00' WHERE id = 2")
    c.commit()
    action(c, server_id=2)
    assert run(c, s)[1].calls == [] and log_rows(c) == []
