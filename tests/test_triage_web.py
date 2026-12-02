"""Triage, mutes, Rescan now and Fixed pages: who may see and change what (the logic is in test_triage,
test_mutes, test_rescan, test_fixed; here only the route rights and client visibility)."""
import re

import pytest

from sentinel import access, mutes, triage
from sentinel.hostaudit import add_event
from tests.roles_fixture import as_user, make_client, roles_app, user
from tests.test_sentinel import csrf

S1 = "/s/redwood-staging"


def post(tc, path, **data):
    data["csrf"] = csrf(tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def _event(c, scope="server", server_id=1):
    add_event(c, "host", "port.new", "high", "New public port 8080", scope=scope, server_id=server_id)
    c.commit()
    return c.execute("SELECT MAX(id) FROM events").fetchone()[0]


def test_event_page_and_status_rights(tmp_path):
    app, s, c = roles_app(tmp_path)
    eid = _event(c)
    mm, vh, vv, out = (as_user(app, n) for n in ("mm", "vh", "vv", "out"))
    assert mm.get(f"{S1}/triage/event/{eid}").status_code == 200
    assert vh.get(f"{S1}/triage/event/{eid}").status_code == 200          # host viewer reads it
    assert vv.get(f"{S1}/triage/event/{eid}").status_code == 404          # a project viewer does not see host events
    assert out.get(f"{S1}/triage/event/{eid}").status_code == 404         # not his server
    r = post(mm, f"{S1}/triage/event/{eid}/state", status="investigating", owner=str(user(c, "vh")["id"]))
    assert r.status_code == 303
    assert triage.get(c, "event", eid)["status"] == "investigating"
    assert post(vh, f"{S1}/triage/event/{eid}/state", status="resolved").status_code == 403
    assert post(out, f"{S1}/triage/event/{eid}/state", status="resolved", server_id="1").status_code == 404
    assert triage.get(c, "event", eid)["status"] == "investigating"
    assert "Investigating" in mm.get(f"{S1}/triage").text
    assert "Investigating" in mm.get(f"{S1}/timeline").text


def test_notes_rights(tmp_path):
    app, s, c = roles_app(tmp_path)
    eid = _event(c)
    mm, vh = as_user(app, "mm"), as_user(app, "vh")
    assert post(mm, f"{S1}/triage/event/{eid}/note", body="Checked: our own admin port").status_code == 303
    assert post(vh, f"{S1}/triage/event/{eid}/note", body="me too").status_code == 403
    assert [n["body"] for n in triage.notes(c, "event", eid, user(c, "mm"))] == ["Checked: our own admin port"]
    assert "Checked: our own admin port" in vh.get(f"{S1}/triage/event/{eid}").text


def test_client_sees_staff_as_redwood(tmp_path):
    app, s, c = roles_app(tmp_path)
    eid = _event(c, server_id=2)
    make_client(c, "out")
    access.set_projects(c, user(c, "out")["id"], 2, {"*", "server"}, "test")      # sees meridian's host
    c.commit()
    own = as_user(app, "own")
    post(own, f"/s/meridian/triage/event/{eid}/note", body="Looked at it")
    out = as_user(app, "out")
    page = out.get(f"/s/meridian/triage/event/{eid}").text
    assert "Looked at it" in page and "Redwood" in page and ">own<" not in page


def test_mute_rights_and_fleet_list(tmp_path):
    app, s, c = roles_app(tmp_path)
    mm, vh, out = as_user(app, "mm"), as_user(app, "vh"), as_user(app, "out")
    r = post(mm, f"{S1}/mute", target="event:port.new", reason="client admin port", expires="")
    assert r.status_code == 303 and "event:port.new" in mutes.active(c, 1)
    assert post(vh, f"{S1}/mute", target="event:ssh.key", reason="x").status_code == 403
    assert post(out, "/mute", server_id="1", target="event:ssh.key", reason="x").status_code == 404
    assert "client admin port" in mm.get("/muted").text
    assert "client admin port" not in out.get("/muted").text            # another server's mute stays hidden
    mid = mutes.active(c, 1)["event:port.new"]["id"]
    assert post(vh, f"{S1}/mute/{mid}/revoke").status_code == 403
    assert post(mm, f"{S1}/mute/{mid}/revoke", back="/muted").status_code == 303
    assert mutes.active(c, 1) == {}


def test_rescan_rights_and_fixed_page(tmp_path):
    app, s, c = roles_app(tmp_path)
    mm, vh = as_user(app, "mm"), as_user(app, "vh")
    assert post(vh, f"{S1}/rescan").status_code == 403
    assert post(mm, f"{S1}/rescan").status_code == 303           # flashes why when the probe can't
    assert mm.get(f"{S1}/fixed").status_code == 200
    assert as_user(app, "out").get(f"{S1}/fixed").status_code == 404


def test_pages_render_with_triage(tmp_path):
    """Threats shows the alert's status and links its triage page; host shows Rescan; a check shows Mute."""
    from sentinel.db import now
    app, s, c = roles_app(tmp_path)
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, events_count, targets, paths,"
              " server_id) VALUES('u1', ?, 'crowdsecurity/http-probing', 'HTTP probing', 'high', '203.0.113.9', 3,"
              " '[]', '[]', 1)", (now(),))
    c.commit()
    aid = c.execute("SELECT id FROM cs_alerts").fetchone()[0]
    mm = as_user(app, "mm")
    assert post(mm, f"{S1}/triage/alert/{aid}/state", status="false_positive").status_code == 303
    page = mm.get(f"{S1}/threats").text
    assert f"/triage/alert/{aid}" in page and "False positive" in page
    assert mm.get(f"{S1}/triage/alert/{aid}").status_code == 200
    assert mm.get(f"{S1}/host").status_code == 200
    assert as_user(app, "out").get(f"{S1}/triage/alert/{aid}").status_code == 404


def test_queue_lists_untouched_events_and_bulk_sets_a_status(tmp_path):
    app, s, c = roles_app(tmp_path)
    mm, vh = as_user(app, "mm"), as_user(app, "vh")
    for sev, title in (("high", "New public listener tcp/8080"), ("medium", "Container q is restarting"),
                       ("low", "Root logged in from the VPN")):
        add_event(c, "host", "k", sev, title, "", "/host", server_id=1)
    c.commit()
    ids = [r[0] for r in c.execute("SELECT id FROM events ORDER BY id")]
    page = mm.get(f"{S1}/triage").text
    assert "New public listener tcp/8080" in page and "Container q is restarting" in page
    assert "Root logged in from the VPN" not in page          # low events were never mailed: not in the queue
    assert f"{S1}/triage/event/{ids[0]}" in page

    assert post(vh, f"{S1}/triage/bulk", status="resolved", ids=f"event:{ids[0]}").status_code == 403
    r = post(mm, f"{S1}/triage/bulk", status="false_positive", all="1",
             listed=[f"event:{ids[0]}", f"event:{ids[1]}"])
    assert r.status_code == 303
    assert {triage.get(c, "event", i)["status"] for i in ids[:2]} == {"false_positive"}
    assert triage.get(c, "event", ids[2])["status"] == "new"
    r = post(mm, f"{S1}/triage/bulk", status="nonsense", ids=f"event:{ids[0]}")
    assert r.status_code == 303 and "Unknown status." in mm.get(r.headers["location"]).text   # flash, no change
    assert triage.get(c, "event", ids[0])["status"] == "false_positive"


def test_queue_shows_only_what_the_user_sees_and_bulk_keeps_to_the_server(tmp_path):
    """The queue applies can_see per event; the bulk form sets nothing on another server, nothing without CSRF,
    and keeps each item's owner."""
    app, s, c = roles_app(tmp_path)
    add_event(c, "host", "k", "high", "Host port 8080 opened", server_id=1)
    add_event(c, "host", "k", "high", "Alpha container restarting", scope="alpha", server_id=1)
    add_event(c, "host", "k", "critical", "MERIDIAN root login", server_id=2)
    c.commit()
    host_ev, alpha_ev, meridian_ev = [r[0] for r in c.execute("SELECT id FROM events ORDER BY id")][-3:]
    mm, vv, vh, out = (as_user(app, n) for n in ("mm", "vv", "vh", "out"))

    page = vv.get(f"{S1}/triage").text                        # project viewer: his project's event, no host event
    assert "Alpha container restarting" in page and "Host port 8080 opened" not in page
    assert "MERIDIAN root login" not in mm.get(f"{S1}/triage").text
    assert 'name="ids"' not in vh.get(f"{S1}/triage").text   # a viewer gets no checkboxes
    assert 'name="ids"' in mm.get(f"{S1}/triage").text

    assert post(out, "/triage/bulk", server_id="1", status="resolved", ids=f"event:{host_ev}").status_code == 404
    r = mm.post(f"{S1}/triage/bulk", data={"status": "resolved", "ids": f"event:{host_ev}"}, follow_redirects=False)
    assert r.status_code in (400, 403)                         # no CSRF token
    assert triage.get(c, "event", host_ev)["status"] == "new"

    triage.set_state(c, user(c, "mm"), triage_srv(c, 1), "event", alpha_ev, "investigating", user(c, "vh")["id"])
    r = post(mm, f"{S1}/triage/bulk", status="resolved",
             ids=[f"event:{meridian_ev}", f"alert:{meridian_ev}", "nonsense", f"event:{host_ev}", f"event:{alpha_ev}"])
    assert r.status_code == 303
    assert triage.get(c, "event", meridian_ev)["status"] == "new"            # another server's event: skipped
    assert triage.get(c, "event", host_ev)["status"] == "resolved"
    alpha = triage.get(c, "event", alpha_ev)
    assert alpha["status"] == "resolved" and alpha["owner_id"] == user(c, "vh")["id"]     # owner kept
    assert c.execute("SELECT COUNT(*) FROM triage WHERE server_id = 2").fetchone()[0] == 0


def test_queue_skips_muted_kinds_and_filters_before_the_cap(tmp_path):
    """A muted kind is not New work; the events a user may not see do not use up the queue's 200 places."""
    app, s, c = roles_app(tmp_path)
    add_event(c, "host", "port.new", "high", "Muted port 8080 opened", server_id=1)
    mutes.mute(c, 1, "event:port.new", "client admin port", "", "mm")
    add_event(c, "host", "k", "high", "Unmuted container restarting", server_id=1)
    c.commit()
    page = as_user(app, "mm").get(f"{S1}/triage").text
    assert "Unmuted container restarting" in page and "Muted port 8080 opened" not in page
    for i in range(201):                                      # host events a project viewer does not see
        add_event(c, "host", "k", "critical", f"Host thing {i}", server_id=1)
    add_event(c, "host", "k", "high", "Alpha container restarting", scope="alpha", server_id=1)
    c.commit()
    assert "Alpha container restarting" in as_user(app, "vv").get(f"{S1}/triage").text


def triage_srv(c, sid):
    return c.execute("SELECT * FROM servers WHERE id = ?", (sid,)).fetchone()


def test_bulk_keeps_a_staff_owner_for_a_client_and_skips_instead_of_stopping(tmp_path):
    """An external manager may not pick a staff owner, but keeping one is not picking: the whole batch is set."""
    app, s, c = roles_app(tmp_path)
    for t in ("One", "Two", "Three"):
        add_event(c, "host", "k", "high", f"Event {t}", server_id=1)
    c.commit()
    ids = [r[0] for r in c.execute("SELECT id FROM events ORDER BY id")][-3:]
    srv = triage_srv(c, 1)
    triage.set_state(c, user(c, "own"), srv, "event", ids[1], "investigating", user(c, "own")["id"])
    make_client(c, "mm")
    c.commit()
    mm = as_user(app, "mm")
    r = post(mm, f"{S1}/triage/bulk", status="resolved", ids=[f"event:{i}" for i in ids] + ["event:999999"])
    assert r.status_code == 303
    assert [triage.get(c, "event", i)["status"] for i in ids] == ["resolved"] * 3
    assert triage.get(c, "event", ids[1])["owner_id"] == user(c, "own")["id"]
    assert "3 set to Resolved; 1 skipped." in mm.get(f"{S1}/triage").text
    with pytest.raises(triage.TriageError):     # picking a staff owner is still refused
        triage.set_state(c, user(c, "mm"), srv, "event", ids[0], "resolved", user(c, "own")["id"])


def test_refs_are_ascii_digits_and_normalised(tmp_path):
    app, s, c = roles_app(tmp_path)
    eid = _event(c)
    mm = as_user(app, "mm")
    assert mm.get(f"{S1}/triage/event/\u00b2").status_code == 404     # '²'.isdigit() but int() fails: no 500
    assert triage.load(c, "event", "\u00b2", 1) is None
    assert post(mm, f"{S1}/triage/event/0{eid}/state", status="investigating").status_code == 303
    assert post(mm, f"{S1}/triage/bulk", status="resolved", ids=f"event:00{eid}").status_code == 303
    rows = c.execute("SELECT object_ref, status FROM triage").fetchall()
    assert [tuple(r) for r in rows] == [(str(eid), "resolved")]


def test_bulk_says_when_it_handled_only_the_first_200(tmp_path):
    app, s, c = roles_app(tmp_path)
    mm = as_user(app, "mm")
    assert post(mm, f"{S1}/triage/bulk", status="resolved", ids=["event:0"] * 201).status_code == 303
    assert "only the first 200 were handled" in mm.get(f"{S1}/triage").text


def test_item_page_shows_what_the_status_form_did(tmp_path):
    app, s, c = roles_app(tmp_path)
    eid = _event(c)
    mm = as_user(app, "mm")
    r = post(mm, f"{S1}/triage/event/{eid}/state", status="investigating")
    assert r.status_code == 303
    page = mm.get(r.headers["location"]).text
    assert "Triage saved." in page and 'class="note ok sec"' in page
    r = post(mm, f"{S1}/triage/event/{eid}/state", status="nonsense")
    page = mm.get(r.headers["location"]).text
    assert "Unknown status." in page and 'class="note bad sec"' in page
    assert "Triage saved." not in mm.get(f"{S1}/triage/event/{eid}").text      # shown once


def test_client_resaving_the_item_form_keeps_a_staff_owner(tmp_path):
    """The form's default owner is the current one, even one the client may not pick (shown as Redwood)."""
    app, s, c = roles_app(tmp_path)
    eid = _event(c)
    own = user(c, "own")
    triage.set_state(c, own, triage_srv(c, 1), "event", eid, "investigating", own["id"])
    make_client(c, "mm")
    c.commit()
    mm = as_user(app, "mm")
    page = mm.get(f"{S1}/triage/event/{eid}").text
    sel = re.search(r'<select class="inp" name="owner">(.*?)</select>', page).group(1)
    default = re.search(r'<option value="([^"]*)" selected>([^<]*)<', sel)
    assert default.groups() == (str(own["id"]), "Redwood")
    assert post(mm, f"{S1}/triage/event/{eid}/state", status="resolved", owner=default.group(1)).status_code == 303
    st = triage.get(c, "event", eid)
    assert st["status"] == "resolved" and st["owner_id"] == own["id"]


def test_long_lists_are_paged_and_a_bad_page_number_is_page_one(tmp_path):
    """Fixed (a week of it, a page of it), Urgent everywhere and Vulnerabilities by package: a page number that
    does not exist or is not a number still opens the page."""
    app, s, c = roles_app(tmp_path)
    mm = as_user(app, "mm")
    for url in (f"{S1}/fixed?week=2026-11-23", f"{S1}/fixed?week=nonsense", f"{S1}/fixed?page=99",
                "/urgent?page=99", "/urgent?page=abc&per=x", f"{S1}/findings?group=pkg&page=99"):
        assert mm.get(url).status_code == 200, url
