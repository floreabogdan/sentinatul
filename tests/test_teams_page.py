import logging

import pyotp
import pytest

from sentinel import auth, teams
from tests.roles_fixture import as_user, roles_app
from tests.teams_fixture import URL, URL2, hook
from tests.test_phase45 import csrf_of

PAGE = "/admin/teams"
SIG = "S3cr3tSigValue9"                     # the secret part of teams_fixture.URL


def owner(tmp_path):
    app, s, c = roles_app(tmp_path)
    return app, s, c, as_user(app, "own")


def code(c, tc):
    """A fresh 2FA code. A code works once, so the last used time window is forgotten first."""
    c.execute("UPDATE users SET totp_last = 0")
    c.commit()
    return pyotp.TOTP(tc.secret).now()


def form(c, tc, **data):
    return {"csrf": csrf_of(tc.get(PAGE).text), "code": code(c, tc), **data}


def audits(c):
    return [tuple(r) for r in c.execute("SELECT action, detail FROM audit WHERE action LIKE 'teams %'"
                                        " AND action != 'teams link refused' ORDER BY id")]


@pytest.mark.parametrize("who,status", [("own", 200), ("mm", 403), ("dd", 403), ("vv", 403), ("out", 403)])
def test_only_the_owner_opens_the_page(tmp_path, who, status):
    app, s, c = roles_app(tmp_path)
    hid = hook(c)
    tc = as_user(app, who)
    assert tc.get(PAGE).status_code == status
    assert tc.get(f"{PAGE}/{hid}").status_code == status


@pytest.mark.parametrize("who", ["mm", "dd", "vv", "out"])
def test_others_cannot_add_test_or_delete(tmp_path, who, monkeypatch):
    app, s, c = roles_app(tmp_path)
    hid = hook(c)
    sent = []
    monkeypatch.setattr(teams, "post", lambda url, card: sent.append(url) or (202, ""))
    tc = as_user(app, who)
    data = {"csrf": "x", "code": code(c, tc), "name": "mine", "url": URL2}
    for path in (PAGE, f"{PAGE}/{hid}/test", f"{PAGE}/{hid}/delete"):
        assert tc.post(path, data=data).status_code == 403, path
    assert [r["name"] for r in teams.listing(c)] == ["ops"] and sent == [] and audits(c) == []


def test_empty_state_says_what_to_do(tmp_path):
    app, s, c, tc = owner(tmp_path)
    html = tc.get(PAGE).text
    assert "No Teams link yet" in html and "docs/runbooks/teams-notifications.md" in html
    assert 'name="url"' in html and 'name="code"' in html


def test_add_a_link(tmp_path):
    app, s, c, tc = owner(tmp_path)
    r = tc.post(PAGE, data=form(c, tc, name=" ops  channel ", url=f" {URL} ", min_severity="medium", approvals="1"),
                follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"{PAGE}/1"
    row = teams.get(c, 1)
    assert (row["name"], row["url"], row["min_severity"], row["approvals"], row["all_servers"], row["enabled"],
            row["created_by"]) == ("ops channel", URL, "medium", 1, 0, 1, "own")
    assert audits(c) == [("teams link added", "#1 ops channel")]
    html = tc.get(f"{PAGE}/1").text
    assert "Link added. Choose its servers and projects, then send a test card." in html


def test_the_link_is_shown_masked_and_never_stored_in_audit(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    app, s, c, tc = owner(tmp_path)
    r = tc.post(PAGE, data=form(c, tc, name="ops", url=URL))
    assert r.status_code == 200                       # the redirect was followed to the link's page
    pages = r.text + tc.get(PAGE).text
    assert pages.count(teams.mask(URL)) >= 2
    for secret in (URL, SIG):
        assert secret not in pages and secret not in caplog.text
        assert all(secret not in " ".join(str(v) for v in row) for row in c.execute("SELECT * FROM audit"))
    assert all(teams.mask(URL) not in " ".join(str(v) for v in row) for row in c.execute("SELECT * FROM audit"))


@pytest.mark.parametrize("bad", [
    "http://prod-1.westeurope.logic.azure.com/workflows/x",
    "https://user:pw@prod-1.westeurope.logic.azure.com/workflows/x",
    "https://10.0.0.5/workflows/x",
    "https://powerplatform.com.evil.example/workflows/x",
    "https://prod-1.westeurope.logic.azure.com:8443/workflows/x",
    "https://prod-1.westeurope.logic.azure.com/" + "a" * 2000,
    "javascript:alert(1)",
    "",
])
def test_add_refuses_a_hostile_link(tmp_path, bad):
    app, s, c, tc = owner(tmp_path)
    r = tc.post(PAGE, data=form(c, tc, name="ops", url=bad))
    assert r.status_code == 400 and "That is not a Teams Workflows link." in r.text
    assert teams.listing(c) == [] and audits(c) == []
    assert bad == "" or bad not in r.text


def test_add_refuses_a_bad_name(tmp_path):
    app, s, c, tc = owner(tmp_path)
    r = tc.post(PAGE, data=form(c, tc, name=URL2, url=URL))
    assert r.status_code == 400 and "The name must not hold a link" in r.text and URL2 not in r.text
    r = tc.post(PAGE, data=form(c, tc, name="ops", url=URL, min_severity="low"))
    assert r.status_code == 400 and "Choose which alerts the link gets." in r.text
    assert teams.listing(c) == []


def test_add_needs_a_fresh_code(tmp_path):
    app, s, c, tc = owner(tmp_path)
    data = form(c, tc, name="ops", url=URL)
    r = tc.post(PAGE, data={**data, "code": "000000"})
    assert r.status_code == 400 and "Wrong 2FA code." in r.text
    assert tc.post(PAGE, data={**data, "code": ""}).status_code == 400
    assert tc.post(PAGE, data={k: v for k, v in data.items() if k != "csrf"}).status_code == 400
    assert teams.listing(c) == [] and audits(c) == []
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'teams link refused'").fetchone()[0] == 2
    assert "teams link refused" in auth.STEP_UP_REFUSED
    assert all(SIG not in " ".join(str(v) for v in row) for row in c.execute("SELECT * FROM audit"))


def test_the_link_page(tmp_path):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops")
    html = tc.get(f"{PAGE}/{hid}").text
    assert "<h1>ops</h1>" in html and teams.mask(URL) in html and URL not in html and SIG not in html
    assert f'action="{PAGE}/{hid}/test"' in html and f'action="{PAGE}/{hid}/delete"' in html
    assert "Teams has not taken a card yet." in html
    assert tc.get(f"{PAGE}/999").status_code == 404


def test_send_a_test_card(tmp_path, monkeypatch):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops")
    sent = []
    monkeypatch.setattr(teams, "post", lambda url, card: sent.append((url, card)) or (202, ""))
    r = tc.post(f"{PAGE}/{hid}/test", data=form(c, tc))
    assert "Test card sent. Look in the Teams channel." in r.text
    (url, card), = sent
    assert url == URL and card["body"][0]["text"] == "Test card from Sentinel"
    assert card["body"][1]["facts"] == [{"title": "Link", "value": "ops"}, {"title": "Sent by", "value": "own"}]
    assert card["actions"][0]["url"] == s.base_url + PAGE
    assert teams.get(c, hid)["last_ok_at"] and audits(c) == [("teams test card", f"#{hid} ops: sent")]


def test_a_failed_test_card_says_why_without_the_link(tmp_path, monkeypatch):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops")
    monkeypatch.setattr(teams, "post", lambda url, card: (404, f"no workflow at {url}"))
    r = tc.post(f"{PAGE}/{hid}/test", data=form(c, tc))
    assert "Teams did not take the card: HTTP 404: no workflow at [link]" in r.text
    assert URL not in r.text and SIG not in r.text
    row = teams.get(c, hid)
    assert (row["fails"], row["last_error"]) == (0, "HTTP 404: no workflow at [link]")
    assert audits(c) == [("teams test card", f"#{hid} ops: failed")]


def test_test_card_and_delete_need_a_fresh_code(tmp_path, monkeypatch):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops")
    sent = []
    monkeypatch.setattr(teams, "post", lambda url, card: sent.append(url) or (202, ""))
    data = {**form(c, tc), "code": "000000"}
    for path in (f"{PAGE}/{hid}/test", f"{PAGE}/{hid}/delete"):
        r = tc.post(path, data=data)
        assert r.status_code == 400 and "Wrong 2FA code." in r.text, path
    assert sent == [] and teams.get(c, hid) is not None and audits(c) == []


def test_delete_a_link(tmp_path):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops", routes=[(1, "alpha")])
    r = tc.post(f"{PAGE}/{hid}/delete", data=form(c, tc))
    assert "Link deleted." in r.text and teams.get(c, hid) is None
    assert c.execute("SELECT COUNT(*) FROM teams_routes").fetchone()[0] == 0
    assert audits(c) == [("teams link deleted", f"#{hid} ops")]
    assert tc.post(f"{PAGE}/{hid}/delete", data=form(c, tc)).status_code == 404
    assert tc.post(f"{PAGE}/{hid}/test", data=form(c, tc)).status_code == 404


def test_the_settings_form_shows_the_link_as_it_is(tmp_path):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops", min_severity="medium", approvals=1)
    html = tc.get(f"{PAGE}/{hid}").text
    assert f'action="{PAGE}/{hid}"' in html and 'name="name" maxlength="60" required value="ops"' in html
    assert '<option value="medium" selected>' in html and '<option value="high">' in html
    assert 'name="enabled" value="1" checked' in html and 'name="approvals" value="1" checked' in html
    assert 'name="all_servers" value="1">' in html
    assert 'name="url" maxlength="2000" autocomplete="off" value=""' in html
    assert URL not in html and SIG not in html


def test_save_the_settings(tmp_path):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops")
    c.execute("UPDATE teams_hooks SET fails = 3, last_error = 'HTTP 500' WHERE id = ?", (hid,))
    c.commit()
    r = tc.post(f"{PAGE}/{hid}", data=form(c, tc, name="night", min_severity="medium", approvals="1", url=""),
                follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"{PAGE}/{hid}"
    row = teams.get(c, hid)
    assert (row["name"], row["url"], row["min_severity"], row["approvals"], row["all_servers"], row["enabled"],
            row["fails"], row["last_error"]) == ("night", URL, "medium", 1, 0, 0, 0, "")
    assert audits(c) == [("teams link changed", f"#{hid} night")]
    html = tc.get(f"{PAGE}/{hid}").text
    assert "Link saved." in html and "Off: no card is sent." in html


def test_save_with_a_new_link(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops")
    r = tc.post(f"{PAGE}/{hid}", data=form(c, tc, name="ops", enabled="1", url=f" {URL2} "))
    assert "Link saved." in r.text and teams.mask(URL2) in r.text and teams.mask(URL) not in r.text
    row = teams.get(c, hid)
    assert (row["url"], row["enabled"]) == (URL2, 1)
    assert audits(c) == [("teams link changed", f"#{hid} ops, new link")]
    for secret in (URL, URL2, SIG, "OtherSecretSig77"):
        assert secret not in r.text and secret not in caplog.text
        assert all(secret not in " ".join(str(v) for v in a) for a in c.execute("SELECT * FROM audit"))


@pytest.mark.parametrize("data,text", [
    ({"name": "ops", "url": "https://evil.example/x"}, "That is not a Teams Workflows link."),
    ({"name": "", "url": ""}, "Give the link a name."),
    ({"name": "ops", "url": "", "min_severity": "low"}, "Choose which alerts the link gets."),
])
def test_save_refuses_a_bad_link_or_name(tmp_path, data, text):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops")
    before = tuple(teams.get(c, hid))
    r = tc.post(f"{PAGE}/{hid}", data=form(c, tc, enabled="1", **data))
    assert r.status_code == 400 and text in r.text and "evil.example" not in r.text
    assert tuple(teams.get(c, hid)) == before and audits(c) == []


def test_save_and_routes_need_a_fresh_code(tmp_path):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops", routes=[(1, "alpha")])
    before = (tuple(teams.get(c, hid)), teams._routes(c, hid))
    data = {**form(c, tc, name="night", url=URL2, server_id="1", whole="1"), "code": "000000"}
    for path in (f"{PAGE}/{hid}", f"{PAGE}/{hid}/routes"):
        r = tc.post(path, data=data)
        assert r.status_code == 400 and "Wrong 2FA code." in r.text, path
    assert (tuple(teams.get(c, hid)), teams._routes(c, hid)) == before and audits(c) == []
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'teams link refused'").fetchone()[0] == 2


def test_choose_a_server_shows_its_projects(tmp_path):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops", routes=[(1, "alpha")])
    html = tc.get(f"{PAGE}/{hid}").text
    assert "Servers and projects" in html and 'name="keys"' not in html and 'aria-label="Server"' in html
    assert f'<a class="" href="{PAGE}/{hid}?server=1">redwood-staging</a>' in html
    assert f'<a class="" href="{PAGE}/{hid}?server=2">MERIDIAN corp</a>' in html
    assert '<td data-l="Gets">alpha</td>' in html
    one = tc.get(f"{PAGE}/{hid}?server=1").text
    assert 'name="keys" value="alpha" checked' in one and 'name="keys" value="beta">' in one
    assert 'value="gamma"' not in one and 'name="whole" value="1">' in one
    assert 'name="server_id" value="1"' in one
    assert f'<a class="on" href="{PAGE}/{hid}?server=1" aria-current="page">redwood-staging</a>' in one
    assert f'<a class="" href="{PAGE}/{hid}?server=2">MERIDIAN corp</a>' in one
    two = tc.get(f"{PAGE}/{hid}?server=2").text
    assert 'name="keys" value="gamma">' in two and 'value="alpha"' not in two
    assert tc.get(f"{PAGE}/{hid}?server=99").status_code == 404


def test_save_projects_of_a_server(tmp_path):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops", routes=[(2, "gamma")])
    r = tc.post(f"{PAGE}/{hid}/routes", data=form(c, tc, server_id="1", keys=["beta", "alpha"]),
                follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"{PAGE}/{hid}?server=1"
    assert teams._routes(c, hid) == {(1, "alpha"), (1, "beta"), (2, "gamma")}
    html = tc.get(r.headers["location"]).text
    assert "Servers and projects saved." in html and "alpha, beta" in html
    tc.post(f"{PAGE}/{hid}/routes", data=form(c, tc, server_id="1", whole="1", keys=["alpha"]))
    assert teams._routes(c, hid) == {(1, ""), (2, "gamma")}
    tc.post(f"{PAGE}/{hid}/routes", data=form(c, tc, server_id="1"))
    assert teams._routes(c, hid) == {(2, "gamma")}
    assert audits(c) == [("teams link routes", f"#{hid} ops: redwood-staging alpha, beta"),
                         ("teams link routes", f"#{hid} ops: redwood-staging whole server"),
                         ("teams link routes", f"#{hid} ops: redwood-staging nothing")]
    assert [h["id"] for h in teams.hooks_for(c, 2, "gamma")] == [hid]


def test_save_projects_refuses_a_foreign_project_or_server(tmp_path):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops", routes=[(1, "alpha")])
    r = tc.post(f"{PAGE}/{hid}/routes", data=form(c, tc, server_id="1", keys=["gamma"]))
    assert r.status_code == 400 and "Choose projects of this server." in r.text
    r = tc.post(f"{PAGE}/{hid}/routes", data=form(c, tc, server_id="99", whole="1"))
    assert r.status_code == 400 and "No such server." in r.text
    assert teams._routes(c, hid) == {(1, "alpha")} and audits(c) == []
    assert tc.post(f"{PAGE}/999/routes", data=form(c, tc, server_id="1")).status_code == 404


def test_a_link_for_all_servers_needs_no_choice(tmp_path):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops", all_servers=1)
    html = tc.get(f"{PAGE}/{hid}").text
    assert "This link gets every server" in html and 'name="all_servers" value="1" checked' in html
    assert "?server=" not in html and 'name="server_id"' not in html


@pytest.mark.parametrize("who", ["mm", "dd", "vv", "out"])
def test_manager_cannot_change_a_link(tmp_path, who):
    app, s, c = roles_app(tmp_path)
    hid = hook(c, routes=[(1, "alpha")])
    before = (tuple(teams.get(c, hid)), teams._routes(c, hid))
    tc = as_user(app, who)
    data = {"csrf": "x", "code": code(c, tc), "name": "mine", "min_severity": "medium", "enabled": "1",
            "url": URL2, "server_id": "1", "whole": "1"}
    for path in (f"{PAGE}/{hid}", f"{PAGE}/{hid}/routes"):
        assert tc.post(path, data=data).status_code == 403, path
    assert tc.get(f"{PAGE}/{hid}?server=1").status_code == 403
    assert (tuple(teams.get(c, hid)), teams._routes(c, hid)) == before and audits(c) == []


def test_remove_a_server_from_a_link(tmp_path):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops", routes=[(1, "alpha"), (2, "")])
    html = tc.get(f"{PAGE}/{hid}").text
    assert html.count('data-test="route-remove"') == 2 and 'name="server_id" value="2"' in html
    r = tc.post(f"{PAGE}/{hid}/routes/remove", data=form(c, tc, server_id="2"), follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"{PAGE}/{hid}"
    assert teams._routes(c, hid) == {(1, "alpha")}
    assert "Server removed from this link." in tc.get(r.headers["location"]).text
    assert audits(c)[-1][1].endswith(" removed") and audits(c)[-1][0] == "teams link routes"
    r = tc.post(f"{PAGE}/{hid}/routes/remove", data=form(c, tc, server_id="2"))
    assert r.status_code == 400 and "This link gets nothing from that server." in r.text


def test_remove_needs_a_fresh_code_and_the_owner(tmp_path):
    app, s, c, tc = owner(tmp_path)
    hid = hook(c, name="ops", routes=[(1, "alpha")])
    r = tc.post(f"{PAGE}/{hid}/routes/remove", data={**form(c, tc, server_id="1"), "code": "000000"})
    assert r.status_code == 400 and "Wrong 2FA code." in r.text and teams._routes(c, hid) == {(1, "alpha")}
    other = as_user(app, "mm")
    data = {"csrf": "x", "code": code(c, other), "server_id": "1"}
    assert other.post(f"{PAGE}/{hid}/routes/remove", data=data).status_code == 403
    assert teams._routes(c, hid) == {(1, "alpha")} and audits(c) == []
