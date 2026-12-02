"""Waiting for you: personal snooze / done, keys that come back when the content changes, bell = Today."""
import re

from sentinel import accessreq, inbox
from tests.roles_fixture import as_user, roles_app, user
from tests.test_sentinel import csrf


def ask(c, name="dd", server_id=2):
    return accessreq.create(c, user(c, name), server_id, "viewer", "please")


def test_bell_and_today_show_the_same_request_and_snooze_is_personal(tmp_path):
    app, s, c = roles_app(tmp_path)
    rid = ask(c)
    own = as_user(app, "own")
    page = own.get("/").text
    assert f'value="request:{rid}"' in page and "dd asks for viewer access" in page
    r = own.post("/inbox/state", data={"csrf": csrf(page), "key": f"request:{rid}", "state": "snoozed",
                                       "next": "/fleet"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/fleet"
    page = own.get("/").text
    bell = page.split('id="bell-pop"')[1].split('class="pop-f"')[0]
    assert "dd asks for viewer access" not in bell
    hidden = page.split('data-test="queue-hidden"')[1]
    assert "dd asks for viewer access" in hidden and "snoozed until" in hidden
    # undo brings it back
    own.post("/inbox/state", data={"csrf": csrf(page), "key": f"request:{rid}", "state": "undo"})
    assert "dd asks for viewer access" in own.get("/").text.split('id="bell-pop"')[1].split('class="pop-f"')[0]


def test_states_are_per_user(tmp_path):
    app, s, c = roles_app(tmp_path)
    inbox.set_state(c, user(c, "own")["id"], "request:1", "done")
    assert inbox.states(c, user(c, "own")["id"]) and not inbox.states(c, user(c, "mm")["id"])


def test_snooze_ends_and_week_snooze(tmp_path):
    app, s, c = roles_app(tmp_path)
    uid = user(c, "own")["id"]
    inbox.set_state(c, uid, "k1", "snoozed", 7)
    until = c.execute("SELECT until FROM inbox_state WHERE item_key = 'k1'").fetchone()[0]
    assert inbox.states(c, uid, now="2000-01-01T00:00:00+00:00")
    assert not inbox.states(c, uid, now="2999-01-01T00:00:00+00:00")
    assert until > inbox.states(c, uid)["k1"]["at"]
    shown, hidden = inbox.split(c, uid, [{"key": "k1"}, {"key": "k2"}, {"title": "no key"}])
    assert [i.get("key") for i in shown] == ["k2", None] and hidden[0]["state"] == "snoozed"


def test_bad_state_and_csrf(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    page = own.get("/").text
    assert own.post("/inbox/state", data={"csrf": csrf(page), "key": "x", "state": "gone"}).status_code == 400
    assert own.post("/inbox/state", data={"csrf": "bad", "key": "x", "state": "done"}).status_code == 400
    r = own.post("/inbox/state", data={"csrf": csrf(page), "key": "x", "state": "done", "next": "//evil.com"},
                 follow_redirects=False)
    assert r.headers["location"] == "/"


def test_kev_key_changes_with_the_cves():
    assert inbox.short_hash("CVE-1", "CVE-2") != inbox.short_hash("CVE-1", "CVE-3")
    assert re.fullmatch(r"[0-9a-f]{10}", inbox.short_hash("x"))


def test_unowned_keys_item_for_managers_only(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("INSERT INTO ssh_keys(server_id, fingerprint, user, first_seen) VALUES(1, 'SHA256:abc', 'root', '2026-01-01')")
    c.commit()
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    assert inbox.unowned_keys(c, user(c, "own"), [srv])[0]["key"] == "keys:1:1"
    assert inbox.unowned_keys(c, user(c, "dd"), [srv]) == []
    c.execute("INSERT INTO key_owners(fingerprint, user_id) VALUES('SHA256:abc', ?)", (user(c, "dd")["id"],))
    c.commit()
    assert inbox.unowned_keys(c, user(c, "own"), [srv]) == []
