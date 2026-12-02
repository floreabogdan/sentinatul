"""servers-admin: display name + alias, reported hostname, SSH user/port, the name shown everywhere."""
import pytest

from sentinel import servers
from sentinel.db import connect
from tests.roles_fixture import make_roles_db


def test_migration_fills_alias_with_current_name(tmp_path):
    # Alix (2026-11-25): alias = the server's current name (falls back to the slug when the name is empty)
    s, c = make_roles_db(tmp_path)
    for col in ("alias", "ssh_user", "ssh_port"):                 # back to the schema before this branch
        c.execute(f"ALTER TABLE servers DROP COLUMN {col}")
    c.execute("INSERT INTO servers(id, slug, name) VALUES(3, 'birch', '')")
    c.commit()
    c.close()
    c = connect(s.db_path)
    rows = {r["slug"]: (r["name"], r["alias"], r["ssh_user"], r["ssh_port"])
            for r in c.execute("SELECT * FROM servers")}
    assert rows == {"redwood-staging": ("redwood-staging", "redwood-staging", "", None),
                    "meridian": ("MERIDIAN corp", "MERIDIAN corp", "", None),
                    "birch": ("", "birch", "", None)}
    c.execute("UPDATE servers SET alias = '' WHERE id = 2")
    c.commit()
    c.close()
    c = connect(s.db_path)                                         # a second run fills nothing
    assert c.execute("SELECT alias FROM servers WHERE id = 2").fetchone()[0] == ""


def test_label():
    assert servers.label({"name": "elmwood.example", "alias": "meridian", "slug": "meridian"}) == "elmwood.example · meridian"
    assert servers.label({"name": "meridian", "alias": "meridian", "slug": "meridian"}) == "meridian"
    assert servers.label({"name": "MERIDIAN", "alias": "meridian", "slug": "meridian"}) == "MERIDIAN"
    assert servers.label({"name": "", "alias": "", "slug": "birch"}) == "birch"
    assert servers.label({"name": "", "alias": "bt", "slug": "birch"}) == "birch · bt"


def test_address_labels(tmp_path):
    s, c = make_roles_db(tmp_path)
    c.execute("UPDATE servers SET name = 'elmwood.example', alias = 'meridian', address = '11.22.33.55', enabled = 0"
              " WHERE id = 2")
    c.commit()
    assert servers.address_labels(c) == {"11.22.33.44": "redwood-staging", "11.22.33.55": "elmwood.example · meridian"}


def test_reported_hostname(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert servers.reported_hostname(c, 2) == "test"               # the fixture's run
    c.execute("INSERT INTO runs(server_id, dir, collected_at, hostname) VALUES (2, 'meridian/x', '2026-11-25T00:00:00Z',"
              " 'srv1.elmwood.example')")
    c.execute("INSERT INTO runs(server_id, dir, collected_at, hostname) VALUES (2, 'meridian/y', '2026-11-25T01:00:00Z',"
              " '')")
    assert servers.reported_hostname(c, 2) == "srv1.elmwood.example"
    c.execute("UPDATE servers SET name = 'SRV1.elmwood.example' WHERE id = 2")
    assert servers.reported_hostname(c, 2) is None                # already the name
    assert servers.reported_hostname(c, 99) is None


def test_name_validation(tmp_path):
    s, c = make_roles_db(tmp_path)
    for bad in ("bad [name]", "a<b", 'x"y', "n" * 81):
        with pytest.raises(servers.ServerError):
            servers.update(c, 2, "own", "1.2.3.4", name=bad)
    for bad in ("bad/alias", "a" * 41, "ms<ec"):
        with pytest.raises(servers.ServerError):
            servers.update(c, 2, "own", "1.2.3.4", alias=bad)
    servers.update(c, 2, "own", "1.2.3.4", name="elmwood.example", alias="meridian 2_a.b-c")
    row = c.execute("SELECT name, alias FROM servers WHERE id = 2").fetchone()
    assert (row["name"], row["alias"]) == ("elmwood.example", "meridian 2_a.b-c")


def test_ssh_user_and_port_stored_and_validated(tmp_path):
    s, c = make_roles_db(tmp_path)
    servers.update(c, 2, "own", "1.2.3.4", ssh_user="alix", ssh_port=38501)
    row = c.execute("SELECT ssh_user, ssh_port FROM servers WHERE id = 2").fetchone()
    assert (row["ssh_user"], row["ssh_port"]) == ("alix", 38501)
    for bad in ("root; rm -rf /", "Alix", "a b", "-x", "a" * 33):
        with pytest.raises(servers.ServerError):
            servers.update(c, 2, "own", "1.2.3.4", ssh_user=bad)
    for bad in (0, 65536, "x", "22a"):
        with pytest.raises(servers.ServerError):
            servers.update(c, 2, "own", "1.2.3.4", ssh_port=bad)
    servers.update(c, 2, "own", "1.2.3.4", ssh_user="", ssh_port="")
    row = c.execute("SELECT ssh_user, ssh_port FROM servers WHERE id = 2").fetchone()
    assert (row["ssh_user"], row["ssh_port"]) == ("", None)


def test_add_stores_alias_ssh_user_and_port(tmp_path):
    s, c = make_roles_db(tmp_path)
    sid, _ = servers.add(c, "birch", "Redwood Birch", "192.0.2.11", 35722, alias="birch", ssh_user="alix")
    row = c.execute("SELECT * FROM servers WHERE id = ?", (sid,)).fetchone()
    assert (row["name"], row["alias"], row["ssh_user"], row["ssh_port"]) == ("Redwood Birch", "birch", "alix", 35722)
    assert row["expected_ports"] == "80,443,35722"
    sid, _ = servers.add(c, "juniper", "", "192.0.2.12", 22)
    row = c.execute("SELECT * FROM servers WHERE id = ?", (sid,)).fetchone()
    assert (row["name"], row["alias"], row["ssh_user"]) == ("juniper", "juniper", "")
    with pytest.raises(servers.ServerError):
        servers.add(c, "x1", "ok", "192.0.2.13", 22, ssh_user="root;id")
    with pytest.raises(servers.ServerError):
        servers.add(c, "x2", "bad]", "192.0.2.13", 22)


# ---------- Task 2: the name everywhere ----------
def _elmwood(c):
    c.execute("UPDATE servers SET name = 'elmwood.example', alias = 'meridian', address = '11.22.33.55' WHERE slug = 'meridian'")
    c.commit()


def test_ip_filter_labels_server_addresses(tmp_path):
    from tests.roles_fixture import as_user, roles_app
    app, s, c = roles_app(tmp_path)
    _elmwood(c)
    html = as_user(app, "own").get("/ip/11.22.33.55").text
    assert '11.22.33.55 <span class="tag blue iplabel">elmwood.example · meridian</span>' in html


def test_audit_shows_server_label(tmp_path):
    from sentinel.db import audit
    from tests.roles_fixture import as_user, roles_app
    app, s, c = roles_app(tmp_path)
    _elmwood(c)
    audit(c, None, "", "probe key generated", "meridian", server_id=2)
    c.commit()
    html = as_user(app, "own").get("/audit").text
    assert ">elmwood.example · meridian</a>" in html and ">elmwood.example · meridian</option>" in html


def test_mail_subject_and_body_use_label(tmp_path, monkeypatch):
    from sentinel import mailer
    s, c = make_roles_db(tmp_path)
    _elmwood(c)
    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append((subject, html)))
    rows = [{"id": 1, "severity": "high", "ts": "2026-11-25T10:00:00", "title": "Root logged in",
             "detail": "", "ref": "/access"}]
    srv = servers.get(c, 2)
    subject = mailer._send_event_mail(c, s, "a@redwood.example", rows, mailer.server_heading(srv), srv)
    assert subject == "[elmwood.example] Root logged in"
    assert "elmwood.example · meridian (11.22.33.55)" in sent[0][1]
    assert mailer.subject_prefix({"name": "", "slug": "birch"}) == "[birch]"


# ---------- Task 3: partial edits ----------
def _post(tc, path, **data):
    from tests.test_sentinel import csrf
    data["csrf"] = csrf(tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def test_use_reported_hostname_changes_only_name(tmp_path):
    from tests.roles_fixture import as_user, roles_app
    app, s, c = roles_app(tmp_path)
    c.execute("UPDATE servers SET alias = 'meridian', ssh_user = 'alix', ssh_port = 38501, project_roots = '[\"/var/www\"]',"
              " ban = 'csf', actions = '[\"ban_ip\"]', note = 'n' WHERE id = 2")
    c.commit()
    before = dict(c.execute("SELECT * FROM servers WHERE id = 2").fetchone())
    r = _post(as_user(app, "own"), "/admin/servers/2/edit", name="srv1.elmwood.example")
    assert r.status_code == 303
    after = dict(c.execute("SELECT * FROM servers WHERE id = 2").fetchone())
    assert after["name"] == "srv1.elmwood.example"
    assert {k: v for k, v in after.items() if k != "name"} == {k: v for k, v in before.items() if k != "name"}


def test_edit_sections(tmp_path):
    from tests.roles_fixture import as_user, roles_app
    app, s, c = roles_app(tmp_path)
    c.execute("UPDATE servers SET actions = '[\"ban_ip\"]' WHERE id = 2")
    c.commit()
    own = as_user(app, "own")
    _post(own, "/admin/servers/2/edit", ban="none")                       # actions not sent: kept
    assert c.execute("SELECT actions FROM servers WHERE id = 2").fetchone()[0] == '["ban_ip"]'
    _post(own, "/admin/servers/2/edit", ban="none", actions_present="1")  # no box ticked: cleared
    assert c.execute("SELECT actions FROM servers WHERE id = 2").fetchone()[0] == "[]"
    _post(own, "/admin/servers/2/edit", alias="meridian", ssh_user="alix", ssh_port="38501")
    row = c.execute("SELECT alias, ssh_user, ssh_port FROM servers WHERE id = 2").fetchone()
    assert tuple(row) == ("meridian", "alix", 38501)
    local = dict(c.execute("SELECT * FROM servers WHERE id = 1").fetchone())
    _post(own, "/admin/servers/1/edit", alias="aspen", roots="/srv", ban="csf", actions_present="1")
    after = dict(c.execute("SELECT * FROM servers WHERE id = 1").fetchone())
    assert after["alias"] == "aspen"
    assert {k: v for k, v in after.items() if k != "alias"} == {k: v for k, v in local.items() if k != "alias"}
