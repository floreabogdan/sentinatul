"""The indicator switches of the server page and the probe's config.json (A13)."""
from __future__ import annotations

import re

from sentinel import servers
from tests.roles_fixture import as_user, roles_app
from tests.test_sentinel import csrf


def switch(tc, sid=2, **form):
    page = tc.get("/me", follow_redirects=True).text
    return tc.post(f"/admin/servers/{sid}/indicators", data={"csrf": csrf(page), **form}, follow_redirects=False)


def row(c, sid=2):
    return c.execute("SELECT ind_enabled, ind_samples, ind_magento_db FROM servers WHERE id = ?", (sid,)).fetchone()


def test_switches_off_by_default(tmp_path):
    app, s, c = roles_app(tmp_path)
    sid, _ = servers.add(c, "birch", "Birch", "192.0.2.20", 22)
    assert tuple(row(c, sid)) == (0, 0, 0)
    cfg = servers.probe_config(s, servers.get(c, sid), "t")["indicators"]
    assert cfg["enabled"] is False and cfg["send_samples"] is False and cfg["magento_db"] is False
    html = as_user(app, "own").get(f"/admin/servers/{sid}").text
    assert 'action="/admin/servers/%d/indicators"' % sid in html
    assert re.search(r'name="enabled" value="1"\s*>', html)                 # not checked


def test_probe_config_includes_indicators(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("UPDATE servers SET ind_enabled = 1, ind_samples = 1, ind_magento_db = 0, ssh_port = 35722"
              " WHERE id = 2")
    c.commit()
    cfg = servers.probe_config(s, servers.get(c, 2), "t")
    assert cfg["indicators"] == {"enabled": True, "send_samples": True, "magento_db": False,
                                 "expected_ports": [80, 443, 35722]}


def test_switch_edit_needs_server_settings(tmp_path):
    app, s, c = roles_app(tmp_path)
    for who in ("mm", "dd"):
        tc = as_user(app, who)
        r = tc.post("/admin/servers/2/indicators", data={"csrf": csrf(tc.get("/me", follow_redirects=True).text),
                                                         "enabled": "1"},
                    follow_redirects=False)
        assert r.status_code == 403
    tc = as_user(app, "own")
    assert tc.post("/admin/servers/2/indicators", data={"enabled": "1"}, follow_redirects=False).status_code == 400
    assert tuple(row(c)) == (0, 0, 0)
    r = switch(tc, enabled="1", magento_db="1")
    assert r.status_code == 303 and r.headers["location"] == "/s/meridian/settings/collect"
    assert tuple(row(c)) == (1, 0, 1)
    assert switch(tc, sid=1, enabled="1").status_code == 400              # the local server has no probe
    assert switch(tc, sid=99, enabled="1").status_code == 404


def test_local_server_on_the_probe_has_the_switches(tmp_path):
    """redwood-staging after `server use-probe`: its probe reads the same config.json keys, so the card, the
    switches and the backups are there; on the old collector they stay hidden."""
    app, s, c = roles_app(tmp_path)
    tc = as_user(app, "own")
    assert 'action="/admin/servers/1/indicators"' not in tc.get("/admin/servers/1").text
    c.execute("UPDATE servers SET collector = 'probe' WHERE id = 1")
    c.commit()
    html = tc.get("/admin/servers/1", follow_redirects=True).text
    assert 'action="/admin/servers/1/indicators"' in html and 'action="/admin/servers/1/backups"' in html
    assert switch(tc, sid=1, enabled="1", send_samples="1").status_code == 303
    assert tuple(row(c, 1)) == (1, 1, 0)


def test_switch_change_audited(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = as_user(app, "own")
    switch(tc, enabled="1", send_samples="1")
    switch(tc, enabled="1", send_samples="1")                              # no change: no second line
    switch(tc)
    got = [tuple(r) for r in c.execute("SELECT username, detail, server_id FROM audit"
                                       " WHERE action = 'indicator switches' ORDER BY id")]
    assert got == [("own", "meridian: indicators on, samples on", 2), ("own", "meridian: indicators off, samples off", 2)]


def test_samples_switch_needs_enabled(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = as_user(app, "own")
    switch(tc, send_samples="1", magento_db="1")
    assert tuple(row(c)) == (0, 0, 0)
    assert "need indicators on" in tc.get("/admin/servers/2").text
    c.execute("UPDATE servers SET ind_enabled = 0, ind_samples = 1, ind_magento_db = 1 WHERE id = 2")  # by hand
    c.commit()
    cfg = servers.probe_config(s, servers.get(c, 2), "t")["indicators"]
    assert cfg["send_samples"] is False and cfg["magento_db"] is False
