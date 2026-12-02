import pytest

from sentinel import servers, teams
from tests.teams_fixture import URL, URL2, hook, teams_db


def test_add_and_listing_hide_the_link(tmp_path):
    s, c = teams_db(tmp_path)
    hid = teams.add(c, "  Ops   channel ", f"  {URL}  ", "high", 1, 0, "own")
    row = teams.get(c, hid)
    assert (row["name"], row["url"], row["min_severity"], row["approvals"], row["all_servers"], row["enabled"],
            row["created_by"]) == ("Ops channel", URL, "high", 1, 0, 1, "own")
    one = teams.listing(c)[0]
    assert "url" not in one and one["masked"] == teams.mask(URL) and one["routes"] == [] and one["id"] == hid
    assert URL not in repr(teams.listing(c)) and "S3cr3tSigValue9" not in repr(teams.listing(c))


@pytest.mark.parametrize("name,url,sev,text", [
    ("", URL, "high", "Give the link a name."),
    ("x" * 61, URL, "high", "Keep the name under 60 characters."),
    (URL, URL, "high", "The name must not hold a link"),
    ("ops", "https://evil.example/hook", "high", "That is not a Teams Workflows link."),
    ("ops", "", "high", "That is not a Teams Workflows link."),
    ("ops", URL, "low", "Choose which alerts the link gets."),
])
def test_add_refuses(tmp_path, name, url, sev, text):
    s, c = teams_db(tmp_path)
    with pytest.raises(teams.TeamsError) as e:
        teams.add(c, name, url, sev, 0, 0, "own")
    assert text in str(e.value) and URL not in str(e.value) and "evil.example" not in str(e.value)
    assert c.execute("SELECT COUNT(*) FROM teams_hooks").fetchone()[0] == 0


def test_update_keeps_or_replaces_the_link(tmp_path):
    s, c = teams_db(tmp_path)
    hid = hook(c)
    c.execute("UPDATE teams_hooks SET fails = 4, last_error = 'HTTP 500' WHERE id = ?", (hid,))
    c.commit()
    assert teams.update(c, hid, "night", "medium", 1, 1, 0) is True
    row = teams.get(c, hid)
    assert (row["name"], row["url"], row["min_severity"], row["approvals"], row["all_servers"], row["enabled"],
            row["fails"], row["last_error"]) == ("night", URL, "medium", 1, 1, 0, 0, "")
    assert teams.update(c, hid, "night", "medium", 1, 1, 1, url=URL2) is True
    assert teams.get(c, hid)["url"] == URL2
    with pytest.raises(teams.TeamsError):
        teams.update(c, hid, "night", "medium", 1, 1, 1, url="https://evil.example/x")
    assert teams.get(c, hid)["url"] == URL2
    assert teams.update(c, 999, "night", "medium", 1, 1, 1) is False


def test_set_routes_replaces_one_server(tmp_path):
    s, c = teams_db(tmp_path)
    hid = hook(c)
    teams.set_routes(c, hid, 1, False, ["beta", "alpha", "alpha", ""])
    teams.set_routes(c, hid, 2, True, ["gamma"])
    assert sorted(teams._routes(c, hid)) == [(1, "alpha"), (1, "beta"), (2, "")]
    one = teams.public(c, teams.get(c, hid))
    assert [(r["server_id"], r["whole"], r["keys"]) for r in one["routes"]] == \
        [(1, False, ["alpha", "beta"]), (2, True, [])]
    assert one["routes"][1]["server"] == servers.label(servers.get(c, 2))
    teams.set_routes(c, hid, 1, False, [])
    assert sorted(teams._routes(c, hid)) == [(2, "")]


def test_delete_removes_routes_and_log(tmp_path):
    s, c = teams_db(tmp_path)
    hid = hook(c, routes=[(1, "")])
    other = hook(c, name="other", url=URL2, routes=[(2, "")])
    c.execute("INSERT INTO teams_log(hook_id, kind, ref_id, ts, status) VALUES(?, 'event', 1, 't', 202)", (hid,))
    c.commit()
    assert teams.delete(c, hid) is True and teams.delete(c, hid) is False
    assert teams.get(c, hid) is None and teams.get(c, other) is not None
    assert [r[0] for r in c.execute("SELECT hook_id FROM teams_routes")] == [other]
    assert c.execute("SELECT COUNT(*) FROM teams_log").fetchone()[0] == 0


def test_hooks_for_routing(tmp_path):
    s, c = teams_db(tmp_path)
    every = hook(c, name="every", all_servers=1)
    whole1 = hook(c, name="whole1", url=URL2, routes=[(1, "")])
    alpha = hook(c, name="alpha", url=URL2, routes=[(1, "alpha")])
    gamma = hook(c, name="gamma", url=URL2, routes=[(2, "gamma")])
    off = hook(c, name="off", url=URL2, all_servers=1)
    c.execute("UPDATE teams_hooks SET enabled = 0 WHERE id = ?", (off,))
    c.commit()

    def ids(sid, scope):
        return [h["id"] for h in teams.hooks_for(c, sid, scope)]
    assert ids(1, "alpha") == [every, whole1, alpha]
    assert ids(1, "beta") == [every, whole1]
    assert ids(1, "beta,alpha") == [every, whole1, alpha]
    assert ids(1, "server") == ids(1, None) == ids(1, "") == [every, whole1]      # a project link gets no host event
    assert ids(1, "alpha,server") == [every, whole1]
    assert ids(2, "gamma") == [every, gamma]
    assert ids(2, "alpha") == ids(3, "alpha") == [every]
