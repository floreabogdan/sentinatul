"""next6 plan 01, Task 13: the admin menu item and the rich seed."""
from sentinel import menu, teams
from tests.roles_fixture import as_user, make_roles_db, user
from tests.seed_rich import rich_app


def keys(groups, label):
    return [i.key for g in groups if g.label == label for i in g.items]


def test_the_owner_menu_has_teams_alerts(tmp_path):
    s, c = make_roles_db(tmp_path)
    own = menu.admin_menu(c, user(c, "own"))
    assert keys(own, "System") == ["audit", "intel", "teams", "cloudflare", "status"]   # Cloudflare plan Task 5
    item = next(i for g in own for i in g.items if i.key == "teams")
    assert (item.label, item.url, item.icon) == ("Teams alerts", "/admin/teams", "bell")
    for who in ("mm", "dd", "vv", "out"):
        assert "teams" not in [i.key for g in menu.admin_menu(c, user(c, who)) for i in g.items], who
    assert menu.active_key("admin", "/admin/teams") == "teams"
    assert menu.active_key("admin", "/admin/teams/3") == "teams"


def test_the_rich_seed_has_one_disabled_teams_link(tmp_path):
    app, s, c = rich_app(tmp_path)
    hid = app.state.seed["teams_hook"]
    [one] = teams.listing(c)
    assert (one["id"], one["name"], one["enabled"], one["min_severity"]) == (hid, "ops channel", 0, "high")
    assert [(r["server_id"], r["whole"], r["keys"]) for r in one["routes"]] == [(1, False, ["alpha"])]
    calls = []
    assert teams.send_pending(c, s, post=lambda url, card: calls.append(url) or (202, "")) == \
        {"sent": 0, "failed": 0, "skipped": 0}
    assert calls == []
    tc = as_user(app, "own")
    assert "ops channel" in tc.get("/admin/teams").text
    assert tc.get(f"/admin/teams/{hid}?server=1").status_code == 200
