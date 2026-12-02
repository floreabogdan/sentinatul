from sentinel import menu
from tests.links_fixture import links_db
from tests.roles_fixture import user


def keys(groups):
    return [i.key for g in groups for i in g.items]


def test_owner_sees_agent_pages(tmp_path):
    s, c = links_db(tmp_path)
    c.execute("INSERT INTO link_suggestions(server_id, project_key, field, value, token_id, created_at)"
              " VALUES(1, 'alpha', 'env', 'dev', 0, '2026-11-28T00:00:00+00:00')")
    c.commit()
    agents = next(g for g in menu.admin_menu(c, user(c, "own")) if g.label == "Agents")
    assert [(i.key, i.url, i.icon) for i in agents.items] == [("links", "/admin/links", "link"),
                                                              ("tokens", "/admin/tokens", "key"),
                                                              ("fix_orders", "/admin/fix-orders", "fix")]
    assert agents.items[0].badge == 1 and agents.items[1].badge is None


def test_others_never_see_agent_pages(tmp_path):
    s, c = links_db(tmp_path)
    for who in ("mm", "dd", "vv", "out"):
        assert not {"links", "tokens", "fix_orders"} & set(keys(menu.admin_menu(c, user(c, who)))), who


def test_active_keys():
    assert menu.active_key("admin", "/admin/links") == "links"
    assert menu.active_key("admin", "/admin/tokens") == "tokens"
    assert menu.active_key("admin", "/admin/fix-orders") == "fix_orders"
