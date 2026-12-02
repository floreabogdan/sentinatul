import pytest

from sentinel import actions, projectactions, servers
from tests import probeload
from tests.roles_fixture import as_user, roles_app
from tests.test_actions_server import FEATURES, SHA, STATUS2, meta, on_probe  # noqa: F401  (meta is a fixture)

TAB = "/project/{}/actions"        # plan 02's tab URL; adapt to L.project(slug, key, "actions") if it differs


@pytest.fixture
def app1(tmp_path, meta):
    app, s, c = roles_app(tmp_path)
    on_probe(c)
    return app, s, c


@pytest.mark.parametrize("who,key,forms,code", [
    ("own", "alpha", True, 200), ("mm", "beta", True, 200), ("dd", "alpha", True, 200),
    ("dd", "beta", False, 200), ("vv", "alpha", False, 200), ("v0", "alpha", False, 404),
])
def test_actions_tab_by_role(app1, who, key, forms, code):
    app, s, c = app1
    aid = actions.propose(c, s, "stop_container", {"container": "alpha-php"}, "own", server=servers.get(c, 1))
    r = as_user(app, who).get(TAB.format(key))
    assert r.status_code == code
    if code == 200:
        assert ('value="stop_project"' in r.text) is forms and ('name="commit"' in r.text) is forms
        tab = r.text.split('data-test="hub-tabs"', 1)[1]     # the bell of the shell lists open proposals too
        assert (aid in tab) is (key == "alpha")             # the history lists this project's actions only
        assert ('value="flush"' in r.text) is (forms and key == "alpha")


def test_actions_tab_old_probe(tmp_path, meta):
    app, s, c = roles_app(tmp_path)
    on_probe(c, status={**STATUS2, "actions": list(servers.LEGACY_ACTION_KINDS), "commands": FEATURES[:4]})
    page = as_user(app, "own").get(TAB.format("alpha")).text
    assert "feature actions2" in page and 'value="stop_project"' not in page


def test_suggestions_match_the_probe():
    assert projectactions.SUGGEST == probeload.load().v2["recipes"].SUGGEST
    rows = projectactions.suggestions({"name": "shop", "kind": "magento2", "containers": [{"name": "shop-php"}]})
    assert rows[0] == {"name": "cache-flush", "label": "Magento cache flush", "project": "shop", "user": "root",
                       "timeout": 120, "argv": ["docker", "exec", "-u", "<container user>", "shop-php", "php",
                                                "bin/magento", "cache:flush"]}
    assert projectactions.suggestions({"name": "x", "kind": "", "containers": []}) == []
