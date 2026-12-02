import re

import pytest

from sentinel import projecthub
from tests.roles_fixture import as_user
from tests.seed_rich import ROLES, rich_app


@pytest.fixture(scope="module")
def rich(tmp_path_factory):
    return rich_app(tmp_path_factory.mktemp("pages2"))


_CLIENTS: dict = {}


def client(app, role):
    """One logged-in client per role and app: as_user enrolls 2FA on the first login, a second as_user of the same
    user on the same database finds no secret to read."""
    key = (id(app), role)
    if key not in _CLIENTS:
        _CLIENTS[key] = as_user(app, role)
    return _CLIENTS[key]


def project_url(c, key):
    slug = c.execute("SELECT s.slug FROM projects p JOIN servers s ON s.id = p.server_id WHERE p.key = ?",
                     (key,)).fetchone()[0]
    return f"/s/{slug}/project/{key}"


def linked_tabs(html, base):
    return set(re.findall(re.escape(base) + r'/([a-z][a-z0-9-]*)"', html))


@pytest.mark.parametrize("role", ROLES)
def test_every_tab_for_every_role(rich, role):
    app, s, c = rich
    tc = client(app, role)
    base = project_url(c, "alpha")
    over = tc.get(base)
    assert over.status_code == 200
    links = linked_tabs(over.text, base)
    for parent in ("containers", "sites", "config"):       # next6 plan 05: a sub-tab is linked on its parent's page
        if parent in links:
            links |= linked_tabs(tc.get(f"{base}/{parent}").text, base)
    ids = [t.id for t in projecthub.ordered() if t.id]
    assert links <= set(ids) | {"container"}, links - set(ids)
    for tab in ids:
        r = tc.get(f"{base}/{tab}")
        if tab in links:
            assert r.status_code == 200, (role, tab, r.status_code)
            assert "Traceback" not in r.text and 'style="' not in r.text and "<script>" not in r.text
        else:
            assert r.status_code in (403, 404), (role, tab, r.status_code)
    if role == "own":
        assert links >= set(ids), set(ids) - links     # the owner sees every tab of a 2.0 project, People too


def test_viewer_sees_no_tab_of_a_foreign_project(rich):
    app, s, c = rich
    vv = client(app, "vv")
    base = project_url(c, "beta")
    for tab in [""] + [t.id for t in projecthub.ordered() if t.id]:
        assert vv.get(base + (f"/{tab}" if tab else "")).status_code == 404, tab
