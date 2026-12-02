"""Roles (part 3): what each role sees on the snapshot pages, and the developer's "only mine" toggle."""
from sentinel import access
from tests.roles_fixture import A_CVE, B_CVE, H_CVE, as_user, roles_app, user

PAGES = ["/", "/areas", "/map", "/targets", "/fixplan", "/eol", "/mine"]
B_MARKS = ["beta-php", B_CVE, "/project/beta"]
H_MARKS = ["host-os", H_CVE]


def _has_b(text):
    return [m for m in B_MARKS if m in text]


def test_viewer_pages_show_only_A(tmp_path):
    app, _, _ = roles_app(tmp_path)
    vv = as_user(app, "vv")
    for path in PAGES:
        r = vv.get(path)
        assert r.status_code == 200, path
        assert "alpha" in r.text, path
        assert not _has_b(r.text), (path, _has_b(r.text))
        assert not [m for m in H_MARKS if m in r.text], path      # no host item: no host target either
    assert 'href="/threats"' not in vv.get("/").text and 'href="/host"' not in vv.get("/areas").text


def test_viewer_without_projects_sees_nothing(tmp_path):
    app, _, _ = roles_app(tmp_path)
    v0 = as_user(app, "v0")
    for path in PAGES:
        r = v0.get(path)
        assert r.status_code == 200, path
        for m in ["alpha-php", "beta-php", "host-os", A_CVE, B_CVE, H_CVE, "/project/alpha", "/project/beta"]:
            assert m not in r.text, (path, m)
        assert 'title="P1 open"' not in r.text, path      # the P1 counter of the menu is 0


def test_developer_toggle(tmp_path):
    app, _, _ = roles_app(tmp_path)
    dd = as_user(app, "dd")
    r = dd.get("/areas")
    assert "/project/alpha" in r.text and "/project/beta" not in r.text
    assert '>Only mine</a>' in r.text and 'href="/s/redwood-staging/projects?scope=all"' in r.text
    assert "/project/beta" in dd.get("/areas?scope=all").text
    r = dd.get("/areas")                                     # remembered for this server
    assert "/project/beta" in r.text and 'class="on" aria-current="true">All projects</a>' in r.text
    assert "/project/beta" not in dd.get("/areas?scope=mine").text
    # a developer without projects sees everything and has no toggle
    dn = as_user(app, "dn")
    r = dn.get("/areas")
    assert "/project/alpha" in r.text and "/project/beta" in r.text and 'class="toggle"' not in r.text


def test_viewer_scope_param_ignored(tmp_path):
    app, _, _ = roles_app(tmp_path)
    vv = as_user(app, "vv")
    r = vv.get("/areas?scope=all")
    assert "/project/alpha" in r.text and "/project/beta" not in r.text and 'class="toggle"' not in r.text
    assert "/project/beta" not in vv.get("/areas").text


def test_project_page_outside_scope_404(tmp_path):
    app, _, _ = roles_app(tmp_path)
    vv, dd = as_user(app, "vv"), as_user(app, "dd")
    assert vv.get("/project/beta").status_code == 404
    assert vv.get("/project/alpha").status_code == 200
    assert dd.get("/project/beta").status_code == 200        # developers may open every project
    assert as_user(app, "v0").get("/project/alpha").status_code == 404


def test_non_member_server_404(tmp_path):
    app, _, _ = roles_app(tmp_path)
    out = as_user(app, "out")
    for path in ["/", "/areas", "/targets", "/project/alpha"]:
        r = out.get(path + "?server=redwood-staging")
        assert r.status_code in (200, 404), path
        assert "alpha" not in r.text and "beta-php" not in r.text and A_CVE not in r.text, path
    assert "No access to that server." in out.get("/?server=redwood-staging").text


def test_removed_member_falls_back(tmp_path):
    app, _, c = roles_app(tmp_path)
    access.set_member(c, user(c, "dd")["id"], 2, "viewer", "test")
    dd = as_user(app, "dd")
    assert "MERIDIAN corp" in dd.get("/?server=meridian").text
    access.remove_member(c, user(c, "dd")["id"], 2)
    r = dd.get("/")
    assert r.status_code == 200 and "alpha" in r.text and "gamma" not in r.text
    access.remove_member(c, user(c, "dd")["id"], 1)
    r = dd.get("/")
    assert r.status_code == 403 and "alpha" not in r.text       # the "No servers" page
