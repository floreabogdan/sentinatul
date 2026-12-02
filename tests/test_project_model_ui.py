# tests/test_project_model_ui.py
from tests.project_model_fixture import seed_model
from tests.roles_fixture import as_user, roles_app

BASE = "/s/redwood-staging/project"


def _app(tmp_path, seeded=True):
    app, s, c = roles_app(tmp_path)
    if seeded:
        seed_model(c, s)
    return app, s, c


def test_overview_facts_roles(tmp_path):
    app, _, _ = _app(tmp_path)
    tcs = {who: as_user(app, who) for who in ("own", "mm", "dd", "vv")}   # a second login needs the TOTP code
    for who, tc in tcs.items():
        html = tc.get(f"{BASE}/alpha").text
        assert 'data-test="facts"' in html and "magento2" in html, who
        assert "Alpha-doc-text" in html and "<script>alert(1)</script>" not in html, who
        assert "&lt;script&gt;" in html, who
    assert tcs["vv"].get(f"{BASE}/beta").status_code == 404


def test_overview_empty_with_19_probe(tmp_path):
    app, _, _ = _app(tmp_path, seeded=False)
    html = as_user(app, "own").get(f"{BASE}/alpha").text
    assert "No project facts yet" in html and "part discovery" in html


def test_meta_only_fix_and_vulns(tmp_path):
    app, _, _ = _app(tmp_path)
    own = as_user(app, "own")
    for tab in ("fix", "vulns"):
        html = own.get(f"{BASE}/media/{tab}").text
        assert 'data-test="meta-only"' in html and "project_roots" in html and '"/srv"' in html, tab
    assert 'data-test="meta-only"' not in own.get(f"{BASE}/alpha/fix").text


from tests.roles_fixture import user

DISC = "/s/redwood-staging/discovery"


def test_discovery_roles(tmp_path):
    app, s, c = _app(tmp_path)
    c.execute("INSERT INTO user_projects(user_id, server_id, item) VALUES (?, 1, 'gone-shop')", (user(c, "vv")["id"],))
    c.commit()
    own = as_user(app, "own").get(DISC).text
    assert all(w in own for w in ("lonely", "old.example.ro", "/srv/media", "gone-shop", 'data-test="stale"'))
    mm = as_user(app, "mm").get(DISC).text
    assert "lonely" in mm and "gone-shop" not in mm
    vv = as_user(app, "vv").get(DISC)
    assert vv.status_code == 200 and "lonely" not in vv.text and "/project/beta" not in vv.text
    assert "/project/alpha" in vv.text


def test_discovery_empty_with_19_probe(tmp_path):
    app, _, _ = _app(tmp_path, seeded=False)
    html = as_user(app, "own").get(DISC).text
    assert "Nothing discovered yet" in html and "part discovery" in html


def test_map_tab_roles(tmp_path):
    app, _, _ = _app(tmp_path)
    tcs = {who: as_user(app, who) for who in ("own", "mm", "dd", "vv")}   # a second login needs the TOTP code
    for who, tc in tcs.items():
        r = tc.get(f"{BASE}/alpha/map")
        assert r.status_code == 200 and '<svg class="map pmap"' in r.text, who
        assert f'href="{BASE}/alpha/container/alpha-db"' in r.text, who
        assert ' style="' not in r.text.split('<svg class="map pmap"')[1].split("</svg>")[0], who
    assert tcs["vv"].get(f"{BASE}/beta/map").status_code == 404
    assert f'href="{BASE}/alpha/map"' in tcs["own"].get(f"{BASE}/alpha").text   # tab bar


def test_map_tab_empty_with_19_probe(tmp_path):
    app, _, _ = _app(tmp_path, seeded=False)
    html = as_user(app, "own").get(f"{BASE}/alpha/map").text
    assert "No diagram yet" in html and "part topology" in html


def test_containers_tab_and_stopped_container_page(tmp_path):
    app, _, _ = _app(tmp_path)
    tcs = {who: as_user(app, who) for who in ("own", "mm", "dd", "vv")}   # a second login needs the TOTP code
    for who, tc in tcs.items():
        tab = tc.get(f"{BASE}/alpha/containers").text
        assert 'data-test="containers-model"' in tab and f'href="{BASE}/alpha/container/alpha-db"' in tab, who
        page = tc.get(f"{BASE}/alpha/container/alpha-db")
        assert page.status_code == 200 and 'id="facts"' in page.text and "3306" in page.text, who
    vv = tcs["vv"].get(f"{BASE}/alpha/container/alpha-php").text
    assert "another project" in vv and "beta-php" not in vv
    assert "beta-php" in tcs["own"].get(f"{BASE}/alpha/container/alpha-php").text
    assert tcs["own"].get(f"{BASE}/alpha/container/beta-php").status_code == 404


def test_containers_empty_with_19_probe(tmp_path):
    app, _, _ = _app(tmp_path, seeded=False)
    tc = as_user(app, "own")
    html = tc.get(f"{BASE}/alpha/containers").text
    assert "No container details yet" in html and "part topology" in html
    assert tc.get(f"{BASE}/alpha/container/alpha-db").status_code == 404


from tests.project_model_fixture import PROJECTS  # noqa: E402
from tests.roles_fixture import make_client  # noqa: E402


def test_git_tab_roles(tmp_path):
    app, _, _ = _app(tmp_path)
    tcs = {who: as_user(app, who) for who in ("own", "mm", "dd", "vv")}   # a second login needs the TOTP code
    for who, tc in tcs.items():
        html = tc.get(f"{BASE}/alpha/git").text
        assert 'data-test="dirty"' in html and "Ana Secret-Author" in html, who
        assert "Bob Beta-Author" not in html, who
    assert tcs["vv"].get(f"{BASE}/beta/git").status_code == 404


def test_git_tab_hides_names_from_clients(tmp_path):
    app, _, c = _app(tmp_path)
    make_client(c, "vv")
    html = as_user(app, "vv").get(f"{BASE}/alpha/git").text
    assert "Ana Secret-Author" not in html and " authors" in html
    assert f'<code>{PROJECTS["projects"][0]["git"]["head"][:12]}</code>' in html          # hash still shown


def test_git_tab_empty_with_19_probe(tmp_path):
    app, _, _ = _app(tmp_path, seeded=False)
    html = as_user(app, "own").get(f"{BASE}/alpha/git").text
    assert "No git facts yet" in html and "part gitfacts" in html
