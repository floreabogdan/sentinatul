import re
from pathlib import Path

from tests.roles_fixture import as_user, make_client, roles_app
from tests.seed_rich import ALPHA_SITE, rich_app
from tests.test_scope_leaks import B_MARKS, H_MARKS

BASE = "/s/redwood-staging/project"
APP_JS = Path(__file__).parent.parent / "sentinel" / "static" / "v2" / "app.js"
TABS = ("", "containers", "fix", "vulns", "sites", "people")


def _get(tc, key, tab=""):
    return tc.get(f"{BASE}/{key}" + (f"/{tab}" if tab else ""))


def test_tab_roles(tmp_path):
    app, _, _ = roles_app(tmp_path)
    tcs = {who: as_user(app, who) for who in ("own", "mm", "dd", "vv", "v0")}   # one login per user
    for who in ("own", "mm", "dd", "vv"):
        tc = tcs[who]
        for tab in TABS:
            assert _get(tc, "alpha", tab).status_code == 200, (who, tab)
    dd, vv, v0 = tcs["dd"], tcs["vv"], tcs["v0"]
    for tab in TABS:
        assert _get(dd, "beta", tab).status_code == 200, tab          # S10: any project of his server
        assert _get(vv, "beta", tab).status_code == 404, tab          # viewer: assigned projects only
        assert _get(v0, "alpha", tab).status_code == 404, tab
    own = tcs["own"]
    assert _get(own, "alpha", "nope").status_code == 404
    assert _get(own, "alpha", "container").status_code == 404
    assert _get(own, "nope", "fix").status_code == 404


def test_one_tab_per_request(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    over = _get(own, "alpha").text
    assert 'data-test="hub-tabs"' in over and 'class="fixprompt' not in over
    fix = _get(own, "alpha", "fix").text
    assert 'class="fixprompt' in fix and "Project risk" not in fix
    work = _get(own, "alpha", "containers").text
    assert "alpha-php" in work and "Project risk" not in work
    for tab in TABS[1:]:
        assert f'href="{BASE}/alpha/{tab}"' in over, tab
    assert 'href="#tab=' not in over and "data-tab-link" not in over
    assert re.search(rf'<a href="{BASE}/alpha/fix" class="on" aria-current="page">', fix)
    assert f'<a href="{BASE}/alpha">alpha</a>' in fix                # crumb back to the overview


def test_old_project_urls_still_open(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    for old, new in (("/project/alpha", f"{BASE}/alpha"), ("/areas/alpha?x=1", f"{BASE}/alpha?x=1"),
                     ("/project/alpha/fix", f"{BASE}/alpha/fix")):
        r = own.get(old, follow_redirects=False)
        assert r.status_code == 307 and r.headers["location"] == new, old
    assert own.get("/project/alpha").status_code == 200


def test_fix_tab_packages_carry_their_target(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = _get(as_user(app, "own"), "alpha", "fix").text
    pk = re.findall(r'href="(/s/redwood-staging/update\?pkg=[^"]+)"', html)
    assert pk, "the alpha fixture has at least one package to update"
    assert all("&amp;target=" in h or "&target=" in h for h in pk), pk
    body = html.split('data-test="hub-tabs"', 1)[1].split("</main>", 1)[0]   # the tab, not the sidebar/palette
    assert 'href="/s/redwood-staging/fixplan"' not in body                     # #7: no unfiltered plan
    assert "more on the fix plan" not in html


def test_no_scan_empty_state(tmp_path):
    app, _, _ = roles_app(tmp_path)                 # the app's environment: _m2.html needs its filters
    env = _get(as_user(app, "own"), "alpha").template.environment
    m = env.get_template("project/_macros.html").module
    a = {"name": "meta", "tids": []}
    plain = str(m.no_scan(a, None))
    assert "Nothing of this project is scanned" in plain and "project_roots" not in plain
    named = str(m.no_scan(a, {"root": "shop /srv/shop"}))
    assert "Declared in project_roots: <code>shop /srv/shop</code>" in named


def test_containers_tab_links(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    html = _get(own, "alpha", "containers").text
    assert f'href="/s/redwood-staging/map#a-alpha"' in html                     # #5
    assert re.search(r'href="/software\?q=[^"]+&amp;on=redwood-staging"', html)  # #4 image
    assert 'href="/s/redwood-staging/findings?project=' in html                # #11 compose project
    mp = own.get("/s/redwood-staging/map").text
    assert 'id="a-alpha"' in mp and 'id="c-alpha-php"' in mp


def test_people_tab_links_names(tmp_path):
    app, s, c = roles_app(tmp_path)
    mm_id = c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0]
    dd_id = c.execute("SELECT id FROM users WHERE username = 'dd'").fetchone()[0]
    html = _get(as_user(app, "own"), "alpha", "people").text
    assert f'<a href="/admin/users/{mm_id}">mm</a>' in html
    assert f'<a href="/admin/users/{dd_id}">dd</a>' in html
    me = _get(as_user(app, "dd"), "alpha", "people").text
    assert '<a href="/me">dd</a>' in me


def test_people_tab_client_sees_no_names(tmp_path):
    app, s, c = roles_app(tmp_path)
    make_client(c, "dd")
    c.commit()
    html = _get(as_user(app, "dd"), "alpha", "people").text
    assert ">mm<" not in html and "a manager" in html
    assert '<a href="/me">dd</a>' in html


def test_sites_tab_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = _get(as_user(app, "own"), "alpha", "sites").text
    assert f'href="/s/redwood-staging/site/{ALPHA_SITE}"' in html            # #9
    assert f'href="https://{ALPHA_SITE}" rel="noreferrer" target="_blank"' in html       # external icon link
    if 'data-test="certs"' in html:
        assert 'href="/s/redwood-staging/host#certs"' in html                             # #10
    vv = _get(as_user(app, "vv"), "alpha", "sites").text
    assert 'href="/s/redwood-staging/host#certs"' not in vv                                # no host_view


def test_history_tab_is_the_project_timeline(tmp_path):
    app, s, c = rich_app(tmp_path)
    tcs = {who: as_user(app, who) for who in ("own", "dd", "vv")}         # one login per user
    for who in ("own", "dd", "vv"):
        html = _get(tcs[who], "alpha", "history").text
        assert 'data-test="timeline"' in html, who
        assert "alpha-event-ok" in html, who
        assert "host-event-secret" not in html, who
    beta = _get(tcs["dd"], "beta", "history").text
    assert "alpha-event-ok" not in beta
    own = _get(tcs["own"], "alpha", "history?days=30").text
    assert 'aria-current="true">30 days' in own
    tab = own.split('data-test="hub-tabs"', 1)[1].split("</main>", 1)[0]   # the palette lists "Audit log"
    assert "Audit" not in tab and "CrowdSec" not in tab


def test_hash_map_in_app_js(tmp_path):
    js = APP_JS.read_text()
    assert ('var HUB_TABS = {overview: "", work: "containers", fix: "fix", vulns: "vulns", '
            'sites: "sites", people: "people"};') in js
    assert "location.replace(" in js and "data-hub-base" in js
    assert 'fetch("/ai/note' not in js and 'fetch(PREFIX + "/ai/note' in js
    app, _, _ = roles_app(tmp_path)
    html = _get(as_user(app, "own"), "alpha").text
    assert f'data-hub-base="{BASE}/alpha"' in html


def test_overview_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    own_tc = as_user(app, "own")
    html = _get(own_tc, "alpha").text
    assert 'href="/s/redwood-staging/findings?area=alpha&amp;kind=image"' in html            # #12
    assert 'href="/s/redwood-staging/findings?area=alpha&amp;kind=lockfile"' in html
    mm_id = c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0]
    assert f'<a href="/admin/users/{mm_id}">mm</a>' in html                                # #8
    assert f'href="/s/redwood-staging/site/{ALPHA_SITE}"' in html              # Websites card
    cards = own_tc.get("/s/redwood-staging/projects").text
    assert 'href="/s/redwood-staging/project/alpha"' in cards                               # #61 one encoding
    assert 'href="/s/redwood-staging/project/alpha"' in as_user(app, "dd").get("/mine").text


HUB_PAGES = ["", "/containers", "/fix", "/vulns", "/sites", "/people", "/history", "/container/alpha-php"]


def test_hub_scope_leaks(tmp_path):
    app, s, c = rich_app(tmp_path)
    vv = as_user(app, "vv")                                          # viewer of alpha only, no host_view
    for tail in HUB_PAGES:
        r = vv.get(f"{BASE}/alpha{tail}")
        assert r.status_code == 200, tail
        assert not [m for m in B_MARKS + H_MARKS if m in r.text], tail
        assert vv.get(f"{BASE}/beta{tail.replace('alpha-php', 'beta-php')}").status_code == 404, tail
    make_client(c, "dd")
    dd = as_user(app, "dd")
    for tail in HUB_PAGES:
        html = dd.get(f"{BASE}/alpha{tail}").text
        assert ">mm<" not in html and ">own<" not in html, tail      # client rule: no other person's name
