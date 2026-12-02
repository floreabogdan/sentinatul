"""The /s/<slug>/ shell: prefix routing, legacy redirects, menus, breadcrumbs (ui-redesign Part A)."""
import pytest
import re
from html import unescape

from sentinel import nav
from tests.roles_fixture import as_user, roles_app

SERVER_HREF = re.compile(r'(?:href|action)="(/(?!s/|static/)[^"]*)"')


def bare_server_links(html):
    """Links to a server page without the /s/<slug>/ prefix ("/" and "/?attention=1" are the Fleet home)."""
    return [h for h in SERVER_HREF.findall(html) if h.split("?")[0] != "/" and nav.is_legacy_page(unescape(h))]


def test_prefix_routes_to_same_handler(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    r = own.get("/s/meridian/findings?p=4", follow_redirects=False)
    assert r.status_code == 200 and "MERIDIAN corp" in r.text


def test_prefix_unknown_or_hidden_server_is_404(tmp_path):
    app, _, c = roles_app(tmp_path)
    own = as_user(app, "own")
    assert own.get("/s/nope/findings").status_code == 404
    assert as_user(app, "vv").get("/s/meridian/findings").status_code == 404      # vv: redwood-staging only
    assert as_user(app, "out").get("/s/redwood-staging/").status_code == 404
    assert own.get("/s/meridian/findings").status_code == 200
    c.execute("UPDATE servers SET enabled = 0 WHERE slug = 'meridian'")
    c.commit()
    assert own.get("/s/meridian/findings").status_code == 404     # disabled


def test_prefix_only_server_pages(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    for p in ("/s/meridian/me", "/s/meridian/admin/users", "/s/meridian/api/probe/v1/hello", "/s/meridian/static/style.css",
              "/s/meridian/audit", "/s/BAD/findings", "/s/meridian/s/meridian/findings", "/s/"):
        assert own.get(p, follow_redirects=False).status_code == 404, p


def test_query_with_keeps_prefix(tmp_path):
    app, _, _ = roles_app(tmp_path)
    r = as_user(app, "own").get("/s/meridian/findings?p=4&q=x")
    assert 'href="/s/meridian/findings?' in r.text      # pager / filter links built by qs()


def test_legacy_server_param_redirects_to_prefix(tmp_path):
    app, _, _ = roles_app(tmp_path)
    r = as_user(app, "own").get("/findings?server=meridian&p=1", follow_redirects=False)
    assert r.status_code == 307 and r.headers["location"] == "/s/meridian/findings?p=1"


def test_bare_page_uses_last_server(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    own.get("/s/meridian/host")
    assert own.get("/eol", follow_redirects=False).headers["location"] == "/s/meridian/eol"
    assert own.get("/vuln/CVE-2099-0005?x=1", follow_redirects=False).headers["location"] == \
        "/s/meridian/vuln/CVE-2099-0005?x=1"


def test_legacy_redirect_never_widens(tmp_path):
    app, _, _ = roles_app(tmp_path)
    vv = as_user(app, "vv")
    r = vv.get("/findings?server=meridian", follow_redirects=False)
    assert r.headers["location"].startswith("/s/redwood-staging/findings")
    assert "No access to that server." in vv.get(r.headers["location"]).text


def test_areas_redirect_to_projects(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    assert own.get("/areas/alpha", follow_redirects=False).headers["location"] == "/s/redwood-staging/project/alpha"
    assert own.get("/project/alpha", follow_redirects=False).headers["location"] == "/s/redwood-staging/project/alpha"
    assert own.get("/areas", follow_redirects=False).headers["location"] == "/s/redwood-staging/projects"
    assert own.get("/s/meridian/areas", follow_redirects=False).headers["location"] == "/s/meridian/projects"
    assert own.get("/s/meridian/software?q=x", follow_redirects=False).headers["location"] == "/software?on=meridian&q=x"


def test_fleet_pages_do_not_redirect(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    for p in ("/mine", "/software", "/me", "/requests"):
        r = own.get(p, follow_redirects=False)
        assert r.status_code in (200, 303) and not r.headers.get("location", "").startswith("/s/"), p


def test_projects_list_replaces_areas(tmp_path):
    app, _, _ = roles_app(tmp_path)
    r = as_user(app, "own").get("/s/redwood-staging/projects")
    assert r.status_code == 200 and "<h1>Projects</h1>" in r.text and "alpha" in r.text
    assert as_user(app, "vv").get("/s/redwood-staging/projects").text.count("beta") == 0


def test_root_is_today_for_everyone(tmp_path):            # UI v2: Today is the landing page
    app, _, _ = roles_app(tmp_path)
    tcs = {name: as_user(app, name) for name in ("own", "mm", "dd", "vv", "out")}
    for name, tc in tcs.items():
        r = tc.get("/", follow_redirects=False)
        assert r.status_code == 200 and "<title>Today" in r.text and 'data-nav="today"' in r.text, name
    r = tcs["own"].get("/fleet", follow_redirects=False)                # Fleet is a page of its own
    assert r.status_code == 200 and 'data-test="fleet-totals"' in r.text


def test_one_server_user_sees_his_server_on_today(tmp_path):    # UI v2 replaces decision 1
    app, _, _ = roles_app(tmp_path)
    for name, slug in (("mm", "redwood-staging"), ("dd", "redwood-staging"), ("vv", "redwood-staging"), ("out", "meridian")):
        html = as_user(app, name).get("/").text
        assert f'href="/s/{slug}/"' in html, name


def test_no_server_user_gets_noserver_page(tmp_path):
    app, _, c = roles_app(tmp_path)
    r = as_user(app, "v0").get("/")          # v0 is a member of redwood-staging without projects
    assert r.status_code in (200, 403)
    c.execute("DELETE FROM server_members WHERE user_id = (SELECT id FROM users WHERE username = 'out')")
    c.commit()
    out = as_user(app, "out")
    r = out.get("/", follow_redirects=False)
    assert r.status_code == 403 and "No servers yet" in r.text


def test_server_overview_at_prefix_root(tmp_path):
    app, _, _ = roles_app(tmp_path)
    r = as_user(app, "own").get("/s/redwood-staging/")
    assert r.status_code == 200 and "P1 · act now" in r.text


def test_old_root_with_server_goes_to_overview(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    assert own.get("/?server=meridian", follow_redirects=False).headers["location"] == "/s/meridian/"
    assert own.get("/fleet", follow_redirects=False).status_code == 200


def test_login_lands_on_fleet_or_overview(tmp_path):
    import time

    import pyotp

    from tests.roles_fixture import PW
    from tests.test_sentinel import csrf
    app, _, _ = roles_app(tmp_path)
    for name, final in (("own", "/"), ("vv", "/")):
        tc = as_user(app, name)
        tc.post("/logout", data={"csrf": csrf(tc.get("/me").text)})
        page = tc.get("/login").text
        r = tc.post("/login", data={"username": name, "password": PW, "csrf": csrf(page)}, follow_redirects=False)
        page = tc.get(r.headers["location"]).text
        r = tc.post(r.headers["location"], data={"code": pyotp.TOTP(tc.secret).at(time.time() + 30), "csrf": csrf(page)})
        assert r.status_code == 200 and str(r.url).endswith(final), (name, r.url)
        assert "<title>Today" in r.text


def test_core_pages_link_with_prefix(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    for p in ("/s/meridian/", "/s/meridian/findings?p=4", "/s/meridian/fixplan?all=1", "/s/meridian/accepted",
              "/s/redwood-staging/", "/s/redwood-staging/findings?p=4", "/s/redwood-staging/fixplan?all=1",
              "/s/redwood-staging/vuln/CVE-2099-0001", "/s/redwood-staging/update?pkg=pkg-a"):
        html = own.get(p).text
        assert not bare_server_links(html) and "server=" not in html, (p, bare_server_links(html))


def test_host_and_inventory_pages_link_with_prefix(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    for t in ("/host", "/access", "/threats", "/actions", "/timeline?days=90", "/map", "/targets", "/eol",
              "/projects", "/project/alpha", "/check/ssh-root"):
        p = "/s/redwood-staging" + t
        r = own.get(p)
        assert r.status_code in (200, 404), p
        assert not bare_server_links(r.text) and "server=" not in r.text, (p, bare_server_links(r.text))


def test_map_links_prefixed(tmp_path):
    app, _, c = roles_app(tmp_path)
    html = as_user(app, "own").get("/s/redwood-staging/map").text
    assert "/s/redwood-staging/project/alpha" in html and 'href="/project/' not in html


def crawl_as(app, name):
    from tests.test_scope_leaks import crawl
    return crawl(as_user(app, name), ["/", "/s/redwood-staging/", "/me", "/admin/users", "/audit",
                                       "/software?q=php", "/requests"], depth=2)


def test_every_server_link_is_prefixed(tmp_path):
    app, _, _ = roles_app(tmp_path)
    for name in ("own", "dd"):
        pages = crawl_as(app, name)
        bad = {p: bare_server_links(t) for p, t in pages.items() if bare_server_links(t)}
        assert not bad, bad
        assert not [p for p, t in pages.items() if "server=" in t], name


def test_server_pages_have_no_hidden_server_id(tmp_path):
    """Server pages post under /s/<slug>/; the member pages (/me, /admin/users/..., /requests and the Members
    tab of the server settings, which posts to /admin/users/<uid>/member) keep their server_id field."""
    app, _, _ = roles_app(tmp_path)
    pages = crawl_as(app, "own")
    assert not [p for p, t in pages.items() if p.startswith("/s/") and "/settings" not in p
                and 'name="server_id"' in t]


def post(tc, path, **data):
    token = re.search(r'name="csrf" value="([^"]+)"', tc.get("/me").text).group(1)
    return tc.post(path, data={"csrf": token, **data}, follow_redirects=False)


def test_post_under_prefix_acts_on_that_server(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    r = post(own, "/s/meridian/actions/propose", kind="ban_ip", ip="203.0.113.7", hours="24")   # not enabled there
    assert r.status_code == 303 and r.headers["location"] == "/s/meridian/actions"


def test_post_server_mismatch_is_400(tmp_path):
    app, _, _ = roles_app(tmp_path)
    r = post(as_user(app, "own"), "/s/meridian/actions/propose", server_id=1, kind="restart_container",
             container="alpha-php")
    assert r.status_code == 400


def test_post_legacy_field_still_works(tmp_path):     # a tab opened before the deploy
    app, _, _ = roles_app(tmp_path)
    r = post(as_user(app, "mm"), "/actions/propose", server_id=1, kind="restart_container", container="alpha-php")
    assert r.status_code == 303 and r.headers["location"].startswith("/s/redwood-staging/actions")


# ---------- A8: two-level menu ----------
def test_server_menu_on_server_pages(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "own").get("/s/meridian/findings").text
    assert 'aria-label="Server menu"' in html and 'href="/s/meridian/fixplan"' in html and 'class="brand" href="/"' in html
    assert 'name="server"' not in html and 'data-test="gear"' in html


def test_fleet_menu_on_fleet_pages(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "own").get("/software").text
    assert 'aria-label="Home menu"' in html and 'href="/software"' in html and 'data-test="admin-link"' in html


def test_host_group_hidden_without_host_view(tmp_path):
    app, _, _ = roles_app(tmp_path)
    assert 'href="/s/redwood-staging/host"' not in as_user(app, "vv").get("/s/redwood-staging/").text
    assert 'href="/s/redwood-staging/host"' in as_user(app, "dd").get("/s/redwood-staging/").text


def test_manage_group_by_permission(tmp_path):
    app, _, _ = roles_app(tmp_path)
    assert "/s/redwood-staging/settings/" in as_user(app, "mm").get("/s/redwood-staging/").text
    assert "/s/redwood-staging/settings/" not in as_user(app, "dd").get("/s/redwood-staging/").text


def test_server_list_only_visible_servers(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    assert 'href="/s/meridian/findings"' in own.get("/s/redwood-staging/findings").text   # same section, other server
    assert 'href="/s/meridian/findings"' in own.get("/s/redwood-staging/vuln/CVE-2099-0001").text   # detail → list
    assert "/s/redwood-staging/" not in as_user(app, "out").get("/s/meridian/").text


def test_logo_and_user_links(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "dd").get("/s/redwood-staging/").text
    assert 'class="brand" href="/"' in html and 'href="/me"' in html


def test_home_menu_lists_the_servers(tmp_path):
    app, _, _ = roles_app(tmp_path)
    assert 'data-nav="srv:redwood-staging"' in as_user(app, "dd").get("/me").text
    own = as_user(app, "own").get("/").text
    assert 'data-nav="srv:redwood-staging"' in own and 'data-nav="srv:meridian"' in own


def test_requests_entry_only_when_the_page_opens(tmp_path):     # X2
    app, _, _ = roles_app(tmp_path)
    for name in ("own", "mm", "dd", "dn", "vv", "vs", "vh", "v0", "out"):
        tc = as_user(app, name)
        linked = 'href="/requests"' in tc.get("/me").text
        assert linked == (tc.get("/requests").status_code == 200), name


def test_requests_badge_counts_what_i_decide(tmp_path):         # X2
    from sentinel import accessreq
    from tests.roles_fixture import user
    app, _, c = roles_app(tmp_path)
    accessreq.create(c, user(c, "dd"), 2, "viewer", "please")
    bell = re.compile(r'id="bell-pop".*?</div>\s*</div>', re.S)
    own = bell.search(as_user(app, "own").get("/me").text).group(0)      # v2: what I decide sits behind the bell
    assert "dd asks for viewer access" in own and 'href="/requests"' in own
    dd = as_user(app, "dd").get("/s/redwood-staging/").text                # his own request: nothing to decide
    assert "dd asks for viewer access" not in dd


def test_my_projects_is_a_fleet_page(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "dd").get("/mine").text
    assert 'class="srvhead"' not in html and 'href="/s/redwood-staging/project/alpha"' in html
    assert "/project/beta" not in html


# ---------- A10: developer toggle ----------
def test_toggle_in_menu_for_developer_only(tmp_path):
    app, _, _ = roles_app(tmp_path)
    dd = as_user(app, "dd").get("/s/redwood-staging/findings").text
    assert 'class="seg scope"' in dd and "scope=all" in dd
    for name in ("vv", "mm", "own"):
        assert 'class="seg scope"' not in as_user(app, name).get("/s/redwood-staging/findings").text, name


# ---------- A9: breadcrumbs and back ----------

def test_vuln_page_has_crumbs_and_back(tmp_path):
    from tests.roles_fixture import A_CVE
    app, _, _ = roles_app(tmp_path)
    tc = as_user(app, "own")
    html = tc.get(f"/s/redwood-staging/vuln/{A_CVE}",
                  headers={"referer": "http://testserver/s/redwood-staging/findings?p=4&q=pkg"}).text
    assert 'class="crumbs"' in html and 'href="/s/redwood-staging/findings?p=4&amp;q=pkg"' in html
    assert 'data-test="crumb-home"' in html and ">redwood-staging<" in html   # v2: home icon › server › page
    vv = as_user(app, "vv").get(f"/s/redwood-staging/vuln/{A_CVE}").text
    assert 'class="crumbs"' in vv
    assert 'href="/s/redwood-staging/findings"' in vv


def test_back_never_points_to_another_server(tmp_path):
    from tests.roles_fixture import A_CVE
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "own").get(f"/s/redwood-staging/vuln/{A_CVE}",
                                   headers={"referer": "http://evil.example/s/redwood-staging/findings?p=9"}).text
    assert "evil.example" not in html and "p=9" not in html



# ---------- independent review (M1, M2, M3, M6) ----------
def test_revoke_on_hidden_server_same_as_missing(tmp_path):      # M1: no existence oracle
    from sentinel import accepted
    app, _, c = roles_app(tmp_path)
    aid = accepted.accept(c, 1, "CVE-2099-0001", None, "a reason", "2027-06-30", "own")
    out = as_user(app, "out")                                      # sees meridian only
    exists = post(out, f"/s/meridian/accepted/{aid}/revoke")
    missing = post(out, "/s/meridian/accepted/99999/revoke")
    legacy = post(out, f"/accepted/{aid}/revoke")
    assert exists.status_code == missing.status_code == legacy.status_code == 404
    assert exists.text == missing.text == legacy.text


def proposed_action(app):
    mm = as_user(app, "mm")
    r = post(mm, "/s/redwood-staging/actions/propose", kind="restart_container", container="alpha-php")
    assert r.status_code == 303
    return r.headers["location"].rsplit("/", 1)[1]


def test_action_gate_hidden_server_same_as_missing(tmp_path):    # M1
    app, _, _ = roles_app(tmp_path)
    aid = proposed_action(app)
    out = as_user(app, "out")
    there = post(out, f"/s/meridian/actions/{aid}/reject")
    missing = post(out, "/s/meridian/actions/nosuchaction/reject")
    assert there.status_code == missing.status_code == 404 and there.text == missing.text


def test_action_of_another_server_redirects_to_its_url(tmp_path):    # M3
    app, _, _ = roles_app(tmp_path)
    aid = proposed_action(app)
    own = as_user(app, "own")
    r = own.get(f"/s/meridian/actions/{aid}", follow_redirects=False)
    assert r.status_code == 307 and r.headers["location"] == f"/s/redwood-staging/actions/{aid}"
    assert as_user(app, "out").get(f"/s/meridian/actions/{aid}", follow_redirects=False).status_code == 404


def test_slug_checked_on_ai_and_poll_routes(tmp_path):            # M2
    app, _, _ = roles_app(tmp_path)
    out = as_user(app, "out")
    assert out.get("/s/redwood-staging/ai/note?key=vuln:CVE-2099-0005").status_code == 404
    assert out.get("/s/doesnotexist/ai/note?key=vuln:CVE-2099-0005").status_code == 404
    own = as_user(app, "own")
    assert own.get("/s/redwood-staging/ai/note?key=vuln:CVE-2099-0001").status_code == 200
    assert own.get("/s/meridian/ai/note?key=host:checks").status_code == 404      # a note of another server
    assert own.get("/s/redwood-staging/ai/note?key=host:checks").status_code == 200
    assert post(own, "/s/meridian/threats/poll").status_code == 404                # CrowdSec is the local host's


def test_error_redirect_ignores_foreign_referer(tmp_path):        # M6
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    token = re.search(r'name="csrf" value="([^"]+)"', own.get("/me").text).group(1)
    r = own.post("/s/meridian/actions/propose", data={"csrf": token, "kind": "ban_ip", "ip": "203.0.113.7", "hours": "24"},
                 headers={"referer": "https://evil.example/s/meridian/actions"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/s/meridian/actions"
    r = own.post("/s/meridian/actions/propose", data={"csrf": token, "kind": "ban_ip", "ip": "203.0.113.7", "hours": "24"},
                 headers={"referer": "http://testserver/s/meridian/actions?state=open"}, follow_redirects=False)
    assert r.headers["location"] == "/s/meridian/actions?state=open"
