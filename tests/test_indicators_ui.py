"""The indicators page /host/indicators (whole server or ?project=), acknowledge and sample download (A12)."""
from __future__ import annotations

import hashlib
import re

import pytest

from sentinel import indicators
from tests.roles_fixture import as_user, roles_app
from tests.test_indicators_ingest import finding, payload
from tests.test_sentinel import csrf

AREAS_MAP = [("alpha", "/var/www/docker/alpha"), ("beta", "/var/www/docker/beta")]
ALPHA = "/var/www/docker/alpha/pub/media/shell.php"
BETA = "/var/www/docker/beta/pub/media/other.php"
SAMPLE = b"<?php eval(base64_decode($_POST['x']));\n"
SAMPLE_SHA = hashlib.sha256(SAMPLE).hexdigest()
PAGE = "/host/indicators"
LOC = "/s/redwood-staging/host/indicators"


@pytest.fixture
def app(tmp_path):
    app, s, c = roles_app(tmp_path)
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    p = payload([finding(path=ALPHA, snippet="<script>alert(1)</script>"),
                 dict(finding(path=BETA, rule="request-var-call", sha="b" * 64), sample=SAMPLE_SHA)])
    indicators.ingest(c, srv, p, AREAS_MAP)
    d = indicators.samples_dir(s, srv["slug"])
    d.mkdir(parents=True)
    (d / SAMPLE_SHA).write_bytes(SAMPLE)
    return app, s, c


def iid(c, path, server_id=1):
    return c.execute("SELECT id FROM indicators WHERE server_id = ? AND path = ?", (server_id, path)).fetchone()[0]


def section(html: str) -> str:
    m = re.search(r'<div class="sv indicators" id="indicators">.*', html, re.S)
    return m.group(0) if m else ""


def ack(tc, i, token=True, server_id=1, page=PAGE):
    data = {"server_id": str(server_id), "back": PAGE}
    if token:
        data["csrf"] = csrf(tc.get(page, follow_redirects=True).text)
    return tc.post(f"/host/indicators/{i}/ack", data=data, follow_redirects=False)


def test_page_shows_indicators(app):
    a, s, c = app
    html = section(as_user(a, "own").get(PAGE + "?server=redwood-staging", follow_redirects=True).text)
    assert "Signs of compromise" in html and ALPHA in html and BETA in html
    assert "eval-decode" in html and "Acknowledge" in html
    assert "plain user" not in html and "can be faked" not in html             # a root probe: no banner


def test_no_section_before_indicators(tmp_path):
    a, s, c = roles_app(tmp_path)
    html = section(as_user(a, "own").get(PAGE).text)
    assert "No indicators yet" in html and "Acknowledge" not in html


def test_banner_for_plain_user_probe(app):
    a, s, c = app
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    indicators.ingest(c, srv, payload([finding(path=ALPHA)], as_root=False, user="oakdale"), AREAS_MAP)
    html = section(as_user(a, "own").get(PAGE).text)
    assert "This probe runs as the same user an attacker would use: its data can be faked." in html
    assert "oakdale" in html


def test_availability_lists_needs_root(app):
    a, s, c = app
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    p = payload([], as_root=False, user="oakdale")
    p["areas"]["crontab"]["parts"] = [{"name": "other users' crontabs", "status": "needs-root"}]
    p["areas"]["processes"] = {"status": "needs-root", "reason": "hidepid", "scope": "all", "parts": []}
    p["areas"]["persistence"]["scope"] = "own-user"
    indicators.ingest(c, srv, p, AREAS_MAP)
    html = section(as_user(a, "own").get(PAGE).text)
    assert html.count("not available without root") == 2
    assert "other users&#39; crontabs" in html and "own user only" in html
    assert 'class="tag needs-root"' in html


def test_area_page_shows_only_its_findings(app):
    a, s, c = app
    dd = as_user(a, "dd")
    html = section(dd.get(PAGE + "?project=alpha").text)
    assert ALPHA in html and BETA not in html
    note = dd.get("/project/alpha").text
    assert "sign of compromise in this project" in note and LOC + "?project=alpha" in note
    assert dd.get(PAGE + "?project=beta").status_code == 404     # not his project
    assert "Crontabs" not in html                       # the availability list is the host page's
    assert "Acknowledge" not in html                    # a developer may read, not acknowledge


def test_ack_needs_accept_perm(app):
    a, s, c = app
    assert ack(as_user(a, "dd"), iid(c, ALPHA)).status_code == 403
    assert len(indicators.open_for(c, 1)) == 2
    mm = as_user(a, "mm")
    r = ack(mm, iid(c, ALPHA))
    assert r.status_code == 303 and r.headers["location"] == LOC
    assert [x["path"] for x in indicators.open_for(c, 1)] == [BETA]
    row = indicators.get(c, 1, iid(c, ALPHA))
    assert row["ack_by"] == "mm"
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'indicator acknowledged' AND server_id = 1"
                     ).fetchone()[0] == 1
    html = section(mm.get(PAGE).text)
    assert "Acknowledged or gone (1)" in html and "acknowledged by mm" in html


def test_ack_requires_csrf(app):
    a, s, c = app
    assert ack(as_user(a, "own"), iid(c, ALPHA), token=False).status_code == 400
    assert len(indicators.open_for(c, 1)) == 2


def test_ack_other_server_iid_404(app):
    a, s, c = app
    meridian = c.execute("SELECT * FROM servers WHERE id = 2").fetchone()
    indicators.ingest(c, meridian, payload([finding(path="/var/www/docker/gamma/x.php")]), [])
    other = iid(c, "/var/www/docker/gamma/x.php", 2)
    assert ack(as_user(a, "own"), other, server_id=1).status_code == 404
    assert ack(as_user(a, "mm"), other, server_id=2).status_code == 404        # not a member of meridian
    assert len(indicators.open_for(c, 2)) == 1


def test_ack_back_stays_local(app):
    a, s, c = app
    tc = as_user(a, "own")
    data = {"csrf": csrf(tc.get(PAGE).text), "server_id": "1", "back": "//evil.example/x"}
    r = tc.post(f"/host/indicators/{iid(c, ALPHA)}/ack", data=data, follow_redirects=False)
    assert r.headers["location"] == LOC
    data["back"] = PAGE + "?project=alpha"
    data["csrf"] = csrf(tc.get(PAGE).text)
    r = tc.post(f"/host/indicators/{iid(c, BETA)}/ack", data=data, follow_redirects=False)
    assert r.headers["location"] == LOC + "?project=alpha"


def test_viewer_without_host_view_404(app):
    a, s, c = app
    tc = as_user(a, "vv")
    assert tc.get("/host").status_code == 404 and tc.get(PAGE).status_code == 404
    assert tc.get(f"/host/indicators/sample/{SAMPLE_SHA}").status_code == 404
    assert "compromise" not in tc.get("/project/alpha").text


def test_sample_download_headers(app):
    a, s, c = app
    own = as_user(a, "own")
    html = section(own.get(PAGE).text)
    assert f"/s/redwood-staging/host/indicators/sample/{SAMPLE_SHA}" in html
    r = own.get(f"/host/indicators/sample/{SAMPLE_SHA}")
    assert r.status_code == 200 and r.content == SAMPLE
    assert r.headers["content-type"] == "text/plain; charset=utf-8"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["content-disposition"] == f'attachment; filename="{SAMPLE_SHA}.txt"'
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'indicator sample downloaded'").fetchone()[0] == 1
    assert own.get("/host/indicators/sample/" + "0" * 64).status_code == 404
    assert own.get("/host/indicators/sample/..%2Fw.db").status_code == 404


def test_sample_superuser_only(app):
    """Batch 11: samples are for the owner only — a developer and a server manager get 404 and no link."""
    a, s, c = app
    for name in ("dd", "mm"):
        tc = as_user(a, name)
        assert tc.get(f"/host/indicators/sample/{SAMPLE_SHA}").status_code == 404
        assert "/host/indicators/sample/" not in tc.get(PAGE).text
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'indicator sample downloaded'").fetchone()[0] == 0


def test_snippet_escaped(app):
    a, s, c = app
    html = section(as_user(a, "own").get(PAGE).text)
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html and "<script>alert" not in html


def test_page_works_without_js(app):
    a, s, c = app
    html = section(as_user(a, "own").get(PAGE).text)
    assert "<script" not in html
    assert not re.search(r"<[^>]*\son[a-z]+=", html) and "style=" not in html
    assert 'method="post" action="/s/redwood-staging/host/indicators/' in html and 'data-panel="closed"' not in html


def test_anonymous_goes_to_login(app):
    from fastapi.testclient import TestClient
    a, s, c = app
    tc = TestClient(a)
    r = tc.post(f"/host/indicators/{iid(c, ALPHA)}/ack", data={"csrf": "x", "server_id": "1"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    r = tc.get(f"/host/indicators/sample/{SAMPLE_SHA}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    assert len(indicators.open_for(c, 1)) == 2


def test_new_routes_registered(app):
    a, s, c = app
    posts = {r.path for r in a.routes if "POST" in getattr(r, "methods", ())}
    assert {"/host/indicators/{iid}/ack", "/admin/servers/{sid}/indicators"} <= posts
    assert PAGE in {r.path for r in a.routes if "GET" in getattr(r, "methods", ())}


def test_menu_item_and_badge(app):
    a, s, c = app
    html = as_user(a, "own").get(PAGE).text
    assert 'data-nav="indicators"' in html and 'data-nav="indicators" data-tip="Compromise" class="on"' in html
    vv = as_user(a, "vv").get("/project/alpha")
    assert vv.status_code == 200 and 'data-nav="indicators"' not in vv.text


def post_hosts(tc, hosts, token=True, server_id=1):
    data = {"server_id": str(server_id), "hosts": hosts}
    if token:
        data["csrf"] = csrf(tc.get(PAGE).text)
    return tc.post("/host/indicators/script-hosts", data=data, follow_redirects=False)


def test_script_hosts_owner_and_manager_only(app):
    a, s, c = app
    assert post_hosts(as_user(a, "dd"), "a.example").status_code == 403
    assert "/host/indicators/script-hosts" not in as_user(a, "vh").get(PAGE).text
    mm = as_user(a, "mm")
    assert "Allowed script hosts of this server (0)" in section(mm.get(PAGE).text)
    r = post_hosts(mm, "a.example\nb.example")
    assert r.status_code == 303 and r.headers["location"] == LOC + "#tab=hosts"
    assert c.execute("SELECT ind_script_hosts FROM servers WHERE id = 1").fetchone()[0] == "a.example\nb.example"
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'indicator script hosts' AND username = 'mm'"
                     " AND server_id = 1").fetchone()[0] == 1
    assert "Allowed script hosts of this server (2)" in section(mm.get(PAGE).text)


def test_script_hosts_requires_csrf_and_valid_hosts(app):
    a, s, c = app
    own = as_user(a, "own")
    assert post_hosts(own, "a.example", token=False).status_code == 400
    r = post_hosts(own, "a.example\nhttps://evil.example/x.js")
    assert r.status_code == 303
    assert c.execute("SELECT ind_script_hosts FROM servers WHERE id = 1").fetchone()[0] == ""
    post_hosts(own, "\n".join(f"h{i}.example" for i in range(101)))
    assert c.execute("SELECT ind_script_hosts FROM servers WHERE id = 1").fetchone()[0] == ""


def test_script_hosts_other_server_needs_membership(app):
    a, s, c = app
    assert post_hosts(as_user(a, "mm"), "a.example", server_id=2).status_code in (403, 404)
    assert c.execute("SELECT ind_script_hosts FROM servers WHERE id = 2").fetchone()[0] == ""


def test_host_page_limits_rows_to_the_users_projects(app):
    """Review M8: a developer limited to alpha sees alpha's findings and the host-wide ones, not beta's."""
    a, s, c = app
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    p = payload([finding(path=ALPHA), dict(finding(path=BETA, rule="request-var-call", sha="b" * 64)),
                 finding(path="/etc/cron.d/evil", rule="shell-download-exec", area="crontab", sha="c" * 64)])
    indicators.ingest(c, srv, p, AREAS_MAP)
    html = section(as_user(a, "dd").get(PAGE).text)
    assert ALPHA in html and "/etc/cron.d/evil" in html and BETA not in html
    full = section(as_user(a, "mm").get(PAGE).text)
    assert ALPHA in full and BETA in full and "/etc/cron.d/evil" in full


def test_script_hosts_shared_cdns_refused_path_shared_warned(app):
    """Review round 3 M2: per-customer CDN names are refused bare; path-shared hosts are saved with a warning."""
    for h in ("b-cdn.net", "global.ssl.fastly.net", "akamaized.net", "r2.cloudflarestorage.com"):
        assert indicators.parse_script_hosts(h)[1], h
    assert indicators.parse_script_hosts("acme.b-cdn.net") == (["acme.b-cdn.net"], [])
    assert indicators.path_shared("cdn.jsdelivr.net") and indicators.path_shared("s3.eu-west-1.amazonaws.com")
    assert not indicators.path_shared("acme.s3.eu-west-1.amazonaws.com")
    a, s, c = app
    own = as_user(a, "own")
    post_hosts(own, "cdn.jsdelivr.net")
    assert c.execute("SELECT ind_script_hosts FROM servers WHERE id = 1").fetchone()[0] == "cdn.jsdelivr.net"
    assert "serve anybody&#39;s files under a path" in own.get(PAGE).text
