from sentinel import links
from sentinel.links import Viewer
from tests.roles_fixture import as_user, make_client, make_roles_db, roles_app, user


def test_entity_urls():
    assert links.server("meridian") == "/s/meridian/"
    assert links.project("meridian", "alpha") == "/s/meridian/project/alpha"
    assert links.project("meridian", "alpha", "fix") == "/s/meridian/project/alpha/fix"
    assert links.project("meridian", "a b") == "/s/meridian/project/a%20b"
    assert links.container("meridian", "alpha", "alpha-php") == "/s/meridian/project/alpha/container/alpha-php"
    assert links.container("meridian", "", "lonely") == "/s/meridian/discovery#c-lonely"
    assert links.image("meridian", "php:8.2-fpm") == "/software?q=php%3A8.2-fpm&on=meridian"
    assert links.cve("meridian", "CVE-2099-0001") == "/s/meridian/vuln/CVE-2099-0001"
    assert links.cve(None, "CVE-2099-0001") == "/urgent?q=CVE-2099-0001"
    assert links.pkg("meridian", "openssl") == "/s/meridian/update?pkg=openssl"
    assert links.pkg("meridian", "openssl", 7) == "/s/meridian/update?pkg=openssl&target=7"
    assert links.ip("meridian", "2001:db8::1") == "/s/meridian/ip/2001:db8::1"
    assert links.site("meridian", "alpha.example.com") == "/s/meridian/site/alpha.example.com"
    assert links.target("meridian", 7) == "/s/meridian/findings?target=7"
    assert links.target("meridian", 7, q="CVE-2099-0001") == "/s/meridian/findings?target=7&q=CVE-2099-0001"
    assert links.findings("meridian", area="alpha", p=4, kind="") == "/s/meridian/findings?area=alpha&p=4"
    assert links.findings("meridian") == "/s/meridian/findings"
    assert links.event("meridian", 12) == "/s/meridian/triage/event/12"
    assert links.event("meridian", {"id": 12, "ref": "/vuln/X"}) == "/s/meridian/triage/event/12"
    assert links.action("meridian", "a1") == "/s/meridian/actions/a1"
    assert links.report("meridian", "alpha", "M2026-11") == "/s/meridian/project/alpha/reports?period=M2026-11"
    assert links.server_report("meridian") == "/s/meridian/report"
    assert links.server_report("meridian", "2026-11") == "/s/meridian/report?month=2026-11"
    assert links.check("meridian", "ssh_keys") == "/s/meridian/check/ssh_keys"
    assert links.sshkey("meridian", "SHA256:a+b/c") == "/s/meridian/access/key?fp=SHA256%3Aa%2Bb%2Fc"
    assert links.remedy("meridian", 5) == "/s/meridian/fixplan/5"
    assert links.cert("meridian") == "/s/meridian/host#certs"


def test_fix_ref_prefixes_old_rows():
    assert links.fix_ref("meridian", "/vuln/CVE-1") == "/s/meridian/vuln/CVE-1"
    assert links.fix_ref("meridian", "/s/meridian/vuln/CVE-1") == "/s/meridian/vuln/CVE-1"
    assert links.fix_ref("meridian", "https://example.com/x") == "https://example.com/x"
    assert links.fix_ref("meridian", "") == "" and links.fix_ref("meridian", None) == ""
    assert links.fix_ref("meridian", "#") == ""


def test_user_link_rules(tmp_path):
    s, c = make_roles_db(tmp_path)
    own, mm, dd, vv, out = (user(c, n) for n in ("own", "mm", "dd", "vv", "out"))
    v_own, v_mm, v_dd = links.viewer(c, own), links.viewer(c, mm), links.viewer(c, dd)
    assert links.user(v_own, out["id"]) == f"/admin/users/{out['id']}"
    assert links.user(v_mm, dd["id"]) == f"/admin/users/{dd['id']}"       # a member of his server
    assert links.user(v_mm, "dd") == f"/admin/users/{dd['id']}"           # by username too
    assert links.user(v_mm, out["id"]) == ""                              # meridian only: not his
    assert links.user(v_dd, vv["id"]) == ""                               # a developer opens no one
    assert links.user(v_dd, dd["id"]) == "/me" and links.user(v_dd, "dd") == "/me"
    assert links.user(links.ANON, dd["id"]) == ""
    assert links.user(v_own, None) == "" and links.user(v_own, "nobody-such") == ""
    assert v_dd.staff is True and v_own.staff is True                     # fixture users are Redwood staff
    make_client(c, "vv")                                                  # users.staff = 0
    assert links.viewer(c, user(c, "vv")).staff is False


def test_templates_get_L_viewer_and_here(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = as_user(app, "dd")
    r = tc.get("/s/redwood-staging/")
    assert r.status_code == 200
    env = r.template.environment        # templates live inside create_app; TestClient keeps the template
    assert env.globals["L"] is links
    ctx = r.context if hasattr(r, "context") else None
    if ctx is not None:
        assert ctx["here"] == "redwood-staging" and ctx["viewer"].username == "dd"
