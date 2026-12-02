from sentinel import nav


def test_server_path_keeps_query_and_fragment():
    assert nav.server_path("meridian", "/findings?p=1#x") == "/s/meridian/findings?p=1#x"
    assert nav.server_path("meridian", "/") == "/s/meridian/"
    assert nav.server_path("meridian", "") == "/s/meridian/"


def test_split_rejects_bad_slug():
    assert nav.split("/s/meridian/vuln/X") == ("meridian", "/vuln/X")
    assert nav.split("/s/meridian/") == ("meridian", "/")
    assert nav.split("/s/meridian") == ("meridian", "/")
    assert nav.split("/s/MERIDIAN/x")[0] is None and nav.split("/s/../x")[0] is None
    assert nav.split("/findings") == (None, "/findings")


def test_is_server_page_lists():
    assert nav.is_server_page("/findings?p=2") and nav.is_server_page("/") and nav.is_server_page("/check/ssh-root")
    for p in ("/me", "/admin/users", "/api/probe/v1/hello", "/static/style.css", "/mine", "/requests", "/audit"):
        assert not nav.is_server_page(p), p


def test_section_of_maps_details_to_lists():
    assert nav.section_of("/vuln/CVE-1") == "/findings"
    assert nav.section_of("/fixplan/abc123") == "/fixplan"
    assert nav.section_of("/project/alpha") == "/projects"
    assert nav.section_of("/host") == "/host"
    assert nav.section_of("/host/exposure/site/a.example.com") == "/host/exposure"
    assert nav.section_of("/site/a.example.com") == "/host/exposure"      # next6 plan 04
    assert nav.is_server_page("/site/a.example.com") and nav.parent_of("/site/a.example.com") is None
    assert nav.section_of("/host/indicators?project=alpha") == "/host/indicators"
    assert nav.section_of("/host/hardening") == "/host"
    assert nav.section_of("/actions/a1") == "/actions"
    assert nav.section_of("/") == "/"
    assert nav.section_of("/findings?p=3") == "/findings"


# ---------- A9: parents, breadcrumbs, back ----------

def test_parent_of_detail_pages():
    assert nav.parent_of("/vuln/CVE-1") == "/findings"
    assert nav.parent_of("/project/shop") == "/projects"
    assert nav.parent_of("/actions/a1") == "/actions"
    assert nav.parent_of("/fixplan/abc123") == "/fixplan"
    assert nav.parent_of("/update") == "/fixplan"
    assert nav.parent_of("/check/ssh") == "/host"
    assert nav.parent_of("/ip/1.2.3.4") == "/threats"
    for tail in ("/", "/findings", "/actions", "/fixplan", "/projects"):
        assert nav.parent_of(tail) is None, tail


def test_back_url_rules():
    p = "/s/meridian/findings"
    assert nav.back_url("https://sentinel.x/s/meridian/findings?p=1&q=ssl", "sentinel.x", "meridian", "/findings") == p + "?p=1&q=ssl"
    assert nav.back_url(None, "sentinel.x", "meridian", "/findings") == p
    assert nav.back_url("https://sentinel.x/s/meridian/findingsX", "sentinel.x", "meridian", "/findings") == p
    assert nav.back_url("https://sentinel.x/s/meridian/findings#x", "sentinel.x", "meridian", "/findings") == p


def test_back_ignores_foreign_referer():
    p = "/s/meridian/findings"
    assert nav.back_url("https://evil.example/s/meridian/findings?p=1", "sentinel.x", "meridian", "/findings") == p
    assert nav.back_url("//evil.example/s/meridian/findings?p=1", "sentinel.x", "meridian", "/findings") == p
    assert nav.back_url("javascript:alert(1)//s/meridian/findings", "sentinel.x", "meridian", "/findings") == p


def test_back_ignores_other_server_referer():
    assert nav.back_url("https://sentinel.x/s/other/findings?p=1", "sentinel.x", "meridian", "/findings") == "/s/meridian/findings"


def test_crumbs_start_at_fleet_only_for_many_servers():
    assert nav.crumbs(True, "elmwood · meridian", "meridian") == [("Fleet", "/"), ("elmwood · meridian", "/s/meridian/")]
    assert nav.crumbs(False, "elmwood · meridian", "meridian") == [("elmwood · meridian", "/s/meridian/")]


# ---------- A11: mail links ----------

def test_mail_links_are_prefixed():
    from sentinel import mailer
    link = mailer.server_link("https://s.x", {"slug": "meridian", "address": "1.2.3.4", "variant": "full", "id": 2})
    assert link("/findings?p=1") == "https://s.x/s/meridian/findings?p=1"
    assert link("/vuln/CVE-1") == "https://s.x/s/meridian/vuln/CVE-1"
    local = mailer.server_link("https://s.x", {"slug": "redwood-staging", "address": "local", "variant": "local", "id": 1})
    assert local("/") == "https://s.x/s/redwood-staging/"
    assert local("") == "https://s.x/s/redwood-staging/"
    assert local("/threats") == "https://s.x/s/redwood-staging/threats"


def test_mail_links_leave_fleet_pages_alone():
    from sentinel import mailer
    link = mailer.server_link("https://s.x", {"slug": "meridian", "address": "1.2.3.4", "variant": "full", "id": 2})
    assert link("/admin/servers/2#probe") == "https://s.x/admin/servers/2#probe"
    assert link("/requests") == "https://s.x/requests"


def test_local_referer_only_same_origin_paths():                  # review M6
    assert nav.local_referer("https://s.test/s/a/vuln/X?y=1", "s.test") == "/s/a/vuln/X?y=1"
    assert nav.local_referer("https://evil.test/s/a/", "s.test") is None
    assert nav.local_referer("https://s.test//evil.test/x", "s.test") is None
    assert nav.local_referer("javascript:alert(1)", "s.test") is None
    assert nav.local_referer("", "s.test") is None and nav.local_referer(None, "s.test") is None
    assert nav.local_referer("/s/a/", "s.test") is None                 # a Referer is always absolute
