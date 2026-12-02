"""A vhost of the server that the outside check has not seen yet still has a page (the Cloudflare connection page
links every mapped site; Alix, 2026-12-01: those links were 404)."""
from sentinel import hostaudit
from tests.roles_fixture import as_user, roles_app

S = "/s/redwood-staging"
SITES = {"alpha.example.com": "alpha", "beta.example.com": "beta"}


def test_unchecked_vhost_has_a_page_with_the_same_role_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES) if sid == 1 else {})
    a, s, c = roles_app(tmp_path)
    assert c.execute("SELECT COUNT(*) FROM exposure_sites").fetchone()[0] == 0
    own = as_user(a, "own")
    r = own.get(f"{S}/site/alpha.example.com")
    assert r.status_code == 200 and "alpha.example.com" in r.text
    assert own.get(f"{S}/site/nope.example.com").status_code == 404
    vv = as_user(a, "vv")                                         # viewer of project alpha only
    assert vv.get(f"{S}/site/alpha.example.com").status_code == 200
    assert vv.get(f"{S}/site/beta.example.com").status_code == 404
