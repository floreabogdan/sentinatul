# tests/test_traffic_scope_leaks.py
import pytest

from sentinel import hostaudit
from tests.roles_fixture import as_user, make_client, roles_app
from tests.test_traffic_pages import T  # noqa: F401 (fixture: alpha 203.0.113.10, beta 203.0.113.66)

OWNER_ONLY = ("/admin/intel", "/admin/intel/quality")
BETA = ("203.0.113.66", "beta.example.com")

@pytest.mark.parametrize("who", ["vv", "dd", "out"])
def test_no_beta_traffic_leaks(T, who):
    app, c = T
    make_client(c, who)                                   # a client account (staff 0) sees no more than before
    tc = as_user(app, who)
    for url in ("/s/redwood-staging/traffic", "/s/redwood-staging/traffic?period=30d",
                "/s/redwood-staging/traffic?site=beta.example.com", "/s/redwood-staging/project/alpha/traffic"):
            # /ip/<addr> (plan 02) prints the address from the URL itself (title, breadcrumb, h1): left out
        t = tc.get(url, follow_redirects=True).text
        for word in BETA:
            assert word not in t, (who, url, word)

@pytest.mark.parametrize("who", ["mm", "dd", "vv", "vs", "vh", "out"])
def test_admin_intel_owner_only(T, who):
    app, c = T
    tc = as_user(app, who)
    for url in OWNER_ONLY:
        assert tc.get(url).status_code == 403, (who, url)
    for url in ("/admin/intel/patterns", "/admin/intel/iocs", "/admin/intel/article", "/admin/intel/quality/draw",
                "/admin/intel/quality/mark"):
        assert tc.post(url, data={"csrf": "x"}).status_code in (400, 403), (who, url)

def test_probe_dict_needs_server_key(T):
    app, c = T
    tc = as_user(app, "own")                              # a session is not a probe key
    assert tc.get("/api/probe/v1/dict").status_code == 401
