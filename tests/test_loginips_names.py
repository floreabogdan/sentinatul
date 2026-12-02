"""login-ips: names next to IPs. Staff see everyone, an external client only himself, strangers nobody."""
import pytest

from sentinel import iplabels
from sentinel.db import audit, now
from tests.roles_fixture import as_user, make_client, roles_app, user

DD_IP, OUT_IP, SHARED = "203.0.113.7", "198.51.100.9", "192.0.2.50"


def seed(c):
    make_client(c)
    for name, ip in (("dd", DD_IP), ("out", OUT_IP), ("dd", SHARED), ("mm", SHARED), ("vv", "2001:db8:1:2::5")):
        c.execute("INSERT INTO login_ips(user_id, net, ip, first_seen, last_seen, how) VALUES(?, ?, ?, ?, ?, 'first')",
                  (user(c, name)["id"], ip if ":" not in ip else "2001:db8:1:2::/64", ip, now(), now()))
    c.commit()


@pytest.mark.parametrize("who", ["own", "mm", "vv"])
def test_staff_sees_all_names(tmp_path, who):
    app, s, c = roles_app(tmp_path)
    seed(c)
    n = iplabels.names(c, s, user(c, who))
    assert n.get(DD_IP) == "dd" and n.get(OUT_IP) == "out"


def test_external_sees_only_himself(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed(c)
    n = iplabels.names(c, s, user(c, "out"))
    assert n.get(OUT_IP) == "out" and n.get(DD_IP) is None and n.get(SHARED) is None
    assert n.get("66.77.77.30") == "Redwood VPN"


def test_no_viewer_sees_only_trusted_names(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed(c)
    n = iplabels.names(c, s, None)
    assert n.get(DD_IP) is None and n.text("66.77.77.30") == "66.77.77.30 (Redwood VPN)"


def test_shared_ip_ipv6_and_label_text(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed(c)
    n = iplabels.names(c, s, user(c, "own"), base={DD_IP: "elmwood.example · meridian"})
    assert n.get(SHARED) == "dd, mm"
    assert n.get("2001:db8:1:2:ffff::1") == "vv"
    assert n.get(DD_IP) == "dd [elmwood.example · meridian]"
    assert n.label_text(f"Failed from {SHARED} and {OUT_IP} (out), at 12:30:45") == \
        f"Failed from {SHARED} (dd, mm) and {OUT_IP} (out), at 12:30:45"
    assert str(n.label_html(f"<b>{SHARED}</b>")).startswith("&lt;b&gt;192.0.2.50 <span")


def test_disowned_net_names_nobody(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed(c)
    c.execute("UPDATE login_ips SET disowned_at = ? WHERE ip = ?", (now(), DD_IP))
    c.commit()
    assert iplabels.names(c, s, user(c, "own")).get(DD_IP) is None


def test_audit_page_shows_names(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed(c)
    audit(c, "dd", DD_IP, "login failed", f"from {OUT_IP}")
    page = as_user(app, "own").get("/audit").text
    assert f'{DD_IP} <span class="tag blue iplabel">dd</span>' in page
    assert f'{OUT_IP} <span class="tag blue iplabel">out</span>' in page


def test_ip_dossier_logs_in_as(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed(c)
    page = as_user(app, "own").get(f"/s/redwood-staging/ip/{DD_IP}")
    assert page.status_code == 200 and 'data-test="logs-in-as"' in page.text and "<b>dd</b>" in page.text


def test_login_page_shows_no_names(tmp_path):
    from fastapi.testclient import TestClient
    app, s, c = roles_app(tmp_path)
    seed(c)
    assert "iplabel" not in TestClient(app).get("/login").text


def test_names_do_not_open_pages(tmp_path):
    app, s, c = roles_app(tmp_path)
    tcs = {who: as_user(app, who) for who in ("vv", "out")}
    before = {who: tc.get("/audit").status_code for who, tc in tcs.items()}
    seed(c)
    after = {who: tc.get("/audit").status_code for who, tc in tcs.items()}
    assert before == after
