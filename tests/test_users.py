"""Owner account, per-user mail alerts per project, known-IP labels."""
import re

from fastapi.testclient import TestClient

from sentinel import auth, hostaudit, importer, mailer
from sentinel.config import Settings, ip_label, label_ips
from sentinel.db import connect
from tests.test_sentinel import csrf, login, write_infra_run

OWNER = auth.SUPERADMIN_EMAIL


def make(tmp_path, **kw):
    s = Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False, **kw)
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "viewer")      # demoted by mistake...
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (OWNER.upper(),))
    auth.create_user(c, "bob", "a-long-enough-password", "admin")
    auth.create_user(c, "ana", "a-long-enough-password", "viewer", server_ids=(1,))
    c.execute("UPDATE users SET email = 'ana@redwood.example' WHERE username = 'ana'")
    c.commit()
    c.close()
    from sentinel.web import create_app
    return TestClient(create_app(s)), s


def uid(s, name):
    c = connect(s.db_path)
    try:
        return c.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()["id"]
    finally:
        c.close()


def test_owner_cannot_be_deleted_or_demoted(tmp_path):
    """Roles: the account-wide routes are the owner's; nobody can give the owner a role or take his address.
    (Replaces the pre-roles /role test: there is no global role to change any more.)"""
    tc, s = make(tmp_path)
    c = connect(s.db_path)
    assert c.execute("SELECT role FROM users WHERE username = 'alix'").fetchone()["role"] == "admin"  # restored at start
    c.close()
    login(tc, "bob")                        # a manager of redwood-staging
    page = tc.get("/admin/users").text
    tok = csrf(page)
    owner = uid(s, "alix")
    assert f'action="/admin/users/{owner}/delete"' not in page
    assert "What each role can do" in tc.get("/admin/roles").text
    for path, data in (("delete", {}), ("reset-2fa", {}), ("reset", {}), ("email", {"email": "x@y.zz"})):
        assert tc.post(f"/admin/users/{owner}/{path}", data={"csrf": tok, **data}).status_code == 403, path
    r = tc.post(f"/admin/users/{owner}/member", data={"csrf": tok, "server_id": 1, "role": "viewer"})
    assert r.status_code == 404                     # a manager cannot even open the owner's account
    c = connect(s.db_path)
    row = c.execute("SELECT * FROM users WHERE username = 'alix'").fetchone()
    assert row["role"] == "admin" and row["email"].lower() == OWNER
    assert c.execute("SELECT COUNT(*) FROM invites WHERE username = 'alix'").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM server_members WHERE user_id = ?", (owner,)).fetchone()[0] == 0
    c.close()
    # nobody can take the owner's address
    tc.post("/admin/users/invite", data={"csrf": tok, "username": "eve", "email": OWNER, "roles": "1:viewer"})
    me = TestClient(tc.app)
    login(me, "alix")
    page = me.get("/admin/users").text
    tok = csrf(page)
    r = me.post(f"/admin/users/{uid(s, 'ana')}/email", data={"csrf": tok, "email": OWNER}, follow_redirects=True)
    assert "belongs to the owner" in r.text
    c = connect(s.db_path)
    assert c.execute("SELECT COUNT(*) FROM invites WHERE username = 'eve'").fetchone()[0] == 0
    c.close()
    # the owner deletes other users from their own page
    ana = uid(s, "ana")
    page = me.get(f"/admin/users/{ana}").text
    assert f'action="/admin/users/{ana}/delete"' in page
    me.post(f"/admin/users/{ana}/delete", data={"csrf": tok})
    c = connect(s.db_path)
    assert c.execute("SELECT COUNT(*) FROM users WHERE username = 'ana'").fetchone()[0] == 0
    c.close()


def test_mail_alerts_per_project(tmp_path, monkeypatch):
    tc, s = make(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("ops@redwood.example",))
    c = connect(s.db_path)
    importer.import_run(c, write_infra_run(tmp_path / "inbox"))
    c.execute("INSERT INTO vuln_meta(vuln_id, kev, epss) VALUES('CVE-1', 1, 0.9)")
    c.commit()
    c.close()
    login(tc, "bob")
    ana = uid(s, "ana")
    page = tc.get(f"/admin/users/{ana}").text
    assert 'value="shop"' in page and 'value="server"' in page
    tc.post(f"/admin/users/{ana}/projects", data={"csrf": csrf(page), "server_id": 1, "items": "shop"})
    tc.post(f"/admin/users/{ana}/notify", data={"csrf": csrf(page), "scope": ["shop", "nope"]})
    c = connect(s.db_path)
    assert [r["scope"] for r in c.execute("SELECT scope FROM user_scopes WHERE server_id = 1")] == ["shop"]
    assert mailer.recipients(c, s) == [("ana@redwood.example", {"shop"}), ("ops@redwood.example", {"*"})]
    assert mailer.build_digest(c, "2000-01-01", "https://x", {"server"}) is None      # CVE-1 is in shop
    assert "CVE-1" in mailer.build_digest(c, "2000-01-01", "https://x", {"shop"})[1]

    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append((to, subject)))
    hostaudit.add_event(c, "crowdsec", "alert", "high", "Card testing on shop.example.com", scope="shop")
    hostaudit.add_event(c, "host", "port_opened", "high", "New public listener tcp/8080")
    c.commit()
    mailer.send_events(c, s)
    assert (["ana@redwood.example"], "[redwood-staging] Card testing on shop.example.com") in sent
    assert (["ops@redwood.example"], "[redwood-staging] 2 security events, 2 high") in sent
    assert hostaudit.vhost_scope(c) == {"shop.example.com": "shop"}
    c.close()


def test_ip_labels(tmp_path):
    s = Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)
    assert s.ip_labels == {"66.77.77.30": "Redwood VPN"}
    assert ip_label(s, "66.77.77.30") == "66.77.77.30 (Redwood VPN)" and ip_label(s, "1.2.3.4") == "1.2.3.4"
    assert label_ips(s, "Address 66.77.77.30,181.18.77.301") == "Address 66.77.77.30 (Redwood VPN),181.18.77.301"
    c = connect(s.db_path)
    c.execute("INSERT INTO audit(ts, username, ip, action, detail) VALUES('2026-01-01', 'x', '66.77.77.30', 'login', '')")
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (OWNER,))    # the owner reads every row
    c.commit()
    c.close()
    from sentinel.web import create_app
    tc = TestClient(create_app(s))
    login(tc)
    assert re.search(r'81\.18\.77\.30 <span class="tag blue iplabel">Redwood VPN</span>', tc.get("/audit").text)


def test_trusted_nets(tmp_path, monkeypatch):
    from sentinel.config import parse_trusted_nets, trusted_name
    import pytest
    nets = parse_trusted_nets("66.77.77.30/32=Redwood VPN, 10.8.0.0/24=Office")
    assert [n.name for n in nets] == ["Redwood VPN", "Office"]
    with pytest.raises(ValueError, match="SENTINEL_TRUSTED_NETS: bad entry 'nope=x'"):
        parse_trusted_nets("nope=x")
    with pytest.raises(ValueError):
        parse_trusted_nets("1.2.3.4/32")
    monkeypatch.setenv("SENTINEL_TRUSTED_NETS", "66.77.77.30/32=Redwood VPN,93.115.20.0/24=Office")
    s = Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40)
    assert trusted_name(s, "93.115.20.77") == "Office" and trusted_name(s, "::ffff:66.77.77.30") == "Redwood VPN"
    assert trusted_name(s, "8.8.8.8") is None and trusted_name(s, "testclient") is None
    from sentinel import actions
    import ipaddress
    assert "Office" in actions.protected(s, ipaddress.ip_network("93.115.20.0/25"))
