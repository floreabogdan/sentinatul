"""login-ips: the networks each person logs in from, the new-IP mail, "This wasn't me", backfill."""
import re

from fastapi.testclient import TestClient

from sentinel import auth, db, loginips, mailer
from sentinel.db import connect, kv_get
from tests.roles_fixture import PW, as_user, roles_app, user
from tests.test_sentinel import csrf, login

IP1, IP2 = "203.0.113.7", "198.51.100.9"


def relogin(app, c, name, ip, secret):
    """A second login of the same user from another address (TOTP codes are single-use)."""
    c.execute("UPDATE users SET totp_last = 0 WHERE username = ?", (name,))
    c.commit()
    tc = TestClient(app, client=(ip, 50000))
    login(tc, name, PW, secret)
    return tc


def mails(monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "send", lambda s, subject, text, html=None, to=None: sent.append((list(to or []), subject, text)))
    return sent


def test_net_key():
    assert loginips.net_key("203.0.113.7") == "203.0.113.7"
    assert loginips.net_key("::ffff:203.0.113.7") == "203.0.113.7"
    assert loginips.net_key("2001:db8:1:2:3:4:5:6") == "2001:db8:1:2::/64"
    assert loginips.net_key("testclient") is None and loginips.net_key(None) is None


def test_first_login_is_stored_without_mail(tmp_path, monkeypatch):
    sent = mails(monkeypatch)
    app, s, c = roles_app(tmp_path)
    as_user(app, "dd", ip=IP1)
    rows = loginips.for_user(c, user(c, "dd")["id"])
    assert [(r["ip"], r["status"], r["count"]) for r in rows] == [(IP1, "first", 1)]
    assert not sent


def test_new_ip_mails_the_person_and_alix(tmp_path, monkeypatch):
    sent = mails(monkeypatch)
    app, s, c = roles_app(tmp_path)
    tc = as_user(app, "dd", ip=IP1)
    relogin(app, c, "dd", IP1, tc.secret)                         # known: count only
    relogin(app, c, "dd", IP2, tc.secret)                         # new
    rows = {r["ip"]: r for r in loginips.for_user(c, user(c, "dd")["id"])}
    assert rows[IP1]["count"] == 2 and rows[IP2]["status"] == "new" and rows[IP2]["mailed_at"]
    to = sorted(t[0][0] for t in sent)
    assert to == sorted(["dd@redwood.example", auth.SUPERADMIN_EMAIL])
    mine = next(t for t in sent if t[0] == ["dd@redwood.example"])
    assert mine[1].startswith(f"[sentinel] New login from {IP2}") and "/login-ip/deny/" in mine[2]
    a = c.execute("SELECT detail FROM audit WHERE action = 'login from new ip'").fetchone()
    assert a["detail"].startswith(IP2)


def test_vpn_and_non_ip_are_not_stored(tmp_path, monkeypatch):
    mails(monkeypatch)
    app, s, c = roles_app(tmp_path)
    as_user(app, "dd", ip="66.77.77.30")
    as_user(app, "mm")                                            # "testclient"
    assert c.execute("SELECT COUNT(*) FROM login_ips").fetchone()[0] == 0


def test_owner_logging_in_gets_one_mail(tmp_path, monkeypatch):
    sent = mails(monkeypatch)
    app, s, c = roles_app(tmp_path)
    tc = as_user(app, "own", ip=IP1)
    relogin(app, c, "own", IP2, tc.secret)
    assert [t[0] for t in sent] == [[auth.SUPERADMIN_EMAIL]]


def deny_token(sent):
    return re.search(r"/login-ip/deny/(\S+)", next(t for t in sent if t[0] == ["dd@redwood.example"])[2]).group(1)


def test_this_wasnt_me_blocks_the_account(tmp_path, monkeypatch):
    sent = mails(monkeypatch)
    app, s, c = roles_app(tmp_path)
    tc = as_user(app, "dd", ip=IP1)
    other = relogin(app, c, "dd", IP2, tc.secret)
    token = deny_token(sent)
    anon = TestClient(app)
    page = anon.get(f"/login-ip/deny/{token}")
    assert page.status_code == 200 and IP2 in page.text
    assert user(c, "dd")["locked_until"] is None                 # GET changes nothing
    r = anon.post(f"/login-ip/deny/{token}", data={"csrf": csrf(page.text)})
    assert r.status_code == 200 and "account is blocked" in r.text
    u = user(c, "dd")
    assert u["session_token"] is None and u["locked_until"] == loginips.LOCKED_FOREVER
    assert other.get("/me", follow_redirects=False).status_code == 303             # session closed
    assert auth.check_password(c, "dd", PW)[1] == "locked"
    assert any(t[1].startswith("[sentinel] dd says a login was not them") for t in sent)
    assert c.execute("SELECT disowned_via FROM login_ips WHERE ip = ?", (IP2,)).fetchone()[0] == "mail link"
    again = anon.post(f"/login-ip/deny/{token}", data={"csrf": csrf(page.text)})
    assert again.status_code == 410 and "This link has expired" in again.text
    # the owner's reset clears the block (set_password)
    auth.set_password(c, "dd", "another-long-password")
    assert auth.check_password(c, "dd", "another-long-password")[1] != "locked"


def test_deny_bad_token_and_csrf(tmp_path):
    app, s, c = roles_app(tmp_path)
    anon = TestClient(app)
    assert anon.get("/login-ip/deny/nope").status_code == 410
    page = anon.get("/login").text
    assert anon.post("/login-ip/deny/nope", data={"csrf": csrf(page)}).status_code == 410
    assert anon.post("/login-ip/deny/nope", data={"csrf": "bad"}).status_code in (400, 403)


def test_backfill_from_audit_once(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("DELETE FROM kv WHERE k = 'login_ips_backfill'")
    c.executemany("INSERT INTO audit(ts, username, ip, action, detail) VALUES(?, ?, ?, 'login', '')", [
        ("2026-01-01T10:00:00+00:00", "dd", IP1), ("2026-01-02T10:00:00+00:00", "dd", IP1),
        ("2026-01-03T10:00:00+00:00", "dd", "66.77.77.30"), ("2026-01-03T10:00:00+00:00", "ghost", IP2),
        ("2026-01-04T10:00:00+00:00", "mm", IP2)])
    c.commit()
    assert loginips.backfill(c, s) == 2
    r = c.execute("SELECT * FROM login_ips WHERE ip = ?", (IP1,)).fetchone()
    assert (r["how"], r["count"], r["first_seen"][:10], r["last_seen"][:10]) == ("backfill", 2, "2026-01-01", "2026-01-02")
    assert kv_get(c, "login_ips_backfill") and loginips.backfill(c, s) == 0


def test_staff_from_email_once(tmp_path):
    from sentinel.config import Settings
    s = Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40)
    c = connect(s.db_path)
    for n, mail in (("a", "a@redwood.example"), ("b", "b@Redwood.test"), ("x", "x@client.ro")):
        uid = auth.create_user(c, n, PW)
        c.execute("UPDATE users SET email = ? WHERE id = ?", (mail, uid))
    c.execute("DELETE FROM kv WHERE k = 'users_staff_init'")
    c.commit()
    c.close()
    db._READY.clear()           # a restart: connect() runs the migrations once per process
    c = connect(s.db_path)
    assert {r["username"]: r["staff"] for r in c.execute("SELECT username, staff FROM users")} == {"a": 1, "b": 1, "x": 0}
    c.execute("UPDATE users SET staff = 0 WHERE username = 'a'")
    c.commit()
    c.close()
    c = connect(s.db_path)
    assert c.execute("SELECT staff FROM users WHERE username = 'a'").fetchone()[0] == 0
