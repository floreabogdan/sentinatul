"""login-ips: names next to IPs in event mails, per recipient."""
from sentinel import auth, mailer
from sentinel.db import now
from tests.roles_fixture import make_client, roles_app, user

DD_IP = "203.0.113.7"


def send_event(monkeypatch, c, s, title):
    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append((list(to)[0], subject, text)))
    monkeypatch.setattr(mailer, "recipients", lambda conn, st, server=None: [
        (auth.SUPERADMIN_EMAIL, {"*"}), ("vv@redwood.example", {"*"}), ("out@redwood.example", {"*"}), ("stranger@x.ro", {"*"})])
    c.execute("INSERT INTO login_ips(user_id, net, ip, first_seen, last_seen, how) VALUES(?, ?, ?, ?, ?, 'first')",
              (user(c, "dd")["id"], DD_IP, DD_IP, now(), now()))
    c.execute("INSERT INTO events(ts, source, kind, severity, title, detail, ref, server_id) VALUES(?, 'host', 'x', 'high', ?, '', '/access', 1)",
              (now(), title))
    c.commit()
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    rows = [dict(r) for r in c.execute("SELECT * FROM events WHERE notified_at IS NULL")]
    mailer._send_events_of(c, s, srv, rows, "")
    return {to: text for to, _, text in sent}


def test_event_mail_names_per_recipient(tmp_path, monkeypatch):
    app, s, c = roles_app(tmp_path)
    make_client(c)
    got = send_event(monkeypatch, c, s, f"Root logged in over SSH from {DD_IP}")
    assert f"{DD_IP} (dd)" in got[auth.SUPERADMIN_EMAIL]
    assert f"{DD_IP} (dd)" in got["vv@redwood.example"]
    assert "(dd)" not in got["out@redwood.example"] and DD_IP in got["out@redwood.example"]
    assert "(dd)" not in got["stranger@x.ro"]
