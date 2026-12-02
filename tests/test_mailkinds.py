"""Mail kinds: urgent / other alerts and the digest (daily, weekly, off); a new developer starts quiet."""
from sentinel import access, mailer, mailkinds
from tests.roles_fixture import as_user, roles_app, user
from tests.test_sentinel import csrf


def test_defaults_and_new_developer(tmp_path):
    app, s, c = roles_app(tmp_path)
    dd = user(c, "dd")["id"]
    c.execute("DELETE FROM user_mail_kinds")             # what members had before this table: no rows
    assert mailkinds.get(c, dd, 1) == {"high": "on", "medium": "on", "digest": "daily",
                                       "approvals": "off",     # unchanged; approvals off for a developer
                                       "weekly_projects": "on"}    # plan 08: on by default
    c.execute("DELETE FROM server_members WHERE user_id = ? AND server_id = 2", (dd,))
    c.execute("DELETE FROM user_mail_kinds")
    access.set_member(c, dd, 2, "developer", "t")
    assert mailkinds.get(c, dd, 2) == {"high": "on", "medium": "off", "digest": "weekly",
                                       "approvals": "off", "weekly_projects": "on"}
    access.set_member(c, dd, 2, "manager", "t")        # a role change keeps what was chosen
    assert mailkinds.get(c, dd, 2)["digest"] == "weekly"
    c.execute("DELETE FROM user_mail_kinds")
    assert mailkinds.get(c, dd, 2)["approvals"] == "on"     # a manager without a choice: approval mails on


def test_events_respect_kinds(tmp_path, monkeypatch):
    app, s, c = roles_app(tmp_path)
    got = []
    monkeypatch.setattr(mailer, "_send_event_mail", lambda conn, settings, addr, rows, host, server: got.append(
        (addr, sorted(r["severity"] for r in rows))) or "sent")
    for sev in ("high", "medium"):
        c.execute("INSERT INTO events(ts, kind, severity, title, source, server_id) VALUES(datetime('now'), 'x', ?, ?, 'test', 1)",
                  (sev, f"{sev} thing"))
    c.execute("DELETE FROM user_scopes")
    for name in ("mm", "dd"):
        c.execute("INSERT INTO user_scopes(user_id, server_id, scope) VALUES(?, 1, '*')", (user(c, name)["id"],))
    mailkinds.put(c, user(c, "dd")["id"], 1, {"medium": "off"})
    mailkinds.put(c, user(c, "mm")["id"], 1, {"high": "off", "medium": "off"})
    mailer.send_events(c, s)
    assert ("dd@redwood.example", ["high"]) in got and not any(a == "mm@redwood.example" for a, _ in got)


def test_mail_form_saves_kinds(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    dd = user(c, "dd")["id"]
    page = own.get(f"/admin/users/{dd}?on=1").text
    assert 'data-test="mail-kinds"' in page
    own.post(f"/admin/users/{dd}/notify", data={"csrf": csrf(page), "server_id": "1", "scope": "*",
                                                "k_high": "on", "k_medium": "off", "k_digest": "off",
                                                "k_approvals": "on"})
    assert mailkinds.get(c, dd, 1) == {"high": "on", "medium": "off", "digest": "off", "approvals": "on",
                                       "weekly_projects": "on"}    # not in the form: the default
    me = as_user(app, "dd")
    page = me.get("/me?on=1").text
    assert 'data-test="mail-kinds"' in page and 'value="off" selected' in page
    me.post("/me/mail", data={"csrf": csrf(page), "server_id": "1", "scope": "*", "k_digest": "weekly",
                              "k_high": "bogus"})
    assert mailkinds.get(c, dd, 1)["digest"] == "weekly" and mailkinds.get(c, dd, 1)["high"] == "on"
