import datetime as dt
import json
from sentinel import ai, mailer, mailkinds, projreports as pr
from tests.aiproj_fixture import add_project
from tests.projreports_fixture import report_db
from tests.test_phase45 import llm

MON_0805 = dt.datetime(2026, 11, 30, 8, 5, tzinfo=ai.TZ)


def _world(tmp_path, monkeypatch):
    s, c = report_db(tmp_path, ai_url="http://llm:8080", smtp_host="smtp.test")
    add_project(c, 1, "beta")
    c.execute("INSERT INTO docker_events VALUES(1, ?, 'die', 'beta-php', 'php:8.3', 1, 'beta')",
              (pr.utc_bounds("W2026-48")[2] + 5,))
    for name in ("mm", "vv"):
        uid = c.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()[0]
        c.execute("INSERT OR IGNORE INTO user_scopes(user_id, server_id, scope) VALUES(?, 1, '*')", (uid,))
    c.commit()
    pr.build_due(c, s, dt.datetime(2026, 11, 30, 2, 5, tzinfo=ai.TZ))
    sent = []
    monkeypatch.setattr(mailer, "send", lambda settings, subject, text, html=None, to=None: sent.append((to[0], text)))
    return s, c, sent


def test_weekly_mail_lists_only_own_changed_projects(tmp_path, monkeypatch):
    s, c, sent = _world(tmp_path, monkeypatch)
    pr.send_weekly(c, s, MON_0805)
    by = dict(sent)
    assert "alpha" in by["mm@redwood.example"] and "beta" in by["mm@redwood.example"]
    assert "alpha" in by["vv@redwood.example"] and "beta" not in by["vv@redwood.example"]        # viewer: assigned only
    assert "/s/redwood-staging/project/alpha/reports?period=W2026-48" in by["vv@redwood.example"]
    assert "Critical open 1 (+1)" in by["vv@redwood.example"]                              # no AI text yet: numbers
    assert c.execute("SELECT count(*) FROM mail_log WHERE kind = 'weekly_projects'").fetchone()[0] == len(sent)


def test_weekly_mail_uses_first_sentence_and_respects_off(tmp_path, monkeypatch):
    s, c, sent = _world(tmp_path, monkeypatch)
    ai.process_one(c, s, llm(json.dumps({"text": "One critical vulnerability is new. More text."})))
    uid = c.execute("SELECT id FROM users WHERE username = 'vv'").fetchone()[0]
    mailkinds.put(c, uid, 1, {"weekly_projects": "off"})
    pr.send_weekly(c, s, MON_0805)
    by = dict(sent)
    assert "vv@redwood.example" not in by
    assert "One critical vulnerability is new." in by["mm@redwood.example"] and "More text" not in by["mm@redwood.example"]


def test_weekly_mail_catches_up_once(tmp_path, monkeypatch):
    s, c, sent = _world(tmp_path, monkeypatch)
    assert pr.send_weekly(c, s, dt.datetime(2026, 11, 30, 7, 59, tzinfo=ai.TZ)) == []
    pr.send_weekly(c, s, dt.datetime(2026, 12, 1, 9, 0, tzinfo=ai.TZ))            # Sentinel was down on Monday
    n = len(sent)
    assert n >= 2
    pr.send_weekly(c, s, dt.datetime(2026, 12, 1, 10, 0, tzinfo=ai.TZ))
    assert len(sent) == n
    assert pr.send_weekly(c, s, dt.datetime(2026, 12, 7, 7, 0, tzinfo=ai.TZ)) == []   # > 72 h after the slot


def test_weekly_mail_held_by_cap_writes_no_mark(tmp_path, monkeypatch):
    s, c, sent = _world(tmp_path, monkeypatch)
    monkeypatch.setattr(mailer, "capped", lambda *a, **k: "monthly mail limit reached")
    assert pr.send_weekly(c, s, MON_0805) == ["held: monthly mail limit reached"] and sent == []
    monkeypatch.setattr(mailer, "capped", lambda *a, **k: "")
    pr.send_weekly(c, s, dt.datetime(2026, 11, 30, 9, 0, tzinfo=ai.TZ))
    assert len(sent) >= 2
