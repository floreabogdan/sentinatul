"""Monthly client report (sentinel/report.py): months, the numbers of one month in the reader's scope, who gets
the mail, once per month, and that a client's mail carries nothing outside his scope."""
import datetime as dt

import pytest

from sentinel import access, report
from sentinel.db import kv_get
from tests.roles_fixture import A_CVE, B_CVE, H_CVE, M_CVE, as_user, make_client, make_roles_db, roles_app, user

TODAY = dt.date(2026, 11, 26)


def srv(c, sid=1):
    return c.execute("SELECT * FROM servers WHERE id = ?", (sid,)).fetchone()


def tid(c, name):
    return c.execute("SELECT id FROM targets WHERE name = ?", (name,)).fetchone()[0]


def add(c, target, vid, first, resolved=None, sev="CRITICAL", fixed="2.0"):
    c.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, severity, first_seen, last_seen,"
              " resolved_at) VALUES(?, ?, 'lib', '1.0', ?, ?, ?, ?, ?)",
              (tid(c, target), vid, fixed, sev, first, first, resolved))
    c.commit()


def scope_of(c, name, sid=1):
    return access.view_scope(c, user(c, name), srv(c, sid))


@pytest.fixture
def rc(tmp_path):
    s, c = make_roles_db(tmp_path)
    yield s, c
    c.close()


def test_months():
    assert report.previous_month(dt.date(2026, 1, 3)) == "2025-12"
    assert report.parse_month("2026-10", TODAY) == "2026-10"
    assert report.parse_month("2026-11", TODAY) == "2026-11"            # the running month is allowed
    for bad in ("2026-12", "2026-13", "x", "", "1999-01", "2026-1"):
        assert report.parse_month(bad, TODAY) == "2026-10"
    assert report.bounds("2026-12") == (dt.date(2026, 12, 1), dt.date(2027, 1, 1))
    assert report.risk({1: 1, 2: 2, 3: 1, 4: 9}) == 16.5


def test_fixed_in_month_and_scope(rc):
    _, c = rc
    add(c, "alpha-php", "CVE-F1", "2026-09-01", "2026-10-05T10:00:00")
    add(c, "beta-php", "CVE-F2", "2026-09-01", "2026-10-31T23:00:00")
    add(c, "beta-php", "CVE-F3", "2026-09-01", "2026-11-01T00:10:00")     # next month
    full = report.fixed_in(c, 1, access.FULL, "2026-10")
    assert [r["vuln_id"] for r in full["rows"]] == ["CVE-F1", "CVE-F2"] and full["total"] == 2
    dd = report.fixed_in(c, 1, scope_of(c, "dd"), "2026-10")                # developer of alpha
    assert [r["vuln_id"] for r in dd["rows"]] == ["CVE-F1"]


def test_risk_from_history_and_from_stats(rc):
    _, c = rc
    add(c, "alpha-php", "CVE-R1", "2026-09-10", "2026-10-15")                # open on 30.09, fixed in October
    add(c, "beta-php", "CVE-R2", "2026-10-20")                                # new in October, still open
    t = report.risk_trend(c, 1, scope_of(c, "dd"), "2026-10", TODAY)         # limited: always the history
    assert t["source"] == "history" and t["start_day"] == "2026-09-30" and t["end_day"] == "2026-10-31"
    assert t["start"][1] + t["start"][2] == 1 and sum(t["end"].values()) == 0 and t["direction"] == "down"
    t = report.risk_trend(c, 1, access.FULL, "2026-10", TODAY)
    assert sum(t["start"].values()) == 1 and sum(t["end"].values()) == 1
    for day, p1 in (("2026-09-29", 4), ("2026-10-31", 1)):
        c.execute("INSERT INTO server_stats(server_id, day, p1, p2, p3, p4) VALUES(1, ?, ?, 0, 0, 0)", (day, p1))
    t = report.risk_trend(c, 1, access.FULL, "2026-10", TODAY)               # whole server: the daily stats
    assert t["source"] == "stats" and (t["risk_start"], t["risk_end"], t["delta"]) == (40.0, 10.0, -30.0)


def test_urgent_at_month_end_vs_now(rc):
    _, c = rc
    add(c, "alpha-php", "CVE-U1", "2026-10-02")                        # open at the end of October and now
    add(c, "alpha-php", "CVE-U2", "2026-10-02", "2026-11-03")          # open at the end of October, fixed since
    past = {r["vuln_id"] for r in report.open_urgent(c, 1, access.FULL, "2026-10", TODAY)["rows"]}
    assert past == {"CVE-U1", "CVE-U2"}                                # the fixture's CVEs appeared later
    now = {r["vuln_id"] for r in report.open_urgent(c, 1, access.FULL, "2026-11", TODAY)["rows"]}
    assert "CVE-U1" in now and "CVE-U2" not in now and A_CVE in now


def test_build_in_project_scope(rc):
    s, c = rc
    r = report.build(c, s, srv(c), scope_of(c, "vv"), "2026-11", TODAY)    # viewer of alpha
    assert r["projects"] == ["alpha"] and r["attacks"] is None and r["hardening"] is None and r["coverage"] is None
    ids = {x["vuln_id"] for x in r["urgent"]["rows"]}
    assert A_CVE in ids and B_CVE not in ids and H_CVE not in ids
    whole = report.build(c, s, srv(c), access.FULL, "2026-11", TODAY)
    assert whole["projects"] is None and whole["attacks"] is not None


def test_recipients_are_clients_managers_and_the_owner(rc):
    _, c = rc
    make_client(c, "vv")                                   # a client on redwood-staging
    make_client(c, "out")                                  # a client of meridian only
    got = {r["address"]: r["kind"] for r in report.recipients(c, srv(c))}
    assert got == {"vv@redwood.example": "client", "mm@redwood.example": "manager", report.SUPERADMIN_EMAIL: "owner"}  # not dd
    assert {r["address"] for r in report.recipients(c, srv(c, 2))} == {"out@redwood.example", report.SUPERADMIN_EMAIL}


def test_monthly_mail_once_per_month_in_each_scope(rc):
    s, c = rc
    make_client(c, "vv")
    sent = []
    send = lambda settings, subject, text, html=None, to=None: sent.append((to[0], subject, text, html))  # noqa: E731
    assert report.send_monthly(c, s, dt.date(2026, 12, 4), send) == [] and sent == []   # outside days 1..3
    report.send_monthly(c, s, dt.date(2026, 12, 1), send)
    to1 = {m[0] for m in sent}
    assert {"vv@redwood.example", report.SUPERADMIN_EMAIL} <= to1
    assert "mm@redwood.example" in to1 and "dd@redwood.example" not in to1                  # managers yes, other staff no
    mine = [m for m in sent if m[0] == "vv@redwood.example"]
    assert len(mine) == 1 and "November 2026" in mine[0][1]
    body = mine[0][2] + mine[0][3]
    assert "MERIDIAN" not in body and "meridian" not in body and "projects: alpha" in body
    assert kv_get(c, report.SENT_KEY.format(sid=1, month="2026-11", addr="vv@redwood.example"))
    n = len(sent)
    assert c.execute("SELECT COUNT(*) FROM mail_log WHERE kind = 'report' AND msg = 1 AND ok = 1"
                     " AND addr = 'vv@redwood.example'").fetchone()[0] == 1                  # one ledger row per mail
    report.send_monthly(c, s, dt.date(2026, 12, 2), send)                                # again: nothing new
    assert len(sent) == n


def test_switch_off_and_failures(rc):
    s, c = rc
    make_client(c, "vv")
    sent = []
    report.set_mail(c, 1, False)
    report.set_mail(c, 2, False)
    report.send_monthly(c, s, dt.date(2026, 12, 1), lambda *a, **k: sent.append(k["to"][0]))
    assert sent == []
    report.set_mail(c, 1, True)

    def boom(*a, **k):
        raise OSError("smtp down")
    report.send_monthly(c, s, dt.date(2026, 12, 1), boom)              # logged, not marked sent
    assert not kv_get(c, report.SENT_KEY.format(sid=1, month="2026-11", addr="vv@redwood.example"))
    assert c.execute("SELECT COUNT(*) FROM mail_log WHERE kind = 'report' AND msg = 1 AND ok = 0"
                     " AND addr = 'vv@redwood.example'").fetchone()[0] == 1                  # the failure is in the ledger
    report.send_monthly(c, s, dt.date(2026, 12, 1), lambda *a, **k: sent.append(k["to"][0]))
    assert sent == []                                                   # retried after an hour, not every round
    c.execute("DELETE FROM kv WHERE k LIKE 'report_sent:%:tried'")
    report.send_monthly(c, s, dt.date(2026, 12, 1), lambda *a, **k: sent.append(k["to"][0]))
    assert "vv@redwood.example" in sent


def test_ai_key_only_for_staff_who_see_the_whole_server(rc):
    _, c = rc
    key = report.ai_key(srv(c), "2026-10")
    assert key == "report:redwood-staging:2026-10"
    assert report.ai_key_ok(c, user(c, "own"), key) and report.ai_key_ok(c, user(c, "mm"), key)
    assert not report.ai_key_ok(c, user(c, "vv"), key)                 # a viewer of alpha only
    make_client(c, "mm")
    assert not report.ai_key_ok(c, user(c, "mm"), key)                 # a client never gets the AI text
    assert not report.ai_key_ok(c, user(c, "out"), key)                # not on this server
    assert not report.ai_key_ok(c, user(c, "own"), "report:redwood-staging:2026-13")


def test_page_scope_and_switch(tmp_path):
    app, s, c = roles_app(tmp_path)
    make_client(c, "vv")
    vv = as_user(app, "vv")
    r = vv.get(f"/s/redwood-staging/report?month={report._today():%Y-%m}")   # the running month: fixture CVEs are new
    assert r.status_code == 200 and A_CVE in r.text and B_CVE not in r.text and "AI text" not in r.text
    assert as_user(app, "v0").get("/s/redwood-staging/report").status_code == 404      # sees nothing there
    own = as_user(app, "own")
    page = own.get("/s/redwood-staging/settings/notifications").text
    assert "Monthly report" in page and "vv@redwood.example" in page
    from tests.test_sentinel import csrf
    tok = csrf(page)
    r = own.post("/admin/servers/1/report-mail", data={"csrf": tok}, follow_redirects=False)
    assert r.status_code == 303 and not report.mail_on(c, 1)
    r = own.post("/admin/servers/1/report-mail", data={"csrf": tok, "enabled": "1"},
                 follow_redirects=False)
    assert report.mail_on(c, 1)
    assert as_user(app, "mm").post("/admin/servers/1/report-mail", data={"csrf": "x"}).status_code in (403, 404)
    assert M_CVE not in vv.get("/s/redwood-staging/report").text


def test_ai_prompt_is_aggregates_only(rc):
    s, c = rc
    from sentinel import ai
    assert ai.RE_KEY.match("report:redwood-staging:2026-10") and not ai.RE_KEY.match("report:x/y:2026-10")
    p = ai.build_prompt(c, s, "report:redwood-staging:2026-11")
    assert p and '"open_urgent"' in p
    import re
    for name in ("own", "mm", "dd", "vv", "redwood.example", "meridian"):          # no people, no other server
        assert not re.search(rf"\b{re.escape(name)}\b", p), name
    assert ai.build_prompt(c, s, "report:nope:2026-11") is None



def test_report_is_english_even_when_the_ai_writes_another_language(rc):
    """Batch 19: SENTINEL_AI_LANG=Romanian changes the other AI texts, never the monthly client report."""
    import dataclasses
    import json

    import httpx

    from sentinel import ai
    s, c = rc
    ro = dataclasses.replace(s, ai_lang="Romanian", ai_url="http://llm.test")
    sent = []

    def reply(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})
    client = httpx.Client(transport=httpx.MockTransport(reply))
    key = "report:redwood-staging:2026-11"
    ai.complete(ro, ai.build_prompt(c, ro, key), client=client, key=key)
    ai.complete(ro, "x", client=client, key="vuln:CVE-1")
    report_msgs, other_msgs = (" ".join(m["content"] for m in b["messages"]) for b in sent)
    assert "Romanian" not in report_msgs and "Write in English" in report_msgs and "answer in English" in report_msgs
    assert "Write in Romanian" in other_msgs                    # the setting still works for everything else
    # month names come from strftime("%B"): Sentinel never calls locale.setlocale, so they stay English
    assert report.build(c, s, srv(c), scope_of(c, "own"), "2026-10")["label"] == "October 2026"


def test_monthly_report_waits_at_the_month_limit(rc):
    import dataclasses
    from sentinel import mailer
    s, c = rc
    make_client(c, "vv")
    for i in range(3):
        mailer.record(c, "event", "x@y.z", 1, f"event {i}")
    c.commit()
    sent = []
    send = lambda settings, subject, text, html=None, to=None: sent.append(to[0])  # noqa: E731
    out = report.send_monthly(c, dataclasses.replace(s, mail_month_max=3), dt.date(2026, 12, 1), send)
    assert out == ["held: digests and reports wait at 85% of the monthly mail limit (3 of 3)"] and sent == []
    assert not kv_get(c, report.SENT_KEY.format(sid=1, month="2026-11", addr="vv@redwood.example"))
    report.send_monthly(c, dataclasses.replace(s, mail_month_max=0), dt.date(2026, 12, 1), send)
    assert "vv@redwood.example" in sent
