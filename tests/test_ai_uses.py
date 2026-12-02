"""The first uses on the AI foundation (sentinel/aiuses.py): G1 action safety check, C1 open ports, the Today
brief, A2 nginx rule proposals, the monthly report paragraph. The model is always a mock."""
import json
import time

import pyotp
from fastapi.testclient import TestClient

from sentinel import actions, ai, aiuses, auth
from sentinel.db import connect

from tests.test_phase45 import ATTACKER, csrf_of, llm, world  # noqa: F401 (fixture)
from tests.test_sentinel import login

STOP = json.dumps({"verdict": "stop", "reasons": ["It blocks the office."], "checks_after": ["Ask the office."]})
OK = json.dumps({"verdict": "ok", "reasons": ["A scanner."]})


def test_safety_check_is_queued_on_propose_and_code_facts_set_the_floor(world):
    s, c = world
    aid = actions.propose(c, s, "ban_ip", {"ip": ATTACKER, "hours": 24}, "alix")
    n = ai.note(c, aiuses.safety_key(aid))
    assert n["status"] == "pending" and n["prio"] == ai.PRIO_VISIT and n["trigger"] == "event:proposed"
    a = actions.get(c, aid)
    facts, floor = aiuses.safety_facts(c, s, a)
    assert floor == "ok" and any("CrowdSec alert" in f for f in facts)
    seen = []
    assert ai.process_one(c, s, llm(OK, seen)) == aiuses.safety_key(aid)
    assert seen[0]["response_format"]["type"] == "json_schema"
    sf = aiuses.safety(c, s, a)
    assert sf["verdict"] == "ok" and not sf["needs_tick"] and "Looks safe" in sf["v"]["html"]
    assert aiuses.verdict_word(c, aid) == "looks safe"
    # someone logged in to Sentinel from that IP: code says stop, the model's "ok" cannot soften it
    auth.create_user(c, "dev", "a-long-enough-password", "viewer")
    c.execute("INSERT INTO login_ips(user_id, net, ip, first_seen, last_seen, how) VALUES(1, ?, ?, ?, ?, 'password')",
              (ATTACKER, ATTACKER, ai.now(), ai.now()))
    c.commit()
    sf = aiuses.safety(c, s, a)
    assert sf["floor"] == "stop" and sf["verdict"] == "stop" and sf["needs_tick"]
    assert not any("dev" in f for f in sf["facts"])                     # no user names in the facts


def test_bad_model_json_is_an_error_not_a_verdict(world):
    s, c = world
    aid = actions.propose(c, s, "ban_ip", {"ip": ATTACKER, "hours": 24}, "alix")
    ai.process_one(c, s, llm('{"verdict": "approve it now", "reasons": []}'))
    n = ai.note(c, aiuses.safety_key(aid))
    assert n["status"] == "error" and "not one of" in n["error"]
    assert aiuses.safety(c, s, actions.get(c, aid))["verdict"] == "ok"   # the code floor still shows


def test_stop_verdict_needs_the_tick_but_never_blocks(tmp_path):
    from tests.test_phase45 import settings_for
    s = settings_for(tmp_path, ai_url="http://llm:8080")
    c = connect(s.db_path)
    from tests.test_phase45 import FIXTURES, importer, threats, write_infra_run
    importer.import_run(c, write_infra_run(tmp_path / "inbox"))
    threats.store(c, json.loads((FIXTURES / "crowdsec-alerts.json").read_text()))
    c.execute("UPDATE cs_alerts SET ip = ?", (ATTACKER,))
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.commit()
    aid = actions.propose(c, s, "ban_ip", {"ip": ATTACKER, "hours": 24}, "alix")
    ai.process_one(c, s, llm(STOP))
    c.close()
    from sentinel.web import create_app
    tc = TestClient(create_app(s))
    secret = login(tc)
    page = tc.get(f"/actions/{aid}").text
    assert "Safety check" in page and 'class="verdict stop"' in page and 'name="warned"' in page
    assert "It blocks the office." in page and "AI text" in page
    code = pyotp.TOTP(secret).at(time.time() + 30)
    r = tc.post(f"/actions/{aid}/approve", data={"csrf": csrf_of(page), "code": code})
    assert "I read the warning" in r.text and not (s.host_dir / "requests" / f"{aid}.json").exists()
    r = tc.post(f"/actions/{aid}/approve", data={"csrf": csrf_of(r.text), "code": code, "warned": "1"})
    assert (s.host_dir / "requests" / f"{aid}.json").exists()


def test_ports_text_only_for_unexpected_ports_and_never_for_ssh(tmp_path):
    from sentinel import hostaudit, servers
    from tests.test_phase23 import audit, settings_for
    s = settings_for(tmp_path, ai_url="http://llm:8080")
    c = connect(s.db_path)
    first = audit()
    first["listeners"].append({"proto": "tcp", "addr": "0.0.0.0", "port": 22, "public": True, "process": "sshd"})
    hostaudit.ingest(c, first, s)
    local = servers.local(c)
    assert aiuses.ports_facts(s, local, first) is None                  # 443 expected, 22 is SSH: nothing to say
    second = json.loads(json.dumps(first))
    second["collected_at"] = "2099-01-01T00:00:00+00:00"
    second["listeners"].append({"proto": "tcp", "addr": "0.0.0.0", "port": 6379, "public": True, "process": "redis"})
    hostaudit.ingest(c, second, s)
    key = aiuses.ports_key(local)
    assert ai.note(c, key)["trigger"] == "event:port_opened"           # queued by the import, not by a visit
    (s.host_dir / "audit.json").write_text(json.dumps(second))
    seen = []
    ai.process_one(c, s, llm("## tcp/6379\nRedis. Publish it on 127.0.0.1.", seen))
    sent = seen[0]["messages"][1]["content"]
    data = sent.split("<<UNTRUSTED-", 1)[1]
    facts = json.loads(data.split(">>\n", 1)[1].split("\n<<END-", 1)[0])
    assert facts["unexpected"][0]["port"] == "tcp/6379" and facts["unexpected"][0]["usually"] == "Redis"
    assert facts["must_stay_open"] == ["tcp/22", "tcp/443"]
    v = ai.view(c, s, key)
    assert v["status"] == "done" and "unexpected ports: ports tcp/6379" in v["meta_html"]
    # the port is closed in the next audit: the text is out of date (no facts → nothing to show)
    (s.host_dir / "audit.json").write_text(json.dumps(first))
    assert aiuses.ports_box(c, s, local, first) is None


def test_today_brief_is_staff_only_built_from_own_scope_and_scheduled(world):
    s, c = world
    alix = auth.create_user(c, "alix", "a-long-enough-password", "admin")
    cli = auth.create_user(c, "cli", "a-long-enough-password", "viewer")
    c.execute("UPDATE users SET staff = 1, last_login = ? WHERE id = ?", (ai.now(), alix))
    c.execute("UPDATE users SET last_login = ? WHERE id = ?", (ai.now(), cli))
    c.commit()
    alix_row = c.execute("SELECT * FROM users WHERE id = ?", (alix,)).fetchone()
    cli_row = c.execute("SELECT * FROM users WHERE id = ?", (cli,)).fetchone()
    assert aiuses.today_box(c, s, cli_row) is None                        # a client gets no brief
    assert ai.build_prompt(c, s, aiuses.today_key(cli)) is None
    p = ai.build_prompt(c, s, aiuses.today_key(alix))
    assert p is not None and "morning brief" in p and p.based_on[0]["label"] == "servers"
    # the 06:30 batch queues only staff who logged in lately, once a day
    import datetime as dt
    at = dt.datetime(2026, 11, 26, 4, 31, tzinfo=dt.timezone.utc)        # 06:31 in Bucharest
    ai.run_schedules(c, s, at)
    keys = {r[0] for r in c.execute("SELECT key FROM ai_notes WHERE trigger = 'cron:today'")}
    assert keys == {f"today:{alix}:2026-11-26"}
    assert aiuses._today_expires(f"today:{alix}:2026-11-26").startswith("2026-11-28")


def _vuln_on_web(c):
    """A vulnerability of the shop project, which publishes shop.example.com (VIRTUAL_HOST)."""
    from sentinel import insights, servers
    local = servers.local(c)
    for a in insights.snapshot(c, local["id"]).areas:
        if a.get("vhosts"):
            vid = c.execute(f"SELECT vuln_id FROM v_findings WHERE server_id = ? AND target_id IN "
                            f"({','.join(map(str, a['tids']))}) LIMIT 1", (local["id"],)).fetchone()
            if vid:
                return local, vid[0], a["vhosts"]
    raise AssertionError("fixture has no web project with findings")


def test_mitigation_template_is_validated_and_rendered_by_python(world):
    s, c = world
    local, vid, hosts = _vuln_on_web(c)
    key = aiuses.mitig_key(vid, local)
    assert aiuses.mitig_box(c, s, vid, local)["on"] and ai.note(c, key) is None      # a visit writes nothing
    good = {"template": "deny_method_on_path", "path": "/rest/V1/guest-carts", "method": "POST",
            "vhosts": [hosts[0], "evil.example.org"], "rationale": "Stops the POST of the exploit.", "fp_risk": "medium",
            "remove_when": "the package is updated"}
    ai.request(c, s, key, "alix")
    seen = []
    ai.process_one(c, s, llm(json.dumps(good), seen))
    n = ai.note(c, key)
    st = json.loads(n["structured"])
    assert n["status"] == "done" and st["vhosts"] == [hosts[0]]                       # a foreign vhost is dropped
    assert 'if ($request_method = POST)' in st["server_part"] and "^/rest/V1/guest\\-carts" in st["server_part"]
    assert "```" not in st["server_part"] and "nginx -t" in n["text"] and "text only" in n["text"]
    # a template field with nginx syntax in it never reaches a snippet: the answer is an error
    for bad in ({**good, "path": '/x"; return 200; #'}, {**good, "template": "deny_path", "path": "/x { }"},
                {**good, "template": "allow_only_ips", "path": "/admin", "ips": ["not-an-ip"]},
                {**good, "vhosts": ["evil.example.org"]}):
        ai.request(c, s, key, "alix", force=True)
        ai.process_one(c, s, llm(json.dumps(bad)))
        assert ai.note(c, key)["status"] == "error"


def test_mitigation_snippets_for_every_template():
    o = {"path": "/admin", "per_minute": 30, "ips": ["66.77.77.0/24"], "arg": "callback", "user_agent": "sqlmap/1.7",
         "method": "POST"}
    parts = {t: aiuses.snippet({**o, "template": t}, "shop-1") for t in aiuses.TEMPLATES}
    assert parts["deny_path"][1] == "location ^~ /admin {\n    return 403;\n}"
    assert "zone=sentinel_shop_1:10m rate=30r/m" in parts["limit_req"][0] and "limit_req zone=sentinel_shop_1" in parts["limit_req"][1]
    assert "66.77.77.0/24 1;" in parts["allow_only_ips"][0] and "$arg_callback" in parts["deny_query_arg"][1]
    assert 'sqlmap/1\\.7' in parts["deny_user_agent"][1] and parts["none"] == ("", "")


def test_monthly_mail_carries_the_labelled_ai_paragraph_only_for_whole_server_readers(tmp_path):
    import dataclasses
    import datetime as dt
    from sentinel import report
    from tests.roles_fixture import make_client, make_roles_db
    s, c = make_roles_db(tmp_path)
    s = dataclasses.replace(s, ai_url="http://llm:8080")
    make_client(c, "vv")                                       # a client who sees only project alpha
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    sent = []
    send = lambda settings, subject, text, html=None, to=None: sent.append((to[0], text, html))  # noqa: E731
    day1 = dt.date(2026, 12, 1)
    # day 1, nothing written yet: the paragraph is queued and the mail waits for it
    assert report.send_monthly(c, s, day1, send) == [] and sent == []
    key = report.ai_key(srv, "2026-11")
    assert ai.note(c, key)["status"] == "pending"
    while ai.process_one(c, s, llm("## November\n**Quiet month.** 3 fixed.")):
        pass
    report.send_monthly(c, s, day1, send)
    by = {to: (text, html) for to, text, html in sent}
    owner_text, owner_html = by[report.SUPERADMIN_EMAIL]
    assert "AI text" in owner_text and "Quiet month. 3 fixed." in owner_text and "**" not in owner_text
    assert "Summary · AI text" in owner_html and "Quiet month." in owner_html
    assert "Quiet month" not in by["vv@redwood.example"][0] and "AI text" not in by["vv@redwood.example"][1]   # project-only client
    # day 2 with the model failing: the mail goes without the paragraph
    c.execute("DELETE FROM kv WHERE k LIKE 'report_sent:%'")
    c.execute("UPDATE ai_notes SET status = 'error', text = NULL WHERE key LIKE 'report:%'")
    c.commit()
    sent.clear()
    report.send_monthly(c, s, dt.date(2026, 12, 2), send)
    assert sent and all("AI text" not in m[1] and "AI text" not in m[2] for m in sent)
    c.close()


def test_status_page_shows_ai_health_and_owner_switches_a_use(tmp_path):
    from sentinel.config import SUPERADMIN_EMAIL
    from sentinel.web import create_app
    from tests.test_phase45 import settings_for
    s = settings_for(tmp_path, ai_url="http://llm:8080")
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (SUPERADMIN_EMAIL,))
    c.execute("INSERT INTO kv(k, v) VALUES('ai:last_error', ?)",
              (json.dumps({"at": "2026-11-26T10:00:00+00:00", "key": "ports:x", "error": "ConnectError: refused"}),))
    c.commit()
    tc = TestClient(create_app(s))
    login(tc)
    page = tc.get("/admin/status").text
    assert "Local AI queue" in page and "ConnectError: refused" in page and "Action safety check" in page
    r = tc.post("/admin/ai/use", data={"csrf": csrf_of(page), "kind": "ports", "on": "0"})
    assert r.status_code == 200 and not ai.use_on(c, "ports")
    assert ai.request(c, s, "ports:redwood-staging", "alix") is None              # off: nothing is queued
    r = tc.post("/admin/ai/use", data={"csrf": csrf_of(r.text), "kind": "nope", "on": "1"})
    assert r.status_code == 404
    c.close()
