import json
import time

import pyotp
import pytest

from sentinel import access, actions, aiuses, auth, metaprobe, servers
from tests.roles_fixture import as_user, make_roles_db, roles_app, user
from tests.test_sentinel import csrf

NEW = ("stop_container", "start_container", "stop_project", "start_project", "rollback_container",
       "isolate_container", "reconnect_container", "run_recipe", "deploy_commit")
FEATURES = ["pause", "decommission", "set-token", "rescan", "actions2"]
STATUS2 = {"version": "1.9.0", "actions": list(servers.LEGACY_ACTION_KINDS + NEW), "update_container": "ok",
           "ban": {"method": "nginx-proxy", "active": True}, "commands": FEATURES}
META = {"recipes": [{"name": "flush", "label": "Magento cache flush", "project": "alpha"},
                    {"name": "warm", "label": "Warm the host cache", "project": ""}],
        "protected_containers": ["beta-*"]}
SHA = "0123456789abcdef0123456789abcdef01234567"


def on_probe(c, status=STATUS2, kinds=servers.LEGACY_ACTION_KINDS + NEW):
    """redwood-staging (id 1) run by a 2.0 probe that reports `status`, with `kinds` enabled."""
    c.execute("UPDATE servers SET collector = 'probe', token_hash = ?, actions = ? WHERE id = 1",
              (servers.token_hash("sp_T"), json.dumps(list(kinds))))
    c.commit()
    servers.record_status(c, servers.get(c, 1), status=status)
    return servers.get(c, 1)


@pytest.fixture
def meta(monkeypatch):
    monkeypatch.setattr(metaprobe, "view", lambda conn, settings, server: META)


def approve(c, s, aid, who="own"):
    secret = auth.new_totp_secret()
    # a fresh secret and window each time: several approvals inside one 30 s TOTP step in one test
    c.execute("UPDATE users SET totp_secret = ?, totp_last = 0 WHERE username = ?", (secret, who))
    c.commit()
    actions.approve(c, s, aid, user(c, who), pyotp.TOTP(secret).now())


def post(tc, path, **data):
    return tc.post(path, data={"csrf": csrf(tc.get("/me").text), **data}, follow_redirects=False)


def test_kind_lists():
    assert servers.ACTION_KINDS == servers.LEGACY_ACTION_KINDS + NEW
    assert set(actions.KINDS) == set(servers.ACTION_KINDS) - {"remove_key"}
    assert actions.NEW == NEW and servers.CODE_KINDS == ("run_recipe", "deploy_commit")
    assert "actions2" in servers.PROBE_FEATURES


def test_local_root_agent_keeps_1x_kinds(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert set(actions.allowed(servers.get(c, 1))) == {*actions.LEGACY, "remove_key"}
    assert servers.probe_config(s, servers.get(c, 1), "sp_T")["actions"] == list(servers.LEGACY_ACTION_KINDS)


def test_install_config_never_enables_code_kinds(tmp_path):
    s, c = make_roles_db(tmp_path)
    servers.update(c, 2, "own", actions=list(servers.ACTION_KINDS))
    got = servers.probe_config(s, servers.get(c, 2), "sp_T")["actions"]
    assert "stop_container" in got and not set(servers.CODE_KINDS) & set(got)


def test_status_keeps_new_kinds_and_feature_word():
    st = servers.clean_status({"actions": ["stop_container", "format_disk"], "commands": ["actions2", "x"]})
    assert st["actions"] == ["stop_container"] and st["commands"] == ["actions2"]


def test_settings_say_code_kinds_need_config_json(tmp_path):
    app, s, c = roles_app(tmp_path)
    page = as_user(app, "own").get("/admin/servers/2").text          # redirects to the server's settings page
    assert 'value="deploy_commit"' in page and "also list it in config.json on the server" in page


@pytest.mark.parametrize("kind,params,want", [
    ("stop_container", {"container": "alpha-php"}, ("container_act", {"container": "alpha-php"})),
    ("stop_project", {"project": "alpha"}, ("container_act", {"project": "alpha"})),
    ("deploy_commit", {"project": "alpha", "commit": SHA, "recipe": ""}, ("container_act", {"project": "alpha"})),
    ("run_recipe", {"name": "flush", "project": "alpha"}, ("container_act", {"project": "alpha"})),
    ("run_recipe", {"name": "warm", "project": ""}, ("host_act", {})),
    ("ban_ip", {"ip": "45.148.10.7"}, ("host_act", {})),
])
def test_action_perm_targets(kind, params, want):
    assert access.action_perm(kind, params) == want
    assert access.action_target(kind, params) == want[1]


@pytest.mark.parametrize("who,alpha,beta", [("own", True, True), ("mm", True, True), ("dd", True, False),
                                            ("dn", False, False), ("vv", False, False), ("out", False, False)])
def test_project_act_by_role(tmp_path, who, alpha, beta):
    s, c = make_roles_db(tmp_path)
    srv = servers.get(c, 1)
    assert access.can(c, user(c, who), srv, "container_act", project="alpha") is alpha
    assert access.can(c, user(c, who), srv, "container_act", project="beta") is beta
    assert access.can(c, user(c, who), srv, "container_act", project="") is (who in ("own", "mm"))


def test_sees_project_actions_in_scope(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = servers.get(c, 1)
    for who, alpha, beta, host in [("dd", True, False, True), ("vv", True, False, False), ("vs", True, True, False)]:
        # a developer's list follows his own projects (own_scope); viewers their perm_scope
        sc = (access.own_scope if who == "dd" else access.perm_scope)(c, user(c, who), srv)
        names = access.scope_containers(c, 1, sc)
        assert access.sees_action(sc, "stop_project", {"project": "alpha"}, names) is alpha, who
        assert access.sees_action(sc, "deploy_commit", {"project": "beta"}, names) is beta, who
        assert access.sees_action(sc, "run_recipe", {"name": "warm", "project": ""}, names) is host, who
        assert access.sees_action(sc, "isolate_container", {"container": "beta-php"}, names) is beta, who


@pytest.fixture
def probe1(tmp_path, meta):
    s, c = make_roles_db(tmp_path)
    return s, c, on_probe(c)


@pytest.mark.parametrize("kind,params,clean,summary", [
    ("stop_container", {"container": "alpha-php"}, {"container": "alpha-php"}, "Stop container alpha-php"),
    ("rollback_container", {"container": "alpha-php"}, {"container": "alpha-php"},
     "Roll back container alpha-php to its previous image"),
    ("start_project", {"project": "alpha"}, {"project": "alpha"}, "Start project alpha"),
    ("run_recipe", {"name": "flush", "project": ""}, {"name": "flush", "project": "alpha"},
     "Run recipe flush (Magento cache flush)"),
    ("deploy_commit", {"project": "alpha", "commit": SHA.upper(), "recipe": "flush"},
     {"project": "alpha", "commit": SHA, "recipe": "flush"}, f"Deploy {SHA[:12]} to alpha, then recipe flush"),
])
def test_validate_new_kinds(probe1, kind, params, clean, summary):
    s, c, srv = probe1
    assert actions.validate(c, s, kind, params, srv) == (clean, summary)


@pytest.mark.parametrize("kind,params,why", [
    ("stop_container", {"container": "-rm"}, "unknown container"),
    ("isolate_container", {"container": "ghost"}, "unknown container"),
    ("stop_project", {"project": "../etc"}, "unknown project"),
    ("deploy_commit", {"project": "alpha", "commit": "HEAD; rm -rf /", "recipe": ""}, "40-character"),
    ("deploy_commit", {"project": "alpha", "commit": SHA, "recipe": "warm"}, "not a recipe of project alpha"),
    ("run_recipe", {"name": "rm -rf /", "project": ""}, "unknown recipe"),
    ("run_recipe", {"name": "nope", "project": "alpha"}, "unknown recipe"),
])
def test_validate_refuses_hostile(probe1, kind, params, why):
    s, c, srv = probe1
    with pytest.raises(actions.ActionError, match=why):
        actions.propose(c, s, kind, params, "own", server=srv)
    assert c.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0


def test_validate_refuses_protected(probe1):
    s, c, srv = probe1
    with pytest.raises(actions.ActionError, match="beta-php is protected"):
        actions.validate(c, s, "stop_container", {"container": "beta-php"}, srv)
    with pytest.raises(actions.ActionError, match="project beta holds protected container beta-php"):
        actions.validate(c, s, "stop_project", {"project": "beta"}, srv)


def test_stop_project_without_containers_is_refused(probe1, monkeypatch):
    """meridian demo (2026-12-02): a host nginx + php-fpm site, the probe refused 'project demo has no containers'."""
    s, c, srv = probe1
    real = actions.project_area
    monkeypatch.setattr(actions, "project_area", lambda conn, sid, key: dict(real(conn, sid, key), containers=[]))
    for kind in ("stop_project", "start_project"):
        with pytest.raises(actions.ActionError, match="project alpha has no containers"):
            actions.propose(c, s, kind, {"project": "alpha"}, "own", server=srv)
    assert c.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0


def test_new_kinds_need_a_probe_that_reports_them(tmp_path, meta):
    s, c = make_roles_db(tmp_path)
    srv = on_probe(c, status={**STATUS2, "actions": list(servers.LEGACY_ACTION_KINDS), "commands": FEATURES[:4]})
    with pytest.raises(actions.ActionError, match="not enabled"):
        actions.propose(c, s, "stop_container", {"container": "alpha-php"}, "own", server=srv)


def test_delivery_sends_the_probe_project_name(probe1, monkeypatch):
    s, c, srv = probe1
    aid = actions.propose(c, s, "stop_project", {"project": "alpha"}, "own", server=srv)
    approve(c, s, aid)
    monkeypatch.setattr(actions, "project_name", lambda conn, sid, key: "Alpha Shop" if key == "alpha" else None)
    [it] = actions.pending_for(c, s, srv)
    assert it["params"] == {"project": "Alpha Shop"} and actions.get(c, aid)["params"] == {"project": "alpha"}


def test_project_gone_before_delivery_fails(probe1, monkeypatch):
    s, c, srv = probe1
    aid = actions.propose(c, s, "start_project", {"project": "alpha"}, "own", server=srv)
    approve(c, s, aid)
    monkeypatch.setattr(actions, "project_name", lambda conn, sid, key: None)
    assert actions.pending_for(c, s, srv) == []
    a = actions.get(c, aid)
    assert a["status"] == "failed" and "gone from" in a["result"] and "nothing was run" in a["result"]


@pytest.fixture
def app1(tmp_path, meta):
    app, s, c = roles_app(tmp_path)
    on_probe(c)
    return app, s, c


def count(c, kind):
    return c.execute("SELECT COUNT(*) FROM actions WHERE kind = ?", (kind,)).fetchone()[0]


@pytest.mark.parametrize("who,data,code", [
    ("dd", {"kind": "stop_container", "container": "alpha-php"}, 303),
    ("dd", {"kind": "stop_container", "container": "beta-php"}, 403),
    ("dd", {"kind": "stop_project", "project": "alpha"}, 303),
    ("dd", {"kind": "stop_project", "project": "beta"}, 403),
    ("dd", {"kind": "run_recipe", "recipe": "flush"}, 303),
    ("dd", {"kind": "run_recipe", "recipe": "warm"}, 403),
    ("mm", {"kind": "run_recipe", "recipe": "warm"}, 303),
    ("dd", {"kind": "deploy_commit", "project": "alpha", "commit": SHA}, 303),
    ("vv", {"kind": "stop_container", "container": "alpha-php"}, 403),
    ("dn", {"kind": "start_project", "project": "alpha"}, 403),
])
def test_propose_by_role(app1, who, data, code):
    app, s, c = app1
    r = post(as_user(app, who), "/actions/propose", server_id="1", **data)
    assert r.status_code == code
    assert count(c, data["kind"]) == (1 if code == 303 else 0)


def test_propose_hostile_commit_runs_nothing(app1):
    app, s, c = app1
    tc = as_user(app, "mm")
    r = post(tc, "/actions/propose", server_id="1", kind="deploy_commit", project="alpha", commit="HEAD; rm -rf /")
    assert r.status_code == 303 and count(c, "deploy_commit") == 0
    assert "40-character" in tc.get(r.headers["location"]).text


def test_actions_page_offers_only_what_he_may(app1):
    app, s, c = app1
    page = as_user(app, "dd").get("/actions").text
    assert 'value="stop_project"' in page and 'value="alpha"' in page and 'value="flush"' in page
    assert 'value="beta"' not in page and 'value="warm"' not in page
    assert 'name="commit"' not in as_user(app, "vv").get("/actions").text


def test_actions_page_old_probe_empty_state(tmp_path, meta):
    app, s, c = roles_app(tmp_path)
    on_probe(c, status={**STATUS2, "actions": list(servers.LEGACY_ACTION_KINDS), "commands": FEATURES[:4]})
    page = as_user(app, "own").get("/actions").text
    assert "feature actions2" in page and 'value="stop_container"' not in page


@pytest.mark.parametrize("kind,params,step,floor", [
    ("stop_container", {"container": "alpha-php"}, "Stops the container", "check"),
    ("start_container", {"container": "alpha-php"}, "Starts the container", "ok"),
    ("rollback_container", {"container": "alpha-php"}, "Puts the previous image back", "check"),
    ("isolate_container", {"container": "alpha-php"}, "Disconnects every network", "check"),
    ("reconnect_container", {"container": "alpha-php"}, "Reconnects its networks", "ok"),
    ("stop_project", {"project": "alpha"}, "Stops every container of the project", "check"),
    ("start_project", {"project": "alpha"}, "Starts every container of the project", "ok"),
    ("run_recipe", {"name": "warm", "project": ""}, "Runs the recipe", "check"),
    ("deploy_commit", {"project": "alpha", "commit": SHA, "recipe": "flush"}, "Fast-forwards the checkout", "check"),
])
def test_plan_and_safety_per_kind(app1, kind, params, step, floor):
    app, s, c = app1
    aid = actions.propose(c, s, kind, params, "own", server=servers.get(c, 1))
    page = as_user(app, "own").get(f"/actions/{aid}").text
    assert step in page and "Checks the sites and reports back" in page
    assert "does not see a running container" not in page
    assert aiuses.safety_facts(c, s, actions.get(c, aid))[1] == floor


def finish(c, aid, status="done"):
    c.execute("UPDATE actions SET status = ?, result = 'ok' WHERE id = ?", (status, aid))
    c.commit()


@pytest.mark.parametrize("kind,params,rev", [
    ("stop_container", {"container": "alpha-php"}, ("start_container", {"container": "alpha-php"})),
    ("isolate_container", {"container": "alpha-php"}, ("reconnect_container", {"container": "alpha-php"})),
    ("start_project", {"project": "alpha"}, ("stop_project", {"project": "alpha"})),
    ("update_container", {"container": "alpha-php"}, ("rollback_container", {"container": "alpha-php"})),
])
def test_reverse(probe1, kind, params, rev):
    s, c, srv = probe1
    aid = actions.propose(c, s, kind, params, "own", server=srv)
    assert actions.reverse(actions.get(c, aid)) is None          # not done yet
    finish(c, aid)
    assert actions.reverse(actions.get(c, aid)) == rev
    finish(c, aid, "failed")
    assert actions.reverse(actions.get(c, aid)) is None


def test_no_reverse_for_recipes_deploys_and_bans(probe1):
    s, c, srv = probe1
    for kind, params in [("run_recipe", {"name": "flush", "project": ""}), ("ban_ip", {"ip": "45.148.10.7"}),
                         ("deploy_commit", {"project": "alpha", "commit": SHA, "recipe": ""})]:
        aid = actions.propose(c, s, kind, params, "own", server=srv)
        finish(c, aid)
        assert actions.reverse(actions.get(c, aid)) is None, kind


def test_reverse_button_by_role(app1):
    app, s, c = app1
    aid = actions.propose(c, s, "stop_container", {"container": "alpha-php"}, "own", server=servers.get(c, 1))
    finish(c, aid)
    dd = as_user(app, "dd")
    assert "Propose the reverse: Start a stopped container" in dd.get(f"/actions/{aid}").text
    r = post(dd, "/actions/propose", kind="start_container", container="alpha-php", server_id="1",
             reason=f"reverse of {aid}")
    assert r.status_code == 303 and count(c, "start_container") == 1
    assert "Propose the reverse" not in as_user(app, "vv").get(f"/actions/{aid}").text


def test_old_probe_refuses_new_kind_gracefully(tmp_path):
    from tests import probeload
    from tests.test_probe_actions import NOW, FakeHttp, Runner, agent_for, cfg_for, item
    old = probeload.load(hooks=False)                       # a 1.9 probe: no action hook
    runner, state = Runner(), tmp_path / "state"
    state.mkdir()
    web = FakeHttp([item("stop_container", {"container": "shop-php"})])
    assert old.poll(cfg_for(), state=state, agent=agent_for(old, tmp_path, runner), http=web, now=NOW) == 0
    [(path, body)] = web.posts
    assert body["ok"] is False and "unknown action" in body["output"] and runner.calls == []


def test_downgraded_probe_gets_nothing(probe1):
    s, c, srv = probe1
    aid = actions.propose(c, s, "stop_container", {"container": "alpha-php"}, "own", server=srv)
    approve(c, s, aid)
    srv = on_probe(c, status={**STATUS2, "actions": list(servers.LEGACY_ACTION_KINDS), "commands": FEATURES[:4]})
    assert actions.pending_for(c, s, srv) == []
    a = actions.get(c, aid)
    assert a["status"] == "failed" and "no longer enabled" in a["result"]


def test_stop_container_inside_action_window(probe1):
    from sentinel import live
    s, c, srv = probe1
    for kind, params in [("stop_container", {"container": "alpha-php"}), ("isolate_container", {"container": "alpha-php"}),
                         ("stop_project", {"project": "alpha"})]:
        approve(c, s, actions.propose(c, s, kind, params, "own", server=srv))
    assert len(actions.pending_for(c, s, srv)) == 3          # delivered_at set: the window starts
    at = int(time.time())
    assert live.in_action_window(c, 1, container="alpha-php", at=at)            # plan 04 signature: keyword-only
    assert live.in_action_window(c, 1, project="alpha", at=at)
    assert not live.in_action_window(c, 1, container="beta-php", project="beta", at=at)
    assert not live.in_action_window(c, 1, container="alpha-php", at=at + 700)
