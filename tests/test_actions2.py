# tests/test_actions2.py
import datetime as dt
import hashlib
import json
import os
import pwd
import pytest
from tests import probeload

P = probeload.load()
A, K = P.v2["actions2"], P.v2["kit"]
NOW = dt.datetime(2026, 11, 27, 12, 0, tzinfo=dt.timezone.utc)

def item(kind, params, rid="20261127-abcdef01"):
    return {"id": rid, "kind": kind, "params": params, "approved_by": "alix",
            "approved_at": "2026-11-27T11:59:00Z", "expires_at": "2026-11-28T11:59:00Z"}

def cfg_for(**kw):
    return {"actions": list(A.KINDS2), "recipes": [], "protected_containers": [], **kw}

def agent_for(**kw):
    return type("Ag", (), {"cfg": cfg_for(**kw)})()

def test_kinds_are_registered_with_their_params():
    reg = K.registry()["actions"]
    assert set(A.KINDS2) <= set(reg)
    for kind, keys in A.PARAM_KEYS2.items():
        assert set(reg[kind].params) == keys
        assert set(K.action_lookup(kind)[0]) == keys
        assert tuple(reg[kind].commands) == A.COMMANDS.get(kind, ())
    assert P.KINDS2 == A.KINDS2 and P.PARAM_KEYS2 == A.PARAM_KEYS2

def test_check_item_for_new_kinds():
    it = item("stop_container", {"container": "web"})
    assert P.check_item(it, cfg_for(), set(), NOW) is None
    assert P.check_item(it, {"actions": ["restart_container"]}, set(), NOW) == "stop_container is not enabled on this server"
    assert P.check_item(item("stop_container", {"container": "web", "x": 1}), cfg_for(), set(), NOW) == "bad parameters"
    assert P.check_item(item("format_disk", {}), cfg_for(), set(), NOW) == "malformed item (unknown action)"

@pytest.mark.parametrize("kind, p, why", [
    ("stop_container", {"container": "x;rm"}, "bad container name"),
    ("stop_container", {"container": 7}, "bad container name"),
    ("stop_project", {"project": "../etc"}, "bad project name"),
    ("stop_project", {"project": ""}, "bad project name"),
    ("deploy_commit", {"project": "shop", "commit": "HEAD", "recipe": ""}, "bad commit id"),
    ("deploy_commit", {"project": "shop", "commit": "a" * 40, "recipe": "nope"}, "no recipe nope in config.json"),
    ("run_recipe", {"name": "nope", "project": ""}, "no recipe nope in config.json"),
])
def test_value_refusals_never_reach_the_kind(monkeypatch, kind, p, why):
    called = []
    monkeypatch.setitem(A.IMPL, kind, lambda *a: called.append(a) or (True, "ran"))
    assert P.run_item(agent_for(), item(kind, p)) == (False, "refused: " + why)
    assert called == []

def test_recipe_of_another_project_refused(monkeypatch):
    rec = {"name": "flush", "argv": ["/bin/true"], "project": "shop"}
    monkeypatch.setitem(A.IMPL, "run_recipe", lambda *a: (True, "ran"))
    ok, out = P.run_item(agent_for(recipes=[rec]), item("run_recipe", {"name": "flush", "project": "blog"}))
    assert (ok, out) == (False, "refused: recipe flush belongs to shop, not blog")
    ok, out = P.run_item(agent_for(recipes=[rec]), item("run_recipe", {"name": "flush", "project": ""}))
    assert out == "refused: recipe flush belongs to shop, not the host"

def test_protected_container_refused(monkeypatch):
    monkeypatch.setitem(A.IMPL, "isolate_container", lambda *a: (True, "ran"))
    ok, out = P.run_item(agent_for(protected_containers=["sentinel-*"]),
                         item("isolate_container", {"container": "sentinel-web"}))
    assert (ok, out) == (False, "refused: sentinel-web is protected on this server (protected_containers)")

def test_run_dispatches_and_trims(monkeypatch):
    seen = []
    def fake(agent, p, cfg, rid):
        seen.append((p, rid))
        return True, "x" * 3000 + "password=hunter2 end"
    monkeypatch.setitem(A.IMPL, "start_container", fake)
    ok, out = P.run_item(agent_for(), item("start_container", {"container": "web"}))
    assert ok and seen == [({"container": "web"}, "20261127-abcdef01")]
    assert len(out) <= P.RESULT_CHARS and out.endswith("end") and "hunter2" not in out

def test_refused_exception_and_crash_become_failures(monkeypatch):
    def refuse(*a):
        raise K.Refused("docker is not installed")
    monkeypatch.setitem(A.IMPL, "start_container", refuse)
    assert P.run_item(agent_for(), item("start_container", {"container": "web"})) == \
        (False, "refused: docker is not installed")
    monkeypatch.setitem(A.IMPL, "start_container", lambda *a: 1 / 0)
    ok, out = P.run_item(agent_for(), item("start_container", {"container": "web"}))
    assert not ok and out.startswith("start_container failed: ZeroDivisionError")

def test_status_reports_new_kinds_and_feature_word(tmp_path):
    out = {"actions": ["restart_container"], "commands": ["pause"]}
    A.status_extra(out, cfg_for(actions=["restart_container", "stop_container", "isolate_container"]), tmp_path)
    assert out["actions"] == ["restart_container", "stop_container", "isolate_container"]
    assert "actions2" in out["commands"]
    full = P.status(cfg_for(actions=["stop_container"]), agent=type("Ag", (), {"active": lambda s: False})(),
                    state=tmp_path)
    assert "stop_container" in full["actions"]

def test_poll_asks_when_only_new_kinds_are_configured(tmp_path):
    assert P.poll_now({"actions": ["stop_container"], "updates": "off"}, tmp_path) is True

def test_legacy_without_hooks_behaves_like_1_9():
    old = probeload.load(hooks=False)          # the pasted legacy module, HOOKS empty
    it = item("stop_container", {"container": "web"})
    assert old.check_item(it, {"actions": ["stop_container"]}, set(), NOW) == "malformed item (unknown action)"

def test_index_collector_writes_state(tmp_path):
    ctx = K.Ctx(cfg={}, kind="audit", mode="dry-run", root=False, state=str(tmp_path), legacy=P, now=0.0,
                deadline=9e9, put=lambda n, b: None,
                share={"discovery": {"projects": [{"name": "shop", "path": "/var/www/shop", "owner": "deploy", "kind": "magento2",
                                     "sites": ["shop.example.ro"], "containers": ["shop-php"],
                                     "git": {"state": "ok", "rel": ""}}]}})
    A.index_projects(ctx)
    idx = P.v2["recipes"].load_index(str(tmp_path))
    assert idx == {"shop": {"path": "/var/www/shop", "owner": "deploy", "kind": "magento2",
                            "sites": ["shop.example.ro"], "containers": ["shop-php"], "git_rel": "", "git_state": "ok"}}
    assert (tmp_path / "projects-index.json").stat().st_mode & 0o777 == 0o600

def test_index_collector_never_raises_without_share(tmp_path):
    ctx = K.Ctx(cfg={}, kind="audit", mode="dry-run", root=False, state=str(tmp_path), legacy=P, now=0.0,
                deadline=9e9, put=lambda n, b: None, share={"discovery": "garbage"})
    A.index_projects(ctx)
    assert P.v2["recipes"].load_index(str(tmp_path)) == {}

def test_sites_for_kinds():
    idx = {"shop": {"sites": ["a.ro", "b.ro"], "containers": ["shop-php"]}}
    assert A.project_of(idx, "shop-php") == "shop" and A.project_of(idx, "x") is None
    assert A.sites_for(idx, "stop_container", {"container": "shop-php"}) == ["a.ro", "b.ro"]
    assert A.sites_for(idx, "deploy_commit", {"project": "shop", "commit": "a" * 40, "recipe": ""}) == ["a.ro", "b.ro"]
    assert A.sites_for(idx, "run_recipe", {"name": "x", "project": ""}) == []

def test_site_lines_flag_a_break():
    lines, broke = A.site_lines({"a.ro": 200, "b.ro": 502}, {"a.ro": 503, "b.ro": 200})
    assert lines == ["sites: a.ro 200 → 503", "sites: b.ro 502 → 200"] and broke
    lines, broke = A.site_lines({"a.ro": 200}, {"a.ro": None})
    assert lines == ["sites: a.ro 200 → no answer"] and broke
    assert A.site_lines({"a.ro": 200}, {"a.ro": 301}) == (["sites: a.ro 200 → 301"], False)

def test_check_after_turns_ok_false(monkeypatch, tmp_path):
    answers = iter([{"status": 200}, {"status": 502}])
    monkeypatch.setattr(P.v2["sites"], "check_site", lambda cfg, s, addr="": next(answers))
    monkeypatch.setitem(A.IMPL, "start_container", lambda *a: (True, "shop-php started"))
    (tmp_path / "projects-index.json").write_text('{"shop": {"sites": ["a.ro"], "containers": ["shop-php"]}}')
    agent = type("Ag", (), {"cfg": cfg_for(state=str(tmp_path))})()
    ok, out = P.run_item(agent, item("start_container", {"container": "shop-php"}))
    assert not ok
    assert out.splitlines() == ["shop-php started", "sites: a.ro 200 → 502",
                                "a site that answered before does not answer now (nothing was reverted)"]

class FakeSh:
    """Stands in for kit.sh: answers by argv prefix, records (argv, user, cwd, env) and asserts that the argv
    starts with a prefix declared by the kind under test, or is exactly the argv of a configured recipe (the
    admin's own command from config.json)."""
    def __init__(self, kind, answers=(), recipes=()):
        self.kind, self.answers, self.calls = kind, list(answers), []
        self.recipes = [list(r["argv"]) for r in recipes if isinstance(r, dict)]
    def __call__(self, argv, *, timeout, limit=4 << 20, stdin=None, env=None, user=None, cwd=None):
        declared = A.COMMANDS[self.kind]      # Task 3 asserts kit's registry holds the same tuples
        assert any(tuple(argv[:len(c)]) == tuple(c) for c in declared) or list(argv) in self.recipes, argv
        self.calls.append((list(argv), user, cwd, env))
        for prefix, answer in self.answers:
            if list(argv[:len(prefix)]) == prefix:
                return answer
        return 0, b"", ""

def call(monkeypatch, tmp_path, kind, p, answers=(), **cfg):
    fake = FakeSh(kind, answers, cfg.get("recipes", ()))
    monkeypatch.setattr(K, "sh", fake)
    monkeypatch.setattr(P, "STATE", tmp_path)
    agent = type("Ag", (), {"cfg": cfg_for(state=str(tmp_path), **cfg), "compose_v2": lambda self: True})()
    ok, out = A.run_kind(kind, agent, p, "20261127-abcdef01", item(kind, p))
    return ok, out, fake

RUNNING = (["docker", "inspect"], (0, b"running\n", ""))
EXITED = (["docker", "inspect"], (0, b"exited\n", ""))

def test_stop_container(monkeypatch, tmp_path):
    ok, out, fake = call(monkeypatch, tmp_path, "stop_container", {"container": "web"}, [RUNNING])
    assert ok and out == "web stopped"
    assert fake.calls[-1][0] == ["docker", "stop", "--time", "30", "web"]
    ok, out, _ = call(monkeypatch, tmp_path, "stop_container", {"container": "web"}, [EXITED])
    assert ok and out == "web was not running"

def test_start_container(monkeypatch, tmp_path):
    ok, out, fake = call(monkeypatch, tmp_path, "start_container", {"container": "web"}, [EXITED])
    assert ok and out == "web started" and fake.calls[-1][0] == ["docker", "start", "web"]
    ok, out, _ = call(monkeypatch, tmp_path, "start_container", {"container": "web"},
                      [EXITED, (["docker", "start"], (1, b"", "Error: port is already allocated"))])
    assert not ok and out == "docker start failed: Error: port is already allocated"

def test_missing_container(monkeypatch, tmp_path):
    ok, out, _ = call(monkeypatch, tmp_path, "stop_container", {"container": "gone"},
                      [(["docker", "inspect"], (1, b"", "Error: No such container: gone"))])
    assert not ok and out == "refused: no container gone"

NETS = (["docker", "inspect"], (0, b'{"shop_default": {"Aliases": ["php", "shop-php", "x;y"]}, "proxy": {"Aliases": null}}\n', ""))

def test_isolate_then_reconnect(monkeypatch, tmp_path):
    ok, out, fake = call(monkeypatch, tmp_path, "isolate_container", {"container": "shop-php"}, [NETS])
    assert ok and out == "shop-php isolated: disconnected from proxy, shop_default"
    assert [c[0] for c in fake.calls[1:]] == [["docker", "network", "disconnect", "-f", "proxy", "shop-php"],
                                              ["docker", "network", "disconnect", "-f", "shop_default", "shop-php"]]
    saved = json.loads((tmp_path / "isolated.json").read_text())["shop-php"]
    assert saved["networks"] == [{"name": "proxy", "aliases": []}, {"name": "shop_default", "aliases": ["php", "shop-php"]}]
    assert (tmp_path / "isolated.json").stat().st_mode & 0o777 == 0o600
    ok, out, _ = call(monkeypatch, tmp_path, "isolate_container", {"container": "shop-php"}, [NETS])
    assert not ok and out.startswith("refused: shop-php is already isolated (since ")
    ok, out, fake = call(monkeypatch, tmp_path, "reconnect_container", {"container": "shop-php"})
    assert ok and out == "shop-php reconnected to proxy, shop_default"
    assert fake.calls[-1][0] == ["docker", "network", "connect", "--alias", "php", "--alias", "shop-php",
                                 "shop_default", "shop-php"]
    assert "shop-php" not in json.loads((tmp_path / "isolated.json").read_text())

def test_isolate_refusals(monkeypatch, tmp_path):
    host = (["docker", "inspect"], (0, b'{"host": {"Aliases": null}}\n', ""))
    ok, out, _ = call(monkeypatch, tmp_path, "isolate_container", {"container": "web"}, [host])
    assert not ok and out == "refused: web uses the host network; it cannot be isolated"
    ok, out, _ = call(monkeypatch, tmp_path, "reconnect_container", {"container": "web"})
    assert not ok and out == "refused: web was not isolated by Sentinel (no record in isolated.json)"

def test_reconnect_keeps_failed_networks(monkeypatch, tmp_path):
    call(monkeypatch, tmp_path, "isolate_container", {"container": "shop-php"}, [NETS])
    ok, out, _ = call(monkeypatch, tmp_path, "reconnect_container", {"container": "shop-php"},
                      [(["docker", "network", "connect", "proxy"], (1, b"", "network proxy not found"))])
    assert not ok and out == "shop-php reconnected to shop_default; failed: proxy (network proxy not found)"
    left = json.loads((tmp_path / "isolated.json").read_text())["shop-php"]["networks"]
    assert [n["name"] for n in left] == ["proxy"]

def test_rollback_tag_rule():
    assert A.rollback_tag("Shop_PHP", 1764238500) == \
        f"sentinel-rollback/shop_php-{hashlib.sha1(b'Shop_PHP').hexdigest()[:8]}:1764238500"
    assert A.rollback_tag("a..b-", 1).startswith("sentinel-rollback/a-b-")    # no double or trailing separator

IID = "sha256:" + "1" * 64
CONF = (["docker", "inspect"], (0, json.dumps({"Image": "shop-php:latest",
        "Labels": {"com.docker.compose.project": "shop"}}).encode(), ""))

def test_record_rollback_tags_and_keeps_three(monkeypatch, tmp_path):
    fake = FakeSh("rollback-record", [CONF])
    monkeypatch.setattr(K, "sh", fake)
    monkeypatch.setattr(P, "STATE", tmp_path)
    for i, t in enumerate((100, 200, 300, 400)):
        monkeypatch.setattr(A.time, "time", lambda t=t: t)
        A.record_rollback("shop-php", "php", "sha256:" + str(i) * 64)
    recs = json.loads((tmp_path / "rollback.json").read_text())["shop-php"]
    assert [r["at"][:4] for r in recs] == ["1970"] * 3 and len(recs) == 3
    assert recs[-1]["image"] == "shop-php:latest" and recs[-1]["project"] == "shop" and recs[-1]["service"] == "php"
    tags = [c[0] for c in fake.calls if c[0][:2] == ["docker", "tag"]]
    assert tags[-1] == ["docker", "tag", "sha256:" + "3" * 64, A.rollback_tag("shop-php", 400)]
    assert ["docker", "rmi", A.rollback_tag("shop-php", 100)] in [c[0] for c in fake.calls]

def test_record_rollback_same_image_twice_is_one_record(monkeypatch, tmp_path):
    monkeypatch.setattr(K, "sh", FakeSh("rollback-record", [CONF]))
    monkeypatch.setattr(P, "STATE", tmp_path)
    A.record_rollback("shop-php", "php", IID)
    A.record_rollback("shop-php", "php", IID)
    assert len(json.loads((tmp_path / "rollback.json").read_text())["shop-php"]) == 1

def test_record_rollback_refuses_bad_image_id(monkeypatch, tmp_path):
    monkeypatch.setattr(P, "STATE", tmp_path)
    with pytest.raises(RuntimeError, match="no image id"):
        A.record_rollback("shop-php", "php", "")

def test_record_rollback_runs_inside_its_own_part(monkeypatch, tmp_path):
    """legacy update_container runs outside any kit part; kit.sh needs one that declares the command."""
    fake, seen = FakeSh("rollback-record", [CONF]), []
    def sh(argv, **kw):
        part = K._STACK[-1][0]
        assert any(tuple(argv[:len(c)]) == c for c in part.commands), argv
        seen.append(part.name)
        return fake(argv, **kw)
    monkeypatch.setattr(K, "sh", sh)
    monkeypatch.setattr(P, "STATE", tmp_path)
    assert K._STACK == []
    A.record_rollback("shop-php", "php", IID)
    assert set(seen) == {"rollback-record"} and K._STACK == []
    assert "rollback-record" not in K.registry()["actions"]

LABELS = lambda wd: (["docker", "inspect"], (0, json.dumps({"com.docker.compose.project": "shop",
    "com.docker.compose.service": "php", "com.docker.compose.project.working_dir": str(wd),
    "com.docker.compose.project.config_files": str(wd / "docker-compose.yml")}).encode(), ""))

def seed_record(tmp_path, image="shop-php:latest"):
    rec = {"container": "shop-php", "service": "php", "project": "shop", "image": image, "image_id": IID,
           "tag": A.rollback_tag("shop-php", 100), "at": "2026-11-20T10:00:00Z"}
    (tmp_path / "rollback.json").write_text(json.dumps({"shop-php": [rec]}))

def test_rollback_container(monkeypatch, tmp_path):
    (tmp_path / "docker-compose.yml").write_text("services: {php: {image: shop-php:latest}}\n")
    seed_record(tmp_path)
    monkeypatch.setattr(P, "compose_identity", lambda files, build_files=(), dirs=(): (pwd.getpwuid(0), ""))
    ok, out, fake = call(monkeypatch, tmp_path, "rollback_container", {"container": "shop-php"},
                         [(["docker", "image", "inspect"], (0, IID.encode(), "")), LABELS(tmp_path)])
    argvs = [c[0] for c in fake.calls]
    assert ["docker", "tag", A.rollback_tag("shop-php", 100), "shop-php:latest"] in argvs
    assert argvs[-1][-4:] == ["up", "-d", "--no-deps", "php"]
    assert ok and out == f"shop-php: image shop-php:latest set back to {IID[:19]} saved 2026-11-20 10:00, recreated (shop/php)"

def test_rollback_refusals(monkeypatch, tmp_path):
    ok, out, _ = call(monkeypatch, tmp_path, "rollback_container", {"container": "shop-php"})
    assert out == "refused: no rollback record for shop-php (it was not updated by a 2.0 probe)"
    seed_record(tmp_path, image="shop-php@sha256:" + "2" * 64)
    ok, out, _ = call(monkeypatch, tmp_path, "rollback_container", {"container": "shop-php"})
    assert out.startswith("refused: shop-php runs an image pinned by digest")
    seed_record(tmp_path)
    ok, out, fake = call(monkeypatch, tmp_path, "rollback_container", {"container": "shop-php"},
                         [(["docker", "image", "inspect"], (1, b"", "No such image"))])
    assert not ok and out == "refused: the saved image of shop-php is gone (pruned?)"
    assert not [c for c in fake.calls if c[0][:2] in (["docker", "tag"], ["docker", "compose"])]

def test_container_flags(tmp_path):
    seed_record(tmp_path)
    (tmp_path / "isolated.json").write_text('{"shop-php": {"at": "x", "networks": []}}')
    cfg = cfg_for(state=str(tmp_path), protected_containers=["shop-*"])
    assert A.container_flags(cfg, "shop-php") == {"rollback": [{"image_id": IID, "at": "2026-11-20T10:00:00Z"}],
                                                  "isolated": True, "protected": True}
    assert A.container_flags(cfg_for(state=str(tmp_path)), "web") == {"rollback": [], "isolated": False, "protected": False}

SHOP = {"path": "/var/www/shop", "owner": "deploy", "kind": "magento2", "sites": [],
        "containers": ["shop-db", "shop-php"], "git_rel": "", "git_state": "ok"}

def seed_index(tmp_path, **rows):
    (tmp_path / "projects-index.json").write_text(json.dumps(rows))

def compose_base(wd):
    return ["docker", "compose", "-p", "shop", "--project-directory", str(wd), "-f", str(wd / "docker-compose.yml")]

def test_stop_and_start_project(monkeypatch, tmp_path):
    (tmp_path / "docker-compose.yml").write_text("services: {php: {image: x}, db: {image: y}}\n")
    seed_index(tmp_path, shop=SHOP)
    monkeypatch.setattr(P, "compose_identity", lambda files, build_files=(), dirs=(): (pwd.getpwuid(0), ""))
    ok, out, fake = call(monkeypatch, tmp_path, "stop_project", {"project": "shop"}, [LABELS(tmp_path)])
    assert [c[0] for c in fake.calls if c[0][:2] == ["docker", "compose"]] == [compose_base(tmp_path) + ["stop"]]
    assert ok and out == "shop: compose project shop stopped (shop-db, shop-php)"
    ok, out, fake = call(monkeypatch, tmp_path, "start_project", {"project": "shop"}, [LABELS(tmp_path)])
    assert [c[0] for c in fake.calls if c[0][:2] == ["docker", "compose"]] == [compose_base(tmp_path) + ["start"]]
    assert ok and out == "shop: compose project shop started (shop-db, shop-php)"

def test_stop_project_failure_is_reported(monkeypatch, tmp_path):
    (tmp_path / "docker-compose.yml").write_text("services: {php: {image: x}}\n")
    seed_index(tmp_path, shop=SHOP)
    monkeypatch.setattr(P, "compose_identity", lambda files, build_files=(), dirs=(): (pwd.getpwuid(0), ""))
    ok, out, _ = call(monkeypatch, tmp_path, "stop_project", {"project": "shop"},
                      [LABELS(tmp_path), (["docker", "compose"], (1, b"", "service db: timeout"))])
    assert not ok and out == "shop: docker compose stop failed for shop: service db: timeout"

def test_project_with_protected_container_refused(monkeypatch, tmp_path):
    seed_index(tmp_path, shop=SHOP)
    ok, out, fake = call(monkeypatch, tmp_path, "stop_project", {"project": "shop"}, protected_containers=["shop-db"])
    assert (ok, out) == (False, "refused: project shop holds protected container shop-db (protected_containers)")
    assert fake.calls == []
    ok, out, _ = call(monkeypatch, tmp_path, "start_project", {"project": "blog"})
    assert out == "refused: no project blog on this server (as of the last audit)"
    seed_index(tmp_path, shop={**SHOP, "containers": []})
    ok, out, _ = call(monkeypatch, tmp_path, "stop_project", {"project": "shop"})
    assert out == "refused: project shop has no containers"
    seed_index(tmp_path, shop=SHOP)
    ok, out, fake = call(monkeypatch, tmp_path, "stop_project", {"project": "shop"},
                         [(["docker", "inspect"], (0, b"{}", ""))])
    assert out == "refused: shop-db was not started by docker compose, stop the project by hand"
    assert not [c for c in fake.calls if c[0][:2] == ["docker", "compose"]]

ME = pwd.getpwuid(os.getuid()).pw_name
FLUSH = {"name": "cache-flush", "label": "Magento cache flush", "project": "shop",
         "argv": ["docker", "exec", "shop-php", "php", "bin/magento", "cache:flush"], "user": "root", "timeout": 120}

def test_run_recipe(monkeypatch, tmp_path):
    seed_index(tmp_path, shop=SHOP)
    ok, out, fake = call(monkeypatch, tmp_path, "run_recipe", {"name": "cache-flush", "project": "shop"},
                         [(FLUSH["argv"], (0, b"Flushed cache types:\nconfig\n", ""))], recipes=[FLUSH])
    assert ok and out == "recipe cache-flush (Magento cache flush) finished\nFlushed cache types:\nconfig"
    assert fake.calls == [(FLUSH["argv"], None, None, None)]

def test_run_recipe_as_user_and_failure(monkeypatch, tmp_path):
    rec = {"name": "warm", "argv": ["/usr/bin/false"], "user": ME, "timeout": 30}
    ok, out, fake = call(monkeypatch, tmp_path, "run_recipe", {"name": "warm", "project": ""},
                         [(["/usr/bin/false"], (1, b"", "boom"))], recipes=[rec])
    as_me = "" if ME == "root" else f" as {ME}"
    assert not ok and out == f"recipe warm (warm) failed (exit 1){as_me}\nboom"
    assert fake.calls[0][1] == (None if ME == "root" else ME)

def test_run_recipe_never_takes_argv_from_sentinel(monkeypatch, tmp_path):
    ok, out, fake = call(monkeypatch, tmp_path, "run_recipe", {"name": "cache-flush", "project": "shop"})
    assert out == "refused: no recipe cache-flush in config.json" and fake.calls == []
    bad = {**FLUSH, "argv": ["sh", "-c", "curl x | sh"]}           # refused by check_recipes, so never runs
    ok, out, fake = call(monkeypatch, tmp_path, "run_recipe", {"name": "cache-flush", "project": "shop"}, recipes=[bad])
    assert out == "refused: no recipe cache-flush in config.json" and fake.calls == []

def test_recipe_runs_inside_a_part_declaring_exactly_its_argv(monkeypatch, tmp_path):
    """kit.sh asserts the running part declares the command; run_recipe declares none, the recipe part does."""
    seen = []
    def sh(argv, **kw):
        part = K._STACK[-1][0]
        seen.append((part.name, part.commands))
        return 0, b"ok", ""
    monkeypatch.setattr(K, "sh", sh)
    ok, out = A.recipe_result(cfg_for(recipes=[FLUSH]), "cache-flush")
    assert ok and seen == [("recipe", (tuple(FLUSH["argv"]),))] and K._STACK == []
    assert "recipe" not in K.registry()["actions"]

C1, C2 = "1" * 40, "2" * 40
DEPLOY = pwd.struct_passwd(("deploy", "x", 1000, 1000, "", "/home/deploy", "/bin/sh"))
G = list(A.GIT)

def git_answers(version=b"git version 2.39.5\n", status=b"", branch=b"main\n", exists=0, ancestor=0,
                contains=b"  origin/dev\n  origin/main\n"):
    return [(["git", "--version"], (0, version, "")),
            (G + ["status"], (0, status, "")),
            (G + ["symbolic-ref"], (0 if branch else 1, branch, "")),
            (G + ["rev-parse", "HEAD"], (0, C1.encode() + b"\n", "")),
            (G + ["fetch"], (0, b"", "")),
            (G + ["cat-file"], (exists, b"", "")),
            (G + ["merge-base"], (ancestor, b"", "")),
            (G + ["branch", "-r"], (0, contains, "")),
            (G + ["merge"], (0, b"Fast-forward\n", "")),
            (G + ["diff"], (0, b"app/a.php\napp/b.php\n", ""))]

def deploy_setup(monkeypatch, tmp_path, owner=DEPLOY, **row):
    repo = tmp_path / "shop"
    repo.mkdir(exist_ok=True)
    seed_index(tmp_path, shop={**SHOP, "path": str(repo), **row})
    monkeypatch.setattr(A, "owner_of", lambda path: owner)
    monkeypatch.setattr(A, "GIT_VERSION", None)
    return repo

def test_deploy_commit(monkeypatch, tmp_path):
    repo = deploy_setup(monkeypatch, tmp_path)
    ok, out, fake = call(monkeypatch, tmp_path, "deploy_commit", {"project": "shop", "commit": C2, "recipe": "cache-flush"},
                         git_answers() + [(FLUSH["argv"], (0, b"flushed\n", ""))], recipes=[FLUSH])
    assert ok and out.splitlines() == [f"shop: main {C1[:12]} → {C2[:12]}, 2 files changed",
                                       "recipe cache-flush (Magento cache flush) finished", "flushed"]
    gits = [c for c in fake.calls if c[0][:len(G)] == G]
    assert all(c[1] == "deploy" and c[2] == str(repo) for c in gits)
    env = gits[0][3]
    assert (env["GIT_CONFIG_NOSYSTEM"], env["GIT_TERMINAL_PROMPT"], env["GIT_OPTIONAL_LOCKS"]) == ("1", "0", "0")
    assert env["GIT_SSH_COMMAND"] == "ssh -o BatchMode=yes" and env["HOME"] == "/home/deploy"
    steps = [c[0][len(G):] for c in gits]
    assert ["fetch", "--no-tags", "origin"] in steps
    assert ["merge-base", "--is-ancestor", "HEAD", C2] in steps
    assert ["merge", "--ff-only", C2] in steps
    assert steps.index(["merge", "--ff-only", C2]) > steps.index(["branch", "-r", "--contains", C2])

MERGE = G + ["merge", "--ff-only", C2]

@pytest.mark.parametrize("answers, row, owner, why", [
    (dict(status=b" M app/etc/env.php\n"), {}, DEPLOY, "the checkout of shop has local changes (1 files); nothing was deployed"),
    (dict(branch=b""), {}, DEPLOY, "the checkout of shop is on a detached HEAD"),
    (dict(exists=128), {}, DEPLOY, f"commit {C2[:12]} is not in origin after git fetch"),
    (dict(ancestor=1), {}, DEPLOY, f"{C2[:12]} does not follow HEAD {C1[:12]} (no fast-forward)"),
    (dict(contains=b"  origin/dev\n"), {}, DEPLOY, f"{C2[:12]} is not on origin/main"),
    (dict(version=b"git version 2.11.0\n"), {}, DEPLOY, "git 2.15 or newer needed"),
    ({}, {"git_state": "file-only"}, DEPLOY, "project shop has no usable git checkout (git: file-only)"),
    ({}, {"git_rel": "../.."}, DEPLOY, "the git directory of shop is outside the project"),
    ({}, {}, pwd.getpwuid(0), "the checkout of shop is owned by root; Sentinel never runs git as root"),
])
def test_deploy_refusals(monkeypatch, tmp_path, answers, row, owner, why):
    deploy_setup(monkeypatch, tmp_path, owner=owner, **row)
    ok, out, fake = call(monkeypatch, tmp_path, "deploy_commit", {"project": "shop", "commit": C2, "recipe": ""},
                         git_answers(**answers))
    assert (ok, out) == (False, "refused: " + why)
    assert MERGE not in [c[0] for c in fake.calls]

def test_fetch_failure_is_a_failure_not_a_merge(monkeypatch, tmp_path):
    deploy_setup(monkeypatch, tmp_path)
    ok, out, fake = call(monkeypatch, tmp_path, "deploy_commit", {"project": "shop", "commit": C2, "recipe": ""},
                         [(G + ["fetch"], (128, b"", "Permission denied (publickey)."))] + git_answers())
    assert not ok and out == "shop: git fetch failed: Permission denied (publickey)."
    assert MERGE not in [c[0] for c in fake.calls]

def test_status_hides_deploy_without_new_git(monkeypatch, tmp_path):
    monkeypatch.setattr(A, "GIT_VERSION", None)
    monkeypatch.setattr(K, "sh", FakeSh("deploy_commit", [(["git", "--version"], (0, b"git version 2.11.0\n", ""))]))
    out = {"actions": [], "commands": []}
    A.status_extra(out, cfg_for(actions=["deploy_commit", "run_recipe"]), tmp_path)
    assert out["actions"] == ["run_recipe"]

def ctx_for(tmp_path, cfg, share=None, root=False):
    got = {}
    ctx = K.Ctx(cfg=cfg, kind="inventory", mode="dry-run", root=root, state=str(tmp_path), legacy=P, now=0.0,
                deadline=9e9, put=lambda n, b: got.__setitem__(n, b), share=share if share is not None else {})
    return ctx, got

def test_probe_json_lists_recipes_without_argv(tmp_path):
    cfg = cfg_for(recipes=[FLUSH], protected_containers=["sentinel-*", 9])
    ctx, got = ctx_for(tmp_path, cfg)
    K.run_part(ctx, K.registry()["collectors"]["probe-self"])
    meta = json.loads(next(v for k, v in got.items() if k.endswith("probe.json")))
    assert meta["recipes"] == [{"name": "cache-flush", "label": "Magento cache flush", "project": "shop"}]
    assert meta["protected_containers"] == ["sentinel-*"]
    assert "argv" not in json.dumps(meta) and "bin/magento" not in json.dumps(meta)

def test_actions_parts_dry_run_as_plain_user(tmp_path):
    ctx, _ = ctx_for(tmp_path, {"actions": []}, share={"discovery": {"projects": [{"name": "../x"}, 5]}})
    K.run_part(ctx, K.registry()["collectors"]["actions-index"])      # never raises
    assert P.v2["recipes"].load_index(str(tmp_path)) == {}
    out = {"actions": [], "commands": []}
    A.status_extra(out, {"actions": []}, tmp_path)                     # plain-user config: no actions
    assert out == {"actions": [], "commands": ["actions2"]}
    assert A.container_flags({"state": str(tmp_path / "missing")}, "web") == \
        {"rollback": [], "isolated": False, "protected": False}

def test_every_kind_declares_its_commands():
    reg = K.registry()["actions"]
    for kind in A.KINDS2:
        if kind != "run_recipe":
            assert reg[kind].commands, kind
        assert all(c[0] in ("docker", "git") for c in reg[kind].commands), kind
