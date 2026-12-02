import os
import sys
import time

import pytest

from . import probeload

P = probeload.load(name="kit")
K = P.v2["kit"]


def test_decorators_register(monkeypatch):
    monkeypatch.setattr(K, "_REG", {g: {} for g in K.GROUPS.values()})
    @K.collector("t-one", after=("t-zero",), commands=(("uname", "-r"),), config="docs")
    def one(ctx):
        return None
    @K.read_kind("tail", word="reads")
    def tail(ctx, params):
        return {}
    @K.action_kind("prune_images2", params=("keep", "dry"))
    def prune(agent, p, rid, req):
        return True, "ok"
    reg = K.registry()
    assert reg is K.registry() and set(reg) == {"collectors", "beat", "reads", "actions"}
    part = reg["collectors"]["t-one"]
    assert (part.group, part.kinds, part.after, part.commands, part.config) == \
        ("collector", ("audit", "inventory"), ("t-zero",), (("uname", "-r"),), "docs")
    assert reg["reads"]["tail"].word == "reads" and reg["reads"]["tail"].kinds == ("read",)
    params, run = K.action_lookup("prune_images2")
    assert params == frozenset({"keep", "dry"}) and run(None, {}, "r1", {}) == (True, "ok")
    assert K.action_lookup("nope") is None
    for bad in ("Bad", "-x", "a" * 65):
        with pytest.raises(ValueError):
            K.collector(bad)(one)
    with pytest.raises(ValueError):
        K.collector("t-one")(one)
    with pytest.raises(ValueError):
        K.collector("t-two", commands=("uname",))(one)


def test_make_ctx_budgets_and_put(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    c = K.make_ctx("inventory", {"server": "t"}, tmp_path / "s", tmp_path / "st", "collect", P)
    assert 899 < c.deadline - K.time.monotonic() <= 900 and c.root is True and c.state == str(tmp_path / "st")
    assert K.make_ctx("audit", {}, None, tmp_path, "dry-run", P).deadline - K.time.monotonic() <= 45
    c.put("meta/docs/shop/README.md", b"x")
    assert (tmp_path / "s" / "meta" / "docs" / "shop" / "README.md").read_bytes() == b"x"
    for bad in ("audit.json", "meta/../x", "meta/a/b/c/d"):
        with pytest.raises(ValueError):
            c.put(bad, b"")
    with pytest.raises(RuntimeError):
        K.make_ctx("read", {}, None, tmp_path, "collect", P).put("meta/x.json", b"")
    with pytest.raises(AssertionError):
        K.make_ctx("hourly", {}, None, tmp_path, "collect", P)


def test_probe_mode_and_is_on(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert K.probe_mode(P) == "user"
    c = K.make_ctx("audit", {"docs": False, "sites": {"enabled": False}, "reads": ["tail"]}, None, tmp_path, "collect", P)
    assert c.root is False
    assert (K.is_on(c, "docs"), K.is_on(c, "sites"), K.is_on(c, "reads"), K.is_on(c, "git")) == (False, False, True, True)
    assert K.is_on(c, "beat") is False and K.is_on(c, "indicators") is True


@pytest.fixture
def reg(monkeypatch):
    monkeypatch.setattr(K, "_REG", {g: {} for g in K.GROUPS.values()})
    monkeypatch.setattr(P, "CAPS", {})
    return K.registry()


def _ctx(tmp_path, mode="collect", cfg=None, kind="audit"):
    return K.make_ctx(kind, cfg or {"server": "t"}, tmp_path / "s", tmp_path / "st", mode, P)


def test_order_and_statuses(reg, tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    seen = []
    K.collector("zz-last", after=("*",))(lambda c: seen.append("zz-last"))
    K.collector("b", after=("a",))(lambda c: seen.append("b"))
    K.collector("a")(lambda c: seen.append("a"))
    K.collector("c-off", config="docs")(lambda c: seen.append("c-off"))
    K.collector("d-root", needs_root=True)(lambda c: seen.append("d-root"))
    K.collector("e-boom")(lambda c: 1 / 0)
    K.collector("f-inv", kinds=("inventory",))(lambda c: seen.append("f-inv"))
    K.run_collectors(_ctx(tmp_path, cfg={"server": "t", "docs": False}))
    assert seen == ["a", "b", "zz-last"]
    st = {k: v["status"] for k, v in P.CAPS.items()}
    assert st == {"a": "ok", "b": "ok", "zz-last": "ok", "c-off": "empty", "d-root": "needs-root",
                  "e-boom": "error", "kit": "ok"}
    assert P.CAPS["c-off"]["reason"] == "off in config.json"
    assert [r["name"] for r in K.LAST_RUN] == ["a", "b", "c-off", "d-root", "e-boom", "zz-last"]


def test_sh_checks_declared_prefixes(reg, tmp_path):
    with pytest.raises(AssertionError):
        K.sh(["true"], timeout=5)                                  # no part running
    out = {}
    def part(c):
        out["ok"] = K.sh([sys.executable, "-c", "print('hi')"], timeout=5)
        out["missing"] = K.sh(["/nonexistent/tool"], timeout=5)
        with pytest.raises(AssertionError):
            K.sh(["rm", "-rf", "/"], timeout=5)
    K.collector("p", commands=((sys.executable, "-c"), ("/nonexistent/tool",)))(part)
    K.run_part(_ctx(tmp_path), reg["collectors"]["p"])
    assert out["ok"] == (0, b"hi\n", "") and out["missing"][0] == 127
    assert out["missing"][2] == "missing tool: /nonexistent/tool"


def test_trial_caps_each_command_at_cmd_trial(reg, tmp_path, monkeypatch):
    monkeypatch.setattr(K, "CMD_TRIAL", 0.5)
    got = {}
    K.collector("slow", commands=((sys.executable, "-c"),))(
        lambda c: got.update(r=K.sh([sys.executable, "-c", "import time; time.sleep(5)"], timeout=60)))
    t = time.monotonic()
    K.run_part(_ctx(tmp_path, mode="dry-run"), reg["collectors"]["slow"])
    assert time.monotonic() - t < 3 and got["r"][0] == -1 and got["r"][2].startswith("timeout after")


def test_budget_overrun_is_partial_and_selftest_passes(reg, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(K, "BUDGET_TRIAL", 0.3)
    def greedy(c):
        while K.left(c) > 0:
            time.sleep(0.05)
        time.sleep(0.1)
    K.collector("greedy", budget=0.2)(greedy)
    K.collector("late")(lambda c: None)
    ctx = _ctx(tmp_path, mode="selftest")
    K.run_collectors(ctx)                                          # never raises
    assert P.CAPS["greedy"]["status"] == "partial" and P.CAPS["late"]["status"] == "partial"
    assert P.CAPS["kit"]["status"] == "partial"


def test_refused_propagates(reg, tmp_path):
    def r(c, params):
        raise K.Refused("project not allowed")
    K.read_kind("datastore", word="reads")(r)
    with pytest.raises(K.Refused, match="project not allowed"):
        K.run_part(_ctx(tmp_path, kind="read"), reg["reads"]["datastore"], {})
