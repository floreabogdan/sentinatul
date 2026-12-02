# tests/test_actions2_config.py
import pytest
from tests import probeload

P = probeload.load()
R = P.v2["recipes"]
OK = {"name": "cache-flush", "label": "Magento cache flush", "project": "shop",
      "argv": ["docker", "exec", "shop-php", "php", "bin/magento", "cache:flush"], "user": "root", "timeout": 120}

def test_recipe_row_kept_and_defaults():
    rows, problems = R.check_recipes([OK, {"name": "up", "argv": ["/usr/bin/true"]}])
    assert problems == []
    assert rows[0] == OK
    assert rows[1] == {"name": "up", "label": "up", "project": "", "argv": ["/usr/bin/true"],
                       "user": "root", "timeout": 300}

@pytest.mark.parametrize("row, why", [
    ({**OK, "name": "Cache"}, "recipes[0]: bad name"),
    ({**OK, "argv": []}, "recipes[0]: argv must hold 1 to 32 strings"),
    ({**OK, "argv": ["sh", "-c", "x"]}, "recipes[0]: argv[0] must be an absolute path, docker or systemctl"),
    ({**OK, "argv": ["/bin/x", "a" * 301]}, "recipes[0]: argv strings are at most 300 characters"),
    ({**OK, "argv": ["/bin/x", "a\x00b"]}, "recipes[0]: argv strings are at most 300 characters"),
    ({**OK, "timeout": 5}, "recipes[0]: timeout must be 10 to 1800 seconds"),
    ({**OK, "user": "nobody-such-user-x"}, "recipes[0]: no account nobody-such-user-x"),
    ({**OK, "label": "x" * 81}, "recipes[0]: label is at most 80 characters"),
    ({**OK, "shell": True}, "recipes[0]: unknown key 'shell'"),
    ("cache-flush", "recipes[0]: not an object"),
])
def test_recipe_row_refused(row, why):
    rows, problems = R.check_recipes([row])
    assert rows == [] and problems == [why]

def test_recipes_cap_and_duplicates():
    many = [{"name": f"r{i}", "argv": ["/bin/true"]} for i in range(40)]
    rows, problems = R.check_recipes(many + [{"name": "r0", "argv": ["/bin/true"]}])
    assert len(rows) == 32 and "recipes: more than 32, the rest ignored" in problems
    rows, problems = R.check_recipes([OK, OK])
    assert len(rows) == 1 and problems == ["recipes[1]: duplicate name cache-flush"]
    assert R.check_recipes("x") == ([], ["recipes: must be a list"])

def test_protected_patterns_and_match():
    pats, problems = R.check_protected(["sentinel-*", "db?", "bad pattern;", 7])
    assert pats == ["sentinel-*", "db?"]
    assert problems == ["protected_containers[2]: bad pattern", "protected_containers[3]: bad pattern"]
    cfg = {"protected_containers": pats}
    assert R.protected(cfg, "sentinel-web") and R.protected(cfg, "db1")
    assert not R.protected(cfg, "shop-db") and not R.protected({}, "sentinel-web")

def test_public_never_shows_argv():
    cfg = {"recipes": R.check_recipes([OK])[0]}
    assert R.public(cfg) == [{"name": "cache-flush", "label": "Magento cache flush", "project": "shop"}]
    assert R.recipe(cfg, "cache-flush")["timeout"] == 120 and R.recipe(cfg, "nope") is None

def test_bad_rows_reach_config_problems_not_fatal():
    cfg = {"recipes": [OK, {"name": "x", "argv": ["sh"]}], "protected_containers": ["ok-*", 7]}
    probs = P.v2["config2"].problems(cfg)
    assert "recipes[1]: argv[0] must be an absolute path, docker or systemctl" in probs
    assert "protected_containers[1]: bad pattern" in probs
    assert [r["name"] for r in R.recipes_of(cfg)] == ["cache-flush"]
    assert R.protected(cfg, "ok-1")

def test_suggest_per_project_kind():
    index = {"shop": {"kind": "magento2", "containers": ["shop-db", "shop-php"]},
             "api": {"kind": "laravel", "containers": []}, "site": {"kind": "wordpress", "containers": []}}
    rows = R.suggest(index)
    names = [(r["project"], r["name"]) for r in rows]
    assert names == [("api", "cache-clear"), ("api", "down"), ("api", "up"),
                     ("shop", "cache-flush"), ("shop", "maintenance-on"), ("shop", "maintenance-off")]
    flush = rows[3]
    assert flush["argv"] == ["docker", "exec", "-u", "<container user>", "shop-php", "php", "bin/magento", "cache:flush"]
    assert rows[0]["argv"][-3:] == ["php", "artisan", "cache:clear"]
    assert all(R.RE_RECIPE.match(r["name"]) for r in rows)

def test_recipes_command_prints_configured_and_suggested(tmp_path, capsys):
    (tmp_path / R.INDEX).write_text('{"shop": {"kind": "magento2", "containers": []}}')
    cfg = {"recipes": R.check_recipes([OK])[0], "state": str(tmp_path)}
    assert R.cmd_recipes(None, cfg) == 0
    out = capsys.readouterr().out
    assert "cache-flush  shop  Magento cache flush" in out
    assert '"name": "maintenance-on"' in out and "<php container>" in out
    assert R.load_index(str(tmp_path / "missing")) == {}

def test_recipes_subcommand_is_late():
    import argparse
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers()
    R.add_cli(sub)
    assert ap.parse_args(["recipes"]).recipes_cmd is True
