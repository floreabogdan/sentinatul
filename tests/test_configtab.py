import copy

import pytest

import sentinel.routes.project  # noqa: F401  registers the project tabs
from sentinel import configrules, configtab, projecthub
from tests.roles_fixture import as_user, roles_app
from tests.test_configfacts_ingest import DOC, ingest

BASE = "/s/redwood-staging/project"


def seeded(tmp_path, doc=DOC):
    app, s, c = roles_app(tmp_path)
    ingest(tmp_path, c, s, doc)
    c.commit()
    return app, s, c


def test_tab_registered():
    t = projecthub.get("config")
    assert (t.label, t.icon, t.order, t.template) == ("Config", "sliders", 70, "project/config.html")


def test_tab_shows_rules_and_sources(tmp_path):
    doc = copy.deepcopy(DOC)
    doc["containers"][0]["runtimes"][0]["values"].update({"display_errors": "<b>x</b>", "expose_php": "On"})
    app, s, c = seeded(tmp_path, doc)
    r = as_user(app, "own").get(f"{BASE}/alpha/config")
    assert r.status_code == 200
    body = r.text
    assert "display_errors" in body and "expose_php = Off" in body and "https://www.php.net/manual/en/errorfunc.configuration.php" in body
    assert "depends on the environment" in body and "Copy snippet" in body and 'data-copy="#cfg-snip-1"' in body
    assert "&lt;b&gt;x&lt;/b&gt;" in body and "<b>x</b>" not in body


def test_tab_empty_for_old_probe(tmp_path):
    app, s, c = roles_app(tmp_path)
    r = as_user(app, "own").get(f"{BASE}/alpha/config")
    assert r.status_code == 200 and "No config facts" in r.text and "configfacts" in r.text
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    hub = projecthub.Hub(c, s, None, srv, None, {"key": "alpha", "kind": "unknown"}, cache={})
    assert configtab.badge(hub) is None


def test_tab_warns_cli_php(tmp_path):
    doc = copy.deepcopy(DOC)
    doc["containers"][0]["runtimes"][0]["flavour"] = "cli"
    app, s, c = seeded(tmp_path, doc)
    assert "CLI php.ini" in as_user(app, "own").get(f"{BASE}/alpha/config").text


def test_badge_counts_high_and_medium(tmp_path):
    app, s, c = seeded(tmp_path)
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    hub = projecthub.Hub(c, s, None, srv, None, {"key": "alpha", "kind": "unknown"}, cache={})
    rows = configrules.evaluate(hub)
    n = sum(1 for r in rows if r["ok"] is False and r["severity"] in ("high", "medium"))
    assert configtab.badge(hub) == (str(n) if n else None)


@pytest.mark.parametrize("who,key,code", [
    ("own", "alpha", 200), ("mm", "alpha", 200), ("dd", "alpha", 200), ("vv", "alpha", 200),
    ("vv", "beta", 404), ("v0", "alpha", 404)])
def test_config_tab_roles(tmp_path, who, key, code):
    app, s, c = seeded(tmp_path)
    assert as_user(app, who).get(f"{BASE}/{key}/config").status_code == code


def test_config_tab_scope_leak(tmp_path):
    doc = copy.deepcopy(DOC)
    doc["containers"].append({"name": "beta-php", "mem_limit": 0, "cpus": 0, "runtimes": [
        {"runtime": "php", "version": "8.2.1", "flavour": "fpm", "files": [], "values": {"memory_limit": "7731M"}}]})
    app, s, c = seeded(tmp_path, doc)
    c.execute("INSERT INTO config_facts (server_id, container, runtime, key, value, source, at) "
              "VALUES (2, 'alpha-php', 'php', 'memory_limit', '9931M', 'file', '2026-11-28T03:00:00Z')")
    c.commit()
    for who in ("own", "dd", "vv"):
        body = as_user(app, who).get(f"{BASE}/alpha/config").text
        assert "1G" in body and "7731M" not in body and "9931M" not in body and "8.2.1" not in body


def test_rich_seed_has_config(tmp_path):
    from tests.seed_rich import rich_app
    app, s, c = rich_app(tmp_path)
    assert c.execute("SELECT COUNT(*) FROM config_facts").fetchone()[0] >= 7


def test_old_bundle_without_configs_member(tmp_path):
    from sentinel import meta
    app, s, c = roles_app(tmp_path)
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    unpacked = tmp_path / "bundle"
    (unpacked / "meta").mkdir(parents=True)
    status = meta.receive(c, s, srv, unpacked, {"probe_version": "1.9.0", "files": []})
    assert "meta/configs.json" not in status or status["meta/configs.json"] in ("missing", "")
    assert c.execute("SELECT COUNT(*) FROM config_facts").fetchone()[0] == 0
    assert "No config facts" in as_user(app, "own").get(f"{BASE}/alpha/config").text
