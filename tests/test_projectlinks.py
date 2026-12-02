import pytest

from sentinel import projectlinks as pl
from tests.links_fixture import links_db

N = "github.com/redwood/alpha-shop"


@pytest.mark.parametrize("raw,want", [
    ("git@github.com:Redwood/Alpha-Shop.git", N), ("ssh://git@github.com:22/redwood/alpha-shop.git", N),
    ("https://alix:s3cret@github.com/redwood/alpha-shop/", N), ("http://github.com/redwood/alpha-shop", N),
    ("", ""), ("not a url", ""), ("file:///srv/x.git", ""), ("https://github.com/", ""), (None, ""), (5, "")])
def test_normalise_remote(raw, want):
    assert pl.normalise_remote(raw) == want
    assert "s3cret" not in pl.normalise_remote(raw)


@pytest.mark.parametrize("field,value,ok", [
    ("owner", "Ana Pop", True), ("owner", "x" * 81, False), ("owner", "<script>", False), ("owner", "", False),
    ("repo_url", "https://github.com/redwood/alpha", True), ("repo_url", "javascript:alert(1)", False),
    ("repo_url", "http://github.com/redwood/alpha", False), ("repo_url", "https://github.com/x", False),
    ("repo_url", "https://github.com/" + "a" * 201, False), ("repo_url", "https://h/a b", False),
    ("jira_key", "SLV2", True), ("jira_key", "slv2", False), ("jira_key", "S", False), ("jira_key", "ABCDEFGHIJK", False),
    ("pair", "meridian/gamma", True), ("pair", "meridian/nope", False), ("pair", "../gamma", False),
    ("env", "staging", True), ("env", "prod", False), ("notes", "n" * 500, True), ("notes", "n" * 501, False),
    ("color", "red", False), ("owner", 7, False), ("notes", ["x"], False)])
def test_check(tmp_path, field, value, ok):
    s, c = links_db(tmp_path)
    clean, err = pl.check(c, field, value)
    assert (err == "") is ok
    if ok:
        assert clean == value


def test_pair_target_skips_archived_and_gone(tmp_path):
    s, c = links_db(tmp_path)
    assert pl.pair_target(c, "meridian/gamma") == (2, "gamma")
    c.execute("UPDATE projects SET gone_at = '2026-01-01T00:00:00+00:00' WHERE key = 'gamma'")
    assert pl.pair_target(c, "meridian/gamma") is None
    c.execute("UPDATE projects SET gone_at = NULL WHERE key = 'gamma'")
    c.execute("UPDATE servers SET archived_at = '2026-01-01T00:00:00+00:00' WHERE id = 2")
    assert pl.pair_target(c, "meridian/gamma") is None
    assert [r["key"] for r in pl.projects_all(c)] == ["alpha", "beta"]


def test_get_and_current(tmp_path, monkeypatch):
    s, c = links_db(tmp_path)
    assert pl.get(c, 1, "alpha") is None
    assert pl.current(c, 1, "alpha") == {f: "" for f in pl.FIELDS}
    c.execute("INSERT INTO project_links(server_id, project_key, jira_key, pair_server_id, pair_key, env)"
              " VALUES(1, 'alpha', 'SLV2', 2, 'gamma', 'staging')")
    monkeypatch.setenv("SENTINEL_JIRA_URL", "https://jira.example/")
    g = pl.get(c, 1, "alpha")
    assert g["pair"] == "meridian/gamma" and g["pair_slug"] == "meridian" and g["jira_url"] == "https://jira.example/browse/SLV2"
    assert pl.current(c, 1, "alpha")["pair"] == "meridian/gamma"
    assert pl.remote_of(c, pl.projects_all(c)[0]) == N


def test_facts_of_is_safe(tmp_path):
    assert pl.facts_of({"facts": "{bad"}) == {} and pl.facts_of({"facts": "[1]"}) == {}
