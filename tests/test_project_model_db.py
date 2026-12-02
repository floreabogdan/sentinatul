# tests/test_project_model_db.py
from sentinel import db, insights
from tests.roles_fixture import make_roles_db

COLS = {"projects": ["server_id", "key", "name", "path", "kind", "facts", "facts_hash", "docs_hash", "first_seen", "last_seen", "gone_at"],
        "project_docs": ["server_id", "key", "name", "text", "sha256", "at"],
        "project_git": ["server_id", "key", "at", "branch", "head", "remote", "dirty", "behind"],
        "containers": ["server_id", "name", "project_key", "facts", "state", "health", "image", "image_id", "first_seen", "last_seen", "gone_at"],
        "edges": ["server_id", "kind", "src", "dst", "detail", "first_seen", "last_seen"]}


def test_tables_and_env_column(tmp_path):
    s, c = make_roles_db(tmp_path)
    for table, cols in COLS.items():
        assert [r[1] for r in c.execute(f"PRAGMA table_info({table})")] == cols
    assert "env" in [r[1] for r in c.execute("PRAGMA table_info(servers)")]
    db.migrate_project_model(c)                                   # idempotent
    assert c.execute("SELECT env FROM servers WHERE id = 1").fetchone()[0] == ""


def test_area_key_is_todays_rule():
    assert insights.area_key("Shop", "/var/www/shop", set()) == "shop"
    assert insights.area_key("shop", "/srv/a/shop", {"shop"}) == "a-shop"
    assert insights.area_key("shop", None, {"shop"}) == "x-shop"
    taken = {"shop"}
    insights.area_key("x", "/x", taken)
    assert taken == {"shop"}


def test_forget(tmp_path):
    s, c = make_roles_db(tmp_path)
    insights.snapshot(c, 1)
    assert 1 in insights._cache
    insights.forget(1)
    insights.forget(99)
    assert 1 not in insights._cache
