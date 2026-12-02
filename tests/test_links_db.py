from sentinel import db
from tests.links_fixture import links_db

COLS = {"project_links": ["server_id", "project_key", "owner", "repo_url", "jira_key", "pair_server_id", "pair_key",
                          "env", "notes", "updated_by", "updated_at"],
        "link_suggestions": ["id", "server_id", "project_key", "field", "value", "evidence", "token_id", "state",
                             "created_at", "decided_by", "decided_at"],
        "api_tokens": ["id", "name", "token_hash", "user_id", "scopes", "created_at", "last_used_at", "expires_at",
                       "revoked_at"],
        "fix_orders": ["id", "server_id", "project_key", "state", "items", "created_by", "created_at", "branch",
                       "pr_url", "note", "updated_at"]}


def test_link_tables_and_env(tmp_path):
    s, c = links_db(tmp_path)
    for table, cols in COLS.items():
        assert [r[1] for r in c.execute(f"PRAGMA table_info({table})")] == cols
    assert "env" in [r[1] for r in c.execute("PRAGMA table_info(servers)")]
    db.migrate_links_api(c)
    db.migrate_links_api(c)                                    # idempotent
    assert c.execute("SELECT env FROM servers WHERE id = 1").fetchone()[0] == ""
    assert c.execute("SELECT COUNT(*) FROM projects").fetchone()[0] >= 3


def test_no_foreign_keys(tmp_path):
    s, c = links_db(tmp_path)
    for table in COLS:
        assert c.execute(f"PRAGMA foreign_key_list({table})").fetchall() == []
