"""Cloudflare plan Task 2: the tables (spec §3)."""
from sentinel import db
from tests.roles_fixture import make_roles_db

COLS = {
    "cf_conns": {"id", "name", "account_id", "token_enc", "token_hint", "token_expires", "write_enc", "write_hint",
                 "write_expires", "hook_id", "hook_hash", "list_id", "created_by", "created_at", "enabled",
                 "last_ok", "last_error", "expiry_warned"},
    "cf_zones": {"zone_id", "conn_id", "name", "status", "plan", "groups", "settings", "rule_state", "seen_at"},
    "cf_sites": {"zone_id", "server_id", "site", "proxied", "origin"},
    "cf_certs": {"zone_id", "pack_id", "status", "hosts", "expires", "seen_at"},
    "cf_insights": {"conn_id", "issue_id", "zone_id", "subject", "issue_type", "severity", "text", "first_seen",
                    "last_seen", "resolved_at"},
    "cf_events": {"id", "zone_id", "server_id", "site", "ts", "action", "source", "ip", "country", "path", "cve",
                  "ray", "weight"},
    "cf_counts": {"zone_id", "server_id", "site", "hour", "action", "source", "country", "n", "exact"},
    "cf_hooks": {"id", "conn_id", "received_at", "alert_type", "alert_event", "correlation", "name", "text", "zone",
                 "target", "mapped"},
    "cf_blocks": {"id", "conn_id", "kind", "net", "hours", "reason", "status", "proposed_by", "proposed_at",
                  "decided_by", "decided_at", "done_at", "expires_at", "item_id", "result", "tries"},
}


def test_tables_and_columns(tmp_path):
    s, c = make_roles_db(tmp_path)
    for table, cols in COLS.items():
        assert {r[1] for r in c.execute(f"PRAGMA table_info({table})")} == cols, table
    db.migrate_cloudflare(c)                          # idempotent
    c.execute("INSERT INTO cf_hooks(conn_id, received_at, correlation, alert_event) VALUES(1, 'x', 'c1', 'START')")
    c.execute("INSERT OR IGNORE INTO cf_hooks(conn_id, received_at, correlation, alert_event)"
              " VALUES(1, 'y', 'c1', 'START')")
    c.execute("INSERT INTO cf_hooks(conn_id, received_at, correlation, alert_event) VALUES(1, 'z', '', 'START')")
    c.execute("INSERT INTO cf_hooks(conn_id, received_at, correlation, alert_event) VALUES(1, 'w', '', 'START')")
    assert c.execute("SELECT COUNT(*) FROM cf_hooks").fetchone()[0] == 3
