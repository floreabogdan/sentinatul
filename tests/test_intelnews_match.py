# tests/test_intelnews_match.py
from sentinel import db, intelnews
from tests.roles_fixture import make_roles_db

def _world(tmp_path):
    s, c = make_roles_db(tmp_path)
    ts = db.now()
    for t in ("projects", "containers", "target_packages", "findings"):
        c.execute(f"DELETE FROM {t}")          # only the inventory written below
    c.execute("INSERT INTO projects(server_id, key, name, path, kind, facts, first_seen, last_seen) "
              "VALUES(1, 'alpha', 'alpha', '/srv/alpha', 'magento2', '{}', ?, ?)", (ts, ts))
    c.execute("INSERT INTO projects(server_id, key, name, path, kind, facts, first_seen, last_seen) "
              "VALUES(2, 'gamma', 'gamma', '/srv/gamma', 'laravel', '{}', ?, ?)", (ts, ts))
    tid = c.execute("INSERT INTO targets(server_id, kind, name, project) "
                    "VALUES(1, 'composer', 'alpha-intel-test', 'alpha')").lastrowid
    c.execute("INSERT INTO target_packages VALUES(?, 'composer', 'acme/module-pay', '1.0.0')", (tid,))
    c.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed) VALUES(?, 'CVE-2025-54236', 'magento/core', '2.4.7')", (tid,))
    return s, c

def _art(c, title, body):
    aid = c.execute("INSERT INTO intel_articles(source, url, title, body, fetched_at) VALUES('sansec', ?, ?, ?, ?)",
                    (f"https://sansec.io/research/{title[:8]}", title, body, db.now())).lastrowid
    return dict(c.execute("SELECT * FROM intel_articles WHERE id = ?", (aid,)).fetchone())

def test_whole_words_only(tmp_path):
    s, c = _world(tmp_path)
    assert intelnews.match(c, _art(c, "Magentoish news", "nothing about magentos here")) == []
    got = intelnews.match(c, _art(c, "Skimmer", "Adobe Commerce stores using acme/module-pay; CVE-2025-54236."))
    assert got == [{"server": "redwood-staging", "project": "alpha", "why": "adobe commerce, acme/module-pay, CVE-2025-54236"}]

def test_article_text_is_never_a_pattern(tmp_path):
    s, c = _world(tmp_path)
    assert intelnews.match(c, _art(c, "(a+)+$", "((((((((((x" * 1000)) == []

def test_match_new_events(tmp_path):
    s, c = _world(tmp_path)
    _art(c, "Laravel bug", "A Laravel issue.")
    _art(c, "Magento CVE", "Magento CVE-2025-54236 exploited.")
    assert intelnews.match_new(c) == 2 and intelnews.match_new(c) == 0
    ev = {(r["scope"], r["severity"], r["server_id"]) for r in
          c.execute("SELECT scope, severity, server_id FROM events WHERE kind = 'intel_news'")}
    assert ev == {("gamma", "low", 2), ("alpha", "medium", 1)}
