from sentinel import projectlinks as pl, watch
from tests.links_fixture import links_db


def sug(c):
    return [tuple(r) for r in c.execute("SELECT server_id, project_key, value, token_id, state FROM link_suggestions"
                                        " WHERE field = 'pair' ORDER BY server_id, project_key")]


def test_auto_pairs_both_ways_once(tmp_path):
    s, c = links_db(tmp_path)
    assert pl.auto_pairs(c) == 2
    assert sug(c) == [(1, "alpha", "meridian/gamma", 0, "pending"), (2, "gamma", "redwood-staging/alpha", 0, "pending")]
    assert pl.auto_pairs(c) == 0                                       # already pending
    ev = c.execute("SELECT evidence FROM link_suggestions LIMIT 1").fetchone()[0]
    assert ev == "same git remote github.com/redwood/alpha-shop"


def test_rejected_candidate_never_returns(tmp_path):
    s, c = links_db(tmp_path)
    pl.auto_pairs(c)
    c.execute("UPDATE link_suggestions SET state = 'rejected'")
    c.commit()
    assert pl.auto_pairs(c) == 0


def test_archived_server_is_skipped(tmp_path):
    s, c = links_db(tmp_path)
    c.execute("UPDATE servers SET archived_at = '2026-01-01T00:00:00+00:00' WHERE id = 2")
    c.commit()
    assert pl.auto_pairs(c) == 0


def test_watcher_runs_it(tmp_path):
    s, c = links_db(tmp_path)
    out = watch.run_once(s, mail=False)
    assert out.get("pair_candidates") == 2
