from sentinel import db, fixorders, insights, projectlinks as pl, servers, watch
from tests.links_fixture import add_lockfile, links_db, put_link


def make(c, state="open"):
    add_lockfile(c)
    put_link(c)
    oid = fixorders.create(c, servers.get(c, 1), "alpha", insights.snapshot(c, 1).areas_by_key["alpha"],
                           pl.get(c, 1, "alpha"), "dd", "-")
    c.execute("UPDATE fix_orders SET state = ? WHERE id = ?", (state, oid))
    c.commit()
    return oid


def resolve(c, vuln="CVE-2099-0101"):
    c.execute("UPDATE findings SET resolved_at = ? WHERE vuln_id = ?", (db.now(), vuln))
    c.commit()


def state(c, oid):
    return tuple(c.execute("SELECT state, note FROM fix_orders WHERE id = ?", (oid,)).fetchone())


def test_pr_open_becomes_merged(tmp_path):
    s, c = links_db(tmp_path)
    oid = make(c, "pr_open")
    assert fixorders.sync(c) == 0 and state(c, oid) == ("pr_open", "")
    resolve(c)
    assert fixorders.sync(c) == 1 and state(c, oid)[0] == "merged"
    assert c.execute("SELECT username, detail FROM audit WHERE action = 'fix order updated'").fetchone()[:] == \
        ("sentinel", f"#{oid} pr_open -> merged (findings closed)")
    assert fixorders.sync(c) == 0


def test_open_order_closes_early(tmp_path):
    s, c = links_db(tmp_path)
    oid = make(c, "claimed")
    resolve(c)
    assert fixorders.sync(c) == 1 and state(c, oid) == ("closed", fixorders.NOTE_EARLY)


def test_one_open_item_keeps_the_order(tmp_path):
    s, c = links_db(tmp_path)
    add_lockfile(c, pkg="symfony/http-kernel", installed="6.4.0", fixed="6.4.2", vuln="CVE-2099-0202")
    oid = make(c, "pr_open")
    resolve(c)                                                     # monolog only
    assert fixorders.sync(c) == 0 and state(c, oid)[0] == "pr_open"


def test_new_version_with_other_cve_is_not_this_order(tmp_path):
    s, c = links_db(tmp_path)
    oid = make(c, "pr_open")
    resolve(c)
    add_lockfile(c, installed="2.9.3", fixed="2.9.4", vuln="CVE-2099-0999")
    assert fixorders.sync(c) == 1 and state(c, oid)[0] == "merged"


def test_archived_and_itemless_orders_wait(tmp_path):
    s, c = links_db(tmp_path)
    oid = make(c, "pr_open")
    resolve(c)
    c.execute("UPDATE servers SET archived_at = ? WHERE id = 1", (db.now(),))
    c.execute("INSERT INTO fix_orders(server_id, project_key, state, items, created_by, created_at, updated_at)"
              " VALUES(2, 'gamma', 'open', '[]', 'own', ?, ?)", (db.now(), db.now()))
    c.commit()
    assert fixorders.sync(c) == 0 and state(c, oid)[0] == "pr_open"


def test_watcher_runs_sync(tmp_path):
    s, c = links_db(tmp_path)
    make(c, "pr_open")
    resolve(c)
    assert watch.run_once(s, mail=False).get("fix_orders_done") == 1
