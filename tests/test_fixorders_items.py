import json

import pytest

from sentinel import fixorders, insights, projectlinks as pl, servers
from tests.links_fixture import add_lockfile, links_db, put_link


def area(c, key):
    return insights.snapshot(c, 1).areas_by_key[key]


def test_items_from_the_fix_plan(tmp_path):
    s, c = links_db(tmp_path)
    tid = add_lockfile(c)
    add_lockfile(c, vuln="CVE-2099-0102", fixed="2.9.2")             # same package: one item, the clearing version
    assert fixorders.items_for(c, 1, area(c, "alpha")) == [
        {"pkg": "monolog/monolog", "eco": "composer", "installed": "2.9.1", "fixed": "2.9.3",
         "lockfile": "composer.lock", "vulns": ["CVE-2099-0101", "CVE-2099-0102"], "tid": tid}]
    assert fixorders.items_for(c, 1, area(c, "beta")) == []          # never another project's lockfile


def test_helpers():
    assert fixorders.branch_of(7) == "sentinel/fix-7"
    assert fixorders.lockfile_path("/var/www/docker/alpha/web/composer.lock", "/var/www/docker/alpha/") == \
        "web/composer.lock"
    assert fixorders.lockfile_path("/srv/other/composer.lock", "/var/www/docker/alpha") == "/srv/other/composer.lock"
    assert fixorders.lockfile_path("/var/www/docker/alphabet/composer.lock", "/var/www/docker/alpha") == \
        "/var/www/docker/alphabet/composer.lock"


def test_create_and_one_live_order(tmp_path):
    s, c = links_db(tmp_path)
    add_lockfile(c)
    put_link(c)
    srv = servers.get(c, 1)
    oid = fixorders.create(c, srv, "alpha", area(c, "alpha"), pl.get(c, 1, "alpha"), "dd", "10.0.0.1")
    row = c.execute("SELECT * FROM fix_orders WHERE id = ?", (oid,)).fetchone()
    assert (row["state"], row["created_by"], row["branch"]) == ("open", "dd", f"sentinel/fix-{oid}")
    assert json.loads(row["items"])[0]["vulns"] == ["CVE-2099-0101"]
    assert tuple(c.execute("SELECT detail, server_id FROM audit WHERE action = 'fix order created'").fetchone()) == \
        ("redwood-staging/alpha: 1 package", 1)
    with pytest.raises(fixorders.OrderError) as e:
        fixorders.create(c, srv, "alpha", area(c, "alpha"), pl.get(c, 1, "alpha"), "dd", "10.0.0.1")
    assert e.value.status == 409 and str(e.value) == f"Fix order #{oid} is still open."


def test_create_refusals(tmp_path):
    s, c = links_db(tmp_path)
    add_lockfile(c)
    srv = servers.get(c, 1)
    with pytest.raises(fixorders.OrderError) as e:
        fixorders.create(c, srv, "alpha", area(c, "alpha"), None, "own", "-")
    assert (e.value.status, str(e.value)) == (400, "Link a repository to this project first.")
    put_link(c, key="beta", repo_url="https://github.com/redwood/beta")
    with pytest.raises(fixorders.OrderError) as e:
        fixorders.create(c, srv, "beta", area(c, "beta"), pl.get(c, 1, "beta"), "own", "-")
    assert str(e.value) == "Nothing to put in a pull request: the fix plan of this project has no lockfile update."
    assert c.execute("SELECT COUNT(*) FROM fix_orders").fetchone()[0] == 0


def test_at_most_fifty_items(tmp_path):
    s, c = links_db(tmp_path)
    for i in range(55):
        add_lockfile(c, pkg=f"vendor/p{i:02d}", vuln=f"CVE-2099-1{i:03d}")
    assert len(fixorders.items_for(c, 1, area(c, "alpha"))) == fixorders.MAX_ITEMS == 50
